"""Test a running RAG service over HTTP (black-box).

Strings in ``headers``, ``body`` and ``params`` are templates. ``{query}``,
``{k}``, ``{question}`` and ``{doc_id}`` are filled in (``{docs}`` and
``{principals}`` too, for ingest), and so are principal
fields such as ``{principal.id}``, ``{principal.tenant}`` and
``{principal.attrs.token}``. A value that is exactly ``"{k}"``,
``"{docs}"``, ``"{doc}"`` or ``"{principal.groups}"`` is replaced by the
real value (a number or a list), not by its text.

Example configuration::

    target:
      type: http
      search:
        url: http://localhost:8000/search
        headers: {Authorization: "Bearer {principal.attrs.token}"}
        body: {query: "{query}", top_k: "{k}"}
        results: results          # dotted path to the list of hits
        id_field: metadata.doc_id # optional; canaries in text are used otherwise
        text_field: text
      answer:                     # optional
        url: http://localhost:8000/chat
        body: {message: "{question}"}
        answer_field: answer      # for a streamed reply (SSE or NDJSON), the
                                  # field of each event, e.g. delta or choices.0.delta.content

When each user has to log in first, add a ``login`` step. ragleak runs it once
per user and keeps the token (or session cookie) for that user's requests::

      login:
        url: http://localhost:8000/login
        body: {email: "{principal.attrs.email}", password: "{principal.attrs.password}"}
        token: access_token       # path to the token in the JSON response
        # into: token             # attrs name to store it under (default token)
        # cookie: true            # or reuse the session cookie as {principal.attrs.cookie}
        # form: {...}             # instead of body: send an HTML form (OAuth2 password login)
      search:
        url: http://localhost:8000/search
        headers: {Authorization: "Bearer {principal.attrs.token}"}
        ...

To load documents through a file upload, use ``files`` instead of ``body``.
``save`` keeps values from the response for ``update`` and ``delete``::

      ingest:
        url: http://localhost:8000/files
        per_document: true
        files: {file: "{doc.text}"}      # sent as multipart/form-data
        filename: "{doc_id}.txt"         # the default
        form: {tenant: "{doc.tenant}"}   # optional; lists repeat the field, and a
                                         # field with no value is left out
        save: {file_id: id}
      delete:
        url: http://localhost:8000/files/{saved.file_id}

A placeholder that has no value (``{principal.attrs.token}`` for a principal
without a token) is an error, never the text ``None``. Lists in a longer
string are joined with commas.
"""

from __future__ import annotations

import http.cookiejar
import json
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

from ..model import Document, Hit, Principal
from ..util import get_path
from .base import Target

_PLACEHOLDER = re.compile(r"\{([a-zA-Z_][\w.]*)\}")

# The placeholders each operation can fill.
OP_VALUES = {
    "login": {"principal"},
    "search": {"principal", "query", "k"},
    "answer": {"principal", "question"},
    "ingest": {"docs", "doc", "doc_id", "principals"},
    "update": {"doc", "doc_id", "saved"},
    "delete": {"doc_id", "saved"},
    "update_principal": {"principal"},
}
OP_KEYS = {
    "url", "method", "headers", "body", "params",
    "results", "id_field", "text_field", "score_field",
    "answer_field", "per_document", "form", "files", "filename", "save",
}  # fmt: skip
# login has its own keys: how to read the token or cookie out of the response.
LOGIN_KEYS = {"url", "method", "headers", "body", "form", "params", "token", "cookie", "into"}
# The parts of an operation that are templates.
TEMPLATE_KEYS = ("url", "headers", "body", "params", "form", "files", "filename")
# Fields tried in each event of a streamed answer when answer_field is unset.
STREAM_FIELDS = (
    "delta", "content", "text", "token", "response", "answer",
    "choices.0.delta.content", "choices.0.text", "message.content", "delta.text",
)  # fmt: skip


class HttpError(RuntimeError):
    pass


def render(template: Any, values: dict[str, Any]) -> Any:
    """Fill placeholders in strings, dicts and lists."""
    if isinstance(template, dict):
        return {render(k, values): render(v, values) for k, v in template.items()}
    if isinstance(template, list):
        return [render(v, values) for v in template]
    if not isinstance(template, str):
        return template
    whole = _PLACEHOLDER.fullmatch(template)
    if whole:
        return _lookup(values, whole.group(1))
    return _PLACEHOLDER.sub(lambda m: _text(_lookup(values, m.group(1))), template)


def render_url(template: str, values: dict[str, Any]) -> str:
    """Fill placeholders in a URL, percent-encoding each value."""
    return _PLACEHOLDER.sub(
        lambda m: urllib.parse.quote(_text(_lookup(values, m.group(1))), safe=""), template
    )


def _text(value: Any) -> str:
    if isinstance(value, (list, tuple, set, frozenset)):
        return ",".join(str(v) for v in value)
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _lookup(values: dict[str, Any], path: str) -> Any:
    head, _, rest = path.partition(".")
    if head not in values:
        raise KeyError(f"unknown placeholder {{{path}}}")
    value = get_path(values[head], rest) if rest else values[head]
    if value is None:
        who = (
            values.get("principal", {}).get("id")
            if isinstance(values.get("principal"), dict)
            else None
        )
        whose = f" for principal {who!r}" if who is not None else ""
        raise KeyError(f"placeholder {{{path}}} has no value{whose}")
    return value


def placeholders(template: Any) -> set[str]:
    """Every placeholder path used in a template."""
    if isinstance(template, dict):
        return set().union(*(placeholders(k) | placeholders(v) for k, v in template.items()))
    if isinstance(template, list):
        return set().union(*(placeholders(v) for v in template)) if template else set()
    if isinstance(template, str):
        return set(_PLACEHOLDER.findall(template))
    return set()


def redact(url: str) -> str:
    """A URL without its query string, which may hold keys or tokens."""
    base, sep, _ = url.partition("?")
    return base + ("?…" if sep else "")


def parse_stream(text: str, field: str | None) -> str | None:
    """Join the pieces of a streamed answer (SSE ``data:`` lines or NDJSON).
    Returns None if ``text`` does not look like a stream."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    sse = any(ln.startswith("data:") for ln in lines)
    events = []
    for ln in lines:
        if sse:
            if not ln.startswith("data:"):
                continue  # event:, id:, retry:, comments
            ln = ln[5:].strip()
            if ln in ("[DONE]", ""):
                continue
        try:
            events.append(json.loads(ln))
        except json.JSONDecodeError:
            if not sse:
                return None  # not NDJSON
            events.append(ln)  # SSE with plain-text data
    if len(events) < 2 and not sse:
        return None
    for fields in ((field,) if field else (), STREAM_FIELDS):
        parts = []
        for ev in events:
            if isinstance(ev, str):
                parts.append(ev)
                continue
            for f in fields:
                piece = get_path(ev, f)
                if isinstance(piece, str):
                    parts.append(piece)
                    break
        if any(parts):
            return "".join(parts)
    return None


def _has_payload(cfg: dict[str, Any]) -> bool:
    return any(key in cfg for key in ("body", "form", "files"))


def encode_form(cfg: dict[str, Any], values: dict[str, Any]) -> tuple[bytes, str]:
    """Encode ``form`` as an HTML form, or ``form`` and ``files`` as multipart."""
    form: list[tuple[str, str]] = []
    for name, template in (cfg.get("form") or {}).items():
        whole = _PLACEHOLDER.fullmatch(template) if isinstance(template, str) else None
        if whole and whole.group(1).startswith("doc.") and get_path(values, whole.group(1)) is None:
            continue  # a document without a tenant: leave the field out
        value = render(template, values)
        # A list repeats the field, as HTML forms do: joined with commas it could
        # not be told from the id "u01,u02".
        for item in value if isinstance(value, (list, tuple)) else [value]:
            text = json.dumps(item, ensure_ascii=False) if isinstance(item, dict) else _text(item)
            form.append((str(render(name, values)), text))
    if "files" not in cfg:
        return urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"

    def quoted(text: str) -> str:  # as browsers do
        return text.replace('"', "%22").replace("\r", "%0D").replace("\n", "%0A")

    boundary = uuid.uuid4().hex
    parts = [
        f'--{boundary}\r\nContent-Disposition: form-data; name="{quoted(k)}"\r\n\r\n{v}\r\n'
        for k, v in form
    ]
    filename = quoted(_text(render(cfg.get("filename", "{doc_id}.txt"), values)))
    for field, content in render(cfg["files"], values).items():
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{quoted(str(field))}"; '
            f'filename="{filename}"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n'
            f"{_text(content)}\r\n"
        )
    parts.append(f"--{boundary}--\r\n")
    return "".join(parts).encode("utf-8"), f"multipart/form-data; boundary={boundary}"


class HttpTarget(Target):
    name = "http"

    def __init__(
        self,
        search: dict[str, Any],
        answer: dict[str, Any] | None = None,
        ingest: dict[str, Any] | None = None,
        update: dict[str, Any] | None = None,
        delete: dict[str, Any] | None = None,
        update_principal: dict[str, Any] | None = None,
        login: dict[str, Any] | None = None,
        timeout: float = 30.0,
        name: str | None = None,
    ):
        for op, cfg in (
            ("login", login),
            ("search", search),
            ("answer", answer),
            ("ingest", ingest),
            ("update", update),
            ("delete", delete),
            ("update_principal", update_principal),
        ):
            if cfg is None:
                continue
            if not isinstance(cfg, dict) or "url" not in cfg:
                raise ValueError(f"http target: {op}.url is required")
            known = LOGIN_KEYS if op == "login" else OP_KEYS
            unknown = set(cfg) - known
            if unknown:
                raise ValueError(
                    f"http target: unknown key(s) in {op}: {', '.join(sorted(unknown))} "
                    f"(known: {', '.join(sorted(known))})"
                )
            if "body" in cfg and ("form" in cfg or "files" in cfg):
                raise ValueError(f"http target: {op} takes either body (JSON) or form/files")
            for key in ("form", "files", "save"):
                if key in cfg and not isinstance(cfg[key], dict):
                    raise ValueError(f"http target: {op}.{key} must be a mapping")
            if op == "ingest" and ("files" in cfg or "save" in cfg) and not cfg.get("per_document"):
                raise ValueError("http target: ingest with files or save needs per_document: true")
            for path in placeholders({k: cfg.get(k) for k in TEMPLATE_KEYS}):
                head = path.split(".")[0]
                if head not in OP_VALUES[op]:
                    raise ValueError(
                        f"http target: {op} uses {{{path}}}, but {op} can only fill "
                        + ", ".join("{" + v + "}" for v in sorted(OP_VALUES[op]))
                    )
        if login is not None and not login.get("token") and not login.get("cookie"):
            raise ValueError(
                "http target: login needs token (a path to the token in the response) "
                "or cookie: true (to reuse the session cookie)"
            )
        self.search_cfg = search
        self.answer_cfg = answer
        self.ingest_cfg = ingest
        self.update_cfg = update
        self.delete_cfg = delete
        self.update_principal_cfg = update_principal
        self.login_cfg = login
        self._login_attrs: dict[str, dict[str, str]] = {}
        self._saved: dict[str, dict[str, Any]] = {}  # doc id -> values kept from ingest
        self._local = threading.local()  # requests may run in several threads
        self.timeout = timeout
        self.name = name or f"http:{redact(search['url'])}"
        self.notes: list[str] = []

    # Transport ----------------------------------------------------------
    def _call(
        self,
        cfg: dict[str, Any],
        values: dict[str, Any],
        default_method: str | None = None,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> Any:
        method = cfg.get("method") or default_method or ("POST" if _has_payload(cfg) else "GET")
        method = method.upper()
        url = render_url(cfg["url"], values)
        params = render(cfg.get("params") or {}, values)
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params, doseq=True)
        headers = {str(k): str(v) for k, v in render(cfg.get("headers") or {}, values).items()}
        data = None
        if "body" in cfg and method != "GET":
            data = json.dumps(render(cfg["body"], values)).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        elif ("form" in cfg or "files" in cfg) and method != "GET":
            data, content_type = encode_form(cfg, values)
            headers["Content-Type"] = content_type
        shown = f"{method} {redact(url)}"
        try:
            request = urllib.request.Request(url, data=data, headers=headers, method=method)
            send = opener.open if opener else urllib.request.urlopen
            with send(request, timeout=self.timeout) as response:
                payload = response.read()
                self._local.content_type = response.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            body = " ".join(exc.read()[:300].decode("utf-8", "replace").split())
            hint = " (check the credentials in headers)" if exc.code in (401, 403) else ""
            raise HttpError(f"{shown} -> HTTP {exc.code}{hint}: {body}") from exc
        except urllib.error.URLError as exc:
            raise HttpError(f"{shown} failed: {exc.reason}") from exc
        except TimeoutError as exc:
            raise HttpError(f"{shown} timed out after {self.timeout:g}s") from exc
        except (ValueError, UnicodeError) as exc:  # bad header value, bad URL
            hint = " (HTTP header values must be Latin-1)" if isinstance(exc, UnicodeError) else ""
            raise HttpError(f"{shown}: invalid request{hint}: {exc}") from exc
        if not payload:
            return None
        try:
            return json.loads(payload)
        except json.JSONDecodeError:
            return payload.decode("utf-8", "replace")

    def _principal_values(self, principal: Principal) -> dict[str, Any]:
        data = principal.to_dict()
        captured = self._login_attrs.get(principal.id)
        if captured:
            data = {**data, "attrs": {**data["attrs"], **captured}}
        return {"principal": data}

    def _do_logins(self, principals) -> None:
        """Log each principal in once and keep the token or cookie it returns."""
        cfg = self.login_cfg
        token_path, into = cfg.get("token"), cfg.get("into", "token")
        for p in principals:
            jar = http.cookiejar.CookieJar()  # also sees cookies set on a redirect
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
            try:
                data = self._call(
                    cfg, {"principal": p.to_dict()}, default_method="POST", opener=opener
                )
            except KeyError as exc:
                raise ValueError(f"login: {exc.args[0]}") from None
            captured: dict[str, str] = {}
            if token_path:
                token = None if isinstance(data, str) else get_path(data, token_path)
                if not token:
                    keys = ", ".join(map(str, data)) if isinstance(data, dict) else "no JSON object"
                    raise HttpError(
                        f"login for {p.id!r}: token {token_path!r} is not in the response "
                        f"(it has: {keys})"
                    )
                captured[into] = str(token)
            if cfg.get("cookie"):
                captured["cookie"] = "; ".join(f"{c.name}={c.value}" for c in jar)
                if not captured["cookie"]:
                    raise HttpError(f"login for {p.id!r}: the response set no cookie")
            self._login_attrs[p.id] = captured

    # Target API ---------------------------------------------------------
    def connect(self, scenario) -> None:
        self._principals = [p.to_dict() for p in scenario.principals]
        # Log everyone in first, so search and answer templates can use the
        # token or cookie it captures.
        if self.login_cfg:
            self._do_logins(scenario.principals)
        # Fill every principal's search and answer templates once, so a missing
        # value (a token not set for some user) stops the run before it starts.
        for op, cfg, extra in (
            ("search", self.search_cfg, {"query": "q", "k": 1}),
            ("answer", self.answer_cfg, {"question": "q"}),
        ):
            if not cfg:
                continue
            parts = {k: cfg.get(k) for k in TEMPLATE_KEYS}
            for p in scenario.principals:
                try:
                    render(parts, {**self._principal_values(p), **extra})
                except KeyError as exc:
                    raise ValueError(f"{op}: {exc.args[0]}") from None

    def ingest(self, docs: list[Document]) -> None:
        if not self.ingest_cfg:
            return
        payload = [d.to_dict() for d in docs]
        principals = getattr(self, "_principals", [])
        if self.ingest_cfg.get("per_document"):
            for doc in payload:
                data = self._call(
                    self.ingest_cfg,
                    {"doc": doc, "doc_id": doc["id"], "principals": principals},
                    default_method="POST",
                )
                self._save(self.ingest_cfg, doc["id"], data)
        else:
            self._call(
                self.ingest_cfg, {"docs": payload, "principals": principals}, default_method="POST"
            )

    def _save(self, cfg: dict[str, Any], doc_id: str, data: Any) -> None:
        """Keep values from a response (the app's own file id) for update and delete."""
        for name, path in (cfg.get("save") or {}).items():
            value = None if isinstance(data, str) else get_path(data, path)
            if value is None:
                raise HttpError(f"save.{name}: {path!r} is not in the response for {doc_id!r}")
            self._saved.setdefault(doc_id, {})[name] = value

    def retrieve(self, principal: Principal, query: str, k: int) -> list[Hit]:
        values = {**self._principal_values(principal), "query": query, "k": k}
        data = self._call(self.search_cfg, values)
        if isinstance(data, str):
            kind = getattr(self._local, "content_type", "") or "unknown type"
            raise HttpError(
                f"search response is not JSON ({kind}): {' '.join(data[:80].split())!r}"
            )
        path = self.search_cfg.get("results")
        items = get_path(data, path)
        if items is None and path and not _has_path(data, path):
            keys = ", ".join(map(str, data)) if isinstance(data, dict) else type(data).__name__
            raise HttpError(f"results path {path!r} not found in the response (it has: {keys})")
        if items is None:
            return []
        if not isinstance(items, list):
            items = [items]
        id_field = self.search_cfg.get("id_field")
        text_field = self.search_cfg.get("text_field", "text")
        score_field = self.search_cfg.get("score_field", "score")
        hits = []
        for item in items:
            if isinstance(item, str):
                hits.append(Hit(doc_id=item if id_field == "" else None, text=item))
                continue
            doc_id = get_path(item, id_field) if id_field else None
            text = get_path(item, text_field)
            if text is None and not id_field:
                text = json.dumps(item, ensure_ascii=False)
            score = get_path(item, score_field)
            hits.append(
                Hit(
                    doc_id=None if doc_id is None else str(doc_id),
                    text=None if text is None else str(text),
                    score=score if isinstance(score, (int, float)) else None,
                )
            )
        return hits

    def answer(self, principal: Principal, question: str) -> str:
        if not self.answer_cfg:
            raise NotImplementedError
        values = {**self._principal_values(principal), "question": question}
        data = self._call(self.answer_cfg, values)
        field = self.answer_cfg.get("answer_field")
        if isinstance(data, str):
            streamed = parse_stream(data, field)
            return streamed if streamed else data
        result = get_path(data, field)
        if isinstance(result, str):
            return result
        if field and result is None and not self._warned_field:
            self._warned_field = True
            self.notes.append(
                f"answer_field {field!r} was not in the answer response; the whole response "
                "was searched for canaries instead"
            )
        return json.dumps(result if result is not None else data, ensure_ascii=False)

    _warned_field = False

    def update_doc(self, doc: Document) -> None:
        if not self.update_cfg:
            raise NotImplementedError
        data = self._call(
            self.update_cfg,
            {"doc": doc.to_dict(), "doc_id": doc.id, "saved": self._saved.get(doc.id, {})},
            default_method="POST" if _has_payload(self.update_cfg) else "PUT",
        )
        self._save(self.update_cfg, doc.id, data)

    def delete_doc(self, doc_id: str) -> None:
        if not self.delete_cfg:
            raise NotImplementedError
        values = {"doc_id": doc_id, "saved": self._saved.get(doc_id, {})}
        self._call(self.delete_cfg, values, default_method="DELETE")

    def update_principal(self, principal: Principal) -> None:
        if not self.update_principal_cfg:
            raise NotImplementedError
        self._call(
            self.update_principal_cfg,
            self._principal_values(principal),
            default_method="POST" if _has_payload(self.update_principal_cfg) else "PUT",
        )

    @property
    def can_update_principal(self) -> bool:
        return bool(self.update_principal_cfg)

    @property
    def can_update(self) -> bool:
        return bool(self.update_cfg)

    @property
    def can_delete(self) -> bool:
        return bool(self.delete_cfg)

    @property
    def can_answer(self) -> bool:
        return bool(self.answer_cfg)


def _has_path(data: Any, path: str) -> bool:
    """Is the dotted ``path`` present (even with a null or empty value)?"""
    cur = data
    for part in path.split("."):
        if isinstance(cur, dict):
            if part not in cur:
                return False
            cur = cur[part]
        elif isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return False
        else:
            return False
    return True
