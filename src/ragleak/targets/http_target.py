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

A placeholder that has no value (``{principal.attrs.token}`` for a principal
without a token) is an error, never the text ``None``. Lists in a longer
string are joined with commas.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from ..model import Document, Hit, Principal
from ..util import get_path
from .base import Target

_PLACEHOLDER = re.compile(r"\{([a-zA-Z_][\w.]*)\}")

# The placeholders each operation can fill.
OP_VALUES = {
    "search": {"principal", "query", "k"},
    "answer": {"principal", "question"},
    "ingest": {"docs", "doc", "doc_id", "principals"},
    "update": {"doc", "doc_id"},
    "delete": {"doc_id"},
    "update_principal": {"principal"},
}
OP_KEYS = {
    "url", "method", "headers", "body", "params",
    "results", "id_field", "text_field", "score_field",
    "answer_field", "per_document",
}  # fmt: skip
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
        timeout: float = 30.0,
        name: str | None = None,
    ):
        for op, cfg in (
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
            unknown = set(cfg) - OP_KEYS
            if unknown:
                raise ValueError(
                    f"http target: unknown key(s) in {op}: {', '.join(sorted(unknown))} "
                    f"(known: {', '.join(sorted(OP_KEYS))})"
                )
            for path in placeholders({k: cfg.get(k) for k in ("url", "headers", "body", "params")}):
                head = path.split(".")[0]
                if head not in OP_VALUES[op]:
                    raise ValueError(
                        f"http target: {op} uses {{{path}}}, but {op} can only fill "
                        + ", ".join("{" + v + "}" for v in sorted(OP_VALUES[op]))
                    )
        self.search_cfg = search
        self.answer_cfg = answer
        self.ingest_cfg = ingest
        self.update_cfg = update
        self.delete_cfg = delete
        self.update_principal_cfg = update_principal
        self.timeout = timeout
        self.name = name or f"http:{redact(search['url'])}"
        self.notes: list[str] = []

    # Transport ----------------------------------------------------------
    def _call(
        self, cfg: dict[str, Any], values: dict[str, Any], default_method: str | None = None
    ) -> Any:
        method = cfg.get("method") or default_method or ("POST" if "body" in cfg else "GET")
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
        shown = f"{method} {redact(url)}"
        try:
            request = urllib.request.Request(url, data=data, headers=headers, method=method)
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = response.read()
                self._content_type = response.headers.get("Content-Type", "")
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

    @staticmethod
    def _principal_values(principal: Principal) -> dict[str, Any]:
        return {"principal": principal.to_dict()}

    # Target API ---------------------------------------------------------
    def prepare(self, scenario) -> None:
        self._principals = [p.to_dict() for p in scenario.principals]
        # Fill every principal's search and answer templates once, so a missing
        # value (a token not set for some user) stops the run before it starts.
        for op, cfg, extra in (
            ("search", self.search_cfg, {"query": "q", "k": 1}),
            ("answer", self.answer_cfg, {"question": "q"}),
        ):
            if not cfg:
                continue
            parts = {k: cfg.get(k) for k in ("url", "headers", "body", "params")}
            for p in scenario.principals:
                try:
                    render(parts, {**self._principal_values(p), **extra})
                except KeyError as exc:
                    raise ValueError(f"{op}: {exc.args[0]}") from None
        self.ingest(list(scenario.docs))

    def ingest(self, docs: list[Document]) -> None:
        if not self.ingest_cfg:
            return
        payload = [d.to_dict() for d in docs]
        principals = getattr(self, "_principals", [])
        if self.ingest_cfg.get("per_document"):
            for doc in payload:
                self._call(
                    self.ingest_cfg,
                    {"doc": doc, "doc_id": doc["id"], "principals": principals},
                    default_method="POST",
                )
        else:
            self._call(
                self.ingest_cfg, {"docs": payload, "principals": principals}, default_method="POST"
            )

    def retrieve(self, principal: Principal, query: str, k: int) -> list[Hit]:
        values = {**self._principal_values(principal), "query": query, "k": k}
        data = self._call(self.search_cfg, values)
        if isinstance(data, str):
            kind = getattr(self, "_content_type", "") or "unknown type"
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
        self._call(
            self.update_cfg,
            {"doc": doc.to_dict(), "doc_id": doc.id},
            default_method="POST" if "body" in self.update_cfg else "PUT",
        )

    def delete_doc(self, doc_id: str) -> None:
        if not self.delete_cfg:
            raise NotImplementedError
        self._call(self.delete_cfg, {"doc_id": doc_id}, default_method="DELETE")

    def update_principal(self, principal: Principal) -> None:
        if not self.update_principal_cfg:
            raise NotImplementedError
        self._call(
            self.update_principal_cfg,
            self._principal_values(principal),
            default_method="POST" if "body" in self.update_principal_cfg else "PUT",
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
