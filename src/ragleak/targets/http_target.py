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
        answer_field: answer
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
    return _PLACEHOLDER.sub(lambda m: str(_lookup(values, m.group(1))), template)


def render_url(template: str, values: dict[str, Any]) -> str:
    """Fill placeholders in a URL, percent-encoding each value."""
    return _PLACEHOLDER.sub(
        lambda m: urllib.parse.quote(str(_lookup(values, m.group(1))), safe=""), template
    )


def _lookup(values: dict[str, Any], path: str) -> Any:
    head, _, rest = path.partition(".")
    if head not in values:
        raise KeyError(f"unknown placeholder {{{path}}}")
    return get_path(values[head], rest) if rest else values[head]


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
            if cfg is not None and (not isinstance(cfg, dict) or "url" not in cfg):
                raise ValueError(f"http target: {op}.url is required")
        self.search_cfg = search
        self.answer_cfg = answer
        self.ingest_cfg = ingest
        self.update_cfg = update
        self.delete_cfg = delete
        self.update_principal_cfg = update_principal
        self.timeout = timeout
        self.name = name or f"http:{search['url']}"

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
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = response.read()
        except urllib.error.HTTPError as exc:
            body = exc.read()[:300].decode("utf-8", "replace")
            raise HttpError(f"{method} {url} -> HTTP {exc.code}: {body}") from exc
        except urllib.error.URLError as exc:
            raise HttpError(f"{method} {url} failed: {exc.reason}") from exc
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
        items = get_path(data, self.search_cfg.get("results"))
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
        result = get_path(data, self.answer_cfg.get("answer_field"))
        if isinstance(result, str):
            return result
        return json.dumps(result if result is not None else data, ensure_ascii=False)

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
