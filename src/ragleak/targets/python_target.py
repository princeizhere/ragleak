"""Test your own Python code: point ragleak at your retrieve function.

The functions you provide receive plain dicts, so your code does not need
to import ragleak::

    def ingest(docs: list[dict]) -> None
        # each dict: id, text, tenant, users, groups, public, canary, topic, metadata
        # or ingest(docs, principals) to also get the test users (for apps that
        # look up groups in their own user directory)
    def retrieve(principal: dict, query: str, k: int) -> list
        # principal: id, tenant, groups, attrs
    def update(doc: dict) -> None          # optional, enables the revocation check
    def delete(doc_id: str) -> None        # optional, enables the deletion check
    def answer(principal: dict, question: str) -> str   # optional, answer-leak check
    def update_principal(principal: dict) -> None   # optional, membership check:
        # the user's groups changed; update your identity store or caches

``retrieve`` may return ids (str), dicts, LangChain ``Document`` objects,
LlamaIndex ``NodeWithScore`` / ``TextNode`` objects, or anything with
``metadata`` and ``page_content``/``text``. See ``to_hit`` for the rules.
"""

from __future__ import annotations

import inspect
import numbers
import re
from collections.abc import Callable
from typing import Any

from ..model import Document, Hit, Principal
from ..util import get_path, import_object
from .base import Target

DEFAULT_ID_KEYS = ("ragleak_id", "doc_id", "document_id", "id")


def _is_score(value: Any) -> bool:
    """A plain number, or a numpy scalar (FAISS returns numpy.float32)."""
    if isinstance(value, (bool, str, bytes)):
        return False
    return isinstance(value, numbers.Real) or (
        hasattr(value, "__float__") and getattr(value, "shape", None) == ()
    )


def to_hit(item: Any, id_key: str | None = None) -> Hit:
    """Turn one search result of almost any shape into a Hit."""
    if isinstance(item, Hit):
        return item
    if isinstance(item, str):
        return Hit(doc_id=item, text=item)
    if isinstance(item, tuple) and len(item) == 2 and _is_score(item[1]):
        hit = to_hit(item[0], id_key)  # LangChain (Document, score)
        hit.score = float(item[1])
        return hit

    score = None
    # LlamaIndex NodeWithScore wraps the node.
    if hasattr(item, "node") and hasattr(item, "score"):
        score = item.score
        item = item.node

    if isinstance(item, dict):
        metadata = item.get("metadata") or {}
        text = item.get("text") or item.get("page_content") or item.get("content")
        score = item.get("score", score)
        raw_id = item.get("id")
        container = item
    else:
        metadata = getattr(item, "metadata", None) or {}
        text = getattr(item, "page_content", None) or getattr(item, "text", None)
        if text is None and hasattr(item, "get_content"):
            text = item.get_content()
        # LlamaIndex nodes name their source document in ref_doc_id.
        raw_id = (
            getattr(item, "ref_doc_id", None)
            or getattr(item, "id", None)
            or getattr(item, "node_id", None)
        )
        container = item

    doc_id = None
    if id_key:
        doc_id = get_path(container, id_key)
        if doc_id is None:
            doc_id = get_path(metadata, id_key)
    else:
        for source in (metadata, container if isinstance(container, dict) else None):
            if not isinstance(source, dict):
                continue
            for key in DEFAULT_ID_KEYS:
                if source.get(key) is not None:
                    doc_id = source[key]
                    break
            if doc_id is not None:
                break
        if doc_id is None:
            doc_id = raw_id
    return Hit(
        doc_id=None if doc_id is None else str(doc_id),
        text=None if text is None else str(text),
        score=None if score is None else float(score),
    )


def _resolve(fn: Callable | str | None, role: str) -> Callable | None:
    if fn is None or callable(fn):
        return fn
    if not isinstance(fn, str):
        raise TypeError(f"target.{role} must be 'module:function', got {fn!r}")
    try:
        obj = import_object(fn)
    except (ImportError, ValueError) as exc:
        raise ImportError(f"target.{role}: {exc}") from exc
    if not callable(obj):
        raise TypeError(f"target.{role}: {fn!r} is not a function")
    return obj


def _principals_arg(fn: Callable) -> str | None:
    """How ``ingest`` wants the principals: "keyword", "positional" or None."""
    try:
        params = list(inspect.signature(fn).parameters.values())
    except (TypeError, ValueError):
        return None
    if any(p.name == "principals" for p in params):
        return "keyword"
    positional = [p for p in params if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    # A second parameter with a default (batch_size=100) is not for us.
    if len(positional) >= 2 and positional[1].default is inspect.Parameter.empty:
        return "positional"
    return None


class PythonTarget(Target):
    name = "python"

    def __init__(
        self,
        retrieve: Callable | str,
        ingest: Callable | str | None = None,
        update: Callable | str | None = None,
        delete: Callable | str | None = None,
        answer: Callable | str | None = None,
        update_principal: Callable | str | None = None,
        id_key: str | None = None,
        id_pattern: str | None = None,
        name: str | None = None,
    ):
        self._retrieve = _resolve(retrieve, "retrieve")
        self._ingest = _resolve(ingest, "ingest")
        self._update = _resolve(update, "update")
        self._delete = _resolve(delete, "delete")
        self._answer = _resolve(answer, "answer")
        self._update_principal = _resolve(update_principal, "update_principal")
        self.id_key = id_key
        try:
            self.id_pattern = re.compile(id_pattern) if id_pattern else None
        except re.error as exc:
            raise ValueError(f"target.id_pattern is not a valid regex: {exc}") from exc
        self._principals: list[dict] = []
        self.notes: list[str] = []
        if name:
            self.name = name
        elif isinstance(retrieve, str):
            self.name = retrieve

    def prepare(self, scenario) -> None:
        self._principals = [p.to_dict() for p in scenario.principals]
        if self._ingest is None:
            self.notes.append(
                "no ingest function: ragleak assumed its documents were already loaded "
                "(set `ingest: false` to say so and silence this note)"
            )
        self.ingest(list(scenario.docs))

    def ingest(self, docs: list[Document]) -> None:
        if self._ingest:
            payload = [d.to_dict() for d in docs]
            how = _principals_arg(self._ingest)
            if how == "keyword":
                self._ingest(payload, principals=self._principals)
            elif how == "positional":
                self._ingest(payload, self._principals)
            else:
                self._ingest(payload)

    def retrieve(self, principal: Principal, query: str, k: int) -> list[Hit]:
        results = self._retrieve(principal.to_dict(), query, k) or []
        hits = [to_hit(r, self.id_key) for r in results]
        if self.id_pattern:
            for h in hits:
                if h.doc_id is not None:
                    m = self.id_pattern.search(h.doc_id)
                    if m:
                        h.doc_id = m.group(1) if m.groups() else m.group(0)
        return hits

    def update_doc(self, doc: Document) -> None:
        if not self._update:
            raise NotImplementedError
        self._update(doc.to_dict())

    def delete_doc(self, doc_id: str) -> None:
        if not self._delete:
            raise NotImplementedError
        self._delete(doc_id)

    def answer(self, principal: Principal, question: str) -> str:
        if not self._answer:
            raise NotImplementedError
        text = self._answer(principal.to_dict(), question)
        return "" if text is None else str(text)

    def update_principal(self, principal: Principal) -> None:
        if not self._update_principal:
            raise NotImplementedError
        self._update_principal(principal.to_dict())

    @property
    def can_update_principal(self) -> bool:
        return self._update_principal is not None

    @property
    def can_update(self) -> bool:
        return self._update is not None

    @property
    def can_delete(self) -> bool:
        return self._delete is not None

    @property
    def can_answer(self) -> bool:
        return self._answer is not None
