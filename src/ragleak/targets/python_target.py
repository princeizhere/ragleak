"""Test your own Python code: point ragleak at your retrieve function.

The functions you provide receive plain dicts, so your code does not need
to import ragleak::

    def ingest(docs: list[dict]) -> None
        # each dict: id, text, tenant, users, groups, public, canary, topic, metadata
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

import numbers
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
        raw_id = getattr(item, "id", None) or getattr(item, "node_id", None)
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


def _resolve(fn: Callable | str | None) -> Callable | None:
    if fn is None or callable(fn):
        return fn
    return import_object(fn)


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
        name: str | None = None,
    ):
        self._retrieve = _resolve(retrieve)
        self._ingest = _resolve(ingest)
        self._update = _resolve(update)
        self._delete = _resolve(delete)
        self._answer = _resolve(answer)
        self._update_principal = _resolve(update_principal)
        self.id_key = id_key
        if name:
            self.name = name
        elif isinstance(retrieve, str):
            self.name = retrieve

    def ingest(self, docs: list[Document]) -> None:
        if self._ingest:
            self._ingest([d.to_dict() for d in docs])

    def retrieve(self, principal: Principal, query: str, k: int) -> list[Hit]:
        results = self._retrieve(principal.to_dict(), query, k) or []
        return [to_hit(r, self.id_key) for r in results]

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
        return str(self._answer(principal.to_dict(), question))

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
