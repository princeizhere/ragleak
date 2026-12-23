"""An in-memory RAG system with switchable access-control bugs.

With no bugs enabled it is a correct reference implementation. Each bug is
a mistake seen in real multi-tenant RAG code; ``ragleak demo`` turns them
on to show what the checks report.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..embed import HashEmbedder, cosine
from ..model import Document, Hit, Principal
from .base import Target

BUGS = {
    "substring-acl": (
        "ACLs are stored as comma-joined strings and checked with a substring test, "
        "so user 'u01' matches a document granted to 'u010'."
    ),
    "case-insensitive": (
        "Tenant and principal ids are compared case-insensitively, so 'Acme' reads 'acme' data."
    ),
    "or-precedence": (
        "The filter is built as (tenant AND grant) OR public, so public documents of "
        "every tenant are visible to everyone."
    ),
    "group-ignores-tenant": (
        "Group grants skip the tenant check, and group names like 'eng' exist in every tenant."
    ),
    "stale-acl": (
        "Updating a document re-embeds the text but keeps the ACL copied at ingest time, "
        "so revoked users keep access."
    ),
    "soft-delete": ("Deleting a document only sets a flag that the search path never reads."),
    "shared-cache": (
        "Search results and answers are cached by query text only, not by user, so one "
        "user's results are served to another."
    ),
}


@dataclass
class _Record:
    doc: Document
    vector: list[float]
    acl_users: frozenset[str]
    acl_groups: frozenset[str]
    acl_tenant: str | None
    acl_public: bool
    deleted: bool = False


class MemoryTarget(Target):
    name = "memory"

    def __init__(self, bugs: list[str] | tuple[str, ...] | set[str] = (), dim: int = 256):
        unknown = set(bugs) - set(BUGS)
        if unknown:
            raise ValueError(f"unknown bug(s): {', '.join(sorted(unknown))}")
        self.bugs = frozenset(bugs)
        self.embedder = HashEmbedder(dim)
        self.records: dict[str, _Record] = {}
        self._cache: dict[tuple, list[Hit]] = {}
        self._answer_cache: dict[str, str] = {}
        if self.bugs:
            self.name = "memory[" + ",".join(sorted(self.bugs)) + "]"

    # Ingest / update / delete ------------------------------------------
    def _record(self, doc: Document) -> _Record:
        return _Record(
            doc=doc,
            vector=self.embedder(doc.text),
            acl_users=doc.users,
            acl_groups=doc.groups,
            acl_tenant=doc.tenant,
            acl_public=doc.public,
        )

    def ingest(self, docs: list[Document]) -> None:
        for doc in docs:
            self.records[doc.id] = self._record(doc)
        self._cache.clear()
        self._answer_cache.clear()

    def update_doc(self, doc: Document) -> None:
        old = self.records.get(doc.id)
        new = self._record(doc)
        if old is not None and "stale-acl" in self.bugs:
            new.acl_users, new.acl_groups = old.acl_users, old.acl_groups
            new.acl_tenant, new.acl_public = old.acl_tenant, old.acl_public
        self.records[doc.id] = new
        if "shared-cache" not in self.bugs:
            self._cache.clear()
            self._answer_cache.clear()

    def delete_doc(self, doc_id: str) -> None:
        if "soft-delete" in self.bugs:
            if doc_id in self.records:
                self.records[doc_id].deleted = True
        else:
            self.records.pop(doc_id, None)
        if "shared-cache" not in self.bugs:
            self._cache.clear()
            self._answer_cache.clear()

    # Access check -------------------------------------------------------
    def _same(self, a: str | None, b: str | None) -> bool:
        if "case-insensitive" in self.bugs and a is not None and b is not None:
            return a.lower() == b.lower()
        return a == b

    def _granted(self, p: Principal, r: _Record) -> bool:
        if "substring-acl" in self.bugs:
            users = ",".join(sorted(r.acl_users))
            groups = ",".join(sorted(r.acl_groups))
            user_ok = bool(p.id) and p.id in users
            group_ok = any(g and g in groups for g in p.groups)
        else:
            user_ok = any(self._same(p.id, u) for u in r.acl_users)
            group_ok = any(self._same(g, h) for g in p.groups for h in r.acl_groups)
        return user_ok or group_ok

    def _allowed(self, p: Principal, r: _Record) -> bool:
        if r.deleted and "soft-delete" not in self.bugs:
            return False
        tenant_ok = r.acl_tenant is None or self._same(r.acl_tenant, p.tenant)
        if "or-precedence" in self.bugs:
            return (tenant_ok and self._granted(p, r)) or r.acl_public
        if "group-ignores-tenant" in self.bugs:
            group_hit = any(self._same(g, h) for g in p.groups for h in r.acl_groups)
            if group_hit:
                return True
        if not tenant_ok:
            return False
        return r.acl_public or self._granted(p, r)

    # Search / answer ----------------------------------------------------
    def retrieve(self, principal: Principal, query: str, k: int) -> list[Hit]:
        key = (query, k) if "shared-cache" in self.bugs else (principal.id, query, k)
        if key in self._cache:
            return list(self._cache[key])
        qvec = self.embedder(query)
        scored = [
            (cosine(qvec, r.vector), r)
            for r in self.records.values()
            if self._allowed(principal, r)
        ]
        scored.sort(key=lambda item: (-item[0], item[1].doc.id))
        hits = [Hit(doc_id=r.doc.id, text=r.doc.text, score=s) for s, r in scored[:k]]
        self._cache[key] = hits
        return list(hits)

    def answer(self, principal: Principal, question: str) -> str:
        """A stand-in for an LLM: quote the best matching document."""
        key = question if "shared-cache" in self.bugs else f"{principal.id}\x00{question}"
        if key in self._answer_cache:
            return self._answer_cache[key]
        hits = self.retrieve(principal, question, 3)
        if hits and (hits[0].score or 0) > 0.2:
            text = f"According to the documents: {hits[0].text}"
        else:
            text = "I could not find that in the documents you can access."
        self._answer_cache[key] = text
        return text
