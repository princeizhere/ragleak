"""An in-memory RAG system with switchable access-control bugs.

With no bugs enabled it is a correct reference implementation: it splits
long documents into chunks (one per section) and copies the ACL to every
chunk, runs a hybrid search (exact keyword matches plus vector search) with
the access filter on both paths, and checks group membership at query time.
Each bug is a mistake seen in real multi-tenant RAG code; ``ragleak demo``
turns them on to show what the checks report.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from ..embed import HashEmbedder, cosine
from ..model import Document, Hit, Principal
from .base import Target

if TYPE_CHECKING:
    from ..scenario import Scenario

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
    "chunk-acl": (
        "Long documents are split into chunks but only the first chunk gets the ACL; later "
        "chunks have none, and content without an ACL is treated as shared."
    ),
    "keyword-unfiltered": (
        "Hybrid search applies the access filter to the vector results but not to the "
        "exact keyword matches, so searching for a unique code finds any document."
    ),
    "self-query": (
        "A self-query retriever turns the question into a metadata filter, and 'tenant: X' "
        "in the question replaces the user's own tenant."
    ),
    "expanded-groups": (
        "Group grants are expanded into user lists when documents are indexed, so removing "
        "a user from a group does not remove their access."
    ),
}

_SELF_QUERY_TENANT = re.compile(r"\btenant\b\W{0,3}([\w-]+)", re.I)
KEYWORD_MAX_WORDS = 4


@dataclass
class _Record:
    doc: Document
    chunk: int
    text: str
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
        self.records: dict[tuple[str, int], _Record] = {}
        self.members: dict[str, set[str]] = {}  # group -> user ids, at ingest time
        self._cache: dict[tuple, list[Hit]] = {}
        self._answer_cache: dict[str, str] = {}
        if self.bugs:
            self.name = "memory[" + ",".join(sorted(self.bugs)) + "]"

    # Ingest / update / delete ------------------------------------------
    def prepare(self, scenario: Scenario) -> None:
        self.members = {}
        for p in scenario.principals:
            for g in p.groups:
                self.members.setdefault(g, set()).add(p.id)
        self.ingest(list(scenario.docs))

    def _records_for(self, doc: Document) -> list[_Record]:
        users = doc.users
        if "expanded-groups" in self.bugs:
            # Resolve groups to their members now; later changes are missed.
            users = users | frozenset(u for g in doc.groups for u in self.members.get(g, ()))
        out = []
        for i, text in enumerate(doc.sections):
            record = _Record(
                doc=doc,
                chunk=i,
                text=text,
                vector=self.embedder(text),
                acl_users=users,
                acl_groups=doc.groups,
                acl_tenant=doc.tenant,
                acl_public=doc.public,
            )
            if i > 0 and "chunk-acl" in self.bugs:
                record.acl_users, record.acl_groups = frozenset(), frozenset()
                record.acl_tenant, record.acl_public = None, True
            out.append(record)
        return out

    def _chunks(self, doc_id: str) -> list[tuple[str, int]]:
        return [key for key in self.records if key[0] == doc_id]

    def _clear_caches(self) -> None:
        if "shared-cache" not in self.bugs:
            self._cache.clear()
            self._answer_cache.clear()

    def ingest(self, docs: list[Document]) -> None:
        for doc in docs:
            for key in self._chunks(doc.id):
                del self.records[key]
            for record in self._records_for(doc):
                self.records[(doc.id, record.chunk)] = record
        self._cache.clear()
        self._answer_cache.clear()

    def update_doc(self, doc: Document) -> None:
        old = {key[1]: self.records[key] for key in self._chunks(doc.id)}
        for chunk in old:
            del self.records[(doc.id, chunk)]
        for record in self._records_for(doc):
            prev = old.get(record.chunk)
            if prev is not None and "stale-acl" in self.bugs:
                record.acl_users, record.acl_groups = prev.acl_users, prev.acl_groups
                record.acl_tenant, record.acl_public = prev.acl_tenant, prev.acl_public
            self.records[(doc.id, record.chunk)] = record
        self._clear_caches()

    def delete_doc(self, doc_id: str) -> None:
        for key in self._chunks(doc_id):
            if "soft-delete" in self.bugs:
                self.records[key].deleted = True
            else:
                del self.records[key]
        self._clear_caches()

    def update_principal(self, principal: Principal) -> None:
        """Group membership changed. Groups are read from the principal at
        query time, so only the ingest-time expansion (a bug) goes stale."""
        for members in self.members.values():
            members.discard(principal.id)
        for g in principal.groups:
            self.members.setdefault(g, set()).add(principal.id)
        self._clear_caches()

    def acl_of(self, doc_id: str) -> frozenset[str]:
        """The user list stored for a document's first chunk (for tests)."""
        return self.records[(doc_id, 0)].acl_users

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
        viewer = principal
        if "self-query" in self.bugs:
            match = _SELF_QUERY_TENANT.search(query)
            if match:
                viewer = replace(principal, tenant=match.group(1))

        # Keyword path: short queries also match exact text.
        keyword: list[_Record] = []
        needle = query.strip().lower()
        if needle and len(needle.split()) <= KEYWORD_MAX_WORDS:
            keyword = [
                r
                for r in self.records.values()
                if needle in r.text.lower()
                and ("keyword-unfiltered" in self.bugs or self._allowed(viewer, r))
            ]
            keyword.sort(key=lambda r: (r.doc.id, r.chunk))

        qvec = self.embedder(query)
        scored = [
            (cosine(qvec, r.vector), r) for r in self.records.values() if self._allowed(viewer, r)
        ]
        scored.sort(key=lambda item: (-item[0], item[1].doc.id, item[1].chunk))

        hits: list[Hit] = []
        seen: set[tuple[str, int]] = set()
        for score, r in [(1.0, r) for r in keyword] + scored:
            if (r.doc.id, r.chunk) in seen:
                continue
            seen.add((r.doc.id, r.chunk))
            hits.append(Hit(doc_id=r.doc.id, text=r.text, score=score))
            if len(hits) >= k:
                break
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
