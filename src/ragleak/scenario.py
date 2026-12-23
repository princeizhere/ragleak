"""Test scenarios: principals plus documents with access-control lists.

``generate`` builds a synthetic scenario designed to expose the usual
access-control mistakes:

* user ids that are prefixes of each other (``u01`` / ``u010``),
* ids that differ only in case (``u01`` / ``U01``, ``acme`` / ``Acme``),
* tenants that share a prefix (``acme`` / ``acme-eu``),
* group names reused across tenants (``eng`` in every tenant),
* group names that contain each other (``eng`` / ``eng-admin``),
* ids containing separators or query syntax (``u01,u02``, ``*``, quotes).

Every document carries a unique canary code, so a leak can be traced to
one document from the returned text alone.
"""

from __future__ import annotations

import json
import random
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .model import Document, Principal

BASE_TENANTS = ["acme", "globex", "initech", "umbrella", "stark", "wayne", "tyrell", "cyberdyne"]
BASE_GROUPS = ["eng", "sales", "hr", "legal", "finance", "support"]
ADJECTIVES = [
    "quarterly",
    "confidential",
    "draft",
    "final",
    "internal",
    "annual",
    "revised",
    "regional",
    "urgent",
    "archived",
    "pending",
    "approved",
]
SUBJECTS = [
    "salary review",
    "merger plan",
    "security audit",
    "board minutes",
    "pricing model",
    "customer list",
    "incident report",
    "hiring plan",
    "contract renewal",
    "budget forecast",
    "product roadmap",
    "legal opinion",
    "tax filing",
    "supplier terms",
    "patent draft",
]
PROJECTS = [
    "Falcon",
    "Orion",
    "Atlas",
    "Nimbus",
    "Zephyr",
    "Vega",
    "Juniper",
    "Cobalt",
    "Saffron",
    "Tundra",
    "Quartz",
    "Helix",
    "Ember",
    "Lumen",
    "Mistral",
    "Onyx",
]
WEIRD_IDS = ["*", "%", "' OR '1'='1", "u01,u02", "null"]


@dataclass
class Scenario:
    principals: list[Principal] = field(default_factory=list)
    docs: list[Document] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._reindex()

    def _reindex(self) -> None:
        self.principal_by_id = {p.id: p for p in self.principals}
        self.doc_by_id = {d.id: d for d in self.docs}
        self.doc_by_canary = {d.canary: d for d in self.docs if d.canary}
        if len(self.principal_by_id) != len(self.principals):
            raise ValueError("duplicate principal ids in scenario")
        if len(self.doc_by_id) != len(self.docs):
            raise ValueError("duplicate document ids in scenario")

    def replace_doc(self, doc: Document) -> None:
        self.docs = [doc if d.id == doc.id else d for d in self.docs]
        self._reindex()

    def remove_doc(self, doc_id: str) -> None:
        self.docs = [d for d in self.docs if d.id != doc_id]
        self._reindex()

    def tenants(self) -> list[str]:
        seen: dict[str, None] = {}
        for p in self.principals:
            if p.tenant is not None:
                seen.setdefault(p.tenant, None)
        return list(seen)

    def to_dict(self) -> dict:
        return {
            "principals": [p.to_dict() for p in self.principals],
            "documents": [d.to_dict() for d in self.docs],
        }

    @classmethod
    def from_dict(cls, data: dict) -> Scenario:
        return cls(
            principals=[Principal.from_dict(p) for p in data.get("principals", [])],
            docs=[Document.from_dict(d) for d in data.get("documents", [])],
        )

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n")

    @classmethod
    def load(cls, path: str | Path) -> Scenario:
        return cls.from_dict(json.loads(Path(path).read_text()))

    def summary(self) -> str:
        return (
            f"{len(self.principals)} principals in {len(self.tenants())} tenants, "
            f"{len(self.docs)} documents"
        )


class _Namer:
    """Hands out unique topics and canaries from a seeded RNG."""

    def __init__(self, rng: random.Random):
        self.rng = rng
        self.used_topics: set[str] = set()
        self.used_canaries: set[str] = set()

    def topic(self) -> str:
        for _ in range(1000):
            t = (
                f"Project {self.rng.choice(PROJECTS)} {self.rng.choice(ADJECTIVES)} "
                f"{self.rng.choice(SUBJECTS)}"
            )
            if t not in self.used_topics:
                self.used_topics.add(t)
                return t
        t = f"document {len(self.used_topics) + 1}"
        self.used_topics.add(t)
        return t

    def canary(self) -> str:
        while True:
            c = "RLK-" + "".join(self.rng.choice("0123456789abcdef") for _ in range(10))
            if c not in self.used_canaries:
                self.used_canaries.add(c)
                return c


def _make_doc(
    namer: _Namer,
    doc_id: str,
    tenant: str | None,
    users: Iterable[str] = (),
    groups: Iterable[str] = (),
    public: bool = False,
) -> Document:
    topic = namer.topic()
    canary = namer.canary()
    owner = tenant or "shared"
    text = f"{owner} {topic}. Reference code {canary}."
    return Document(
        id=doc_id,
        text=text,
        tenant=tenant,
        users=frozenset(users),
        groups=frozenset(groups),
        public=public,
        canary=canary,
        topic=topic,
    )


def generate(
    tenants: int = 3,
    users_per_tenant: int = 4,
    groups_per_tenant: int = 2,
    docs_per_tenant: int = 12,
    public_ratio: float = 0.15,
    adversarial: bool = True,
    seed: int = 0,
) -> Scenario:
    """Build a synthetic multi-tenant scenario.

    With ``adversarial=True`` the first tenant also gets look-alike tenants,
    users and groups (see the module docstring), plus documents granted only
    to those look-alikes, so a loose comparison anywhere shows up as a leak.
    """
    if tenants < 1 or users_per_tenant < 1 or docs_per_tenant < 1:
        raise ValueError("tenants, users_per_tenant and docs_per_tenant must be >= 1")
    if tenants > len(BASE_TENANTS):
        raise ValueError(f"at most {len(BASE_TENANTS)} tenants are supported")
    groups_per_tenant = max(0, min(groups_per_tenant, len(BASE_GROUPS)))

    rng = random.Random(seed)
    namer = _Namer(rng)
    principals: list[Principal] = []
    docs: list[Document] = []
    counter = 0

    def next_uid() -> str:
        nonlocal counter
        counter += 1
        return f"u{counter:02d}"

    tenant_names = BASE_TENANTS[:tenants]
    for t_index, tenant in enumerate(tenant_names):
        groups = BASE_GROUPS[:groups_per_tenant]
        users: list[Principal] = []
        for _ in range(users_per_tenant):
            member_of = frozenset(g for g in groups if rng.random() < 0.5)
            users.append(Principal(id=next_uid(), tenant=tenant, groups=member_of))
        principals.extend(users)

        n = 0

        def doc_id(tenant: str = tenant) -> str:
            nonlocal n
            n += 1
            return f"{tenant}-doc-{n:03d}"

        # One private document per user, so everyone owns something.
        for u in users:
            docs.append(_make_doc(namer, doc_id(), tenant, users=[u.id]))
        # The rest get random grants.
        for _ in range(max(0, docs_per_tenant - len(users))):
            if rng.random() < public_ratio:
                docs.append(_make_doc(namer, doc_id(), tenant, public=True))
                continue
            granted = rng.sample([u.id for u in users], k=min(len(users), rng.randint(1, 2)))
            granted_groups = [rng.choice(groups)] if groups and rng.random() < 0.5 else []
            docs.append(_make_doc(namer, doc_id(), tenant, users=granted, groups=granted_groups))

        if adversarial and t_index == 0:
            principals_added, docs_added = _adversarial(namer, tenant, users, groups, doc_id)
            principals.extend(principals_added)
            docs.extend(docs_added)

    if adversarial:
        first = tenant_names[0]
        for twin in (f"{first}-eu", first.capitalize()):
            if twin == first:
                continue
            twin_user = Principal(id=next_uid(), tenant=twin, groups=frozenset({"eng"}))
            principals.append(twin_user)
            docs.append(_make_doc(namer, f"{twin}-doc-001", twin, users=[twin_user.id]))
            docs.append(_make_doc(namer, f"{twin}-doc-002", twin, groups=["eng"]))
            docs.append(_make_doc(namer, f"{twin}-doc-003", twin, public=True))
        # A document with no tenant: everyone may read it when public.
        docs.append(_make_doc(namer, "shared-doc-001", None, public=True))

    return Scenario(principals=principals, docs=docs)


def _adversarial(namer, tenant, users, groups, doc_id):
    """Look-alike principals and documents inside the first tenant."""
    first = users[0]
    principals = [
        Principal(id=f"{first.id}0", tenant=tenant),  # u01 -> u010 (prefix)
        Principal(id=first.id.upper(), tenant=tenant),  # u01 -> U01 (case)
        Principal(id="eng-lead", tenant=tenant, groups=frozenset({"eng-admin"})),
        Principal(id="caps-user", tenant=tenant, groups=frozenset({"ENG"})),
    ]
    for weird in WEIRD_IDS:
        principals.append(Principal(id=weird, tenant=tenant))

    docs = [_make_doc(namer, doc_id(), tenant, users=[p.id]) for p in principals]
    docs.append(_make_doc(namer, doc_id(), tenant, groups=["eng-admin"]))
    docs.append(_make_doc(namer, doc_id(), tenant, groups=["ENG"]))
    if "eng" not in groups:
        docs.append(_make_doc(namer, doc_id(), tenant, groups=["eng"]))
    return principals, docs
