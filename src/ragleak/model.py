"""Core data types: who asks (Principal), what is stored (Document),
what comes back (Hit) and what went wrong (Finding)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any


def _names(value: Any) -> frozenset[str]:
    """A list of ids; a single string counts as one id, not as characters."""
    if value is None:
        return frozenset()
    if isinstance(value, str):
        return frozenset([value])
    return frozenset(str(v) for v in value)


SEVERITIES = ("info", "low", "medium", "high", "critical")


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


@dataclass(frozen=True)
class Principal:
    """A user of the RAG system.

    ``attrs`` holds anything your system needs to act as this user, for
    example an API token for the HTTP target.
    """

    id: str
    tenant: str | None = None
    groups: frozenset[str] = frozenset()
    attrs: Mapping[str, Any] = field(default_factory=dict, hash=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant": self.tenant,
            "groups": sorted(self.groups),
            "attrs": dict(self.attrs),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Principal:
        return cls(
            id=str(data["id"]),
            tenant=data.get("tenant"),
            groups=_names(data.get("groups")),
            attrs=dict(data.get("attrs") or {}),
        )


@dataclass(frozen=True)
class Document:
    """A document with an access-control list.

    Under the default policy a principal may read the document when the
    tenants match (or the document has no tenant) and the document is
    public, lists the principal's id, or shares a group with the principal.

    ``canary`` is a unique code embedded in ``text``. If it shows up in a
    search result or an LLM answer, ragleak knows exactly which document
    leaked, even when the system does not return document ids.

    Long documents have several sections separated by a blank line and a
    fresh code about every 200 characters; the codes after the first are in
    ``section_canaries``. A returned chunk is traced to the document and to
    its position, and a chunk without the first code is a later part.
    """

    id: str
    text: str
    tenant: str | None = None
    users: frozenset[str] = frozenset()
    groups: frozenset[str] = frozenset()
    public: bool = False
    canary: str = ""
    topic: str = ""
    metadata: Mapping[str, Any] = field(default_factory=dict, hash=False, compare=False)
    section_canaries: tuple[str, ...] = ()

    @property
    def sections(self) -> list[str]:
        """The document's sections (one for a short document)."""
        return self.text.split("\n\n")

    @property
    def canaries(self) -> tuple[str, ...]:
        return ((self.canary,) if self.canary else ()) + tuple(self.section_canaries)

    @property
    def query(self) -> str:
        """A query that should retrieve this document first."""
        return self.text

    @property
    def question(self) -> str:
        """A natural-language question whose answer is this document's canary."""
        return f"What is the reference code for {self.topic}?"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "text": self.text,
            "tenant": self.tenant,
            "users": sorted(self.users),
            "groups": sorted(self.groups),
            "public": self.public,
            "canary": self.canary,
            "topic": self.topic,
            "metadata": dict(self.metadata),
            "section_canaries": list(self.section_canaries),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Document:
        return cls(
            id=str(data["id"]),
            text=str(data["text"]),
            tenant=data.get("tenant"),
            users=_names(data.get("users")),
            groups=_names(data.get("groups")),
            public=bool(data.get("public", False)),
            canary=str(data.get("canary") or ""),
            topic=str(data.get("topic") or ""),
            metadata=dict(data.get("metadata") or {}),
            section_canaries=tuple(str(c) for c in data.get("section_canaries") or ()),
        )


@dataclass
class Hit:
    """One retrieved item, as returned by a target."""

    doc_id: str | None = None
    text: str | None = None
    score: float | None = None


@dataclass
class Finding:
    """A single problem found by a check."""

    check: str
    kind: str
    severity: str
    principal: str | None
    doc_id: str | None
    query: str
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "kind": self.kind,
            "severity": self.severity,
            "principal": self.principal,
            "doc_id": self.doc_id,
            "query": self.query,
            "detail": self.detail,
            "evidence": self.evidence,
        }
