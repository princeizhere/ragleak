"""Access policies: the ground truth for who may read which document."""

from __future__ import annotations

from collections.abc import Callable

from .model import Document, Principal

Policy = Callable[[Principal, Document], bool]


def default_policy(principal: Principal, doc: Document) -> bool:
    """Tenant isolation first, then public / user / group grants.

    Comparisons are exact: ``"u1"`` is not ``"u10"`` and ``"Acme"`` is not
    ``"acme"``. Many real leaks come from systems that compare more loosely.
    """
    if doc.tenant is not None and doc.tenant != principal.tenant:
        return False
    if doc.public:
        return True
    if principal.id in doc.users:
        return True
    return bool(principal.groups & doc.groups)


def load_policy(spec: str | None) -> Policy:
    """Return the default policy, or a custom one given as ``module:function``."""
    if not spec or spec == "default":
        return default_policy
    from .util import import_object

    policy = import_object(spec)
    if not callable(policy):
        raise TypeError(f"policy {spec!r} is not callable")
    return policy
