"""Systems under test and a factory that builds them from configuration."""

from __future__ import annotations

import difflib
import inspect
from typing import Any

from .base import Target
from .http_target import HttpTarget
from .memory import BUGS, MemoryTarget
from .python_target import PythonTarget, to_hit

__all__ = [
    "BUGS",
    "HttpTarget",
    "MemoryTarget",
    "PythonTarget",
    "Target",
    "build_target",
    "to_hit",
]


def build_target(cfg: dict[str, Any]) -> Target:
    """Create a target from the ``target:`` section of a config file."""
    cfg = dict(cfg)
    kind = cfg.pop("type", None)
    if kind == "memory":
        _check_keys(kind, cfg, ["bugs", "dim"])
        bugs = cfg.get("bugs", [])
        if isinstance(bugs, str):
            bugs = [b.strip() for b in bugs.split(",") if b.strip()]
        unknown = set(bugs) - set(BUGS)
        if unknown:
            raise ValueError(f"memory target: unknown bug(s): {', '.join(sorted(unknown))}")
        return MemoryTarget(bugs=bugs, dim=cfg.get("dim", 256))
    if kind == "python":
        if "retrieve" not in cfg:
            raise ValueError("python target: 'retrieve' (module:function) is required")
        _check_keys(kind, cfg, PythonTarget)
        return PythonTarget(**cfg)
    if kind == "http":
        _check_keys(kind, cfg, HttpTarget)
        return HttpTarget(**cfg)
    if kind == "qdrant":
        from .qdrant_target import QdrantTarget

        _check_keys(kind, cfg, QdrantTarget)
        return QdrantTarget(**cfg)
    if kind == "chroma":
        from .chroma_target import ChromaTarget

        _check_keys(kind, cfg, ChromaTarget)
        return ChromaTarget(**cfg)
    if kind == "pgvector":
        from .pgvector_target import PgvectorTarget

        _check_keys(kind, cfg, PgvectorTarget)
        return PgvectorTarget(**cfg)
    raise ValueError(
        f"unknown target type {kind!r} (use python, http, qdrant, chroma, pgvector or memory)"
    )


def _check_keys(kind: str, cfg: dict[str, Any], known: Any) -> None:
    if isinstance(known, type):
        known = [n for n in inspect.signature(known.__init__).parameters if n != "self"]
    for key in cfg:
        if key not in known:
            close = difflib.get_close_matches(str(key), known, n=1)
            hint = f"; did you mean {close[0]!r}?" if close else f" (known: {', '.join(known)})"
            raise ValueError(f"{kind} target: unknown key {key!r}{hint}")
