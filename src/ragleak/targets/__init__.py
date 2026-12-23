"""Systems under test and a factory that builds them from configuration."""

from __future__ import annotations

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
        return MemoryTarget(bugs=cfg.get("bugs", []), dim=cfg.get("dim", 256))
    if kind == "python":
        if "retrieve" not in cfg:
            raise ValueError("python target: 'retrieve' (module:function) is required")
        return PythonTarget(**cfg)
    if kind == "http":
        return HttpTarget(**cfg)
    if kind == "qdrant":
        from .qdrant_target import QdrantTarget

        return QdrantTarget(**cfg)
    if kind == "chroma":
        from .chroma_target import ChromaTarget

        return ChromaTarget(**cfg)
    raise ValueError(f"unknown target type {kind!r} (use python, http, qdrant, chroma or memory)")
