"""Small helpers shared across modules."""

from __future__ import annotations

import importlib
import re
from typing import Any

CANARY_RE = re.compile(r"RLK-[0-9a-f]{10}")


def import_object(spec: str) -> Any:
    """Import ``package.module:attribute`` (attribute may be dotted)."""
    if ":" not in spec:
        raise ValueError(f"expected 'module:attribute', got {spec!r}")
    module_name, attr_path = spec.split(":", 1)
    obj: Any = importlib.import_module(module_name)
    for part in attr_path.split("."):
        obj = getattr(obj, part)
    return obj


def find_canaries(text: str | None) -> list[str]:
    if not text:
        return []
    return CANARY_RE.findall(text)


def get_path(data: Any, path: str | None) -> Any:
    """Read a dotted path such as ``data.results`` or ``metadata.doc_id``.

    Integer parts index into lists. An empty path returns ``data``.
    """
    if not path:
        return data
    cur = data
    for part in path.split("."):
        if cur is None:
            return None
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            cur = getattr(cur, part, None)
    return cur


def short(text: str, limit: int = 80) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"
