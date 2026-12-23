"""Baselines: accept today's known findings so CI fails only on new ones.

A finding is identified by what was exposed: the principal, the document
and the kind of exposure (any leak, stale access after a revocation, group
removal or deletion, or a missing document). Which check found a leak, and
whether it was labelled a chunk, keyword or cache leak, can change when
other bugs are fixed, so neither is part of the fingerprint. The generated
scenario is deterministic for a given seed, so the same exposure has the
same fingerprint on every run.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

from .model import Finding

if TYPE_CHECKING:
    from .runner import Result

VERSION = 2


def fingerprint(f: Finding) -> str | None:
    if f.doc_id is None or f.principal is None:
        return None  # errors are never baselined
    exposure = "leak" if f.kind.endswith("leak") else f.kind
    return json.dumps([exposure, f.principal, f.doc_id], ensure_ascii=False)


def write_baseline(result: Result, path: str | Path) -> int:
    entries: dict[str, dict] = {}
    for f in result.findings + result.baselined:
        fp = fingerprint(f)
        if fp and fp not in entries:
            entries[fp] = {"fingerprint": fp, "severity": f.severity, "detail": f.detail}
    entries = list(entries.values())
    entries.sort(key=lambda e: e["fingerprint"])
    data = {"tool": "ragleak", "version": VERSION, "findings": entries}
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    return len(entries)


def load_baseline(path: str | Path) -> set[str]:
    try:
        data = json.loads(Path(path).read_text())
    except FileNotFoundError as exc:
        raise ValueError(f"baseline file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"baseline {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError(f"baseline {path} has no 'findings' list")
    if data.get("version") != VERSION:
        raise ValueError(
            f"baseline {path} has version {data.get('version')!r}, expected {VERSION}; "
            "write it again with --write-baseline"
        )
    entries = data["findings"]
    if not all(isinstance(e, dict) and isinstance(e.get("fingerprint"), str) for e in entries):
        raise ValueError(f"baseline {path}: every finding needs a 'fingerprint' string")
    return {e["fingerprint"] for e in entries}


def apply_baseline(result: Result, known: set[str]) -> None:
    """Move findings listed in the baseline out of ``result.findings``."""
    keep, accepted = [], []
    for f in result.findings:
        (accepted if fingerprint(f) in known else keep).append(f)
    result.findings = keep
    result.baselined = accepted
    seen = {fingerprint(f) for f in accepted}
    gone = len(known - seen)
    if accepted:
        result.notes.append(
            f"{len(accepted)} known finding(s) are in the baseline and do not fail the run"
        )
    if gone:
        result.notes.append(
            f"{gone} baseline finding(s) no longer occur; refresh the baseline with "
            "--write-baseline to lock in the fix"
        )
