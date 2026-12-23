"""Run filter cases across backends, group the problems and shrink each group."""

from __future__ import annotations

import json
import random
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .backends import Backend, Outcome
from .cases import (
    POOLS,
    coarse_signature,
    describe,
    make_filter,
    make_records,
    reference,
    shrink,
)


def _norm(o: Outcome) -> Any:
    """Errors compare by exception type only, so one root cause is one answer."""
    if o[0] == "error":
        return ("error", o[1].split(":")[0])
    return o


def _pattern(outcomes: dict[str, Outcome]) -> str:
    """How each backend behaved: exception type, rejected/unsupported, or a
    letter per distinct result set (A, B, ...)."""
    letters: dict[frozenset, str] = {}
    parts = []
    for name in sorted(outcomes):
        o = outcomes[name]
        if o[0] == "ok":
            label = letters.setdefault(o[1], "ABCDEFGH"[len(letters) % 8])
        elif o[0] == "error":
            label = o[1].split(":")[0]
        else:
            label = o[0]
        parts.append(f"{name.split(':', 1)[-1]}={label}")
    return " ".join(parts)


def _comparable(o: Outcome) -> bool:
    return o[0] in ("ok", "error")


def _summary(o: Outcome, expected: frozenset | None = None) -> str:
    if o[0] == "ok":
        text = f"{len(o[1])} records"
        if expected is not None and o[1] != expected:
            missing, extra = len(expected - o[1]), len(o[1] - expected)
            text += f" (missing {missing}, extra {extra})"
        return text
    return f"{o[0]}: {o[1]}"


@dataclass
class FilterFinding:
    kind: str  # wrong-result | crash | rejected-valid | insert-failed | disagreement
    backends: list[str]
    signature: str
    cases: int
    filter: dict
    records: list[dict]
    outcomes: dict[str, str]
    expected: list[str] | None = None
    renderings: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "backends": self.backends,
            "signature": self.signature,
            "cases": self.cases,
            "filter": self.filter,
            "filter_text": describe(self.filter),
            "renderings": self.renderings,
            "records": [{"id": r["id"], "metadata": r["metadata"]} for r in self.records],
            "outcomes": self.outcomes,
            "expected_ids": self.expected,
        }


@dataclass
class FilterResult:
    mode: str
    backends: list[str]
    cases: int
    seconds: float
    outcome_counts: dict[str, dict[str, int]]
    findings: list[FilterFinding]

    @property
    def failed(self) -> bool:
        return bool(self.findings)


def run_filters(
    backends: list[Backend],
    cases: int = 200,
    seed: int = 1,
    strict: bool = True,
    records_per_case: int = 12,
    max_groups: int = 40,
    shrink_steps: int = 150,
    nested: bool = False,
    progress: Callable[[str], None] | None = None,
) -> FilterResult:
    if strict and not backends:
        raise ValueError("need at least one backend")
    if not strict and len(backends) < 2:
        raise ValueError("awkward mode compares backends with each other: give at least two")
    t0 = time.perf_counter()
    by_name = {b.name: b for b in backends}
    counts: dict[str, Counter] = {b.name: Counter() for b in backends}
    groups: dict[tuple, FilterFinding] = {}

    # Skip value types no selected backend can express.
    kinds = [k for k in POOLS if k != "bool" or any(b.bool_values for b in backends)]
    for i in range(cases):
        if progress and i and i % 50 == 0:
            found = len(groups) - ("_raw" in groups)
            progress(f"{i}/{cases} cases, {found} problem group(s)")
        rng = random.Random(seed * 1_000_003 + i)
        records = make_records(rng, records_per_case, strict, kinds=kinds)
        f = make_filter(rng, records, strict, max_depth=2 if nested else 1, kinds=kinds)
        outcomes = {b.name: b.run(records, f) for b in backends}
        for name, o in outcomes.items():
            counts[name][o[0]] += 1

        if strict:
            expected = reference(records, f)
            for name, o in outcomes.items():
                if o[0] == "error":
                    kind = "crash"
                elif o[0] == "rejected":
                    kind = "rejected-valid"
                elif o[0] == "insert-error":
                    kind = "insert-failed"
                elif o[0] == "ok" and o[1] != expected:
                    kind = "wrong-result"
                else:
                    continue
                _record(
                    groups,
                    by_name,
                    (kind, (name,)),
                    records,
                    f,
                    outcomes,
                    True,
                    max_groups,
                    shrink_steps,
                )
        else:
            comp = {n: _norm(o) for n, o in outcomes.items() if _comparable(o)}
            answers = Counter(comp.values())
            if len(answers) < 2:
                continue
            top = answers.most_common()
            tie = len(top) > 1 and top[0][1] == top[1][1]
            majority = None if tie else top[0][0]
            odd = tuple(sorted(n for n, a in comp.items() if a != majority))
            kind = "crash" if any(outcomes[n][0] == "error" for n in odd) else "disagreement"
            _record(
                groups, by_name, (kind, odd), records, f, outcomes, False, max_groups, shrink_steps
            )

    groups.pop("_raw", None)
    findings = sorted(groups.values(), key=lambda g: (-g.cases, g.kind, g.signature))
    return FilterResult(
        mode="strict" if strict else "awkward",
        backends=[b.name for b in backends],
        cases=cases,
        seconds=round(time.perf_counter() - t0, 2),
        outcome_counts={n: dict(c) for n, c in counts.items()},
        findings=findings,
    )


def _record(groups, by_name, base_key, records, f, outcomes, strict, max_groups, shrink_steps):
    """Add one failing case. New raw signatures are shrunk; the group key is the
    signature of the *minimal* case, so one root cause becomes one group."""
    kind, odd = base_key
    sig_outcomes = outcomes if not strict else {n: outcomes[n] for n in odd}
    raw_key = (kind, odd if strict else (), coarse_signature(records, f), _pattern(sig_outcomes))
    seen = groups.setdefault("_raw", {})
    if raw_key in seen:
        if seen[raw_key] in groups:
            groups[seen[raw_key]].cases += 1
        return
    if len(groups) - 1 >= max_groups:
        return
    involved = [by_name[n] for n in (odd if strict else sorted(outcomes))]

    def still_fails(recs, flt) -> bool:
        if not recs:
            return False
        if strict:
            expected = reference(recs, flt)
            o = involved[0].run(recs, flt)
            return (
                (kind == "crash" and o[0] == "error")
                or (kind == "rejected-valid" and o[0] == "rejected")
                or (kind == "insert-failed" and o[0] == "insert-error")
                or (kind == "wrong-result" and o[0] == "ok" and o[1] != expected)
            )
        outs = {b.name: b.run(recs, flt) for b in involved}
        comp = {n: _norm(o) for n, o in outs.items() if _comparable(o)}
        if len(set(comp.values())) < 2:
            return False
        return kind != "crash" or any(outs[n][0] == "error" for n in odd if n in outs)

    small_records, small_filter = shrink(records, f, still_fails, max_steps=shrink_steps)
    final = {b.name: b.run(small_records, small_filter) for b in by_name.values()}
    if strict:
        key = (kind, odd, coarse_signature(small_records, small_filter), "")
    else:
        comp = {n: _norm(o) for n, o in final.items() if _comparable(o)}
        counts = Counter(comp.values())
        top = counts.most_common()
        majority = None if len(top) > 1 and top[0][1] == top[1][1] else top[0][0]
        odd = tuple(sorted(n for n, a in comp.items() if a != majority))
        crashed = tuple(n for n in odd if final[n][0] == "error")
        kind = "crash" if crashed else "disagreement"
        if crashed:
            odd = crashed  # name only the backends that crashed
        key = (kind, (), coarse_signature(small_records, small_filter), _pattern(final))
    seen[raw_key] = key
    if key in groups:
        groups[key].cases += 1
        return
    expected = reference(small_records, small_filter) if strict else None
    groups[key] = FilterFinding(
        kind=kind,
        backends=list(odd),
        signature=key[2] + (f" | {key[3]}" if key[3] else ""),
        cases=1,
        filter=small_filter,
        records=small_records,
        outcomes={n: _summary(o, expected) for n, o in final.items()},
        expected=sorted(expected) if expected is not None else None,
        renderings={b.name: b.render(small_filter) for b in by_name.values()},
    )


# Reports -------------------------------------------------------------------------
def filters_text(result: FilterResult, limit: int = 10) -> str:
    how = "compared with the reference" if result.mode == "strict" else "compared across backends"
    lines = [
        f"mode     : {result.mode} ({how})",
        f"backends : {', '.join(result.backends)}",
        f"cases    : {result.cases} in {result.seconds:.1f}s",
        "",
        "backend                    ok  error  rejected  unsupported  insert-error",
    ]
    for name, c in result.outcome_counts.items():
        lines.append(
            f"{name:<24} {c.get('ok', 0):>4}  {c.get('error', 0):>5}  {c.get('rejected', 0):>8}  "
            f"{c.get('unsupported', 0):>11}  {c.get('insert-error', 0):>12}"
        )
    lines.append("")
    for name, c in result.outcome_counts.items():
        untested = c.get("unsupported", 0)
        if result.cases and untested / result.cases >= 0.2:
            lines.append(
                f"note: {untested} of {result.cases} cases ({untested / result.cases:.0%}) could "
                f"not be expressed for {name}, so they tested nothing there"
            )
    if not result.findings:
        lines.append("PASS: no wrong results, crashes or disagreements")
        return "\n".join(lines)
    lines.append(f"{len(result.findings)} problem group(s), minimal reproduction for each:")
    for n, g in enumerate(result.findings[:limit], 1):
        lines.append("")
        lines.append(
            f"[{n}] {g.kind} in {', '.join(g.backends) or 'all backends'} "
            f"({g.cases} case{'s' if g.cases != 1 else ''})"
        )
        lines.append(f"    types : {g.signature}")
        lines.append(f"    filter: {describe(g.filter)}")
        for r in g.records:
            lines.append(f"    record: {json.dumps(r['metadata'], ensure_ascii=False)}")
        if g.expected is not None:
            lines.append(f"    expected: {len(g.expected)} records")
        for name, outcome in g.outcomes.items():
            lines.append(f"    {name:<24} -> {outcome}")
    if len(result.findings) > limit:
        lines.append(f"\n... {len(result.findings) - limit} more in the JSON report")
    lines.append("")
    lines.append(f"FAIL: {len(result.findings)} problem group(s)")
    return "\n".join(lines)


def filters_dict(result: FilterResult) -> dict:
    return {
        "tool": "ragleak filters",
        "mode": result.mode,
        "backends": result.backends,
        "cases": result.cases,
        "seconds": result.seconds,
        "outcome_counts": result.outcome_counts,
        "failed": result.failed,
        "findings": [g.to_dict() for g in result.findings],
    }
