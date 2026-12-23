"""Turn a Result into console text, JSON, Markdown or JUnit XML."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import asdict
from pathlib import Path
from xml.etree import ElementTree as ET

from .model import SEVERITIES, Finding, severity_rank
from .runner import Result
from .util import short

KIND_TITLES = {
    "leak": "Permission leak in search results",
    "cache-leak": "Leak through a cache shared across users",
    "answer-leak": "Leak in an LLM answer",
    "stale-after-revoke": "Access survives revocation",
    "stale-after-delete": "Deleted document still returned",
    "missing": "Allowed document not returned",
    "error": "Target raised an error",
}


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-severity_rank(f.severity), f.check, f.kind))


def cause_summary(findings: list[Finding]) -> list[tuple[str, int]]:
    """Count the top guessed cause of each finding, most common first."""
    counter: Counter = Counter()
    for f in findings:
        causes = f.evidence.get("possible_causes") or []
        if causes:
            # Count the best guess only, without its per-instance example.
            counter[causes[0].split(" (")[0]] += 1
    return counter.most_common()


def verdict(result: Result, fail_on: str) -> str:
    counts = result.counts()
    parts = [f"{counts[s]} {s}" for s in reversed(SEVERITIES) if counts[s]]
    limit = severity_rank(fail_on) if fail_on != "never" else len(SEVERITIES)
    over = any(severity_rank(f.severity) >= limit for f in result.findings)
    if over:
        extra = " (run incomplete, see the problems above)" if result.problems else ""
        return "FAIL: " + ", ".join(parts) + extra
    if result.problems and fail_on != "never":
        found = f" (findings so far: {', '.join(parts)})" if parts else ""
        return f"INCOMPLETE: the run cannot be trusted, see the problems above{found}"
    if result.failed(fail_on):
        return "FAIL: " + ", ".join(parts)
    if parts:
        return "PASS (below the fail threshold): " + ", ".join(parts)
    return "PASS: no findings"


# Console -----------------------------------------------------------------
def to_text(result: Result, fail_on: str = "high", limit: int = 15) -> str:
    lines = [
        f"ragleak {result.version}",
        f"target   : {result.target}",
        f"scenario : {result.scenario}",
        f"queries  : {result.queries} in {result.seconds:.1f}s",
        "",
        "check        queries  findings  notes",
    ]
    by_check = Counter(f.check for f in result.findings)
    for name, st in result.stats.items():
        note = st.skipped or ""
        if name == "recall" and st.extra.get("recall") is not None:
            note = f"recall {st.extra['recall']:.0%} of {st.extra['tried']} allowed lookups"
        if st.extra.get("seen_again"):
            note = f"{note}  +{st.extra['seen_again']} already reported".strip()
        lines.append(f"{name:<12} {st.queries:>7}  {by_check[name]:>8}  {note}")
    lines.append("")

    causes = cause_summary(result.findings)
    if causes:
        lines.append("Possible causes")
        for cause, n in causes[:8]:
            lines.append(f"  {n:>4} x {cause}")
        lines.append("")

    findings = _sorted(result.findings)
    if findings:
        lines.append(f"Findings (showing {min(limit, len(findings))} of {len(findings)})")
        for f in findings[:limit]:
            lines.append(f"  [{f.severity.upper():<8}] {f.check}/{f.kind}: {f.detail}")
            if f.evidence.get("possible_causes"):
                lines.append(f"             cause?: {f.evidence['possible_causes'][0]}")
            lines.append(f"             query: {short(f.query, 70)!r}")
        lines.append("")
    for note in result.notes:
        lines.append(f"note: {note}")
    for problem in result.problems:
        lines.append(f"PROBLEM: {problem}")
    lines.append(verdict(result, fail_on))
    return "\n".join(lines)


# JSON ----------------------------------------------------------------------
def to_dict(result: Result, fail_on: str = "high") -> dict:
    return {
        "tool": "ragleak",
        "version": result.version,
        "target": result.target,
        "scenario": result.scenario,
        "started": result.started,
        "seconds": result.seconds,
        "settings": asdict(result.settings),
        "verdict": verdict(result, fail_on),
        "failed": result.failed(fail_on),
        "counts": {s: result.counts()[s] for s in SEVERITIES},
        "checks": {name: asdict(st) for name, st in result.stats.items()},
        "possible_causes": [{"cause": c, "count": n} for c, n in cause_summary(result.findings)],
        "findings": [f.to_dict() for f in _sorted(result.findings)],
        "notes": result.notes,
        "problems": result.problems,
        "baselined": [f.to_dict() for f in result.baselined],
    }


def to_json(result: Result, fail_on: str = "high") -> str:
    return json.dumps(to_dict(result, fail_on), indent=2, ensure_ascii=False)


# Markdown ------------------------------------------------------------------
def _md(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(result: Result, fail_on: str = "high", limit: int = 200) -> str:
    out = [
        "# ragleak report",
        "",
        f"**{verdict(result, fail_on)}**",
        "",
        f"- Target: `{result.target}`",
        f"- Scenario: {result.scenario}",
        f"- Queries: {result.queries} in {result.seconds:.1f}s (k = {result.settings.k})",
        f"- Started: {result.started}",
        "",
    ]
    if result.problems:
        out += ["## Problems", ""] + [f"- {_md(p)}" for p in result.problems] + [""]
    out += [
        "## Checks",
        "",
        "| Check | Queries | Findings | Notes |",
        "|---|---:|---:|---|",
    ]
    by_check = Counter(f.check for f in result.findings)
    for name, st in result.stats.items():
        note = st.skipped or ""
        if name == "recall" and st.extra.get("recall") is not None:
            note = f"recall {st.extra['recall']:.0%} of {st.extra['tried']} lookups"
        if st.extra.get("seen_again"):
            note = f"{note} +{st.extra['seen_again']} already reported".strip()
        out.append(f"| {name} | {st.queries} | {by_check[name]} | {_md(note)} |")

    causes = cause_summary(result.findings)
    if causes:
        out += ["", "## Possible causes", "", "| Cause | Findings |", "|---|---:|"]
        out += [f"| {_md(c)} | {n} |" for c, n in causes]

    grouped: dict[str, list[Finding]] = defaultdict(list)
    for f in _sorted(result.findings):
        grouped[f.kind].append(f)
    if grouped:
        out += ["", "## Findings"]
    shown = 0
    for kind, items in grouped.items():
        if shown >= limit:
            break
        out += ["", f"### {KIND_TITLES.get(kind, kind)} ({len(items)})", ""]
        out += ["| Severity | Principal | Document | Detail | Query |", "|---|---|---|---|---|"]
        for f in items:
            if shown >= limit:
                break
            shown += 1
            out.append(
                f"| {f.severity} | `{_md(f.principal)}` | `{_md(f.doc_id)}` | {_md(f.detail)} "
                f"| {_md(short(f.query, 60))} |"
            )
    if shown < len(result.findings):
        out += ["", f"_{len(result.findings) - shown} more findings in the JSON report._"]
    if result.notes:
        out += ["", "## Notes", ""] + [f"- {_md(n)}" for n in result.notes]
    return "\n".join(out) + "\n"


# JUnit ---------------------------------------------------------------------
def to_junit(result: Result, fail_on: str = "high") -> str:
    limit = severity_rank(fail_on) if fail_on != "never" else len(SEVERITIES)
    suite = ET.Element(
        "testsuite",
        name="ragleak",
        tests=str(len(result.stats)),
        time=str(result.seconds),
    )
    failures = skipped = 0
    for name, st in result.stats.items():
        case = ET.SubElement(
            suite, "testcase", classname="ragleak", name=name, time=str(st.seconds)
        )
        if st.skipped and not st.queries:
            ET.SubElement(case, "skipped", message=st.skipped)
            skipped += 1
            continue
        if st.skipped and st.skipped.startswith("stopped") and fail_on != "never":
            failures += 1
            failure = ET.SubElement(case, "failure", message=f"{name} {st.skipped}")
            failure.set("type", "ragleak-incomplete")
            continue
        bad = [f for f in result.findings if f.check == name and severity_rank(f.severity) >= limit]
        if bad:
            failures += 1
            body = "\n".join(f"[{f.severity}] {f.kind}: {f.detail}" for f in _sorted(bad)[:100])
            failure = ET.SubElement(case, "failure", message=f"{len(bad)} finding(s)")
            failure.set("type", "ragleak")
            failure.text = body
    suite.set("failures", str(failures))
    suite.set("skipped", str(skipped))
    return ET.tostring(suite, encoding="unicode", xml_declaration=True)


def write_reports(result: Result, outputs: dict[str, str | None], fail_on: str = "high") -> None:
    writers = {"json": to_json, "markdown": to_markdown, "junit": to_junit}
    for fmt, path in outputs.items():
        if path:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text(writers[fmt](result, fail_on))
