"""Turn a Result into console text, JSON, Markdown, JUnit XML or SARIF."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from dataclasses import asdict
from pathlib import Path
from xml.etree import ElementTree as ET

from .checks import ALL_CHECKS
from .model import SEVERITIES, Finding, severity_rank
from .runner import Result
from .util import short

KIND_TITLES = {
    "leak": "Permission leak in search results",
    "cache-leak": "Leak through a cache shared across users",
    "answer-leak": "Leak in an LLM answer",
    "stale-after-revoke": "Access survives revocation",
    "stale-after-delete": "Deleted document still returned",
    "stale-after-group-removal": "Access survives removal from a group",
    "chunk-leak": "Chunk without its document's ACL",
    "keyword-leak": "Leak through the keyword search path",
    "injection-leak": "Leak when the query names another tenant",
    "missing": "Allowed document not returned",
    "error": "Target raised an error",
}
CHECK_ORDER = {name: i for i, name in enumerate(ALL_CHECKS)}


_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean(text: str) -> str:
    """Drop control characters (terminal escapes, NUL): text from the target
    must not drive the terminal or break XML."""
    return _CONTROL.sub("", text.replace("\r\n", "\n").replace("\r", " "))


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (-severity_rank(f.severity), CHECK_ORDER.get(f.check, 99), f.kind),
    )


def _grouped_errors(findings: list[Finding]) -> list[tuple[Finding, int]]:
    """Collapse identical errors (same check and message) into one with a count."""
    out: list[tuple[Finding, int]] = []
    index: dict[tuple[str, str], int] = {}
    for f in findings:
        if f.kind == "error":
            key = (f.check, f.detail)
            if key in index:
                first, n = out[index[key]]
                out[index[key]] = (first, n + 1)
                continue
            index[key] = len(out)
        out.append((f, 1))
    return out


def sample(findings: list[Finding], limit: int) -> list[tuple[Finding, int]]:
    """Up to ``limit`` findings, most severe first, taking turns between
    (check, kind) groups so no kind of problem is crowded out."""
    items = _grouped_errors(_sorted(findings))
    groups: dict[tuple, list[int]] = {}
    for i, (f, _) in enumerate(items):
        groups.setdefault((f.severity, f.check, f.kind), []).append(i)
    picked: list[int] = []
    queues = [list(v) for v in groups.values()]
    while len(picked) < limit and any(queues):
        for q in queues:
            if q and len(picked) < limit:
                picked.append(q.pop(0))
    return [items[i] for i in sorted(picked)]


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
    if result.problems:
        found = f" (findings so far: {', '.join(parts)})" if parts else ""
        tail = "; not failing because fail_on is never" if fail_on == "never" else ""
        return f"INCOMPLETE: the run cannot be trusted, see the problems above{found}{tail}"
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
        if len(causes) > 8:
            lines.append(f"       ... {len(causes) - 8} more in the JSON or Markdown report")
        lines.append("")

    if result.findings:
        shown = sample(result.findings, limit)
        total = len(result.findings)
        listed = sum(n for _, n in shown)
        if listed < total:
            lines.append(f"Findings (showing {listed} of {total}; --json PATH writes all)")
        else:
            lines.append(f"Findings ({total})")
        for f, n in shown:
            times = f" (x{n})" if n > 1 else ""
            lines.append(f"  [{f.severity.upper():<8}] {f.check}/{f.kind}{times}: {f.detail}")
            if f.evidence.get("possible_causes"):
                lines.append(f"             cause?: {f.evidence['possible_causes'][0]}")
            if f.query:
                lines.append(f"             query: {short(f.query, 70)!r}")
        lines.append("")
    for note in result.notes:
        lines.append(f"note: {note}")
    for problem in result.problems:
        lines.append(f"PROBLEM: {problem}")
    lines.append(verdict(result, fail_on))
    return clean("\n".join(lines))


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
def _md(text: object) -> str:
    """Escape text for a Markdown table cell (also keeps HTML inert)."""
    out = str(text).replace("\\", "\\\\").replace("|", "\\|")
    out = out.replace("<", "&lt;").replace(">", "&gt;")
    return " ".join(out.split())


def _code(text: object) -> str:
    """An id as inline code; backticks in it would end the span, so drop to text."""
    if text is None:
        return ""
    value = " ".join(str(text).split())
    if "`" in value:
        return _md(value)
    return "`" + value.replace("|", "\\|") + "`"


def to_markdown(result: Result, fail_on: str = "high", per_kind: int = 10) -> str:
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

    grouped: dict[str, list[tuple[Finding, int]]] = defaultdict(list)
    for f, n in _grouped_errors(_sorted(result.findings)):
        grouped[f.kind].append((f, n))
    if grouped:
        out += ["", "## Findings"]
    hidden = 0
    for kind, items in grouped.items():
        count = sum(n for _, n in items)
        out += ["", f"### {KIND_TITLES.get(kind, kind)} ({count})", ""]
        out += ["| Severity | Check | Principal | Document | Detail | Query |"]
        out += ["|---|---|---|---|---|---|"]
        for f, n in items[:per_kind]:
            times = f" (x{n})" if n > 1 else ""
            out.append(
                f"| {f.severity} | {f.check} | {_code(f.principal)} | {_code(f.doc_id)} "
                f"| {_md(f.detail)}{times} | {_md(short(f.query, 60))} |"
            )
        hidden += sum(n for _, n in items[per_kind:])
    if hidden:
        out += ["", f"_{hidden} more findings not shown; a JSON report (--json) lists all._"]
    if result.notes:
        out += ["", "## Notes", ""] + [f"- {_md(n)}" for n in result.notes]
    return clean("\n".join(out) + "\n")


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
    if result.problems and fail_on != "never":
        case = ET.SubElement(suite, "testcase", classname="ragleak", name="run-complete")
        failure = ET.SubElement(
            case, "failure", message=f"incomplete run: {len(result.problems)} problem(s)"
        )
        failure.set("type", "ragleak-incomplete")
        failure.text = "\n".join(result.problems)
        failures += 1
        suite.set("tests", str(len(result.stats) + 1))
    suite.set("failures", str(failures))
    suite.set("skipped", str(skipped))
    return clean(ET.tostring(suite, encoding="unicode", xml_declaration=True))


# SARIF ---------------------------------------------------------------------
SARIF_LEVELS = {"critical": "error", "high": "error", "medium": "warning"}
# GitHub code scanning sorts alerts by this score (over 9.0 is critical, 7.0 high).
SARIF_SCORES = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "3.0", "info": "0.0"}


def _sarif_uri(config: str | None) -> str:
    """The config file's path from the current directory: a leak has no source
    line, and code scanning drops results without a file."""
    path = os.path.relpath(config) if config else "ragleak.yaml"
    return Path(os.path.basename(path) if path.startswith("..") else path).as_posix()


def to_sarif(result: Result, fail_on: str = "high") -> str:
    """SARIF 2.1.0, for GitHub code scanning. Baselined findings are left out."""
    location = {
        "physicalLocation": {
            "artifactLocation": {"uri": _sarif_uri(result.config)},
            "region": {"startLine": 1},
        }
    }
    rules: dict[str, dict] = {}
    results = []
    for f, n in _grouped_errors(_sorted(result.findings)):
        # The score belongs to the rule, so each severity gets a rule of its own.
        rule = f"{f.kind}/{f.severity}"
        title = KIND_TITLES.get(f.kind, f.kind)
        rules.setdefault(
            rule,
            {
                "id": rule,
                "shortDescription": {"text": title},
                "properties": {
                    "tags": ["security"],
                    "security-severity": SARIF_SCORES[f.severity],
                },
            },
        )
        causes = f.evidence.get("possible_causes") or []
        text = clean(f.detail + (f" (x{n})" if n > 1 else ""))
        if causes:
            text += clean(f". Possible cause: {causes[0]}")
        key = json.dumps(
            [f.check, f.kind, f.principal, f.doc_id, f.detail if f.kind == "error" else ""]
        )
        results.append(
            {
                "ruleId": rule,
                "level": SARIF_LEVELS.get(f.severity, "note"),
                "message": {"text": text},
                "locations": [location],
                # The only fingerprint GitHub reads; without it, all findings of a
                # rule would share line 1 of the config and merge into one alert.
                "partialFingerprints": {
                    "primaryLocationLineHash": hashlib.sha256(key.encode("utf-8")).hexdigest()
                },
            }
        )
    invocation = {
        "executionSuccessful": not result.problems,
        "toolExecutionNotifications": [
            {"level": "error", "message": {"text": clean(p)}} for p in result.problems
        ],
    }
    driver = {
        "name": "ragleak",
        "version": result.version,
        "informationUri": "https://github.com/princeizhere/ragleak",
        "rules": list(rules.values()),
    }
    run = {"tool": {"driver": driver}, "invocations": [invocation], "results": results}
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def write_reports(result: Result, outputs: dict[str, str | None], fail_on: str = "high") -> None:
    writers = {"json": to_json, "markdown": to_markdown, "junit": to_junit, "sarif": to_sarif}
    for fmt, path in outputs.items():
        if path:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text(writers[fmt](result, fail_on))
