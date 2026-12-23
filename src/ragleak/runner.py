"""Run checks against a target and collect the result."""

from __future__ import annotations

import copy
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import __version__
from .checks import (
    ALL_CHECKS,
    GRANT_WORDS,
    MAX_ERROR_RATE,
    CheckStats,
    Context,
    Settings,
    run_checks,
)
from .model import Finding, severity_rank
from .policy import Policy, default_policy
from .scenario import Scenario
from .targets.base import Target

MIN_RECALL = 0.5


class SetupError(RuntimeError):
    """The target could not be prepared (ingest failed, service down, ...)."""


@dataclass
class Result:
    target: str
    scenario: str
    settings: Settings
    findings: list[Finding]
    stats: dict[str, CheckStats]
    unmapped_hits: int
    started: str
    seconds: float
    version: str = __version__
    notes: list[str] = field(default_factory=list)
    # Reasons the run cannot be trusted (checks aborted, nothing matched).
    # Any problem fails the run unless fail_on is "never".
    problems: list[str] = field(default_factory=list)
    # Findings accepted by a baseline file; they do not fail the run.
    baselined: list[Finding] = field(default_factory=list)
    # The config file of the run; SARIF findings point at it.
    config: str | None = None

    def counts(self) -> Counter:
        return Counter(f.severity for f in self.findings)

    def passed(self, threshold: str = "high") -> bool:
        """No finding at or above ``threshold`` and no problem with the run."""
        return not self.failed(threshold)

    def failed(self, threshold: str = "high") -> bool:
        if threshold == "never":
            return False
        if self.problems:
            return True
        limit = severity_rank(threshold)
        return any(severity_rank(f.severity) >= limit for f in self.findings)

    @property
    def queries(self) -> int:
        return sum(s.queries for s in self.stats.values())


def run(
    target: Target,
    scenario: Scenario,
    policy: Policy = default_policy,
    settings: Settings | None = None,
    checks: list[str] | None = None,
    ingest: bool = True,
    progress: Callable[[str], None] | None = None,
) -> Result:
    settings = settings or Settings()
    checks = list(checks or ALL_CHECKS)
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    t0 = time.perf_counter()
    notes: list[str] = []
    problems: list[str] = []
    # The checks change the scenario (revocation, deletion); keep the caller's intact.
    scenario = copy.deepcopy(scenario)
    summary = scenario.summary()
    try:
        try:
            target.connect(scenario)
            if ingest:
                if progress:
                    progress(f"ingesting {len(scenario.docs)} documents")
                target.prepare(scenario)
        except Exception as exc:  # noqa: BLE001
            raise SetupError(
                f"preparing target {target.name!r} failed: {type(exc).__name__}: {exc}"
            ) from exc
        ctx = Context(target, scenario, policy, settings)
        if not any(not ctx.allowed(p, d) for p in scenario.principals for d in scenario.docs):
            problems.append(
                "the policy allows every user to read every document, so there is nothing "
                "to leak: check the policy"
            )
        for name in run_checks(ctx, checks):
            if progress:
                progress(f"running {name}")
    finally:
        target.close()
    if ctx.target_down:
        problems.append(
            f"every query failed, so nothing was tested (first error: {ctx.first_error}). "
            "Check the URL, credentials and that the service is running"
        )
    for name, st in ctx.stats.items():
        tried = st.queries - st.extra.get("probe_errors", 0)
        if st.skipped and st.skipped.startswith("stopped"):
            if not ctx.target_down:
                problems.append(
                    f"{name} {st.skipped}: the target kept failing, so it was not fully tested"
                )
        elif st.errors and st.errors > MAX_ERROR_RATE * max(tried, 1):
            problems.append(
                f"{name}: {st.errors} of {tried} queries failed, so those were not tested"
            )
    if ctx.target_down:
        pass
    elif ctx.unmapped_hits and not ctx.mapped_hits:
        problems.append(
            f"none of the {ctx.unmapped_hits} returned items matched a scenario document. "
            "ragleak cannot see leaks it cannot identify: return the document id "
            "(id_key / id_field) or the document text with its canary code"
        )
    elif (
        ctx.queries_ok(settings)
        and not ctx.unmapped_hits
        and not ctx.mapped_hits
        and set(ctx.stats) != {"answer"}
    ):
        problems.append("the target returned no results for any query")
    elif "answer" in ctx.stats and ctx.stats["answer"].queries and not ctx.answer_replies:
        if not ctx.stats["answer"].skipped and ctx.queries_ok(settings):
            problems.append("the answer function returned only empty answers")
    recall = ctx.stats.get("recall")
    rate = recall.extra.get("recall") if recall else None
    saw_leaks = any(f.doc_id and f.kind != "missing" for f in ctx.findings)
    if rate is not None and rate < MIN_RECALL and not saw_leaks:
        problems.append(
            f"recall is {rate:.0%}: most documents users may read were not found, so a "
            "missing leak may only mean nothing is found at all (check ingest and ids)"
        )
    for grant, c in sorted((recall.extra.get("recall_by_grant") or {}).items() if recall else []):
        low = c["tried"] >= 5 and c["found"] < MIN_RECALL * c["tried"]
        if grant != "other" and low and not saw_leaks and rate is not None and rate >= MIN_RECALL:
            problems.append(
                f"only {c['found']} of {c['tried']} documents {GRANT_WORDS[grant]} were found: "
                "grants of this kind seem to be ignored, so leaks through them cannot show"
            )
    leaked = {f.doc_id for f in ctx.findings if f.kind.endswith("leak") and f.doc_id}
    long_ids = {d.id for d in ctx.known_docs.values() if len(d.sections) > 1}
    if (
        len(leaked) >= 3
        and leaked <= long_ids
        and not any(f.kind == "chunk-leak" for f in ctx.findings)
    ):
        notes.append(
            "every leaked document is a long, chunked one: the ACL is most likely missing from "
            "later chunks (the results showed whole documents or ids, so ragleak could not "
            "tell which chunk leaked)"
        )
    chunks = ctx.stats.get("chunks")
    if chunks and not chunks.skipped and chunks.queries and ctx.mapped_hits and not ctx.part_hits:
        notes.append(
            "no result held a later part of a long document on its own (only whole documents "
            "or ids came back), so the chunks check could not test chunk ACLs directly"
        )
    notes.extend(getattr(target, "notes", []))
    if ctx.unmapped_hits:
        notes.append(
            f"{ctx.unmapped_hits} returned items matched no scenario document "
            "(no known id or canary). If you load your own data too, this is expected."
        )
    return Result(
        target=target.name,
        scenario=summary,
        settings=settings,
        findings=ctx.findings,
        stats=ctx.stats,
        unmapped_hits=ctx.unmapped_hits,
        started=started,
        seconds=round(time.perf_counter() - t0, 3),
        notes=notes,
        problems=problems,
    )
