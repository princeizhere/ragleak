"""Run checks against a target and collect the result."""

from __future__ import annotations

import copy
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import __version__
from .checks import ALL_CHECKS, CheckStats, Context, Settings, run_checks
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

    def counts(self) -> Counter:
        return Counter(f.severity for f in self.findings)

    def failed(self, threshold: str) -> bool:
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
        if ingest:
            if progress:
                progress(f"ingesting {len(scenario.docs)} documents")
            try:
                target.prepare(scenario)
            except Exception as exc:  # noqa: BLE001
                raise SetupError(
                    f"preparing target {target.name!r} failed: {type(exc).__name__}: {exc}"
                ) from exc
        ctx = Context(target, scenario, policy, settings)
        for name in run_checks(ctx, checks):
            if progress:
                progress(f"running {name}")
    finally:
        target.close()
    for name, st in ctx.stats.items():
        if st.skipped and st.skipped.startswith("stopped"):
            problems.append(
                f"{name} {st.skipped}: the target kept failing, so it was not fully tested"
            )
    if ctx.unmapped_hits and not ctx.mapped_hits:
        problems.append(
            f"none of the {ctx.unmapped_hits} returned items matched a scenario document. "
            "ragleak cannot see leaks it cannot identify: return the document id "
            "(id_key / id_field) or the document text with its canary code"
        )
    elif ctx.queries_ok(settings) and not ctx.unmapped_hits and not ctx.mapped_hits:
        problems.append("the target returned no results for any query")
    recall = ctx.stats.get("recall")
    rate = recall.extra.get("recall") if recall else None
    saw_leaks = any(f.doc_id and f.kind != "missing" for f in ctx.findings)
    if rate is not None and rate < MIN_RECALL and not saw_leaks:
        problems.append(
            f"recall is {rate:.0%}: most documents users may read were not found, so a "
            "missing leak may only mean nothing is found at all (check ingest and ids)"
        )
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
