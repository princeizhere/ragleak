"""Use ragleak from Python, for example inside your own test suite::

    import ragleak

    def test_no_permission_leaks():
        ragleak.assert_no_leaks(retrieve=my_app.retrieve, ingest=my_app.ingest)

``retrieve`` and the other functions take the same arguments as in a
``python`` target (see ``ragleak.targets.python_target``).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import fields
from pathlib import Path
from typing import Any

from .baseline import apply_baseline, load_baseline
from .checks import ALL_CHECKS, Settings
from .model import SEVERITIES
from .policy import Policy, default_policy
from .report import to_text
from .runner import Result, run
from .scenario import Scenario, generate
from .targets.base import Target
from .targets.python_target import PythonTarget


class LeakError(AssertionError):
    """Raised by ``assert_no_leaks``; ``result`` holds the full result."""

    def __init__(self, message: str, result: Result):
        super().__init__(message)
        self.result = result


def check(
    retrieve: Callable | str | None = None,
    ingest: Callable | str | None = None,
    update: Callable | str | None = None,
    delete: Callable | str | None = None,
    answer: Callable | str | None = None,
    update_principal: Callable | str | None = None,
    *,
    target: Target | None = None,
    id_key: str | None = None,
    id_pattern: str | None = None,
    checks: list[str] | None = None,
    scenario: Scenario | None = None,
    settings: Settings | dict[str, Any] | None = None,
    policy: Policy = default_policy,
    baseline: str | Path | None = None,
    seed: int = 1,
) -> Result:
    """Run the checks and return the result (never raises on findings).

    ``result.passed()`` / ``result.failed("high")`` give the verdict;
    ``result.findings`` and ``result.problems`` the details. ``settings``
    may be a ``ragleak.Settings`` or a dict such as ``{"k": 10}``."""
    if isinstance(checks, str):
        checks = [c.strip() for c in checks.split(",") if c.strip()]
    unknown = set(checks or ()) - set(ALL_CHECKS)
    if unknown:
        raise ValueError(f"unknown check(s): {', '.join(sorted(unknown))}")
    if isinstance(settings, dict):
        known = {f.name for f in fields(Settings)}
        bad = set(settings) - known
        if bad:
            raise ValueError(f"unknown setting(s): {', '.join(sorted(bad))}")
        settings = Settings(**{"seed": seed, **settings})
    baseline_entries = load_baseline(baseline) if baseline else None  # fail fast
    if target is None:
        if retrieve is None:
            raise ValueError("pass retrieve=... or target=...")
        target = PythonTarget(
            retrieve=retrieve,
            ingest=ingest,
            update=update,
            delete=delete,
            answer=answer,
            update_principal=update_principal,
            id_key=id_key,
            id_pattern=id_pattern,
        )
    result = run(
        target,
        scenario or generate(seed=seed),
        policy=policy,
        settings=settings or Settings(seed=seed),
        checks=checks,
    )
    if baseline_entries is not None:
        apply_baseline(result, baseline_entries)
    return result


def assert_no_leaks(*args, fail_on: str = "high", **kwargs) -> Result:
    """Like ``check``, but raise ``LeakError`` (an AssertionError) with the
    text report when the run fails at ``fail_on``."""
    if fail_on not in (*SEVERITIES, "never"):
        raise ValueError(f"fail_on must be one of {', '.join(SEVERITIES)}, never")
    result = check(*args, **kwargs)
    if result.failed(fail_on):
        raise LeakError("\n" + to_text(result, fail_on), result)
    return result
