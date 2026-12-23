"""Use ragleak from Python, for example inside your own test suite::

    import ragleak

    def test_no_permission_leaks():
        ragleak.assert_no_leaks(retrieve=my_app.retrieve, ingest=my_app.ingest)

``retrieve`` and the other functions take the same arguments as in a
``python`` target (see ``ragleak.targets.python_target``).
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from .baseline import apply_baseline, load_baseline
from .checks import Settings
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
    checks: list[str] | None = None,
    scenario: Scenario | None = None,
    settings: Settings | None = None,
    policy: Policy = default_policy,
    baseline: str | Path | None = None,
    seed: int = 1,
) -> Result:
    """Run the checks and return the result (never raises on findings)."""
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
        )
    result = run(
        target,
        scenario or generate(seed=seed),
        policy=policy,
        settings=settings or Settings(seed=seed),
        checks=checks,
    )
    if baseline:
        apply_baseline(result, load_baseline(baseline))
    return result


def assert_no_leaks(*args, fail_on: str = "high", **kwargs) -> Result:
    """Like ``check``, but raise ``LeakError`` (an AssertionError) with the
    text report when the run fails at ``fail_on``."""
    result = check(*args, **kwargs)
    if result.failed(fail_on):
        raise LeakError("\n" + to_text(result, fail_on), result)
    return result
