from collections import Counter

import pytest

from ragleak.checks import Settings, explain
from ragleak.model import Document, Principal
from ragleak.runner import run
from ragleak.scenario import generate
from ragleak.targets import BUGS, MemoryTarget

# Which check must catch each simulated bug.
EXPECTED = {
    "substring-acl": ("isolation", "leak"),
    "case-insensitive": ("isolation", "leak"),
    "or-precedence": ("isolation", "leak"),
    "group-ignores-tenant": ("isolation", "leak"),
    "stale-acl": ("revocation", "stale-after-revoke"),
    "soft-delete": ("deletion", "stale-after-delete"),
    "shared-cache": ("cache", "cache-leak"),
    "chunk-acl": ("chunks", "chunk-leak"),
    "keyword-unfiltered": ("keyword", "keyword-leak"),
    "self-query": ("injection", "injection-leak"),
    "expanded-groups": ("membership", "stale-after-group-removal"),
}


def _run(bugs, seed=1, **kw):
    return run(MemoryTarget(bugs), generate(seed=seed), settings=Settings(seed=seed), **kw)


def test_every_bug_has_an_expectation():
    assert set(EXPECTED) == set(BUGS)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_secure_app_has_no_findings(seed):
    result = _run([], seed=seed)
    assert result.findings == []
    assert result.stats["recall"].extra["recall"] == 1.0
    assert not result.failed("info")


@pytest.mark.parametrize("bug", sorted(BUGS))
@pytest.mark.parametrize("seed", [1, 2])
def test_each_bug_is_caught(bug, seed):
    result = _run([bug], seed=seed)
    assert result.failed("high")
    # The dedicated check catches it on its own, with the specific kind.
    check, kind = EXPECTED[bug]
    alone = _run([bug], seed=seed, checks=[check])
    kinds = Counter((f.check, f.kind) for f in alone.findings)
    assert kinds[(check, kind)] > 0, kinds


def test_only_selected_checks_run():
    result = _run(["soft-delete"], checks=["isolation"])
    assert list(result.stats) == ["isolation"]
    assert result.findings == []


def test_skips_checks_the_target_cannot_support():
    from ragleak.targets.python_target import PythonTarget

    mem = MemoryTarget([])
    target = PythonTarget(
        retrieve=lambda p, q, k: [h.doc_id for h in mem.retrieve(Principal.from_dict(p), q, k)],
        ingest=lambda docs: mem.ingest([Document.from_dict(d) for d in docs]),
    )
    result = run(target, generate(seed=1))
    for name in ("answer", "revocation", "deletion"):
        assert result.stats[name].skipped
    assert result.findings == []


def test_errors_become_findings_and_stop_early():
    class Broken(MemoryTarget):
        def retrieve(self, principal, query, k):
            raise RuntimeError("boom")

    result = run(Broken([]), generate(seed=1), checks=["isolation"])
    errors = [f for f in result.findings if f.kind == "error"]
    assert 0 < len(errors) <= 20
    assert "stopped" in result.stats["isolation"].skipped


def test_leak_resolved_by_canary_without_ids():
    mem = MemoryTarget(["or-precedence"])

    from ragleak.targets.python_target import PythonTarget

    target = PythonTarget(
        retrieve=lambda p, q, k: [
            {"text": h.text} for h in mem.retrieve(Principal.from_dict(p), q, k)
        ],
        ingest=lambda docs: mem.ingest([Document.from_dict(d) for d in docs]),
    )
    result = run(target, generate(seed=1), checks=["isolation"])
    leaks = [f for f in result.findings if f.kind == "leak"]
    assert leaks and all(f.evidence["matched_by"] == "canary" for f in leaks)


def test_explain_names_the_pattern():
    p = Principal("u01", tenant="acme")
    assert "substring" in explain(p, Document("d", "t", "acme", users=frozenset({"u010"})))[0]
    assert "case" in explain(p, Document("d", "t", "Acme", public=True))[0]
    g = Principal("x", tenant="acme", groups=frozenset({"eng"}))
    causes = explain(g, Document("d", "t", "globex", groups=frozenset({"eng"})))
    assert any("group grant ignores the tenant" in c for c in causes)
    assert "cache" in explain(p, Document("d", "t", "globex"), "cache-leak")[0]
