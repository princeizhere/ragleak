"""Long documents, the new checks' plumbing, the Python API, baselines and
the Chroma reference target."""

import json

import pytest

import ragleak
from ragleak.baseline import apply_baseline, fingerprint, load_baseline, write_baseline
from ragleak.checks import Settings
from ragleak.model import Document, Principal
from ragleak.runner import run
from ragleak.scenario import Scenario, generate
from ragleak.targets import MemoryTarget
from ragleak.util import CANARY_RE


def test_long_documents_carry_a_code_every_few_hundred_characters():
    s = generate(seed=1)
    long_docs = [d for d in s.docs if len(d.sections) > 1]
    assert len(long_docs) == 6  # two per base tenant
    for d in long_docs:
        assert len(d.sections) == 4
        # Every 300-character window holds a code, so any realistic chunk does.
        for start in range(0, len(d.text) - 300, 50):
            assert CANARY_RE.search(d.text[start : start + 300]), (d.id, start)
        # Ranks follow the text; rank 0 is the start of the document.
        ranks = [s.canary_section[c] for c in d.canaries]
        assert ranks == list(range(len(d.canaries)))
        assert d.text.index(d.canary) < 120
        assert all(s.doc_by_canary[c] is d for c in d.canaries)


def test_long_documents_do_not_change_the_others():
    with_long = generate(seed=3)
    without = generate(seed=3, long_docs=0)
    short = [d.to_dict() for d in with_long.docs if len(d.sections) == 1]
    assert short == [d.to_dict() for d in without.docs]


def test_scenario_round_trip_keeps_section_canaries(tmp_path):
    s = generate(seed=1)
    s.save(tmp_path / "s.json")
    loaded = Scenario.load(tmp_path / "s.json")
    assert loaded.canary_section == s.canary_section


def _secure_functions():
    mem = MemoryTarget()
    return {
        "retrieve": lambda p, q, k: [
            {"id": h.doc_id, "text": h.text} for h in mem.retrieve(Principal.from_dict(p), q, k)
        ],
        "ingest": lambda docs: mem.ingest([Document.from_dict(d) for d in docs]),
        "update": lambda d: mem.update_doc(Document.from_dict(d)),
        "delete": mem.delete_doc,
        "answer": lambda p, q: mem.answer(Principal.from_dict(p), q),
        "update_principal": lambda p: mem.update_principal(Principal.from_dict(p)),
    }


def test_api_passes_a_secure_app_with_every_check():
    result = ragleak.assert_no_leaks(**_secure_functions())
    assert not result.findings
    assert all(st.skipped is None for st in result.stats.values())


def test_api_raises_with_the_report():
    with pytest.raises(ragleak.LeakError) as info:
        ragleak.assert_no_leaks(target=MemoryTarget(["self-query"]), checks=["injection"])
    assert "injection-leak" in str(info.value)
    assert info.value.result.failed("high")


def test_api_needs_a_target():
    with pytest.raises(ValueError):
        ragleak.check()


def test_baseline_accepts_known_and_fails_new(tmp_path):
    first = run(MemoryTarget(["stale-acl"]), generate(seed=1), settings=Settings(seed=1))
    path = tmp_path / "baseline.json"
    assert write_baseline(first, path) == 10
    known = load_baseline(path)
    assert all(fingerprint(f) in known for f in first.findings)

    again = run(
        MemoryTarget(["stale-acl", "soft-delete"]), generate(seed=1), settings=Settings(seed=1)
    )
    apply_baseline(again, known)
    assert len(again.baselined) == 10
    assert {f.kind for f in again.findings} == {"stale-after-delete"}
    assert again.failed("high")

    fixed = run(MemoryTarget(), generate(seed=1), settings=Settings(seed=1))
    apply_baseline(fixed, known)
    assert not fixed.failed("high")
    assert any("no longer occur" in n for n in fixed.notes)


def test_baseline_errors(tmp_path):
    with pytest.raises(ValueError, match="not found"):
        load_baseline(tmp_path / "nope.json")
    (tmp_path / "bad.json").write_text(json.dumps({"x": 1}))
    with pytest.raises(ValueError, match="findings"):
        load_baseline(tmp_path / "bad.json")


def test_membership_check_is_skipped_without_the_hook():
    funcs = _secure_functions()
    del funcs["update_principal"]
    result = ragleak.check(**funcs, checks=["membership"])
    assert result.stats["membership"].skipped


def test_chroma_reference_target_is_clean_and_catches_a_bad_filter(monkeypatch):
    pytest.importorskip("chromadb")
    from ragleak.targets import chroma_target
    from ragleak.targets.chroma_target import ChromaTarget

    clean = run(ChromaTarget(collection="ragleak-t1"), generate(seed=1), settings=Settings(seed=1))
    assert not clean.findings and not clean.problems

    original = chroma_target.access_filter

    def tenant_in_or(principal):
        # The classic mistake: the tenant check sits next to the grants.
        tenant, grants = original(principal)["$and"]
        return {"$or": [tenant, *grants["$or"][1:]]}

    monkeypatch.setattr(chroma_target, "access_filter", tenant_in_or)
    buggy = run(
        ChromaTarget(collection="ragleak-t2"),
        generate(seed=1),
        settings=Settings(seed=1),
        checks=["isolation"],
    )
    assert any(f.severity == "critical" for f in buggy.findings)


def test_baseline_survives_a_fix_that_relabels_other_leaks(tmp_path):
    path = tmp_path / "b.json"
    before = run(
        MemoryTarget(["chunk-acl", "keyword-unfiltered"]),
        generate(seed=1),
        settings=Settings(seed=1),
    )
    write_baseline(before, path)
    after = run(MemoryTarget(["keyword-unfiltered"]), generate(seed=1), settings=Settings(seed=1))
    apply_baseline(after, load_baseline(path))
    assert not after.failed("high")
