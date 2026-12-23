import random

import pytest

from ragleak.filters.backends import Backend, classify, make_backends, to_mongo
from ragleak.filters.cases import (
    coarse_signature,
    leaves,
    make_filter,
    make_records,
    matches,
    reference,
    shrink,
)
from ragleak.filters.runner import filters_dict, filters_text, run_filters


class ReferenceBackend(Backend):
    """Answers with the reference semantics (correct on strict data)."""

    def __init__(self, name="ref"):
        self.name = name

    def run(self, records, f):
        try:
            return ("ok", reference(records, f))
        except (KeyError, TypeError) as exc:
            return classify(exc)


class NeIgnoresMissing(ReferenceBackend):
    """Bug: records without the key never match 'ne' (like a SQL NULL)."""

    def run(self, records, f):
        if any(leaf["op"] == "ne" for leaf in leaves(f)):
            keep = [r for r in records if all(leaf["key"] in r["metadata"] for leaf in leaves(f))]
            ids = set()
            for r in keep:
                try:
                    if matches(r["metadata"], f):
                        ids.add(r["id"])
                except TypeError:
                    pass
            return ("ok", frozenset(ids))
        return ReferenceBackend.run(self, records, f)


class OffByOneGte(ReferenceBackend):
    """Bug: gte behaves like gt."""

    def run(self, records, f):
        def rewrite(x):
            if "children" in x:
                return {**x, "children": [rewrite(c) for c in x["children"]]}
            return {**x, "op": "gt"} if x["op"] == "gte" else x

        return ReferenceBackend.run(self, records, rewrite(f))


def test_reference_semantics():
    recs = [
        {"id": "1", "metadata": {"a": 1}},
        {"id": "2", "metadata": {"a": 2}},
        {"id": "3", "metadata": {"a": 3}},
    ]
    assert reference(recs, {"key": "a", "op": "gte", "value": 2}) == {"2", "3"}
    assert reference(recs, {"key": "a", "op": "nin", "value": [1, 3]}) == {"2"}
    f = {"cond": "not", "children": [{"key": "a", "op": "eq", "value": 1}]}
    assert reference(recs, f) == {"2", "3"}
    assert not matches({"a": True}, {"key": "a", "op": "eq", "value": 1})  # bool is not int


def test_strict_generation_is_well_typed():
    rng = random.Random(4)
    for _ in range(200):
        recs = make_records(rng, 6, strict=True)
        f = make_filter(rng, recs, strict=True, max_depth=2)
        reference(recs, f)  # must never raise on strict data


def test_correct_backend_passes_strict():
    result = run_filters([ReferenceBackend()], cases=120, seed=2)
    assert not result.failed
    assert "PASS" in filters_text(result)


def test_wrong_result_found_and_shrunk():
    result = run_filters([ReferenceBackend(), OffByOneGte("buggy")], cases=200, seed=3)
    assert result.failed
    bug = [g for g in result.findings if g.backends == ["buggy"]]
    assert bug and bug[0].kind == "wrong-result"
    assert len(bug[0].records) <= 2  # shrunk to a minimal case
    assert "range" in bug[0].signature
    data = filters_dict(result)
    assert data["findings"][0]["filter_text"]


def test_awkward_disagreement():
    result = run_filters(
        [ReferenceBackend("a"), ReferenceBackend("b"), NeIgnoresMissing("c")],
        cases=200,
        seed=5,
        strict=False,
    )
    groups = [g for g in result.findings if g.kind == "disagreement"]
    assert any("missing" in g.signature for g in groups)


def test_awkward_needs_two_backends():
    with pytest.raises(ValueError):
        run_filters([ReferenceBackend()], strict=False)


def test_shrink_keeps_failure():
    rng = random.Random(1)
    recs = make_records(rng, 12, strict=True)
    target = recs[5]["id"]
    small, f = shrink(
        recs,
        {"key": "a", "op": "eq", "value": 1},
        lambda rs, flt: any(r["id"] == target for r in rs),
    )
    assert [r["id"] for r in small] == [target]


def test_coarse_signature_merges_families():
    recs = [{"id": "1", "metadata": {"a": "x"}}]
    a = coarse_signature(recs, {"key": "a", "op": "lt", "value": 1})
    b = coarse_signature(recs, {"key": "a", "op": "gte", "value": 2.5})
    assert a == b == "range(num) on str"


def test_to_mongo():
    f = {"cond": "and", "children": [{"key": "a", "op": "gt", "value": 1}]}
    assert to_mongo(f) == {"a": {"$gt": 1}}
    from ragleak.filters.backends import Unsupported

    with pytest.raises(Unsupported):
        to_mongo({"cond": "not", "children": [f]}, allow_not=False)


def test_make_backends_errors():
    with pytest.raises(ValueError):
        make_backends(["nope:store"])
    with pytest.raises(ValueError):
        make_backends(["langchain:pgvector"])  # needs --pg-url


def test_llamaindex_simple_strict_if_installed():
    pytest.importorskip("llama_index.core")
    backends = make_backends(["llamaindex:simple"])
    result = run_filters(backends, cases=60, seed=1)
    assert not result.failed
