"""Metadata-filter test cases: data, filters, a reference evaluator and a shrinker.

Filters use a small framework-neutral form, translated per framework::

    leaf:     {"key": "a", "op": "eq", "value": 1}
    compound: {"cond": "and" | "or" | "not", "children": [...]}

Two kinds of data:

* **strict**: every record has every key, each key has one type, and filter
  values have that same type. Here the right answer is unambiguous, so
  every store is compared with ``reference``.
* **awkward**: keys may be missing or null, and types are mixed. The right
  answer is debatable, so stores are compared with each other and only
  disagreements and crashes are reported.
"""

from __future__ import annotations

import random
import uuid
from collections.abc import Callable, Iterator
from typing import Any

KEYS = ["a", "b", "c", "s"]
MISSING = object()

POOLS: dict[str, list[Any]] = {
    "int": [-1, 0, 1, 2, 10],
    "float": [0.0, 1.0, 1.5, -0.5],
    "bool": [True, False],
    "str": ["", "x", "X", "1", "10", "hello world", "é"],
}
ORDERED_OPS = ["gt", "gte", "lt", "lte"]
EQ_OPS = ["eq", "ne"]
SET_OPS = ["in", "nin"]
ALL_OPS = EQ_OPS + ORDERED_OPS + SET_OPS


def record_id(i: int) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_OID, f"ragleak-record-{i}"))


def make_records(
    rng: random.Random, n: int, strict: bool, dim: int = 8, kinds: list[str] | None = None
) -> list[dict]:
    """Records with a fixed per-key schema (strict) or awkward values.
    ``kinds`` limits the value types (default: all of POOLS)."""
    kinds = list(kinds or POOLS)
    schema = {k: rng.choice(kinds if strict else kinds + ["mixed"]) for k in KEYS}
    records = []
    for i in range(n):
        md: dict[str, Any] = {}
        for k in KEYS:
            if not strict:
                r = rng.random()
                if r < 0.15:
                    continue  # missing
                if r < 0.22:
                    md[k] = None
                    continue
            kind = schema[k] if schema[k] != "mixed" else rng.choice(kinds)
            md[k] = rng.choice(POOLS[kind])
        vec = [rng.gauss(0, 1) for _ in range(dim)]
        records.append({"id": record_id(i), "metadata": md, "embedding": vec})
    return records


def _key_kind(records: list[dict], key: str) -> str | None:
    for r in records:
        v = r["metadata"].get(key, MISSING)
        if v is not MISSING and v is not None:
            return type(v).__name__
    return None


def make_leaf(
    rng: random.Random, records: list[dict], strict: bool, kinds: list[str] | None = None
) -> dict:
    key = rng.choice(KEYS)
    kind = _key_kind(records, key) if strict else None
    ops = list(ALL_OPS)
    if kind in ("bool", "str"):
        # Ordering booleans is meaningless, and string order depends on the
        # database collation, so neither has one right answer.
        ops = EQ_OPS + SET_OPS
    op = rng.choice(ops)

    def value() -> Any:
        if kind:
            return rng.choice(POOLS[kind])
        return rng.choice(POOLS[rng.choice(list(kinds or POOLS))])

    if op in SET_OPS:
        return {"key": key, "op": op, "value": [value() for _ in range(rng.randint(1, 3))]}
    return {"key": key, "op": op, "value": value()}


def make_filter(
    rng: random.Random,
    records: list[dict],
    strict: bool,
    depth: int = 0,
    max_depth: int = 2,
    kinds: list[str] | None = None,
) -> dict:
    if depth >= max_depth or rng.random() < 0.45:
        return make_leaf(rng, records, strict, kinds)
    cond = rng.choice(["and", "or", "not"])
    children = [
        make_filter(rng, records, strict, depth + 1, max_depth, kinds)
        for _ in range(1 if cond == "not" else rng.randint(2, 3))
    ]
    return {"cond": cond, "children": children}


def leaves(f: dict) -> Iterator[dict]:
    if "children" in f:
        for c in f["children"]:
            yield from leaves(c)
    else:
        yield f


def describe(f: dict) -> str:
    if "children" in f:
        return f"{f['cond'].upper()}(" + ", ".join(describe(c) for c in f["children"]) + ")"
    return f"{f['key']} {f['op']} {f['value']!r}"


# Reference semantics (strict data only) --------------------------------------
def _same(a: Any, b: Any) -> bool:
    return (
        type(a) is type(b)
        and a == b
        or (
            isinstance(a, (int, float))
            and isinstance(b, (int, float))
            and not isinstance(a, bool)
            and not isinstance(b, bool)
            and a == b
        )
    )


def _leaf_matches(md: dict, leaf: dict) -> bool:
    v = md[leaf["key"]]
    op, target = leaf["op"], leaf["value"]
    if op == "eq":
        return _same(v, target)
    if op == "ne":
        return not _same(v, target)
    if op == "in":
        return any(_same(v, t) for t in target)
    if op == "nin":
        return not any(_same(v, t) for t in target)
    if op == "gt":
        return v > target
    if op == "gte":
        return v >= target
    if op == "lt":
        return v < target
    if op == "lte":
        return v <= target
    raise ValueError(op)


def matches(md: dict, f: dict) -> bool:
    if "children" not in f:
        return _leaf_matches(md, f)
    results = [matches(md, c) for c in f["children"]]
    if f["cond"] == "and":
        return all(results)
    if f["cond"] == "or":
        return any(results)
    return not all(results)  # NOT(x, y) means NOT(x AND y)


def reference(records: list[dict], f: dict) -> frozenset[str]:
    """The correct result for strict data."""
    return frozenset(r["id"] for r in records if matches(r["metadata"], f))


# Shrinking ---------------------------------------------------------------------
def filter_reductions(f: dict) -> Iterator[dict]:
    if "children" not in f:
        if isinstance(f["value"], list) and len(f["value"]) > 1:
            for i in range(len(f["value"])):
                yield {**f, "value": f["value"][:i] + f["value"][i + 1 :]}
        return
    kids = f["children"]
    yield from kids  # drop the operator (for NOT too: shrinking only keeps failing cases)
    if len(kids) > 1:
        for i in range(len(kids)):
            yield {**f, "children": kids[:i] + kids[i + 1 :]}
    for i, c in enumerate(kids):
        for r in filter_reductions(c):
            yield {**f, "children": kids[:i] + [r] + kids[i + 1 :]}


def shrink(
    records: list[dict],
    f: dict,
    still_fails: Callable[[list[dict], dict], bool],
    max_steps: int = 300,
) -> tuple[list[dict], dict]:
    """Greedy delta debugging: fewer records, a smaller filter, fewer keys."""
    steps = 0
    changed = True
    while changed and steps < max_steps:
        changed = False
        size = max(1, len(records) // 2)
        while size >= 1 and len(records) > 1 and steps < max_steps:
            i = 0
            while i < len(records) and len(records) > 1 and steps < max_steps:
                cand = records[:i] + records[i + size :]
                steps += 1
                if cand and still_fails(cand, f):
                    records, changed = cand, True
                else:
                    i += size
            size //= 2
        for cand in filter_reductions(f):
            steps += 1
            if steps >= max_steps:
                break
            if still_fails(records, cand):
                f, changed = cand, True
                break
        used = {leaf["key"] for leaf in leaves(f)}
        for j in range(len(records)):
            for k in list(records[j]["metadata"]):
                if k in used or steps >= max_steps:
                    continue
                rec = records[j]
                md = {kk: vv for kk, vv in rec["metadata"].items() if kk != k}
                cand = records[:j] + [{**rec, "metadata": md}] + records[j + 1 :]
                steps += 1
                if still_fails(cand, f):
                    records, changed = cand, True
    return records, f


def type_name(v: Any) -> str:
    if v is MISSING:
        return "missing"
    if v is None:
        return "null"
    return type(v).__name__


OP_FAMILY = {
    "eq": "match",
    "in": "match",
    "ne": "exclude",
    "nin": "exclude",
    "gt": "range",
    "gte": "range",
    "lt": "range",
    "lte": "range",
}
COARSE = {
    "int": "num",
    "float": "num",
    "bool": "bool",
    "str": "str",
    "null": "null",
    "missing": "missing",
    "list": "list",
}


def coarse_signature(records: list[dict], f: dict) -> str:
    """Like ``signature`` but with operator families and int/float merged, so
    one root cause seen with gt/lte or 1/1.5 forms one group."""
    parts = set()
    for leaf in leaves(f):
        stored = sorted(
            {COARSE[type_name(r["metadata"].get(leaf["key"], MISSING))] for r in records}
        )
        v = leaf["value"]
        values = v if isinstance(v, list) else [v]
        vt = "/".join(sorted({COARSE[type_name(x)] for x in values}))
        parts.add(f"{OP_FAMILY.get(leaf['op'], leaf['op'])}({vt}) on {'/'.join(stored)}")
    return "; ".join(sorted(parts))


def signature(records: list[dict], f: dict) -> str:
    """Group key: operators plus the stored and queried value types."""
    parts = []
    for leaf in leaves(f):
        stored = sorted({type_name(r["metadata"].get(leaf["key"], MISSING)) for r in records})
        v = leaf["value"]
        vt = (
            "list[" + ",".join(sorted({type_name(x) for x in v})) + "]"
            if isinstance(v, list)
            else type_name(v)
        )
        parts.append(f"{leaf['op']}({vt}) on {'/'.join(stored)}")
    return "; ".join(sorted(set(parts)))
