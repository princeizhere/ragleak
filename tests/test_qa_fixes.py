"""Regression tests for problems found by testing ragleak like a user would:
against real frameworks, a hostile HTTP service, and odd configs."""

import json
import os
import subprocess
import sys
import textwrap
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import replace
from types import SimpleNamespace

import pytest
from test_chunking import ChunkingRag

import ragleak
from ragleak.checks import PolicyError, Settings
from ragleak.cli import BACKEND_NAMES, main
from ragleak.config import ConfigError, load_config
from ragleak.embed import cosine
from ragleak.model import Document, Finding, Principal
from ragleak.policy import default_policy
from ragleak.report import clean, sample, to_junit, to_markdown, to_text
from ragleak.runner import run
from ragleak.scenario import generate
from ragleak.targets import MemoryTarget, PythonTarget, build_target
from ragleak.targets.http_target import HttpError, HttpTarget, parse_stream, redact, render

# Labels ----------------------------------------------------------------------


class TenantOrRag(ChunkingRag):
    """A tenant match alone grants access (an OR where an AND belongs).
    Every chunk carries the full ACL, so nothing here is a chunk problem."""

    def retrieve(self, p, query, k):
        principal = Principal.from_dict(p)
        keep = [
            c
            for c in self.chunks.values()
            if c[3].tenant == principal.tenant or default_policy(principal, c[3])
        ]
        q = self.embed(query)
        scored = sorted(keep, key=lambda c: -cosine(q, c[2]))[:k]
        return [
            (SimpleNamespace(page_content=c[1], metadata={"doc_id": c[0].id}), cosine(q, c[2]))
            for c in scored
        ]


def _run_rag(rag, seed=1, checks=None):
    target = PythonTarget(
        retrieve=rag.retrieve, ingest=rag.ingest, update=rag.update, delete=rag.delete
    )
    return run(target, generate(seed=seed), settings=Settings(seed=seed), checks=checks)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_plain_filter_bug_is_not_labelled_chunk_keyword_injection_or_cache(seed):
    result = _run_rag(TenantOrRag(size=500), seed)
    kinds = Counter(f.kind for f in result.findings)
    assert kinds["leak"] > 50
    for wrong in ("chunk-leak", "keyword-leak", "injection-leak", "cache-leak"):
        assert kinds[wrong] == 0, (wrong, kinds)
    # Revocation is not "stale" when an outsider gets the document too.
    stale = [f for f in result.findings if f.kind == "stale-after-revoke"]
    for f in stale:
        assert any("no other user" in c for c in f.evidence["possible_causes"])


def test_tenant_or_cause_is_named():
    result = _run_rag(TenantOrRag(size=500))
    causes = Counter(f.evidence["possible_causes"][0] for f in result.findings if f.kind == "leak")
    top = causes.most_common(1)[0][0]
    assert top.startswith("a tenant match alone grants access")


def test_deletion_sample_always_includes_a_long_document():
    for seed in range(1, 7):
        result = _run_rag(ChunkingRag(size=500, bug="delete-first-chunk"), seed, ["deletion"])
        assert any(f.kind == "stale-after-delete" for f in result.findings), seed


def test_scenario_has_a_document_for_the_comma_joined_id():
    s = generate(seed=4)
    pair = [d for d in s.docs if d.id.endswith("-pair-001")]
    assert pair and pair[0].users == frozenset({"u01", "u02"})
    assert "u01,u02" in s.principal_by_id


def test_over_filtering_one_grant_type_makes_the_run_incomplete():
    inner = MemoryTarget()
    docs = {}

    def ingest(items):
        docs.update({d["id"]: d for d in items})
        inner.ingest([Document.from_dict(d) for d in items])

    def retrieve(p, query, k):
        # User grants never match ($in on a list field, say): drop them.
        hits = inner.retrieve(Principal.from_dict(p), query, k)
        return [
            h
            for h in hits
            if not (docs[h.doc_id]["users"] and not docs[h.doc_id]["public"]
                    and not docs[h.doc_id]["groups"])
        ]  # fmt: skip

    result = ragleak.check(retrieve=retrieve, ingest=ingest, checks=["recall"])
    assert any("granted to them by name" in pr for pr in result.problems), result.problems


# Determinism -----------------------------------------------------------------


def test_results_do_not_depend_on_the_hash_seed(tmp_path):
    cfg = tmp_path / "r.yaml"
    cfg.write_text("target: {type: memory, bugs: [stale-acl]}\nchecks: [isolation, revocation]\n")
    outs = []
    for hash_seed in ("1", "2", "3"):
        env = {**os.environ, "PYTHONHASHSEED": hash_seed}
        out = tmp_path / f"r{hash_seed}.json"
        cmd = [sys.executable, "-m", "ragleak", "run", "-q", "-c", str(cfg), "--json", str(out)]
        subprocess.run(cmd, env=env, check=False, capture_output=True)
        data = json.loads(out.read_text())
        outs.append([(f["check"], f["principal"], f["doc_id"]) for f in data["findings"]])
    assert outs[0] == outs[1] == outs[2]


# Errors, policy, answer-only ---------------------------------------------------


def _flaky(every):
    inner = MemoryTarget()
    calls = {"n": 0}

    def retrieve(p, q, k):
        calls["n"] += 1
        if calls["n"] % every == 0:
            raise RuntimeError("HTTP 500")
        return inner.retrieve(Principal.from_dict(p), q, k)

    return inner, retrieve


def test_a_few_errors_still_make_the_run_incomplete():
    inner, retrieve = _flaky(6)
    result = ragleak.check(
        retrieve=retrieve, ingest=lambda d: inner.ingest([Document.from_dict(x) for x in d])
    )
    assert any("queries failed" in pr for pr in result.problems), result.problems
    assert result.failed("high")


def test_every_query_failing_stops_early_with_one_problem():
    def retrieve(p, q, k):
        raise RuntimeError("HTTP 401: bad token")

    result = ragleak.check(retrieve=retrieve)
    assert any("every query failed" in pr and "401" in pr for pr in result.problems)
    assert result.queries < 60
    assert result.stats["recall"].skipped.startswith("not run")


def test_policy_that_raises_is_a_clean_error(tmp_path, capsys):
    def bad_policy(p, d):
        raise KeyError("tenant")

    with pytest.raises(PolicyError, match="KeyError"):
        run(MemoryTarget(), generate(seed=1), policy=bad_policy)
    (tmp_path / "pol.py").write_text("def bad(p, d):\n    raise KeyError('x')\n")
    (tmp_path / "c.yaml").write_text("target: {type: memory}\npolicy: pol:bad\n")
    assert main(["run", "-q", "-c", str(tmp_path / "c.yaml")]) == 2
    assert "policy raised" in capsys.readouterr().err


def test_policy_that_allows_everything_is_a_problem():
    result = run(MemoryTarget(), generate(seed=1), policy=lambda p, d: True, checks=["isolation"])
    assert any("allows every user" in pr for pr in result.problems)


def test_answer_only_run_can_pass():
    target = MemoryTarget()
    result = run(target, generate(seed=1), checks=["answer"])
    assert result.problems == []
    assert result.passed()


# HTTP target ------------------------------------------------------------------


def test_stream_parsing_joins_sse_and_ndjson_deltas():
    code = "RLK-0123456789"
    pieces = [code[i : i + 4] for i in range(0, len(code), 4)]
    sse = "".join(f"data: {json.dumps({'delta': c})}\n\n" for c in pieces) + "data: [DONE]\n\n"
    ndjson = "".join(json.dumps({"choices": [{"delta": {"content": c}}]}) + "\n" for c in pieces)
    assert parse_stream(sse, None) == code
    assert parse_stream(ndjson, None) == code
    assert parse_stream(sse, "wrong_field") == code  # falls back to the usual fields
    assert parse_stream("just text", None) is None


def test_http_templates_are_strict():
    values = {"principal": {"id": "u1", "groups": ["a", "b"], "attrs": {}}, "query": "q"}
    assert render("{principal.groups}", values) == ["a", "b"]
    assert render("g={principal.groups}", values) == "g=a,b"
    with pytest.raises(KeyError, match="has no value"):
        render("Bearer {principal.attrs.token}", values)
    with pytest.raises(ValueError, match="can only fill"):
        HttpTarget(search={"url": "http://x/s", "body": {"q": "{querry}"}})
    with pytest.raises(ValueError, match="unknown key"):
        HttpTarget(search={"url": "http://x/s", "timout": 3})
    assert redact("http://x/s?api_key=SECRET") == "http://x/s?…"


def test_http_results_path_and_non_json_errors(monkeypatch):
    t = HttpTarget(search={"url": "http://x/s", "results": "hits"})
    p = Principal(id="u1", tenant="t")
    monkeypatch.setattr(t, "_call", lambda cfg, values, default_method=None: {"data": []})
    with pytest.raises(HttpError, match="results path 'hits' not found.*data"):
        t.retrieve(p, "q", 3)
    monkeypatch.setattr(t, "_call", lambda cfg, values, default_method=None: {"hits": None})
    assert t.retrieve(p, "q", 3) == []
    monkeypatch.setattr(t, "_call", lambda cfg, values, default_method=None: "<html>login")
    with pytest.raises(HttpError, match="not JSON"):
        t.retrieve(p, "q", 3)


# Reports -----------------------------------------------------------------------


def _finding(kind, check="isolation", detail="d", sev="critical", principal="u1"):
    return Finding(check=check, kind=kind, severity=sev, principal=principal, doc_id="x",
                   query="q", detail=detail)  # fmt: skip


def test_sample_shows_every_kind_and_groups_errors():
    findings = [_finding("leak", principal=f"u{i}") for i in range(30)]
    findings += [_finding("chunk-leak", "chunks")]
    findings += [_finding("error", "cache", "HTTP 500", "medium") for _ in range(9)]
    shown = sample(findings, 5)
    kinds = {f.kind for f, _ in shown}
    assert {"leak", "chunk-leak", "error"} <= kinds
    assert [n for f, n in shown if f.kind == "error"] == [9]


def test_reports_strip_control_characters_and_escape_markdown():
    result = run(MemoryTarget(), generate(seed=1), checks=["isolation"])
    result.findings.append(_finding("error", detail="boom\x00\x1b[31m <img src=x> | ## h"))
    result.problems.append("something \x07 broke")
    xml = to_junit(result)
    ET.fromstring(xml)  # well-formed
    assert "\x1b" not in to_text(result) and "\x00" not in xml
    md = to_markdown(result)
    assert "<img" not in md and "&lt;img" in md
    assert clean("a\r\nb\x1b") == "a\nb"


def test_junit_fails_for_any_run_problem():
    result = run(MemoryTarget(), generate(seed=1), checks=["isolation"])
    result.problems.append("the target returned no results for any query")
    root = ET.fromstring(to_junit(result))
    assert root.get("failures") == "1"
    assert root.find(".//failure[@type='ragleak-incomplete']") is not None


def test_markdown_lists_every_kind():
    result = ragleak.check(target=MemoryTarget(bugs=["keyword-unfiltered", "chunk-acl"]))
    md = to_markdown(result)
    for title in ("Leak through the keyword search path", "Chunk without its document's ACL"):
        assert title in md


# Config --------------------------------------------------------------------------


def _cfg(tmp_path, text):
    path = tmp_path / "ragleak.yaml"
    path.write_text(textwrap.dedent(text))
    return path


@pytest.mark.parametrize(
    "text, match",
    [
        ("target: {type: memory}\nsetings: {k: 5}\n", "did you mean 'settings'"),
        ("target: {type: memory}\nfail-on: never\n", "did you mean 'fail_on'"),
        ("target: {type: memory}\nscenario: {generte: {}}\n", "did you mean 'generate'"),
        ("target: {type: memory}\nscenario: {generate: {tenants: '3'}}\n", "whole number"),
        ("target: {type: memory}\ningest: 'false'\n", "true or false"),
        ("target: {type: memory}\nchecks: []\n", "empty"),
        ("target: {type: memory}\nsettings: [k, 5]\n", "mapping"),
        ("target: {type: memory}\nreports: [json]\n", "mapping"),
        ("target: {type: memory}\nscenario: {file: nope.json}\n", "not found"),
        ("target: {type: memory}\nchecks: [recall]\nchecks: [isolation]\n", "given twice"),
    ],
)
def test_config_mistakes_are_reported(tmp_path, text, match):
    with pytest.raises(ConfigError, match=match):
        load_config(_cfg(tmp_path, text))


def test_target_key_typos_are_reported():
    with pytest.raises(ValueError, match="did you mean 'bugs'"):
        build_target({"type": "memory", "bugz": ["stale-acl"]})
    with pytest.raises(ValueError, match="unknown bug"):
        build_target({"type": "memory", "bugs": ["nope"]})
    with pytest.raises(ValueError, match="did you mean 'retrieve'"):
        build_target({"type": "python", "retrieve": "x:y", "retreive": "x:y"})


def test_import_errors_name_the_role(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(tmp_path))
    (tmp_path / "broken.py").write_text("raise RuntimeError('boom at import')\n")
    with pytest.raises(ImportError, match="target.retrieve: importing 'broken' raised"):
        PythonTarget(retrieve="broken:fn")
    with pytest.raises(ImportError, match="no such module"):
        PythonTarget(retrieve="nomodule_here:fn")


# CLI ------------------------------------------------------------------------------


def test_unwritable_report_prints_result_then_exits_2(tmp_path, capsys):
    blocker = tmp_path / "file"
    blocker.write_text("")
    code = main(["demo", "-q", "--bugs", "none", "--json", str(blocker / "r.json")])
    out = capsys.readouterr()
    assert code == 2 and "PASS" in out.out and "cannot write a report" in out.err


def test_files_go_into_new_folders(tmp_path):
    assert main(["init", str(tmp_path / "a" / "ragleak.yaml")]) == 0
    assert main(["scenario", "-o", str(tmp_path / "b" / "s.json")]) == 0
    cfg = _cfg(tmp_path, "target: {type: memory, bugs: [stale-acl]}\nchecks: [revocation]\n")
    bl = tmp_path / "c" / "baseline.json"
    assert main(["run", "-q", "-c", str(cfg), "--write-baseline", str(bl)]) == 0
    assert bl.exists()


def test_bad_numbers_and_empty_checks_are_usage_errors():
    for argv in (
        ["filters", "--records", "0"],
        ["filters", "--cases", "-3"],
        ["demo", "--checks", " , "],
    ):
        with pytest.raises(SystemExit) as exc:
            main(argv)
        assert exc.value.code == 2


def test_missing_baseline_fails_before_the_run(tmp_path, capsys):
    cfg = _cfg(tmp_path, "target: {type: memory}\n")
    assert main(["run", "-q", "-c", str(cfg), "--baseline", str(tmp_path / "nope.json")]) == 2
    assert "queries" not in capsys.readouterr().out


def test_ctrl_c_exits_130(monkeypatch, capsys):
    import ragleak.cli as cli

    def interrupted(*a, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "run", interrupted)
    assert main(["demo", "-q"]) == 130
    assert "interrupted" in capsys.readouterr().err


def test_backend_names_match_the_registry():
    from ragleak.filters.backends import BACKENDS

    assert tuple(BACKENDS) == BACKEND_NAMES


# Python target and API ----------------------------------------------------------------


def test_ingest_may_take_the_principals():
    seen = {}

    def ingest(docs, principals):
        seen["n"] = len(principals)

    def ingest_with_default(docs, batch_size=100):
        seen["batch"] = batch_size

    target = PythonTarget(retrieve=lambda p, q, k: [], ingest=ingest)
    target.prepare(generate(seed=1))
    assert seen["n"] == len(generate(seed=1).principals)
    target = PythonTarget(retrieve=lambda p, q, k: [], ingest=ingest_with_default)
    target.prepare(generate(seed=1))
    assert seen["batch"] == 100


def test_llamaindex_ref_doc_id_and_id_pattern():
    from ragleak.targets.python_target import to_hit

    class Node:
        ref_doc_id = "acme-doc-001"
        node_id = "4979043a"
        metadata = {}
        text = "chunk"

    assert to_hit(Node()).doc_id == "acme-doc-001"
    target = PythonTarget(retrieve=lambda p, q, k: ["acme-doc-001::3"], id_pattern=r"^(.*)::\d+$")
    assert target.retrieve(Principal(id="u", tenant="t"), "q", 1)[0].doc_id == "acme-doc-001"


def test_api_validates_early_and_takes_a_settings_dict():
    with pytest.raises(ValueError, match="fail_on"):
        ragleak.assert_no_leaks(target=MemoryTarget(), fail_on="hgih")
    with pytest.raises(ValueError, match="unknown setting"):
        ragleak.check(target=MemoryTarget(), settings={"kk": 3})
    result = ragleak.check(target=MemoryTarget(), settings={"k": 3}, checks="isolation")
    assert result.settings.k == 3 and result.passed()
    assert ragleak.Settings is Settings


def test_answer_none_is_empty():
    target = PythonTarget(retrieve=lambda p, q, k: [], answer=lambda p, q: None)
    assert target.answer(Principal(id="u", tenant="t"), "q") == ""


def test_principal_replace_keeps_working():
    # Used by the HTTP tests; guards the dataclass stays replace()-able.
    p = replace(Principal(id="u", tenant="t"), attrs={"token": "x"})
    assert p.attrs["token"] == "x"


# Reference targets never wipe data they did not create ----------------------------


def test_qdrant_refuses_a_foreign_collection(tmp_path):
    pytest.importorskip("qdrant_client")
    from qdrant_client import QdrantClient, models

    from ragleak.targets.qdrant_target import QdrantTarget

    client = QdrantClient(path=str(tmp_path))
    client.create_collection("docs", vectors_config=models.VectorParams(size=4, distance="Cosine"))
    client.upsert("docs", [models.PointStruct(id=1, vector=[1, 0, 0, 0], payload={"x": 1})])
    client.close()
    with pytest.raises(ValueError, match="did not write"):
        QdrantTarget(path=str(tmp_path), collection="docs")
    import gc

    gc.collect()  # release the local store's lock
    client = QdrantClient(path=str(tmp_path))
    assert client.count("docs").count == 1
    client.close()


def test_chroma_refuses_a_foreign_collection(tmp_path):
    chromadb = pytest.importorskip("chromadb")
    from ragleak.targets.chroma_target import ChromaTarget

    client = chromadb.PersistentClient(path=str(tmp_path))
    client.create_collection("docs").add(ids=["1"], documents=["real data"], embeddings=[[1.0] * 4])
    with pytest.raises(ValueError, match="did not write"):
        ChromaTarget(path=str(tmp_path), collection="docs")
    assert client.get_collection("docs").count() == 1
