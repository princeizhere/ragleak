"""Regression tests: each one is a way ragleak used to miss a leak, raise a
false alarm, or crash."""

import json
import textwrap
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from ragleak.checks import Settings
from ragleak.cli import main
from ragleak.config import ConfigError, load_config
from ragleak.model import Document
from ragleak.report import to_junit, verdict
from ragleak.runner import SetupError, run
from ragleak.scenario import generate
from ragleak.targets import HttpTarget, MemoryTarget, PythonTarget, to_hit
from ragleak.targets.http_target import render_url


def _broken(principal, query, k):
    raise RuntimeError("401 unauthorized")


def test_a_target_that_always_fails_does_not_pass():
    result = run(PythonTarget(retrieve=_broken), generate(seed=1), checks=["isolation", "recall"])
    assert result.problems
    assert result.failed("high")
    assert verdict(result, "high").startswith("INCOMPLETE")
    assert 'type="ragleak-incomplete"' in to_junit(result, "high")
    assert not result.failed("never")


def test_errors_on_probe_queries_do_not_stop_the_check():
    docs = {}

    def ingest(items):
        docs.update({d["id"]: d for d in items})

    def retrieve(p, query, k):
        if not query.strip():
            raise ValueError("empty input")  # like many embedding APIs
        # Bug: prefix comparison of tenant ids ("acme-eu" starts with "acme").
        out = [
            d
            for d in docs.values()
            if (d["tenant"] is None or p["tenant"].startswith(d["tenant"]))
            and (d["public"] or p["id"] in d["users"] or set(p["groups"]) & set(d["groups"]))
            and query.lower() in d["text"].lower()
        ]
        return [{"id": d["id"], "text": d["text"]} for d in out[:k]]

    result = run(
        PythonTarget(retrieve=retrieve, ingest=ingest),
        generate(seed=2),
        settings=Settings(seed=2),
        checks=["isolation"],
    )
    assert not result.problems
    assert result.stats["isolation"].skipped is None
    assert result.stats["isolation"].extra["probe_errors"] > 0
    assert any(f.severity == "critical" for f in result.findings)


def test_to_hit_numpy_scores_and_top_level_ids():
    np = pytest.importorskip("numpy")
    doc = type("Doc", (), {"page_content": "text", "metadata": {"doc_id": "acme-doc-001"}})()
    hit = to_hit((doc, np.float32(0.5)))
    assert hit.doc_id == "acme-doc-001" and hit.score == pytest.approx(0.5)
    assert to_hit({"doc_id": "acme-doc-002"}).doc_id == "acme-doc-002"
    assert to_hit({"metadata": {"doc_id": "a"}, "id": "internal"}).doc_id == "a"


def test_nothing_identifiable_fails_the_run():
    def retrieve(p, query, k):
        return [{"id": "store-uuid-1", "text": "no canary here"}]

    result = run(PythonTarget(retrieve=retrieve), generate(seed=1), checks=["isolation"])
    assert any("matched a scenario document" in p for p in result.problems)
    assert result.failed("high")


def test_cache_check_separates_filter_bugs_from_cache_bugs():
    def kinds(bugs):
        result = run(
            MemoryTarget(bugs=bugs),
            generate(seed=1),
            settings=Settings(seed=1, probes=False),
            checks=["cache"],
        )
        return Counter(f.kind for f in result.findings)

    filter_bug = kinds(["or-precedence"])
    assert filter_bug["leak"] > 10 * filter_bug["cache-leak"]
    cache_bug = kinds(["shared-cache"])
    assert cache_bug["cache-leak"] > 0 and cache_bug["leak"] == 0


def test_different_problems_for_the_same_pair_are_kept():
    result = run(MemoryTarget(bugs=["shared-cache"]), generate(seed=1), settings=Settings(seed=1))
    pairs = Counter((f.principal, f.doc_id) for f in result.findings if f.doc_id)
    assert any(n > 1 for n in pairs.values())  # e.g. a cache leak and an answer leak
    kinds = Counter((f.kind, f.principal, f.doc_id) for f in result.findings if f.doc_id)
    assert max(kinds.values()) == 1
    assert any(st.extra.get("seen_again") for st in result.stats.values())


def test_run_leaves_the_callers_scenario_alone():
    scenario = generate(seed=1)
    before = [d.to_dict() for d in scenario.docs]
    result = run(MemoryTarget(), scenario, settings=Settings(seed=1))
    assert [d.to_dict() for d in scenario.docs] == before
    assert f"{len(before)} documents" in result.scenario


def test_revocation_restores_access_even_when_the_check_stops():
    calls = {"n": 0}
    target = MemoryTarget()
    original = target.retrieve

    def flaky(p, query, k):
        calls["n"] += 1
        if calls["n"] > 3:
            raise RuntimeError("down")
        return original(p, query, k)

    target.retrieve = flaky
    scenario = generate(seed=1)
    target.prepare(scenario)
    run(target, scenario, settings=Settings(seed=1), checks=["revocation"], ingest=False)
    for d in scenario.docs:
        assert target.records[d.id].acl_users == d.users


def test_scenario_strings_are_single_ids():
    d = Document.from_dict({"id": "x", "text": "t", "tenant": "acme", "users": "u01"})
    assert d.users == frozenset({"u01"})


def test_render_url_percent_encodes_values():
    url = render_url(
        "http://h/s?q={query}&u={principal.id}",
        {
            "query": "a b&tenant=x#y",
            "principal": {"id": "' OR '1'='1"},
        },
    )
    assert " " not in url and "#" not in url
    assert url.startswith("http://h/s?q=a%20b%26tenant%3Dx%23y&u=")


class _Recorder(BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *args):
        pass

    def _record(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode() if length else None
        self.seen.append((self.command, self.path, body))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    do_GET = do_POST = do_PUT = do_DELETE = _record


@pytest.fixture
def recorder():
    _Recorder.seen = []
    server = HTTPServer(("127.0.0.1", 0), _Recorder)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", _Recorder.seen
    server.shutdown()


def test_http_methods_and_delete_bodies(recorder):
    base, seen = recorder
    target = HttpTarget(
        search={"url": base + "/search"},
        update={"url": base + "/docs/{doc_id}"},
        delete={"url": base + "/docs/{doc_id}"},
    )
    target.delete_doc("acme-doc-001")
    target.update_doc(generate(seed=1).docs[0])
    assert seen[0][:2] == ("DELETE", "/docs/acme-doc-001")
    assert seen[1][0] == "PUT"

    seen.clear()
    target = HttpTarget(
        search={"url": base + "/search"},
        delete={"url": base + "/points/delete", "method": "DELETE", "body": {"ids": ["{doc_id}"]}},
    )
    target.delete_doc("acme-doc-001")
    assert seen[0][0] == "DELETE" and json.loads(seen[0][2]) == {"ids": ["acme-doc-001"]}


def test_http_empty_operation_is_rejected():
    with pytest.raises(ValueError, match="update.url"):
        HttpTarget(search={"url": "http://h/s"}, update={})


def test_setup_failure_is_reported_not_a_traceback(tmp_path, monkeypatch, capsys):
    (tmp_path / "badapp.py").write_text(
        textwrap.dedent(
            """
            def ingest(docs):
                raise ConnectionError("db down")
            def retrieve(principal, query, k):
                return []
            """
        )
    )
    cfg = tmp_path / "ragleak.yaml"
    cfg.write_text("target: {type: python, retrieve: 'badapp:retrieve', ingest: 'badapp:ingest'}\n")
    monkeypatch.chdir(tmp_path)
    assert main(["run", "-c", str(cfg), "-q"]) == 2
    assert "db down" in capsys.readouterr().err
    with pytest.raises(SetupError):
        run(PythonTarget(retrieve=_broken, ingest="badapp:ingest"), generate(seed=1))


def test_config_validation(tmp_path):
    cfg = tmp_path / "ragleak.yaml"
    cfg.write_text("target: {type: memory}\nchecks: isolation, recall\n")
    assert load_config(cfg).checks == ["isolation", "recall"]
    cfg.write_text("target: {type: memory}\nsettings: {k: '5'}\n")
    with pytest.raises(ConfigError, match="whole number"):
        load_config(cfg)
    (tmp_path / "s.json").write_text(json.dumps({"principals": [{"tenant": "a"}]}))
    cfg.write_text("target: {type: memory}\nscenario: {file: s.json}\n")
    with pytest.raises(ConfigError, match="missing field"):
        load_config(cfg)


def test_scenario_command_rejects_bad_sizes(tmp_path, capsys):
    assert main(["scenario", "--tenants", "9", "-o", str(tmp_path / "s.json")]) == 2
    assert "tenants" in capsys.readouterr().err
