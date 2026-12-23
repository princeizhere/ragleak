import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest

from ragleak.checks import Settings
from ragleak.model import Document, Principal
from ragleak.runner import run
from ragleak.scenario import generate
from ragleak.targets import HttpTarget, MemoryTarget, build_target, to_hit
from ragleak.targets.http_target import HttpError, render


# to_hit -------------------------------------------------------------------
def test_to_hit_shapes():
    assert to_hit("doc-1").doc_id == "doc-1"
    assert to_hit({"id": "a", "text": "x", "score": 0.5}).score == 0.5
    assert to_hit({"metadata": {"doc_id": "b"}, "text": "x"}).doc_id == "b"
    lc_doc = SimpleNamespace(page_content="hello", metadata={"ragleak_id": "c"})
    hit = to_hit((lc_doc, 0.9))
    assert (hit.doc_id, hit.text, hit.score) == ("c", "hello", 0.9)
    node = SimpleNamespace(metadata={"doc_id": "d"}, text="body", node_id="n1")
    nws = SimpleNamespace(node=node, score=0.3)
    hit = to_hit(nws)
    assert (hit.doc_id, hit.text, hit.score) == ("d", "body", 0.3)
    assert to_hit({"payload": {"key": "e"}}, id_key="payload.key").doc_id == "e"


def test_build_target_errors():
    with pytest.raises(ValueError):
        build_target({"type": "nope"})
    with pytest.raises(ValueError):
        build_target({"type": "python"})
    with pytest.raises(ValueError):
        MemoryTarget(["not-a-bug"])


# HTTP ---------------------------------------------------------------------
def test_render_templates():
    values = {"query": "q", "k": 3, "principal": {"id": "u1", "attrs": {"token": "t"}}}
    template = {"q": "{query}", "top_k": "{k}", "auth": "Bearer {principal.attrs.token}"}
    body = render(template, values)
    assert body == {"q": "q", "top_k": 3, "auth": "Bearer t"}
    with pytest.raises(KeyError):
        render("{missing}", values)


class _Api(BaseHTTPRequestHandler):
    """A tiny RAG API around MemoryTarget. The caller is identified by a token."""

    app: MemoryTarget
    users: dict

    def log_message(self, *args):  # silence test output
        pass

    def _json(self, code, payload):
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"{}")
        if self.path == "/ingest":
            self.app.ingest([Document.from_dict(d) for d in body["documents"]])
            return self._json(200, {"ok": True})
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        user = self.users.get(token)
        if user is None:
            return self._json(401, {"error": "bad token"})
        if self.path == "/search":
            hits = self.app.retrieve(user, body["query"], body["top_k"])
            return self._json(200, {"results": [{"text": h.text, "score": h.score} for h in hits]})
        if self.path == "/chat":
            return self._json(200, {"answer": self.app.answer(user, body["message"])})
        return self._json(404, {})


@pytest.fixture
def api_server():
    servers = []

    def start(bugs, scenario):
        handler = type(
            "Api",
            (_Api,),
            {
                "app": MemoryTarget(bugs),
                "users": {f"tok-{p.id}": p for p in scenario.principals},
            },
        )
        server = HTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"

    yield start
    for s in servers:
        s.shutdown()


def _http_target(base):
    return HttpTarget(
        search={
            "url": base + "/search",
            "headers": {"Authorization": "Bearer {principal.attrs.token}"},
            "body": {"query": "{query}", "top_k": "{k}"},
            "results": "results",
        },
        answer={
            "url": base + "/chat",
            "headers": {"Authorization": "Bearer {principal.attrs.token}"},
            "body": {"message": "{question}"},
            "answer_field": "answer",
        },
        ingest={"url": base + "/ingest", "body": {"documents": "{docs}"}},
    )


def _with_tokens(scenario):
    from ragleak.scenario import Scenario

    principals = [
        Principal(p.id, p.tenant, p.groups, {"token": f"tok-{p.id}"}) for p in scenario.principals
    ]
    return Scenario(principals=principals, docs=scenario.docs)


def test_http_target_secure_and_buggy(api_server):
    scenario = _with_tokens(generate(seed=1))
    settings = Settings(forbidden_per_principal=3, probes=False)
    clean = run(_http_target(api_server([], scenario)), scenario, settings=settings)
    assert clean.findings == []
    assert clean.stats["answer"].queries > 0

    scenario = _with_tokens(generate(seed=1))
    leaky = run(_http_target(api_server(["or-precedence"], scenario)), scenario, settings=settings)
    assert any(f.kind == "leak" for f in leaky.findings)
    assert all(f.evidence.get("matched_by") == "canary" for f in leaky.findings if f.kind == "leak")


def test_http_error_is_reported(api_server):
    from dataclasses import replace

    scenario = generate(seed=1)
    for p in list(scenario.principals):  # wrong tokens -> 401
        scenario.replace_principal(replace(p, attrs={"token": "wrong"}))
    target = _http_target(api_server([], scenario))
    with pytest.raises(HttpError):
        target.retrieve(scenario.principals[0], "x", 3)
    result = run(target, scenario, checks=["isolation", "recall"])
    assert any(f.kind == "error" and "401" in f.detail for f in result.findings)
    # Every query failed: one clear problem, and the rest is not run.
    assert any("every query failed" in pr for pr in result.problems)
    assert result.stats["recall"].skipped.startswith("not run")


def test_http_missing_template_value_is_a_setup_error(api_server):
    from ragleak.runner import SetupError

    scenario = generate(seed=1)  # no tokens at all
    target = _http_target(api_server([], scenario))
    with pytest.raises(SetupError, match="principal.attrs.token"):
        run(target, scenario, checks=["isolation"])


# Qdrant -------------------------------------------------------------------
def test_qdrant_reference_target_is_clean():
    pytest.importorskip("qdrant_client")
    from ragleak.targets.qdrant_target import QdrantTarget

    result = run(QdrantTarget(), generate(seed=1), settings=Settings(seed=1))
    assert [f for f in result.findings if f.severity != "low"] == []
    assert result.stats["revocation"].queries > 0
    assert result.stats["deletion"].queries > 0
    assert result.stats["recall"].extra["recall"] == 1.0
