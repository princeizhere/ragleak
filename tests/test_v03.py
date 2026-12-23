"""login, form and file upload for the HTTP target, workers, SARIF, init
templates and the pgvector target."""

import json
import os
import re
import threading
import time
import urllib.parse
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml

from ragleak.checks import Settings
from ragleak.cli import main
from ragleak.config import TARGET_TEMPLATES, load_config
from ragleak.model import Document, Finding
from ragleak.report import to_sarif
from ragleak.runner import SetupError, run
from ragleak.scenario import generate
from ragleak.targets import BUGS, HttpTarget, MemoryTarget, PythonTarget
from ragleak.targets.http_target import encode_form


# A service with logins and file uploads ------------------------------------
class _App(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _reply(self, payload, code=200, headers=()):
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode())

    def do_DELETE(self):
        doc_id = self.server.files.pop(self.path.rsplit("/", 1)[1])
        self.server.app.delete_doc(doc_id)
        self._reply({})

    def do_GET(self):
        self._reply({"home": True})

    def do_POST(self):
        srv = self.server
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        kind = self.headers.get("Content-Type", "")
        if self.path.startswith("/login"):
            if kind == "application/x-www-form-urlencoded":
                user = dict(urllib.parse.parse_qsl(raw.decode()))["username"]
            else:
                user = json.loads(raw)["username"]
            srv.logins[user] += 1
            if user == srv.locked_out:
                return self._reply({"detail": "wrong password"}, 401)
            token = f"tok{list(srv.users).index(user)}"
            if self.path == "/login-redirect":  # a form login: cookie on the 302
                cookie = ("Set-Cookie", f"session={token}; Path=/; HttpOnly")
                return self._reply({}, 302, [cookie, ("Location", "/")])
            return self._reply({"data": {"access_token": token}})
        if self.path == "/upload":
            boundary = re.search("boundary=(.+)", kind).group(1)
            parts = {}
            for part in raw.decode().split(f"--{boundary}")[1:-1]:
                head, _, content = part.partition("\r\n\r\n")
                parts[re.search(r'name="([^"]*)"', head).group(1)] = (head, content[:-2])
            meta = json.loads(parts["meta"][1])
            assert f'filename="{meta["id"]}.txt"' in parts["file"][0]
            srv.app.ingest([Document.from_dict({**meta, "text": parts["file"][1]})])
            file_id = f"f{len(srv.files)}"
            srv.files[file_id] = meta["id"]
            return self._reply({"file": {"id": file_id}})
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        token = token or self.headers.get("Cookie", "").removeprefix("session=")
        if not token.startswith("tok"):
            return self._reply({"error": "no session"}, 401)
        body = json.loads(raw)
        user = list(srv.users.values())[int(token[3:])]
        hits = srv.app.retrieve(user, body["q"], body["k"])
        self._reply({"hits": [{"text": h.text} for h in hits]})


@pytest.fixture
def service():
    servers = []

    def start(scenario, bugs=(), locked_out=None):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _App)
        server.app = MemoryTarget(bugs)
        server.users = {p.id: p for p in scenario.principals}
        server.locked_out = locked_out
        server.logins, server.files = Counter(), {}
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server, f"http://127.0.0.1:{server.server_address[1]}"

    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


BEARER = {"Authorization": "Bearer {principal.attrs.token}"}
COOKIE = {"Cookie": "{principal.attrs.cookie}"}


def _target(base, login, headers=BEARER, **kw):
    kw.setdefault("ingest", None)
    search = {"url": base + "/search", "headers": headers, "body": {"q": "{query}", "k": "{k}"}}
    return HttpTarget(search={**search, "results": "hits"}, login=login, **kw)


def _token_login(base, **kw):
    body = {"username": "{principal.id}"}
    return {"url": base + "/login", "body": body, "token": "data.access_token", **kw}


SMALL = Settings(forbidden_per_principal=2, probes=False)


@pytest.mark.parametrize("bugs, passes", [((), True), (("group-ignores-tenant",), False)])
def test_login_token_is_used_for_each_user(service, bugs, passes):
    scenario = generate(seed=1)
    server, base = service(scenario, bugs)
    server.app.ingest(list(scenario.docs))
    result = run(
        _target(base, _token_login(base)), scenario, settings=SMALL, checks=["isolation", "recall"]
    )
    assert not result.problems
    assert result.stats["recall"].extra["recall"] == 1.0 or not passes
    assert result.passed() is passes
    # Once per user, look-alike ids such as "*" and "' OR '1'='1" included.
    assert server.logins == Counter(p.id for p in scenario.principals)


def test_login_with_form_and_cookie_set_on_a_redirect(service):
    scenario = generate(seed=1)
    server, base = service(scenario)
    server.app.ingest(list(scenario.docs))
    login = {
        "url": base + "/login-redirect",
        "form": {"username": "{principal.id}"},
        "cookie": True,
    }
    result = run(_target(base, login, COOKIE), scenario, settings=SMALL, checks=["recall"])
    assert result.passed() and result.stats["recall"].extra["recall"] == 1.0


def test_login_into_another_name(service):
    scenario = generate(seed=1)
    _, base = service(scenario)
    headers = {"Authorization": "Bearer {principal.attrs.jwt}"}
    target = _target(base, _token_login(base, into="jwt"), headers)
    target.connect(scenario)
    assert target.retrieve(scenario.principals[0], "x", 1) == []


def test_login_failures_stop_the_run(service):
    scenario = generate(seed=1)
    _, base = service(scenario, locked_out="u02")
    with pytest.raises(SetupError, match="HTTP 401"):
        run(_target(base, _token_login(base)), scenario)
    _, base = service(scenario)
    with pytest.raises(SetupError, match=r"token 'jwt' is not in the response \(it has: data\)"):
        run(_target(base, {**_token_login(base), "token": "jwt"}), scenario)
    with pytest.raises(SetupError, match="set no cookie"):
        run(_target(base, {**_token_login(base), "cookie": True}), scenario)
    with pytest.raises(SetupError, match="attrs.password.*no value.*'u01'"):
        login = {**_token_login(base), "body": {"password": "{principal.attrs.password}"}}
        run(_target(base, login), scenario)


@pytest.mark.parametrize(
    "extra, message",
    [
        ({"login": {"url": "http://x"}}, "login needs token"),
        ({"login": {"url": "http://x", "token": "t", "results": "r"}}, "unknown key.*login"),
        ({"login": {"url": "http://x/{query}", "token": "t"}}, "login can only fill"),
        ({"ingest": {"url": "http://x", "files": {"f": "{doc.text}"}}}, "per_document"),
        ({"ingest": {"url": "http://x", "body": {}, "form": {}}}, "either body"),
        ({"ingest": {"url": "http://x", "form": "a=b"}}, "must be a mapping"),
        ({"ingest": {"url": "http://x", "form": {"a": "{query}"}}}, "ingest can only fill"),
    ],
)
def test_http_config_errors(extra, message):
    with pytest.raises(ValueError, match=message):
        HttpTarget(search={"url": "http://x"}, **extra)


def test_upload_and_delete_with_saved_id(service):
    scenario = generate(seed=1)
    server, base = service(scenario)
    ingest = {
        "url": base + "/upload",
        "per_document": True,
        "files": {"file": "{doc.text}"},
        "form": {"meta": "{doc.metadata.json}"},
        "save": {"file_id": "file.id"},
    }
    docs = []
    for d in scenario.docs:
        meta = {k: v for k, v in d.to_dict().items() if k not in ("text", "metadata")}
        docs.append(Document.from_dict({**d.to_dict(), "metadata": {"json": json.dumps(meta)}}))
    scenario.docs[:] = docs
    delete = {"url": base + "/files/{saved.file_id}"}
    target = _target(base, _token_login(base), ingest=ingest, delete=delete)
    result = run(target, scenario, settings=SMALL, checks=["isolation", "recall", "deletion"])
    assert result.passed() and result.stats["recall"].extra["recall"] == 1.0
    assert result.stats["deletion"].queries and len(server.files) == len(docs) - 5


def test_login_runs_when_ragleak_does_not_load_documents(service):
    scenario = generate(seed=1)
    server, base = service(scenario)
    server.app.ingest(list(scenario.docs))
    result = run(
        _target(base, _token_login(base)), scenario, settings=SMALL, checks=["recall"], ingest=False
    )
    assert result.passed() and sum(server.logins.values()) == len(scenario.principals)


def test_form_values():
    doc = {"tenant": None, "users": ["u01", "u02"], "public": True, "metadata": {"a": 'x"y'}}
    form = {"t": "{doc.tenant}", "u": "{doc.users}", "p": "{doc.public}", "m": "{doc.metadata}"}
    data, _ = encode_form({"form": form}, {"doc": doc})
    want = [("u", "u01"), ("u", "u02"), ("p", "true"), ("m", '{"a": "x\\"y"}')]
    assert urllib.parse.parse_qsl(data.decode()) == want
    with pytest.raises(KeyError):  # a missing credential is still an error
        encode_form({"form": {"p": "{principal.attrs.pw}"}}, {"principal": {"attrs": {}}})


# Workers -------------------------------------------------------------------
@pytest.mark.parametrize("bugs", [[], list(BUGS), ["shared-cache"]])
def test_workers_do_not_change_the_result(bugs):
    def outcome(workers):
        settings = Settings(seed=1, workers=workers)
        r = run(MemoryTarget(bugs), generate(seed=1), settings=settings)
        stats = {n: (s.queries, s.errors, s.extra) for n, s in r.stats.items()}
        return [f.to_dict() for f in r.findings], stats, r.problems

    assert outcome(1) == outcome(8)


def test_workers_overlap_and_are_off_by_default():
    def peak(**kw):
        lock, now, top = threading.Lock(), [0], [0]

        def retrieve(principal, query, k):
            with lock:
                now[0] += 1
                top[0] = max(top[0], now[0])
            time.sleep(0.002)
            with lock:
                now[0] -= 1
            return []

        run(PythonTarget(retrieve), generate(seed=1), settings=Settings(**kw), checks=["keyword"])
        return top[0]

    assert peak() == 1
    assert 1 < peak(workers=4) <= 4


def test_workers_stop_early_when_the_target_is_down():
    calls = []

    def retrieve(principal, query, k):
        calls.append(query)
        raise ConnectionError("refused")

    result = run(PythonTarget(retrieve), generate(seed=1), settings=Settings(workers=4))
    assert "every query failed" in result.problems[0]
    # At most 23 in parallel, then 20 failures with 21 probes between them.
    assert len(calls) <= 64


def test_rejected_probes_do_not_turn_workers_off():
    threads = set()

    def retrieve(principal, query, k):
        if len(query) < 15:
            raise ValueError("query too short")
        threads.add(threading.current_thread().name)
        time.sleep(0.001)
        return []

    run(
        PythonTarget(retrieve), generate(seed=1), settings=Settings(workers=4), checks=["isolation"]
    )
    assert threading.current_thread().name not in threads


# SARIF ---------------------------------------------------------------------
def test_sarif(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "ci").mkdir()
    config = (
        "target: {type: memory, bugs: [stale-acl, or-precedence]}\nreports: {sarif: out.sarif}\n"
    )
    (tmp_path / "ci/ragleak.yaml").write_text(config)
    assert main(["run", "-q", "-c", "ci/ragleak.yaml", "--json", "r.json"]) == 1
    findings = json.loads((tmp_path / "r.json").read_text())["findings"]
    sarif = json.loads((tmp_path / "ci/out.sarif").read_text())
    (sarif_run,) = sarif["runs"]
    assert sarif["version"] == "2.1.0" and len(sarif_run["results"]) == len(findings)
    rules = {r["id"]: r for r in sarif_run["tool"]["driver"]["rules"]}
    assert rules["leak/critical"]["properties"]["security-severity"] == "9.5"
    assert "stale-after-revoke/high" in rules
    for r in sarif_run["results"]:
        assert r["ruleId"] in rules and r["level"] == "error"
        uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri == "ci/ragleak.yaml"
    prints = [r["partialFingerprints"]["primaryLocationLineHash"] for r in sarif_run["results"]]
    assert len(set(prints)) == len(prints)
    # The same problem keeps its fingerprint from run to run.
    main(["run", "-q", "-c", "ci/ragleak.yaml"])
    again = json.loads((tmp_path / "ci/out.sarif").read_text())["runs"][0]["results"]
    assert [r["partialFingerprints"]["primaryLocationLineHash"] for r in again] == prints


def test_sarif_of_an_incomplete_run():
    def broken(principal, query, k):
        raise RuntimeError("down\x1b[31m")

    result = run(PythonTarget(broken), generate(seed=1))
    result.findings.append(Finding("recall", "missing", "low", "u", "d", "q", "odd \x00 id"))
    (sarif_run,) = json.loads(to_sarif(result))["runs"]
    assert sarif_run["invocations"][0]["executionSuccessful"] is False
    assert sarif_run["invocations"][0]["toolExecutionNotifications"]
    assert {r["level"] for r in sarif_run["results"]} == {"warning", "note"}
    assert "\\u0000" not in to_sarif(result) and "\\u001b" not in to_sarif(result)


def test_sarif_tells_errors_apart():
    result = run(MemoryTarget(), generate(seed=1), checks=["recall"])
    a, b = (
        Finding("recall", "error", "medium", "u01", None, "q", d) for d in ("timeout", "HTTP 500")
    )

    def prints(findings):
        result.findings = findings
        results = json.loads(to_sarif(result))["runs"][0]["results"]
        return [r["partialFingerprints"]["primaryLocationLineHash"] for r in results]

    one = prints([a, b])
    assert len(set(one)) == 2 and prints([a, a, b]) == one


# init ----------------------------------------------------------------------
@pytest.mark.parametrize("kind", ["python", *TARGET_TEMPLATES])
def test_init_templates_load(tmp_path, kind, capsys):
    path = tmp_path / "ragleak.yaml"
    assert main(["init", str(path), "--target", kind]) == 0
    cfg = load_config(path)
    assert cfg.target["type"] == kind.removesuffix("-login")
    assert ("login" in cfg.target) == (kind == "http-login")
    if cfg.target["type"] == "http":
        kwargs = {k: v for k, v in cfg.target.items() if k != "type"}
        HttpTarget(**kwargs)
        # The commented answer block must work once uncommented.
        text = re.sub(r"(?m)^  # (?=answer:|  )", "  ", path.read_text().split("scenario:")[0])
        assert "answer" in yaml.safe_load(text)["target"]


def test_init_qdrant_runs_as_written(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["init", "--target", "qdrant"]) == 0
    assert main(["run", "-q", "--workers", "2"]) == 0
    assert (tmp_path / "ragleak-report.json").exists()


def test_workers_zero_is_an_error(tmp_path, capsys):
    path = tmp_path / "c.yaml"
    path.write_text("target: {type: memory}\nsettings: {workers: 0}\n")
    assert main(["run", "-c", str(path)]) == 2
    assert "'workers' must be at least 1" in capsys.readouterr().err


# pgvector ------------------------------------------------------------------
PG = os.environ.get("RAGLEAK_PG_URL")


@pytest.mark.skipif(not PG, reason="set RAGLEAK_PG_URL to test the pgvector target")
def test_pgvector_target():
    psycopg = pytest.importorskip("psycopg")
    from ragleak.targets import pgvector_target as module
    from ragleak.targets.pgvector_target import ACCESS, PgvectorTarget

    result = run(
        PgvectorTarget(PG, table="Ragleak test"), generate(seed=1), settings=Settings(workers=4)
    )
    assert result.passed("low") and result.stats["recall"].extra["recall"] == 1.0
    assert "postgres:postgres" not in result.target

    # A filter that skips the tenant for groups must be caught.
    broken = ACCESS.replace("tenant = %(tenant)s)", "tenant = %(tenant)s OR groups && %(groups)s)")
    assert broken != ACCESS
    module.ACCESS = broken
    try:
        assert run(PgvectorTarget(PG, table="Ragleak test"), generate(seed=1)).failed("critical")
    finally:
        module.ACCESS = ACCESS

    with psycopg.connect(PG, autocommit=True) as conn:
        conn.execute('DROP TABLE "Ragleak test"')
        conn.execute("CREATE TABLE ragleak_foreign (x int)")
        try:
            with pytest.raises(ValueError, match="not created by ragleak"):
                PgvectorTarget(PG, table="ragleak_foreign")
        finally:
            conn.execute("DROP TABLE ragleak_foreign")
