import json
import textwrap
from xml.etree import ElementTree as ET

from ragleak.cli import main


def test_demo_fails_with_bugs_and_passes_without(tmp_path, capsys):
    report = tmp_path / "r.json"
    assert main(["demo", "-q", "--json", str(report)]) == 1
    data = json.loads(report.read_text())
    assert data["failed"] and data["counts"]["critical"] > 0
    assert main(["demo", "-q", "--bugs", "none"]) == 0
    assert "PASS: no findings" in capsys.readouterr().out


def test_demo_rejects_unknown_bug():
    assert main(["demo", "-q", "--bugs", "nope"]) == 2


def test_fail_on_threshold():
    # recall misses are 'low'; shared-cache also leaks, so use a bug with only high findings
    assert main(["demo", "-q", "--bugs", "stale-acl", "--fail-on", "critical"]) == 0
    assert main(["demo", "-q", "--bugs", "stale-acl", "--fail-on", "high"]) == 1
    assert main(["demo", "-q", "--bugs", "stale-acl", "--fail-on", "never"]) == 0


def test_init_writes_config_once(tmp_path):
    path = tmp_path / "ragleak.yaml"
    assert main(["init", str(path)]) == 0
    assert "target:" in path.read_text()
    assert main(["init", str(path)]) == 2
    assert main(["init", str(path), "--force"]) == 0


def test_run_with_python_target(tmp_path, monkeypatch, capsys):
    (tmp_path / "myapp.py").write_text(
        textwrap.dedent(
            """
            STORE = {}

            def ingest(docs):
                for d in docs:
                    STORE[d["id"]] = d

            def retrieve(principal, query, k):
                # Bug: checks the tenant but forgets the user/group ACL.
                hits = [d for d in STORE.values() if d["tenant"] in (principal["tenant"], None)]
                hits.sort(key=lambda d: d["text"] != query)
                return [{"id": d["id"], "text": d["text"]} for d in hits[:k]]
            """
        )
    )
    (tmp_path / "ragleak.yaml").write_text(
        textwrap.dedent(
            """
            target: {type: python, retrieve: "myapp:retrieve", ingest: "myapp:ingest"}
            scenario: {generate: {seed: 2}}
            checks: [isolation, recall]
            reports: {markdown: out/report.md, junit: out/junit.xml}
            """
        )
    )
    monkeypatch.chdir(tmp_path)
    assert main(["run", "-q"]) == 1
    out = capsys.readouterr().out
    assert "FAIL" in out
    md = (tmp_path / "out" / "report.md").read_text()
    assert "Permission leak in search results" in md
    suite = ET.parse(tmp_path / "out" / "junit.xml").getroot()
    assert suite.get("failures") == "1"


def test_run_reports_config_errors(tmp_path, capsys):
    assert main(["run", "-c", str(tmp_path / "missing.yaml")]) == 2
    bad = tmp_path / "bad.yaml"
    bad.write_text("target: {type: python}\n")
    assert main(["run", "-c", str(bad)]) == 2
    bad.write_text("target: {type: memory}\nchecks: [nope]\n")
    assert main(["run", "-c", str(bad)]) == 2
    assert "unknown check" in capsys.readouterr().err


def test_scenario_export(tmp_path):
    out = tmp_path / "s.json"
    assert main(["scenario", "-o", str(out), "--tenants", "2"]) == 0
    data = json.loads(out.read_text())
    assert data["principals"] and data["documents"]
