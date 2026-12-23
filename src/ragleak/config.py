"""Load ``ragleak.yaml``.

Example::

    target:
      type: python
      retrieve: myapp.search:retrieve
      ingest: myapp.search:ingest
    scenario:
      generate: {tenants: 3, users_per_tenant: 4, docs_per_tenant: 12, seed: 1}
      # or: file: scenario.json
    policy: default            # or module:function
    checks: [isolation, keyword, injection, chunks, cache, recall, answer,
             revocation, membership, deletion]     # default: all of them
    settings: {k: 5, forbidden_per_principal: 6}
    baseline: ragleak-baseline.json   # optional: accepted findings
    ingest: true               # false if you loaded the documents yourself
    fail_on: high              # info | low | medium | high | critical | never
    reports:
      json: ragleak-report.json
      markdown: ragleak-report.md
      junit: ragleak-junit.xml
      sarif: ragleak.sarif     # GitHub code scanning
"""

from __future__ import annotations

import difflib
import inspect
import os
import sys
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

import yaml

from .checks import ALL_CHECKS, Settings
from .model import SEVERITIES
from .policy import Policy, load_policy
from .scenario import Scenario, generate

EXAMPLE_CONFIG = """\
# ragleak configuration. Docs: https://github.com/princeizhere/ragleak
target:
  # python: ragleak calls your functions directly (they receive plain dicts).
  type: python
  retrieve: myapp.search:retrieve     # (principal: dict, query: str, k: int) -> list
  ingest: myapp.search:ingest         # (docs: list[dict]) -> None
  # update: myapp.search:update       # enables the revocation check
  # delete: myapp.search:delete       # enables the deletion check
  # answer: myapp.search:answer       # enables the answer-leak check
  # update_principal: myapp.search:set_groups   # enables the membership check
  # id_key: metadata.doc_id           # where your results keep the document id

  # http: test a running service instead
  # type: http
  # search:
  #   url: http://localhost:8000/search
  #   headers: {Authorization: "Bearer {principal.attrs.token}"}
  #   body: {query: "{query}", top_k: "{k}"}
  #   results: results
  #   text_field: text

scenario:
  generate:
    tenants: 3
    users_per_tenant: 4
    groups_per_tenant: 2
    docs_per_tenant: 12
    adversarial: true
    seed: 1
    long_docs: 2                      # long documents per tenant (chunking test)

# All checks run by default; checks your target cannot support are skipped.
# checks: [isolation, keyword, injection, chunks, cache, recall, answer,
#          revocation, membership, deletion]
settings:
  k: 5
fail_on: high
# baseline: ragleak-baseline.json     # accept known findings (ragleak run --write-baseline)
reports:
  json: ragleak-report.json
  markdown: ragleak-report.md
  junit: ragleak-junit.xml
"""


_HTTP = """\
target:
  type: http
{login}  # How ragleak loads its test documents. Remove it (and set `ingest: false` at the
  # bottom) if you load them yourself from `ragleak scenario -o scenario.json`.
  ingest:
    url: http://localhost:8000/admin/load      # TODO
    body: {{documents: "{{docs}}", users: "{{principals}}"}}
  search:
    url: http://localhost:8000/search          # TODO
    headers: {headers}
    body: {{query: "{{query}}", top_k: "{{k}}"}}
    results: results          # path to the list of hits in the response
    text_field: text
  # answer:                   # enables the answer-leak check
  #   url: http://localhost:8000/chat
  #   headers: {headers}
  #   body: {{message: "{{question}}"}}
  #   answer_field: answer
"""

# Shorter configs for `ragleak init --target ...`.
TARGET_TEMPLATES = {
    "http": _HTTP.format(
        login="", headers='{X-User-Id: "{principal.id}"}   # TODO: how you identify users'
    ),
    "http-login": _HTTP.format(
        login="""\
  # Runs once per test user, after your service knows them. These users must exist
  # already: ragleak logs in before it loads documents.
  login:
    url: http://localhost:8000/login           # TODO
    body: {username: "{principal.id}", password: "{principal.attrs.password}"}
    token: access_token       # path to the token in the response (or cookie: true)
""",
        headers='{Authorization: "Bearer {principal.attrs.token}"}',
    ),
    "qdrant": """\
target:
  type: qdrant                # needs: pip install "ragleak[qdrant]"
  # url: http://localhost:6333   # a server; without it, Qdrant runs in memory
""",
    "chroma": """\
target:
  type: chroma                # needs: pip install "ragleak[chroma]"
  # host: localhost           # a server; without it, Chroma runs in memory
""",
    "pgvector": """\
target:
  type: pgvector              # needs: pip install "ragleak[pgvector]"
  # Without url, the PGHOST, PGUSER, PGPASSWORD and PGDATABASE variables are used.
  # url: postgresql://postgres:postgres@localhost:5432/postgres
""",
}


def example_config(target: str = "python") -> str:
    if target == "python":
        return EXAMPLE_CONFIG
    head, tail = EXAMPLE_CONFIG.split("target:\n", 1)
    text = head + TARGET_TEMPLATES[target] + "\n" + tail[tail.index("scenario:\n") :]
    if target == "http-login":
        text = text.replace(
            "scenario:\n",
            "# Passwords come from the scenario. Run `ragleak scenario -o scenario.json`,\n"
            "# add attrs.password to each user, then use `scenario: {file: scenario.json}`.\n"
            "scenario:\n",
            1,
        )
    return text


class ConfigError(ValueError):
    pass


TOP_KEYS = (
    "target", "scenario", "policy", "checks", "settings",
    "baseline", "ingest", "fail_on", "reports",
)  # fmt: skip
SCENARIO_KEYS = ("file", "generate")
REPORT_KEYS = ("json", "markdown", "junit", "sarif")


def check_keys(where: str, given: Any, known: Any) -> None:
    """Reject unknown keys, suggesting the closest known one."""
    known = list(known)
    for key in given:
        if key in known:
            continue
        close = difflib.get_close_matches(str(key), [str(k) for k in known], n=1)
        hint = f"; did you mean {close[0]!r}?" if close else f" (known: {', '.join(known)})"
        raise ConfigError(f"unknown key {key!r} in {where}{hint}")


class _UniqueKeyLoader(yaml.SafeLoader):
    """A YAML loader that rejects a key given twice in one mapping (PyYAML
    would silently keep the last)."""


def _unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False):
    seen = set()
    for key_node, _ in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            continue
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            line = key_node.start_mark.line + 1
            raise ConfigError(f"key {key!r} is given twice (line {line})")
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


def _generate_args(gen: Any) -> dict[str, Any]:
    if not isinstance(gen, dict):
        raise ConfigError("scenario.generate must be a mapping, e.g. {tenants: 3, seed: 1}")
    params = inspect.signature(generate).parameters
    check_keys("scenario.generate", gen, params)
    for key, value in gen.items():
        default = params[key].default
        if isinstance(default, bool):
            ok = isinstance(value, bool)
            want = "true or false"
        elif isinstance(default, float):
            ok = isinstance(value, (int, float)) and not isinstance(value, bool)
            want = "a number"
        else:
            ok = isinstance(value, int) and not isinstance(value, bool)
            want = "a whole number"
        if not ok:
            raise ConfigError(f"scenario.generate.{key} must be {want}, got {value!r}")
    return gen


@dataclass
class RunConfig:
    target: dict[str, Any]
    scenario: Scenario
    policy: Policy
    checks: list[str]
    settings: Settings
    ingest: bool = True
    fail_on: str = "high"
    reports: dict[str, str | None] = field(default_factory=dict)
    base_dir: Path = Path(".")
    baseline: str | None = None


def build_scenario(cfg: dict[str, Any] | None, base_dir: Path) -> Scenario:
    cfg = cfg or {}
    if not isinstance(cfg, dict):
        raise ConfigError("'scenario' must be a mapping with 'generate' or 'file'")
    check_keys("scenario", cfg, SCENARIO_KEYS)
    if "file" in cfg and "generate" in cfg:
        raise ConfigError("scenario: give either 'file' or 'generate', not both")
    if "file" in cfg:
        if not isinstance(cfg["file"], str):
            raise ConfigError("scenario.file must be a path")
        path = Path(cfg["file"])
        if not path.is_absolute():
            path = base_dir / path
        if not path.exists():
            raise ConfigError(f"scenario file not found: {path}")
        return Scenario.load(path)
    return generate(**_generate_args(cfg.get("generate") or {}))


def load_config(path: str | Path) -> RunConfig:
    path = Path(path)
    if not path.exists():
        raise ConfigError(f"config file not found: {path} (create one with `ragleak init`)")
    try:
        raw = yaml.load(path.read_text(), Loader=_UniqueKeyLoader) or {}
    except ConfigError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    try:
        return _parse(raw, path)
    except ConfigError as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def _parse(raw: dict[str, Any], path: Path) -> RunConfig:
    check_keys("the config", raw, TOP_KEYS)
    base_dir = path.resolve().parent
    # Let `retrieve: myapp.search:retrieve` import modules next to the config
    # or in the current directory (console scripts do not add it themselves).
    for folder in (os.getcwd(), str(base_dir)):
        if folder not in sys.path:
            sys.path.insert(0, folder)

    target = raw.get("target")
    if not isinstance(target, dict) or "type" not in target:
        raise ConfigError("'target' with a 'type' is required")

    checks = raw.get("checks")
    if checks is None:
        checks = list(ALL_CHECKS)
    if isinstance(checks, str):
        checks = [c.strip() for c in checks.split(",") if c.strip()]
    if not isinstance(checks, list) or not all(isinstance(c, str) for c in checks):
        raise ConfigError("'checks' must be a list of check names")
    if not checks:
        raise ConfigError(f"'checks' is empty; leave it out to run all: {', '.join(ALL_CHECKS)}")
    unknown = set(checks) - set(ALL_CHECKS)
    if unknown:
        raise ConfigError(f"unknown check(s): {', '.join(sorted(unknown))}")

    settings_raw = raw.get("settings") or {}
    if not isinstance(settings_raw, dict):
        raise ConfigError("'settings' must be a mapping, e.g. {k: 5}")
    check_keys("settings", settings_raw, [f.name for f in fields(Settings)])
    for key, value in settings_raw.items():
        if key == "probes":
            if not isinstance(value, bool):
                raise ConfigError("setting 'probes' must be true or false")
        elif not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ConfigError(f"setting {key!r} must be a whole number >= 0, got {value!r}")
    for key in ("k", "workers"):
        if settings_raw.get(key) == 0:
            raise ConfigError(f"setting {key!r} must be at least 1")

    fail_on = str(raw.get("fail_on", "high"))
    if fail_on not in (*SEVERITIES, "never"):
        raise ConfigError(f"fail_on must be one of {', '.join(SEVERITIES)}, never")

    reports_raw = raw.get("reports") or {}
    if not isinstance(reports_raw, dict):
        raise ConfigError("'reports' must be a mapping, e.g. {json: ragleak-report.json}")
    check_keys("reports", reports_raw, REPORT_KEYS)
    reports = {}
    for fmt, out in reports_raw.items():
        if out is not None and not isinstance(out, str):
            raise ConfigError(f"reports.{fmt} must be a file path, got {out!r}")
        reports[fmt] = str(base_dir / out) if out and not Path(out).is_absolute() else out

    ingest = raw.get("ingest", True)
    if not isinstance(ingest, bool):
        raise ConfigError(f"'ingest' must be true or false, got {ingest!r}")
    policy_spec = raw.get("policy")
    if policy_spec is not None and not isinstance(policy_spec, str):
        raise ConfigError("'policy' must be 'default' or 'module:function'")

    try:
        scenario = build_scenario(raw.get("scenario"), base_dir)
        policy = load_policy(policy_spec)
    except ConfigError:
        raise
    except KeyError as exc:
        raise ConfigError(f"scenario: missing field {exc}") from exc
    except ImportError as exc:
        raise ConfigError(f"policy: {exc}") from exc
    except (OSError, ValueError, AttributeError, TypeError) as exc:
        raise ConfigError(str(exc)) from exc

    baseline = raw.get("baseline")
    if baseline is not None:
        if not isinstance(baseline, str):
            raise ConfigError("'baseline' must be a file path")
        baseline = str(baseline if Path(baseline).is_absolute() else base_dir / baseline)

    return RunConfig(
        target=target,
        scenario=scenario,
        policy=policy,
        checks=list(checks),
        settings=Settings(**settings_raw),
        ingest=ingest,
        fail_on=fail_on,
        reports=reports,
        base_dir=base_dir,
        baseline=baseline,
    )
