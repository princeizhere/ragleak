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
"""

from __future__ import annotations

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


class ConfigError(ValueError):
    pass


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
    if "file" in cfg:
        path = Path(cfg["file"])
        if not path.is_absolute():
            path = base_dir / path
        return Scenario.load(path)
    return generate(**(cfg.get("generate") or {}))


def load_config(path: str | Path) -> RunConfig:
    path = Path(path)
    if not path.exists():
        raise ConfigError(f"config file not found: {path} (create one with `ragleak init`)")
    try:
        raw = yaml.safe_load(path.read_text()) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    base_dir = path.resolve().parent
    # Let `retrieve: myapp.search:retrieve` import modules next to the config.
    if str(base_dir) not in sys.path:
        sys.path.insert(0, str(base_dir))

    target = raw.get("target")
    if not isinstance(target, dict) or "type" not in target:
        raise ConfigError(f"{path}: 'target' with a 'type' is required")

    checks = raw.get("checks") or list(ALL_CHECKS)
    if isinstance(checks, str):
        checks = [c.strip() for c in checks.split(",") if c.strip()]
    if not isinstance(checks, list):
        raise ConfigError("'checks' must be a list of check names")
    unknown = set(checks) - set(ALL_CHECKS)
    if unknown:
        raise ConfigError(f"unknown check(s): {', '.join(sorted(unknown))}")

    allowed_settings = {f.name for f in fields(Settings)}
    settings_raw = raw.get("settings") or {}
    bad = set(settings_raw) - allowed_settings
    if bad:
        raise ConfigError(f"unknown setting(s): {', '.join(sorted(bad))}")
    for key, value in settings_raw.items():
        if key == "probes":
            if not isinstance(value, bool):
                raise ConfigError("setting 'probes' must be true or false")
        elif not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ConfigError(f"setting {key!r} must be a whole number >= 0, got {value!r}")
    if settings_raw.get("k") == 0:
        raise ConfigError("setting 'k' must be at least 1")

    fail_on = str(raw.get("fail_on", "high"))
    if fail_on not in (*SEVERITIES, "never"):
        raise ConfigError(f"fail_on must be one of {', '.join(SEVERITIES)}, never")

    reports = {}
    for fmt, out in (raw.get("reports") or {}).items():
        if fmt not in ("json", "markdown", "junit"):
            raise ConfigError(f"unknown report format {fmt!r}")
        reports[fmt] = str(base_dir / out) if out and not Path(out).is_absolute() else out

    try:
        scenario = build_scenario(raw.get("scenario"), base_dir)
        policy = load_policy(raw.get("policy"))
    except KeyError as exc:
        raise ConfigError(f"scenario: missing field {exc}") from exc
    except (OSError, ValueError, ImportError, AttributeError, TypeError) as exc:
        raise ConfigError(str(exc)) from exc

    baseline = raw.get("baseline")
    if baseline is not None:
        baseline = str(baseline if Path(baseline).is_absolute() else base_dir / baseline)

    return RunConfig(
        target=target,
        scenario=scenario,
        policy=policy,
        checks=list(checks),
        settings=Settings(**settings_raw),
        ingest=bool(raw.get("ingest", True)),
        fail_on=fail_on,
        reports=reports,
        base_dir=base_dir,
        baseline=baseline,
    )
