"""Command-line interface.

ragleak demo                 see the checks catch common bugs
ragleak init                 write an example ragleak.yaml
ragleak run -c ragleak.yaml  test your system
ragleak filters ...          test metadata filters across vector stores
ragleak scenario -o s.json   write the test users and documents to a file
ragleak bugs                 list the bugs the demo app can simulate
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .baseline import apply_baseline, load_baseline, write_baseline
from .checks import ALL_CHECKS, PolicyError, Settings
from .config import TARGET_TEMPLATES, ConfigError, example_config, load_config
from .model import SEVERITIES
from .report import to_text, write_reports
from .runner import SetupError, run
from .scenario import generate
from .targets import BUGS, MemoryTarget, build_target

BACKEND_NAMES = (
    "llamaindex:simple", "llamaindex:chroma", "llamaindex:qdrant", "llamaindex:pgvector",
    "langchain:chroma", "langchain:pgvector", "langchain:pgvector-v2",
)  # fmt: skip

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_INTERRUPTED = 0, 1, 2, 130

# The check that catches each demo bug (others may catch it too).
BUG_CHECKS = {
    "substring-acl": "isolation",
    "case-insensitive": "isolation",
    "or-precedence": "isolation",
    "group-ignores-tenant": "isolation",
    "stale-acl": "revocation",
    "soft-delete": "deletion",
    "shared-cache": "cache",
    "chunk-acl": "chunks",
    "keyword-unfiltered": "keyword",
    "self-query": "injection",
    "expanded-groups": "membership",
}


def _error(message: object) -> int:
    print(f"ragleak: {message}", file=sys.stderr)
    return EXIT_USAGE


def _positive(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a whole number, got {value!r}") from None
    if n < 1:
        raise argparse.ArgumentTypeError(f"must be at least 1, got {n}")
    return n


def _progress(quiet: bool):
    if quiet:
        return None
    return lambda message: print(f"... {message}", file=sys.stderr)


def _checks_arg(value: str) -> list[str]:
    names = [c.strip() for c in value.split(",") if c.strip()]
    if not names:
        raise argparse.ArgumentTypeError("no check names given")
    unknown = set(names) - set(ALL_CHECKS)
    if unknown:
        raise argparse.ArgumentTypeError(f"unknown check(s): {', '.join(sorted(unknown))}")
    return names


def _add_report_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", metavar="PATH", help="write a JSON report")
    p.add_argument("--markdown", metavar="PATH", help="write a Markdown report")
    p.add_argument("--junit", metavar="PATH", help="write a JUnit XML report (for CI)")
    p.add_argument("--sarif", metavar="PATH", help="write SARIF (for GitHub code scanning)")
    p.add_argument(
        "--fail-on",
        choices=[*SEVERITIES, "never"],
        help="exit with code 1 if a finding at or above this severity exists (default: high)",
    )
    p.add_argument("--checks", type=_checks_arg, help=f"comma list from: {','.join(ALL_CHECKS)}")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress messages")


def _finish(result, outputs: dict, fail_on: str) -> int:
    """Print the result, then write the reports (a bad report path must not
    hide the result of a long run)."""
    print(to_text(result, fail_on))
    try:
        write_reports(result, outputs, fail_on)
    except OSError as exc:
        return _error(f"cannot write a report: {exc}")
    return EXIT_FINDINGS if result.failed(fail_on) else EXIT_OK


def cmd_run(args: argparse.Namespace) -> int:
    try:
        cfg = load_config(args.config)
    except ConfigError as exc:
        return _error(exc)
    try:
        target = build_target(cfg.target)
    except Exception as exc:  # noqa: BLE001 - the user's code or a service may raise anything
        kind = (
            ""
            if isinstance(exc, (ValueError, ImportError, TypeError))
            else (f"{type(exc).__name__}: ")
        )
        return _error(f"cannot set up the target: {kind}{exc}")
    if args.workers:
        cfg.settings.workers = args.workers
    fail_on = args.fail_on or cfg.fail_on
    baseline = args.baseline or cfg.baseline
    accepted = None
    if baseline and not args.write_baseline:
        try:  # read it now, not after a long run
            accepted = load_baseline(baseline)
        except (OSError, ValueError) as exc:
            return _error(exc)
    try:
        result = run(
            target,
            cfg.scenario,
            policy=cfg.policy,
            settings=cfg.settings,
            checks=args.checks or cfg.checks,
            ingest=cfg.ingest,
            progress=_progress(args.quiet),
        )
    except (SetupError, PolicyError) as exc:
        return _error(exc)
    if accepted is not None:
        apply_baseline(result, accepted)
    if args.write_baseline:
        try:
            n = write_baseline(result, args.write_baseline)
        except OSError as exc:
            return _error(f"cannot write the baseline: {exc}")
        if not args.quiet:
            print(f"wrote {n} finding(s) to {args.write_baseline}", file=sys.stderr)
        apply_baseline(result, load_baseline(args.write_baseline))
    outputs = dict(cfg.reports)
    result.config = args.config
    for fmt in ("json", "markdown", "junit", "sarif"):
        if getattr(args, fmt):
            outputs[fmt] = getattr(args, fmt)
    return _finish(result, outputs, fail_on)


def cmd_demo(args: argparse.Namespace) -> int:
    if args.bugs == "all":
        bugs = list(BUGS)
    elif args.bugs == "none":
        bugs = []
    else:
        bugs = [b.strip() for b in args.bugs.split(",") if b.strip()]
        unknown = set(bugs) - set(BUGS)
        if unknown:
            print(f"ragleak: unknown bug(s): {', '.join(sorted(unknown))}", file=sys.stderr)
            return EXIT_USAGE
    fail_on = args.fail_on or "high"
    scenario = generate(seed=args.seed)
    target = MemoryTarget(bugs=bugs)
    result = run(
        target,
        scenario,
        settings=Settings(seed=args.seed),
        checks=args.checks,
        progress=_progress(args.quiet),
    )
    outputs = {fmt: getattr(args, fmt) for fmt in ("json", "markdown", "junit", "sarif")}
    code = _finish(result, outputs, fail_on)
    if bugs:
        print("\nBugs simulated in this demo:")
        for b in bugs:
            print(f"  - {b}: {BUGS[b]}")
        if args.checks:
            missed = [b for b in bugs if BUG_CHECKS.get(b) not in args.checks]
            for b in missed:
                print(f"  note: {b} is caught by the {BUG_CHECKS[b]} check, which is not selected")
        print("Run `ragleak demo --bugs none` to see the same checks pass on the fixed app.")
    return code


def cmd_init(args: argparse.Namespace) -> int:
    path = Path(args.path)
    if path.exists() and not args.force:
        print(f"ragleak: {path} already exists (use --force to overwrite)", file=sys.stderr)
        return EXIT_USAGE
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(example_config(args.target))
    except OSError as exc:
        return _error(f"cannot write {path}: {exc}")
    print(f"wrote {path}. Point 'target' at your system, then run: ragleak run -c {path}")
    return EXIT_OK


def cmd_scenario(args: argparse.Namespace) -> int:
    if args.config:
        try:
            scenario = load_config(args.config).scenario
        except ConfigError as exc:
            print(f"ragleak: {exc}", file=sys.stderr)
            return EXIT_USAGE
    else:
        try:
            scenario = generate(
                tenants=args.tenants,
                users_per_tenant=args.users,
                groups_per_tenant=args.groups,
                docs_per_tenant=args.docs,
                adversarial=not args.no_adversarial,
                seed=args.seed,
                long_docs=args.long_docs,
            )
        except ValueError as exc:
            return _error(exc)
    try:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        scenario.save(args.output)
    except OSError as exc:
        return _error(f"cannot write {args.output}: {exc}")
    print(f"wrote {args.output}: {scenario.summary()}")
    return EXIT_OK


def cmd_filters(args: argparse.Namespace) -> int:
    import json
    import warnings

    from .filters import filters_dict, filters_text, make_backends, run_filters

    warnings.filterwarnings("ignore")
    names = [b.strip() for b in args.backends.split(",") if b.strip()]
    try:
        backends = make_backends(names, pg_url=args.pg_url, qdrant_url=args.qdrant_url)
        result = run_filters(
            backends,
            cases=args.cases,
            seed=args.seed,
            strict=not args.awkward,
            records_per_case=args.records,
            nested=args.nested,
            progress=_progress(args.quiet),
        )
    except (ValueError, ImportError) as exc:
        return _error(exc)
    print(filters_text(result))
    if args.json:
        try:
            Path(args.json).parent.mkdir(parents=True, exist_ok=True)
            Path(args.json).write_text(
                json.dumps(filters_dict(result), indent=2, ensure_ascii=False)
            )
        except OSError as exc:
            return _error(f"cannot write a report: {exc}")
    return EXIT_FINDINGS if result.failed else EXIT_OK


def cmd_bugs(_args: argparse.Namespace) -> int:
    for name, text in BUGS.items():
        print(f"{name}\n    {text}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ragleak",
        description="Test RAG and vector-search systems for permission leaks.",
    )
    parser.add_argument("--version", action="version", version=f"ragleak {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("run", help="test the system described in a config file")
    p.add_argument("-c", "--config", default="ragleak.yaml", help="config file (ragleak.yaml)")
    p.add_argument(
        "--baseline", metavar="PATH", help="known findings to accept (fail only on new ones)"
    )
    p.add_argument(
        "--write-baseline", metavar="PATH", help="write the current findings as a baseline"
    )
    p.add_argument(
        "--workers", type=_positive, help="queries to send at once (default: settings.workers, 1)"
    )
    _add_report_args(p)
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("demo", help="run the checks against a built-in app with known bugs")
    p.add_argument("--bugs", default="all", help="'all', 'none' or a comma list (see `bugs`)")
    p.add_argument(
        "--seed", type=int, default=1, help="seed for the test users, documents and sampling"
    )
    _add_report_args(p)
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser(
        "filters",
        help="test metadata filters through LlamaIndex/LangChain across vector stores",
        description=(
            "Run the same metadata filter on the same records through several vector stores. "
            "Strict mode (default) uses clean typed data and compares every store with the "
            "correct answer. --awkward adds missing values, nulls and mixed types and reports "
            "where stores disagree with each other."
        ),
    )
    p.add_argument(
        "--backends",
        default="llamaindex:simple,llamaindex:chroma,llamaindex:qdrant",
        help=f"comma list from: {', '.join(BACKEND_NAMES)}",
    )
    p.add_argument("--awkward", action="store_true", help="missing/null/mixed-type data")
    p.add_argument("--nested", action="store_true", help="also generate nested AND/OR/NOT")
    p.add_argument(
        "--cases", type=_positive, default=200, help="random filters to try (default: 200)"
    )
    p.add_argument("--records", type=_positive, default=12, help="records per case (default: 12)")
    p.add_argument("--seed", type=int, default=1, help="seed for the random cases")
    p.add_argument("--pg-url", help="postgresql+psycopg://user:pass@host:port/db")
    p.add_argument("--qdrant-url", help="use a Qdrant server instead of local mode")
    p.add_argument("--json", metavar="PATH", help="write a JSON report")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress messages")
    p.set_defaults(func=cmd_filters)

    p = sub.add_parser("init", help="write an example ragleak.yaml")
    p.add_argument(
        "path", nargs="?", default="ragleak.yaml", help="where to write it (ragleak.yaml)"
    )
    p.add_argument(
        "--target",
        choices=["python", *TARGET_TEMPLATES],
        default="python",
        help="what you want to test (default: python)",
    )
    p.add_argument("--force", action="store_true", help="overwrite an existing file")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("scenario", help="write the test principals and documents to JSON")
    p.add_argument("-o", "--output", default="scenario.json", help="file to write (scenario.json)")
    p.add_argument("-c", "--config", help="use the scenario from this config file")
    p.add_argument("--tenants", type=int, default=3, help="tenants, at most 8 (default: 3)")
    p.add_argument("--users", type=int, default=4, help="users per tenant (default: 4)")
    p.add_argument("--groups", type=int, default=2, help="groups per tenant (default: 2)")
    p.add_argument("--docs", type=int, default=12, help="documents per tenant (default: 12)")
    p.add_argument(
        "--long-docs", type=int, default=2, help="long, chunked documents per tenant (default: 2)"
    )
    p.add_argument("--no-adversarial", action="store_true", help="skip look-alike ids")
    p.add_argument("--seed", type=int, default=1, help="random seed (default: 1)")
    p.set_defaults(func=cmd_scenario)

    p = sub.add_parser("bugs", help="list the bugs the demo app can simulate")
    p.set_defaults(func=cmd_bugs)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\nragleak: interrupted", file=sys.stderr)
        return EXIT_INTERRUPTED


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
