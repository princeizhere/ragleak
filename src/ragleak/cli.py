"""Command-line interface.

ragleak demo                 see the checks catch seven common bugs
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
from .checks import ALL_CHECKS, Settings
from .config import EXAMPLE_CONFIG, ConfigError, load_config
from .model import SEVERITIES
from .report import to_text, write_reports
from .runner import SetupError, run
from .scenario import generate
from .targets import BUGS, MemoryTarget, build_target

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE = 0, 1, 2


def _progress(quiet: bool):
    if quiet:
        return None
    return lambda message: print(f"... {message}", file=sys.stderr)


def _checks_arg(value: str | None) -> list[str] | None:
    if not value:
        return None
    names = [c.strip() for c in value.split(",") if c.strip()]
    unknown = set(names) - set(ALL_CHECKS)
    if unknown:
        raise argparse.ArgumentTypeError(f"unknown check(s): {', '.join(sorted(unknown))}")
    return names


def _add_report_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", metavar="PATH", help="write a JSON report")
    p.add_argument("--markdown", metavar="PATH", help="write a Markdown report")
    p.add_argument("--junit", metavar="PATH", help="write a JUnit XML report (for CI)")
    p.add_argument(
        "--fail-on",
        choices=[*SEVERITIES, "never"],
        help="exit with code 1 if a finding at or above this severity exists (default: high)",
    )
    p.add_argument("--checks", type=_checks_arg, help=f"comma list from: {','.join(ALL_CHECKS)}")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress messages")


def cmd_run(args: argparse.Namespace) -> int:
    try:
        cfg = load_config(args.config)
        target = build_target(cfg.target)
    except (ConfigError, ValueError, ImportError, AttributeError, TypeError) as exc:
        print(f"ragleak: {exc}", file=sys.stderr)
        return EXIT_USAGE
    fail_on = args.fail_on or cfg.fail_on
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
    except SetupError as exc:
        print(f"ragleak: {exc}", file=sys.stderr)
        return EXIT_USAGE
    baseline = args.baseline or cfg.baseline
    if baseline and not args.write_baseline:
        try:
            apply_baseline(result, load_baseline(baseline))
        except ValueError as exc:
            print(f"ragleak: {exc}", file=sys.stderr)
            return EXIT_USAGE
    if args.write_baseline:
        n = write_baseline(result, args.write_baseline)
        print(f"wrote {n} finding(s) to {args.write_baseline}", file=sys.stderr)
        apply_baseline(result, load_baseline(args.write_baseline))
    outputs = dict(cfg.reports)
    for fmt in ("json", "markdown", "junit"):
        if getattr(args, fmt):
            outputs[fmt] = getattr(args, fmt)
    write_reports(result, outputs, fail_on)
    print(to_text(result, fail_on))
    return EXIT_FINDINGS if result.failed(fail_on) else EXIT_OK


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
    write_reports(
        result, {"json": args.json, "markdown": args.markdown, "junit": args.junit}, fail_on
    )
    print(to_text(result, fail_on))
    if bugs:
        print("\nBugs simulated in this demo:")
        for b in bugs:
            print(f"  - {b}: {BUGS[b]}")
        print("Run `ragleak demo --bugs none` to see the same checks pass on the fixed app.")
    return EXIT_FINDINGS if result.failed(fail_on) else EXIT_OK


def cmd_init(args: argparse.Namespace) -> int:
    path = Path(args.path)
    if path.exists() and not args.force:
        print(f"ragleak: {path} already exists (use --force to overwrite)", file=sys.stderr)
        return EXIT_USAGE
    path.write_text(EXAMPLE_CONFIG)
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
                docs_per_tenant=args.docs,
                adversarial=not args.no_adversarial,
                seed=args.seed,
            )
        except ValueError as exc:
            print(f"ragleak: {exc}", file=sys.stderr)
            return EXIT_USAGE
    scenario.save(args.output)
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
        print(f"ragleak: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        Path(args.json).write_text(json.dumps(filters_dict(result), indent=2, ensure_ascii=False))
    print(filters_text(result))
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
    _add_report_args(p)
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("demo", help="run the checks against a built-in app with known bugs")
    p.add_argument("--bugs", default="all", help="'all', 'none' or a comma list (see `bugs`)")
    p.add_argument("--seed", type=int, default=1)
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
        help="comma list; see the README for all names",
    )
    p.add_argument("--awkward", action="store_true", help="missing/null/mixed-type data")
    p.add_argument("--nested", action="store_true", help="also generate nested AND/OR/NOT")
    p.add_argument("--cases", type=int, default=200)
    p.add_argument("--records", type=int, default=12, help="records per case")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--pg-url", help="postgresql+psycopg://user:pass@host:port/db")
    p.add_argument("--qdrant-url", help="use a Qdrant server instead of local mode")
    p.add_argument("--json", metavar="PATH", help="write a JSON report")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_filters)

    p = sub.add_parser("init", help="write an example ragleak.yaml")
    p.add_argument("path", nargs="?", default="ragleak.yaml")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("scenario", help="write the test principals and documents to JSON")
    p.add_argument("-o", "--output", default="scenario.json")
    p.add_argument("-c", "--config", help="use the scenario from this config file")
    p.add_argument("--tenants", type=int, default=3)
    p.add_argument("--users", type=int, default=4, help="users per tenant")
    p.add_argument("--docs", type=int, default=12, help="documents per tenant")
    p.add_argument("--no-adversarial", action="store_true", help="skip look-alike ids")
    p.add_argument("--seed", type=int, default=1)
    p.set_defaults(func=cmd_scenario)

    p = sub.add_parser("bugs", help="list the bugs the demo app can simulate")
    p.set_defaults(func=cmd_bugs)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
