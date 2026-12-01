"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .config import ConfigError, load_inventory
from .models import exit_code
from .report import to_html, to_json, to_text
from .runner import run_checks


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hostcheck",
        description="Run health checks from an inventory file. Exit status follows the Nagios convention: "
                    "0 OK, 1 WARN, 2 CRIT, 3 UNKNOWN (4 on a usage or config error).",
    )
    p.add_argument("--version", action="version", version=f"hostcheck {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run every check in an inventory file")
    run.add_argument("inventory", type=Path, help="TOML inventory file")
    run.add_argument("--format", choices=("text", "json", "html"), default="text")
    run.add_argument("-o", "--output", type=Path, metavar="FILE", help="write the report here instead of stdout")
    run.add_argument("--only-problems", action="store_true", help="text format: hide checks that are OK")
    run.set_defaults(func=_run)

    val = sub.add_parser("validate", help="check an inventory file for mistakes without running anything")
    val.add_argument("inventory", type=Path)
    val.set_defaults(func=_validate)
    return p


def _run(args: argparse.Namespace) -> int:
    settings, checks = load_inventory(args.inventory)
    results = run_checks(checks, settings)

    if args.format == "json":
        rendered = to_json(results)
    elif args.format == "html":
        rendered = to_html(results)
    else:
        rendered = to_text(results, color=args.output is None and sys.stdout.isatty(),
                           only_problems=args.only_problems)

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"wrote {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(rendered)
    return exit_code(results)


def _validate(args: argparse.Namespace) -> int:
    _, checks = load_inventory(args.inventory)
    print(f"{args.inventory}: OK, {len(checks)} check(s)")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ConfigError as exc:
        print(f"hostcheck: error: {exc}", file=sys.stderr)
        return 4
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
