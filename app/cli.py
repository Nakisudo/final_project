"""Command-line entry point.

Usage:
    python -m app.cli scan --target . --policy policies/default.yaml
Exit code 0 = clean, 1 = policy violation, 2 = error.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .orchestrator import run
from .policy import Policy
from .reporters import write_reports


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="secauto", description="Python security automation toolkit")
    sub = parser.add_subparsers(dest="cmd", required=True)
    scan = sub.add_parser("scan", help="Run all scanners and produce reports")
    scan.add_argument("--target", type=Path, default=Path("."))
    scan.add_argument("--policy", type=Path, default=Path("policies/default.yaml"))
    scan.add_argument("--out", type=Path, default=Path("reports"))
    args = parser.parse_args(argv)

    policy = Policy.load(args.policy)
    result = run(args.target, policy)
    write_reports(result.findings, result.violations, args.out)

    print(f"Scanned {args.target}: {len(result.findings)} finding(s), "
          f"{len(result.violations)} violation(s). Reports in {args.out}/")
    if not result.ok:
        print("POLICY VIOLATION — failing build.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())