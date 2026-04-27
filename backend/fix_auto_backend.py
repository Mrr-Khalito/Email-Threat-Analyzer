#!/usr/bin/env python3
"""Run automatic cleanup for the backend codebase.

This script is intentionally conservative:
- it runs Ruff's automatic fixes for fixable lint issues
- it runs Black to normalize formatting
- it does NOT attempt to solve mypy/type-design problems

Usage:
    python fix_auto_backend.py
    python fix_auto_backend.py --root /path/to/backend
    python fix_auto_backend.py app distliBERT
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

DEFAULT_TARGETS = ("app", "distliBERT")


def run(cmd: list[str], cwd: Path) -> None:
    print("\n+", " ".join(cmd))
    subprocess.run(cmd, cwd=cwd, check=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Apply automatic fixes to the backend."
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Paths to process (default: app distliBERT)",
        default=list(DEFAULT_TARGETS),
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Project root directory (default: directory containing this script)",
    )
    args = parser.parse_args()

    root = args.root.resolve()
    targets = (
        [str(Path(p)) for p in args.paths] if args.paths else list(DEFAULT_TARGETS)
    )

    print(f"Project root: {root}")
    print(f"Targets: {', '.join(targets)}")

    # Ruff fixes a large portion of the reported issues automatically.
    # --unsafe-fixes is included because some repositories intentionally
    # accept those safe mechanical refactors when cleaning lint output.
    run(
        [sys.executable, "-m", "ruff", "check", *targets, "--fix", "--unsafe-fixes"],
        cwd=root,
    )

    # Black handles formatting after the lint cleanup.
    run([sys.executable, "-m", "black", *targets], cwd=root)

    # Show what remains so you can move to the manual fixes next.
    print("\nRe-running Ruff (no fixes) so you can see the remaining issues:")
    run([sys.executable, "-m", "ruff", "check", *targets], cwd=root)

    print(
        "\nDone. Next step: run mypy and send me the remaining errors one file at a time."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
