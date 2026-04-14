"""
guardian_watch.py  –  CLI entry-point for the Guardian-Watch FIM tool.

Usage
-----
    # Build / refresh the baseline
    python guardian_watch.py --dir C:\\Windows\\System32 --baseline

    # Start real-time monitoring (baseline must exist)
    python guardian_watch.py --dir C:\\Windows\\System32 --monitor

    # Build baseline then immediately start monitoring (recommended)
    python guardian_watch.py --dir C:\\Windows\\System32 --baseline --monitor

    # Non-recursive (top-level only)
    python guardian_watch.py --dir /etc --baseline --monitor --no-recursive
"""

import argparse
import os
import sys

import alerter
from hasher import (
    BASELINE_FILE,
    build_baseline,
    load_baseline,
    save_baseline,
)
from monitor import start_monitor


# ── CLI ───────────────────────────────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="guardian_watch",
        description="Guardian-Watch – Real-Time File Integrity Monitor (FIM)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    parser.add_argument(
        "--dir", "-d",
        required=True,
        metavar="TARGET_DIR",
        help="Absolute path of the directory to protect.",
    )
    parser.add_argument(
        "--baseline", "-b",
        action="store_true",
        help="(Re-)build and save the SHA-256 baseline before monitoring.",
    )
    parser.add_argument(
        "--monitor", "-m",
        action="store_true",
        help="Start the real-time watchdog monitor after baselining.",
    )
    parser.add_argument(
        "--baseline-file",
        default=BASELINE_FILE,
        metavar="PATH",
        help=f"Path to the baseline JSON file (default: {BASELINE_FILE}).",
    )
    parser.add_argument(
        "--no-recursive",
        action="store_true",
        help="Disable recursive sub-directory monitoring.",
    )

    args = parser.parse_args()

    if not args.baseline and not args.monitor:
        parser.error("Specify at least one of --baseline or --monitor.")

    return args


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    alerter.print_banner()
    args = parse_args()

    target_dir = os.path.abspath(args.dir)

    if not os.path.isdir(target_dir):
        alerter.emit_warning(
            f"Target directory does not exist or is not a directory: {target_dir!r}"
        )
        sys.exit(1)

    baseline: dict = {}

    # ── Phase 1: Build / refresh baseline ────────────────────────────────────
    if args.baseline:
        alerter.emit_info(f"Building SHA-256 baseline for {target_dir!r} …")
        baseline = build_baseline(target_dir)
        save_baseline(baseline, args.baseline_file)
        alerter.emit_info(
            f"Baseline written to {args.baseline_file!r} "
            f"({len(baseline)} file(s) indexed)."
        )

    # ── Phase 2: Load baseline (if monitoring without rebuilding) ─────────────
    if args.monitor and not args.baseline:
        if not os.path.isfile(args.baseline_file):
            alerter.emit_warning(
                f"Baseline file not found: {args.baseline_file!r}. "
                "Run with --baseline first to create it."
            )
            sys.exit(1)
        alerter.emit_info(f"Loading baseline from {args.baseline_file!r} …")
        baseline = load_baseline(args.baseline_file)

    # ── Phase 3: Real-time monitoring ─────────────────────────────────────────
    if args.monitor:
        recursive = not args.no_recursive
        alerter.emit_info(
            f"Starting Guardian-Watch monitor on {target_dir!r} "
            f"| recursive={recursive} | Press Ctrl-C to stop."
        )
        start_monitor(target_dir, baseline, recursive=recursive)


if __name__ == "__main__":
    main()
