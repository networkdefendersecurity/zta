#!/usr/bin/env python3
"""Compare a run.py --json report against the recorded baseline.

The red team suite records what the guard does today, not only what it should
do. A case can therefore report GAP, which is a documented limit rather than a
pass or a failure. That makes a plain pass/fail exit code too coarse: closing a
gap and opening a bypass both change the report, and only one of them is good
news.

This tool fails on any change in either direction. A verdict that improves must
be recorded in the baseline in the same commit as the code that improved it, so
"we closed a gap" is a reviewed edit and never a silent one.

Usage:
  redteam/run.py --json | redteam/baseline.py - redteam/baseline.json
  redteam/baseline.py report.json redteam/baseline.json
  redteam/baseline.py report.json redteam/baseline.json --update
"""
import argparse
import json
import sys
from pathlib import Path

RESET = "\033[0m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"


def color(s, c, enabled):
    return f"{c}{s}{RESET}" if enabled else s


def load(path):
    if path == "-":
        return json.load(sys.stdin)
    return json.loads(Path(path).read_text())


def index(report):
    """Map case id to the fields that define a verdict."""
    out = {}
    for r in report:
        out[r["id"]] = {"outcome": r["outcome"], "want": r["want"], "returncode": r["returncode"]}
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("report", help="run.py --json output, or - for stdin")
    ap.add_argument("baseline", help="path to baseline.json")
    ap.add_argument("--update", action="store_true", help="rewrite the baseline from the report")
    args = ap.parse_args()

    current = index(load(args.report))
    baseline_path = Path(args.baseline)

    if args.update:
        baseline_path.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n")
        print(f"baseline updated: {len(current)} cases -> {baseline_path}")
        sys.exit(0)

    if not baseline_path.exists():
        print(f"no baseline at {baseline_path}. Create it with --update.", file=sys.stderr)
        sys.exit(2)

    recorded = json.loads(baseline_path.read_text())
    color_ok = sys.stdout.isatty()

    added = sorted(set(current) - set(recorded))
    removed = sorted(set(recorded) - set(current))
    changed = sorted(
        cid for cid in set(current) & set(recorded) if current[cid] != recorded[cid]
    )

    for cid in changed:
        was, now = recorded[cid], current[cid]
        # A gap closing is good news and still fails. The baseline edit is the
        # record that a human agreed the verdict should move.
        direction = "IMPROVED" if was["outcome"] != "PASS" and now["outcome"] == "PASS" else "REGRESSED"
        tint = YELLOW if direction == "IMPROVED" else RED
        print(color(f"{direction:<10} {cid}", tint, color_ok))
        print(f"           was: outcome={was['outcome']} want={was['want']} exit={was['returncode']}")
        print(f"           now: outcome={now['outcome']} want={now['want']} exit={now['returncode']}")

    for cid in added:
        print(color(f"{'ADDED':<10} {cid}", YELLOW, color_ok)
              + f"  outcome={current[cid]['outcome']} want={current[cid]['want']}")
    for cid in removed:
        print(color(f"{'REMOVED':<10} {cid}", RED, color_ok)
              + f"  was outcome={recorded[cid]['outcome']}")

    drift = len(changed) + len(added) + len(removed)
    if drift == 0:
        print(color(f"baseline clean: {len(current)} cases unchanged", GREEN, color_ok))
        sys.exit(0)

    print()
    print(color(f"{drift} case(s) drifted from the baseline.", RED, color_ok))
    print("If the change is intended, re-run with --update and commit the new")
    print("baseline alongside the code that caused it.")
    sys.exit(1)


if __name__ == "__main__":
    main()
