#!/usr/bin/env python3
"""
coverage_ledger.py -- you have not earned a negative conclusion.

This exists because the skill did the one thing it forbids: it examined a sliver
of a 45,000-file codebase (only the p3->p5 diff), found no incomplete fix, and
wrote a summary that reads as "hardened / clean." That is a false negative dressed
as an all-clear, and it is the single worst output a vulnerability hunt can emit.

This script makes that impossible to do honestly. It compares the attack surface
the sink inventory found against the surface the hunt actually examined (anything
cited in an artifact), and prints the real coverage number. A no-finding result is
only meaningful next to that number. 8% examined + "no findings" is not "clean" --
it is "barely looked."

Coverage here means BREADTH (was the location opened at all), not depth. High
coverage is necessary, never sufficient. Low coverage is decisive: it turns any
"clean" conclusion into "under-explored."

Exit codes:
    0  coverage computed and at/above --min-coverage
    3  under-explored: below --min-coverage (a no-finding conclusion is unearned)
    2  usage/IO error
Stdlib only. No network. Read-only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

RE_INV_ROW = re.compile(r"^\|\s*`([^:`]+):(\d+)`\s*\|.*\|\s*(production|test/example|generated)\s*\|",
                        re.MULTILINE)
RE_CITATION = re.compile(r"`?([\w./@+-]+\.[A-Za-z0-9]{1,10}):(\d+)")


def norm(p: str) -> str:
    return p.replace("\\", "/").lstrip("./")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--inventory", required=True, type=Path, help="00b_sink_inventory.md")
    ap.add_argument("--hunt-dir", required=True, type=Path, help="directory of hunt artifacts")
    ap.add_argument("--min-coverage", type=float, default=0.60,
                    help="fraction of production sink files that must be examined "
                         "before a no-finding conclusion is considered earned")
    ap.add_argument("--near", type=int, default=40,
                    help="a sink line counts as examined if an artifact cites the same "
                         "file within this many lines")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    try:
        inv = args.inventory.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    # Production sinks from the inventory.
    prod_lines: dict[str, set[int]] = {}
    for m in RE_INV_ROW.finditer(inv):
        if m.group(3) != "production":
            continue
        prod_lines.setdefault(norm(m.group(1)), set()).add(int(m.group(2)))
    total_files = len(prod_lines)
    total_locs = sum(len(v) for v in prod_lines.values())

    # Everything the artifacts actually cited.
    cited: dict[str, set[int]] = {}
    artifacts = [p for p in sorted(args.hunt_dir.glob("*.md"))
                 if p.name != args.inventory.name]
    for a in artifacts:
        for m in RE_CITATION.finditer(a.read_text(encoding="utf-8", errors="replace")):
            cited.setdefault(norm(m.group(1)), set()).add(int(m.group(2)))

    # File-level and line-level examination.
    examined_files = [f for f in prod_lines if f in cited]
    examined_locs = 0
    for f, lines in prod_lines.items():
        seen = cited.get(f)
        if not seen:
            continue
        for ln in lines:
            if any(abs(ln - c) <= args.near for c in seen):
                examined_locs += 1

    file_cov = len(examined_files) / total_files if total_files else 0.0
    loc_cov = examined_locs / total_locs if total_locs else 0.0

    unexamined = sorted(f for f in prod_lines if f not in cited)

    if args.json:
        print(json.dumps({
            "total_production_sink_files": total_files,
            "total_production_sink_locations": total_locs,
            "examined_files": len(examined_files),
            "examined_locations": examined_locs,
            "file_coverage": round(file_cov, 4),
            "location_coverage": round(loc_cov, 4),
            "min_coverage": args.min_coverage,
            "earned_no_finding": file_cov >= args.min_coverage,
            "unexamined_sample": unexamined[:40],
        }, indent=2))
    else:
        print("coverage ledger")
        print(f"  production sink files:      {total_files}")
        print(f"  production sink locations:  {total_locs}")
        print(f"  files examined (cited):     {len(examined_files)}  ({file_cov:.0%})")
        print(f"  locations examined (±{args.near}):   {examined_locs}  ({loc_cov:.0%})")
        print()
        if file_cov < args.min_coverage:
            print(f"  VERDICT: UNDER-EXPLORED ({file_cov:.0%} < {args.min_coverage:.0%} required).")
            print("  A 'no finding' / 'hardened' / 'clean' conclusion is NOT EARNED.")
            print("  The correct summary is: most of the attack surface was not examined;")
            print("  absence of findings reflects absence of analysis, not absence of bugs.")
            print(f"\n  {len(unexamined)} production sink files were never opened, including:")
            for f in unexamined[:15]:
                print(f"    - {f}")
            if len(unexamined) > 15:
                print(f"    ... and {len(unexamined) - 15} more")
        else:
            print(f"  VERDICT: coverage {file_cov:.0%} meets the {args.min_coverage:.0%} bar.")
            print("  A negative conclusion is defensible on BREADTH. Depth is separate:")
            print("  examined means the location was opened, not that it was proven safe.")
    return 0 if file_cov >= args.min_coverage else 3


if __name__ == "__main__":
    sys.exit(main())
