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
# Entry-point rows: | <actor> | `path:line` | evidence |
RE_EP_ROW = re.compile(r"^\|[^|]+\|\s*`([^:`]+):(\d+)`\s*\|", re.MULTILINE)
RE_CITATION = re.compile(r"`?([\w./@+-]+\.[A-Za-z0-9]{1,10}):(\d+)")


def coverage(surface: dict[str, set[int]], cited: dict[str, set[int]], near: int):
    files = len(surface)
    locs = sum(len(v) for v in surface.values())
    ex_files = [f for f in surface if f in cited]
    ex_locs = 0
    for f, lines in surface.items():
        seen = cited.get(f)
        if not seen:
            continue
        ex_locs += sum(1 for ln in lines if any(abs(ln - c) <= near for c in seen))
    return {
        "files": files, "locs": locs,
        "ex_files": len(ex_files), "ex_locs": ex_locs,
        "file_cov": (len(ex_files) / files) if files else 0.0,
        "loc_cov": (ex_locs / locs) if locs else 0.0,
        "unexamined": sorted(f for f in surface if f not in cited),
    }


def norm(p: str) -> str:
    return p.replace("\\", "/").lstrip("./")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--inventory", required=True, type=Path, help="00b_sink_inventory.md")
    ap.add_argument("--entrypoints", type=Path,
                    help="00a_entrypoint_inventory.md — the REAL attack surface. When given, "
                         "entry-point coverage is the headline metric (sinks miss framework glue "
                         "where CVEs live: a real hunt had 8/9 CVE files in zero sinks).")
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

    # Sink surface (production only).
    sinks: dict[str, set[int]] = {}
    for m in RE_INV_ROW.finditer(inv):
        if m.group(3) != "production":
            continue
        sinks.setdefault(norm(m.group(1)), set()).add(int(m.group(2)))

    # Entry-point surface (the real attack surface), if provided.
    eps: dict[str, set[int]] = {}
    if args.entrypoints:
        try:
            ep_text = args.entrypoints.read_text(encoding="utf-8", errors="replace")
            for m in RE_EP_ROW.finditer(ep_text):
                eps.setdefault(norm(m.group(1)), set()).add(int(m.group(2)))
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    # Everything the artifacts actually cited.
    cited: dict[str, set[int]] = {}
    skip = {args.inventory.name}
    if args.entrypoints:
        skip.add(args.entrypoints.name)
    for a in sorted(args.hunt_dir.glob("*.md")):
        if a.name in skip:
            continue
        for m in RE_CITATION.finditer(a.read_text(encoding="utf-8", errors="replace")):
            cited.setdefault(norm(m.group(1)), set()).add(int(m.group(2)))

    sink_cov = coverage(sinks, cited, args.near)
    ep_cov = coverage(eps, cited, args.near) if eps else None

    # Headline is the entry-point surface when available -- that's where CVEs live.
    headline = ep_cov if ep_cov else sink_cov
    headline_name = "entry-point" if ep_cov else "sink"
    earned = headline["file_cov"] >= args.min_coverage

    if args.json:
        print(json.dumps({
            "headline_surface": headline_name,
            "sink": {k: sink_cov[k] for k in ("files", "ex_files", "file_cov", "loc_cov")},
            "entrypoint": ({k: ep_cov[k] for k in ("files", "ex_files", "file_cov", "loc_cov")}
                           if ep_cov else None),
            "min_coverage": args.min_coverage,
            "earned_no_finding": earned,
            "unexamined_sample": headline["unexamined"][:40],
        }, indent=2))
    else:
        print("coverage ledger")
        if ep_cov:
            print(f"  ENTRY POINTS (real attack surface): {ep_cov['files']} files, "
                  f"{ep_cov['ex_files']} examined  ({ep_cov['file_cov']:.0%})")
        print(f"  sink locations (leaf ops):          {sink_cov['files']} files, "
              f"{sink_cov['ex_files']} examined  ({sink_cov['file_cov']:.0%})")
        if not ep_cov:
            print("  NOTE: no --entrypoints given. Sink coverage ALONE is a misleading"
                  " denominator;")
            print("  a real hunt had 8/9 CVE files in zero sinks. Generate"
                  " 00a_entrypoint_inventory.md.")
        print()
        if not earned:
            print(f"  VERDICT: UNDER-EXPLORED ({headline['file_cov']:.0%} of {headline_name} "
                  f"surface < {args.min_coverage:.0%} required).")
            print("  A 'no finding' / 'hardened' / 'clean' conclusion is NOT EARNED.")
            print("  Absence of findings reflects absence of analysis, not absence of bugs.")
            print(f"\n  {len(headline['unexamined'])} {headline_name} files never opened, "
                  f"including:")
            for f in headline["unexamined"][:15]:
                print(f"    - {f}")
            if len(headline["unexamined"]) > 15:
                print(f"    ... and {len(headline['unexamined']) - 15} more")
        else:
            print(f"  VERDICT: {headline['file_cov']:.0%} of the {headline_name} surface "
                  f"meets the {args.min_coverage:.0%} bar.")
            print("  Defensible on BREADTH. Depth is separate: examined means opened, not"
                  " proven safe.")
    return 0 if earned else 3


if __name__ == "__main__":
    sys.exit(main())
