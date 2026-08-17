#!/usr/bin/env python3
"""
leads_attribution.py -- did the tooling actually contribute anything?

Motivation: on the first real target this skill was run against
(anthropics/claude-code-action @ e63208c), sink_inventory.py reported
`command-exec: 0 hits` on a TypeScript repo that shells out constantly. Every
lead investigated came from manual grep. The scan output still *looked* thorough
-- 135 hits, a tidy coverage table -- and nothing in the package revealed that
the automated half had contributed zero.

This script makes that visible. It compares the file:line locations cited in the
hypotheses against the locations the sink inventory surfaced, and reports the
fraction the scanner actually found.

A low score is not a failure of the hunt. It is a measurement of the tool, and
the honest response is to fix the pattern set -- not to quietly keep shipping a
scanner that finds nothing while producing impressive-looking output.

Exit codes: 0 always (this is a metric, not a gate), 2 usage/IO error.
Stdlib only. No network. Read-only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

RE_CITATION = re.compile(r"`?([\w./@+-]+\.[A-Za-z0-9]{1,10}):(\d+)")
# Locations inside a record that represent an investigated lead, not a defense
# citation. INGRESS/PRIMITIVE are where the hunt actually looked.
RE_LEAD_FIELD = re.compile(r"^\s*(INGRESS|PRIMITIVE|SINK)\s*:\s*(.*)$", re.IGNORECASE | re.MULTILINE)


def norm(p: str, line: str) -> str:
    return f"{p.replace(chr(92), '/').lstrip('./').lower()}:{line}"


def near(loc: str, pool: set[str], window: int) -> bool:
    """A scanner hit within `window` lines of the lead counts as surfacing it."""
    path, _, ln = loc.rpartition(":")
    try:
        n = int(ln)
    except ValueError:
        return False
    return any(f"{path}:{n + d}" in pool for d in range(-window, window + 1))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--inventory", required=True, type=Path, help="00b_sink_inventory.md")
    ap.add_argument("--hypotheses", required=True, type=Path, help="06_hypotheses.md")
    ap.add_argument("--window", type=int, default=5,
                    help="lines of slack when matching a lead to a scanner hit")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    try:
        inv_text = args.inventory.read_text(encoding="utf-8", errors="replace")
        hyp_text = args.hypotheses.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    scanned = {norm(m.group(1), m.group(2)) for m in RE_CITATION.finditer(inv_text)}

    leads: list[str] = []
    for fm in RE_LEAD_FIELD.finditer(hyp_text):
        for m in RE_CITATION.finditer(fm.group(2)):
            leads.append(norm(m.group(1), m.group(2)))
    leads = sorted(set(leads))

    surfaced = [l for l in leads if near(l, scanned, args.window)]
    missed = [l for l in leads if l not in surfaced]
    rate = len(surfaced) / len(leads) if leads else None

    if args.json:
        print(json.dumps({
            "scanner_locations": len(scanned),
            "investigated_leads": len(leads),
            "surfaced_by_scanner": len(surfaced),
            "attribution_rate": rate,
            "missed": missed,
        }, indent=2))
        return 0

    print("leads attribution")
    print(f"  scanner surfaced locations: {len(scanned)}")
    print(f"  leads investigated:         {len(leads)}")
    print(f"  of those, found by scanner: {len(surfaced)}")
    print()
    if rate is None:
        print("  RESULT: no leads cited in the hypotheses; nothing to attribute.")
        return 0
    print(f"  ATTRIBUTION RATE: {rate:.0%}")
    if missed:
        print("\n  leads the scanner did NOT surface:")
        for m in missed:
            print(f"    - {m}")
    print()
    if rate == 0:
        print("  0% -- the scanner contributed nothing to this hunt. Treat the sink")
        print("  inventory as decorative for this target and fix the pattern set for")
        print("  its language before trusting a future 'no hits' result.")
    elif rate < 0.5:
        print("  Under 50% -- most leads came from manual work. The pattern set likely")
        print("  has a language or class gap. Record which, and extend it.")
    else:
        print("  The scanner carried its weight on this target.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
