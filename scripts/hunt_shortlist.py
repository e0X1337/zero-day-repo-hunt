#!/usr/bin/env python3
"""
hunt_shortlist.py -- pick the right target BEFORE looping on it.

Motivation: a loop that keeps re-triaging whatever the hunter happened to notice
first burns rounds on whatever was found, not on what matters most. The Magento
p3/p4/p5 hunt spent its entire budget on the diff and never opened 95%+ of the
entry-point surface; the 0day-analysis hunt looped three rounds on one hypothesis
while ~1,700 admin entry points and 895 unauth GraphQL resolvers sat unopened.
Neither hunt had a ranked queue -- the loop (or the single pass) worked on
whatever was in front of it.

This script builds that queue, deterministically, from artifacts the workflow
already produces:

  - 00a_entrypoint_inventory.md  (required) -- the real attack surface
  - --fix-completeness <json>    (optional) -- unwired-primitive / unpatched-
    sibling leads from fix_completeness.py --json
  - --boost-files <file>         (optional) -- one path (or path substring) per
    line, e.g. hand-extracted from 01_cve_intelligence.md's "not matched" list;
    any entry-point row whose file matches gets top priority

Ranking (highest priority first):
  1. boosted (explicitly named as CVE-relevant / a fix_completeness lead)
  2. actor: unauth > customer > varies > admin > local > system
  3. class: config-backend-model / graphql-resolver / webapi-route /
     storefront-controller ranked above admin-controller / observer / cli / cron
     (matches the classes that produced real CVEs in the analyzed hunts)

Emits `00d_hunt_shortlist.md` -- the loop's input queue, capped at --top rows,
each carrying enough context (actor, class, file:line, why boosted) to start a
hunter round without re-deriving the surface from scratch.

Exit codes: 0 ok, 2 usage/IO error. Stdlib only. No network. Read-only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

RE_EP_SECTION = re.compile(r"^## ([a-z][a-z-]*[a-z]) — \d+", re.MULTILINE)
RE_EP_ROW = re.compile(r"^\|\s*([^|]+?)\s*\|\s*`([^:`]+):(\d+)`\s*\|\s*(.*?)\s*\|$", re.MULTILINE)

ACTOR_RANK = {
    "unauth": 0, "unauth/customer": 0,
    "customer": 1,
    "varies": 2,
    "admin": 3,
    "local": 4,
    "system": 5,
}
CLASS_RANK = {
    "config-backend-model": 0, "graphql-resolver": 1, "webapi-route": 2,
    "storefront-controller": 3, "message-consumer": 4, "plugin-interceptor": 5,
    "observer": 6, "admin-controller": 7, "cli-command": 8, "cron-job": 9,
    "http-route": 2, "graphql-generic": 1, "event-handler": 6,
}


def actor_rank(actor: str) -> int:
    low = actor.lower()
    for key, r in ACTOR_RANK.items():
        if low.startswith(key):
            return r
    return 3  # unknown -> treat as admin-tier, not top priority


# A first pass ranked purely by actor+class put every trivial read-only field
# formatter (BundleItemLinks, DynamicSku, PriceView -- pure getters scoped by an
# already-resolved parent object) ahead of anything, because they happened to sort
# first alphabetically. A real hunt's own coverage ledger flagged exactly this
# class as "low individual risk." Mutation-shaped names -- something that WRITES,
# assigns, cancels, or submits -- are the ones worth the loop's budget first.
MUTATION_SHAPED = re.compile(
    r"(Assign|Cancel|Create|Update|Delete|Remove|Save|Add|Set[A-Z]|Merge|Apply|"
    r"Submit|Request|Place|Revoke|Change|Reset|Upload|Import|Export|Generate|"
    r"Invalidate|Login|Register|Confirm)", re.I)


@dataclass
class Row:
    cls: str
    actor: str
    path: str
    line: int
    evidence: str
    boost_reason: str = ""

    @property
    def looks_like_mutation(self) -> bool:
        return bool(MUTATION_SHAPED.search(Path(self.path).stem))

    @property
    def score(self) -> tuple[int, int, int, int]:
        return (0 if self.boost_reason else 1,
                0 if self.looks_like_mutation else 1,
                actor_rank(self.actor),
                CLASS_RANK.get(self.cls, 5))


def parse_entrypoints(text: str) -> list[Row]:
    rows: list[Row] = []
    cur_cls = "unknown"
    for line in text.splitlines():
        m = RE_EP_SECTION.match(line)
        if m:
            cur_cls = m.group(1)
            continue
        m = RE_EP_ROW.match(line)
        if not m:
            continue
        actor, path, ln, ev = m.group(1), m.group(2), int(m.group(3)), m.group(4)
        if actor.lower() in ("actor", "---", ""):
            continue
        rows.append(Row(cur_cls, actor, path.replace("\\", "/"), ln, ev))
    return rows


def load_boost_targets(fix_completeness: Path | None, boost_files: Path | None) -> dict[str, str]:
    """Return {path-substring: reason}."""
    boosts: dict[str, str] = {}
    if fix_completeness and fix_completeness.is_file():
        try:
            leads = json.loads(fix_completeness.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            leads = []
        for lead in leads:
            where = lead.get("where", "")
            path = where.split(" :: ")[0].split(":")[0]
            if path:
                boosts[path] = f"fix_completeness lead ({lead.get('kind', 'lead')})"
    if boost_files and boost_files.is_file():
        for ln in boost_files.read_text(encoding="utf-8").splitlines():
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                boosts[ln] = "hand-flagged (CVE intel / prior gap list)"
    return boosts


def apply_boosts(rows: list[Row], boosts: dict[str, str]) -> None:
    for r in rows:
        for sub, reason in boosts.items():
            if sub in r.path:
                r.boost_reason = reason
                break


def render(rows: list[Row], top: int, excluded_actors: set[str]) -> str:
    from datetime import datetime, timezone
    kept = [r for r in rows if actor_rank(r.actor) not in
            {ACTOR_RANK.get(a, -1) for a in excluded_actors}]
    kept.sort(key=lambda r: r.score)
    shown = kept[:top]

    out = ["# 00d Hunt Shortlist", ""]
    out.append(f"- Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    out.append(f"- Tool: `scripts/hunt_shortlist.py` -- ranked target queue for the hunt loop")
    out.append(f"- Candidates ranked: {len(rows)}; shown: {len(shown)} (top {top}, "
               f"excluding actors: {', '.join(sorted(excluded_actors)) or 'none'})")
    out.append("")
    out.append("> This is the loop's INPUT QUEUE, not a set of findings. Work rows top-down.")
    out.append("> A boosted row (CVE-correlated or a fix_completeness lead) always outranks an")
    out.append("> unboosted one regardless of actor/class -- known-suspicious beats merely-reachable.")
    out.append("")
    out.append("| # | Boost | Mutation-shaped? | Actor | Class | File:line | Evidence |")
    out.append("| --- | --- | --- | --- | --- | --- | --- |")
    for i, r in enumerate(shown, 1):
        boost = r.boost_reason or "—"
        mut = "yes" if r.looks_like_mutation else "no (likely read-only)"
        ev = r.evidence.replace("|", "\\|")[:80]
        out.append(f"| {i} | {boost} | {mut} | {r.actor} | {r.cls} | `{r.path}:{r.line}` | {ev} |")
    out.append("")
    if len(kept) > top:
        out.append(f"{len(kept) - top} additional ranked candidates not shown (below the --top cut).")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--entrypoints", required=True, type=Path, help="00a_entrypoint_inventory.md")
    ap.add_argument("--fix-completeness", type=Path, help="fix_completeness.py --json output")
    ap.add_argument("--boost-files", type=Path,
                    help="text file, one path-substring per line, to force top priority")
    ap.add_argument("--top", type=int, default=25)
    ap.add_argument("--exclude-actor", default="local,system",
                    help="comma-separated actor prefixes to drop entirely (default: local,system)")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    if not args.entrypoints.is_file():
        print(f"error: {args.entrypoints} not found -- run entrypoint_inventory.py first",
              file=sys.stderr)
        return 2

    rows = parse_entrypoints(args.entrypoints.read_text(encoding="utf-8", errors="replace"))
    if not rows:
        print(f"error: no entry-point rows parsed from {args.entrypoints} -- check the file "
              f"was generated by scripts/entrypoint_inventory.py", file=sys.stderr)
        return 2

    boosts = load_boost_targets(args.fix_completeness, args.boost_files)
    apply_boosts(rows, boosts)
    excluded = {a.strip() for a in args.exclude_actor.split(",") if a.strip()}

    if args.json:
        kept = [r for r in rows if actor_rank(r.actor) not in
                {ACTOR_RANK.get(a, -1) for a in excluded}]
        kept.sort(key=lambda r: r.score)
        text = json.dumps([r.__dict__ for r in kept[:args.top]], indent=2)
    else:
        text = render(rows, args.top, excluded)

    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
