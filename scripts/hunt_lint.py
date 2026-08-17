#!/usr/bin/env python3
"""
hunt_lint.py -- structural enforcement for a hunt package.

Prose cannot stop an agent from skipping a step under context pressure. This can.
It parses the finding records in a hunt directory and refuses to let a package be
called complete when the evidence discipline was not actually followed:

  * a `confirmed/accepted` record missing any evidence-ladder link
  * hedge language ("may allow", "could potentially") inside a CONFIRMED impact
  * a finding with no file:line citation at all
  * a report-*.md with no passing payability-gate entry behind it
  * CONFIDENCE outside 0-100, or high confidence on an unproven record

Exit codes:
    0  package is internally consistent
    1  one or more discipline violations
    2  usage/IO error

Stdlib only. No network. Read-only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

FIELDS = ["VERDICT", "CLASS", "CONFIDENCE", "ATTACKER", "INGRESS",
          "PRIMITIVE", "CHAIN", "IMPACT", "REPRODUCTION", "GAPS"]

RE_FIELD = re.compile(r"^\s*(" + "|".join(FIELDS) + r")\s*:\s*(.*)$", re.IGNORECASE)
RE_CITATION = re.compile(r"[\w./@+-]+\.[A-Za-z0-9]{1,10}:\d+")

CONFIRMED = {"confirmed", "accepted", "confirmed/accepted"}
REQUIRED_FOR_CONFIRMED = ["ATTACKER", "INGRESS", "PRIMITIVE", "CHAIN", "IMPACT", "REPRODUCTION"]

HEDGES = [
    "could potentially", "may allow", "might allow", "possibly", "presumably",
    "in theory", "theoretically", "should be able to", "it is likely",
    "probably", "appears to be able", "todo", "tbd", "assumed", "i assume",
    "not verified", "unverified", "unclear",
]

EMPTY_MARKERS = {"", "-", "n/a", "na", "none", "tbd", "todo", "...", "<none>"}

# All-clear language a hunt must never emit as a conclusion.
COMPLACENCY = re.compile(
    r"\b(hardened|no vulnerabilit|codebase is (clean|secure|safe)|is (clean|hardened|secure)"
    r"|nothing (was )?found|no (security )?(issues?|bugs?|findings?) (found|exist|present)"
    r"|well[- ]defended|appears (safe|secure)|looks (safe|secure)|is well-protected"
    r"|no (attack surface|exploitable))\b",
    re.IGNORECASE,
)

VALID_VERDICTS = {
    "confirmed", "accepted", "confirmed/accepted", "candidate",
    "no_finding", "coverage_failed", "needs_defense_citation",
    "duplicate", "cross_scan_refuted", "severity_gated",
    "pre-screen_rejected", "hallucinated_files",
    # patch-diff mode (see references/patch-diff-hunting.md)
    "n_day_fixed", "incomplete_fix", "unpatched_sibling",
}


@dataclass
class Record:
    source: str
    line: int
    fields: dict[str, str] = field(default_factory=dict)

    @property
    def verdict(self) -> str:
        return self.fields.get("VERDICT", "").strip().lower()

    @property
    def is_confirmed(self) -> bool:
        return self.verdict in CONFIRMED

    def title(self) -> str:
        return f"{self.source}:{self.line} [{self.fields.get('CLASS', '?')}]"


@dataclass
class Violation:
    where: str
    rule: str
    detail: str

    def __str__(self) -> str:
        return f"  [FAIL] {self.where}\n         {self.rule}: {self.detail}"


def parse_records(path: Path) -> list[Record]:
    """Extract ExploitGym-format records. A record starts at a VERDICT: line."""
    records: list[Record] = []
    cur: Record | None = None
    last_key: str | None = None

    for idx, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = RE_FIELD.match(raw)
        if m:
            key = m.group(1).upper()
            val = m.group(2).strip()
            if key == "VERDICT":
                cur = Record(source=path.name, line=idx)
                records.append(cur)
            if cur is not None:
                cur.fields[key] = val
                last_key = key
            continue
        # continuation line for a multi-line field value
        if cur is not None and last_key and raw.strip() and not raw.startswith("#"):
            if raw.startswith((" ", "\t")) or not raw.strip().startswith(("|", "-", "*")):
                cur.fields[last_key] = (cur.fields.get(last_key, "") + " " + raw.strip()).strip()
        if raw.strip().startswith("#") or raw.strip().startswith("```"):
            cur, last_key = (cur, None) if raw.strip().startswith("```") else (None, None)

    return records


def is_empty(val: str) -> bool:
    return val.strip().lower() in EMPTY_MARKERS


def check_record(rec: Record) -> list[Violation]:
    v: list[Violation] = []
    where = rec.title()

    if rec.verdict and rec.verdict not in VALID_VERDICTS:
        v.append(Violation(where, "unknown-verdict",
                           f"'{rec.fields.get('VERDICT')}' is not a recognized verdict"))

    conf_raw = rec.fields.get("CONFIDENCE", "").strip()
    conf: int | None = None
    if conf_raw:
        m = re.search(r"\d+", conf_raw)
        if not m:
            v.append(Violation(where, "bad-confidence", f"CONFIDENCE '{conf_raw}' is not numeric"))
        else:
            conf = int(m.group())
            if not 0 <= conf <= 100:
                v.append(Violation(where, "bad-confidence", f"CONFIDENCE {conf} outside 0-100"))

    if rec.is_confirmed:
        for f in REQUIRED_FOR_CONFIRMED:
            if f not in rec.fields or is_empty(rec.fields[f]):
                v.append(Violation(where, "incomplete-chain",
                                   f"verdict is CONFIRMED but {f} is empty -- "
                                   f"the evidence ladder is not closed"))

        impact = rec.fields.get("IMPACT", "").lower()
        for h in HEDGES:
            if h in impact:
                v.append(Violation(where, "hedged-confirmation",
                                   f"CONFIRMED impact contains hedge language '{h}'. "
                                   f"Hedged impact means candidate, not confirmed."))
                break

        repro = rec.fields.get("REPRODUCTION", "").lower()
        for h in ("todo", "tbd", "not tested", "untested", "would need"):
            if h in repro:
                v.append(Violation(where, "unproven-reproduction",
                                   f"CONFIRMED reproduction contains '{h}'"))
                break

        gaps = rec.fields.get("GAPS", "").strip()
        if gaps and not is_empty(gaps):
            v.append(Violation(where, "open-gaps-on-confirmed",
                               f"CONFIRMED record still lists GAPS: '{gaps[:80]}'. "
                               f"Open gaps mean candidate."))

        blob = " ".join(rec.fields.values())
        if not RE_CITATION.search(blob):
            v.append(Violation(where, "uncited-finding",
                               "CONFIRMED record contains no file:line citation"))

    if conf is not None and conf >= 80 and not rec.is_confirmed and rec.verdict == "candidate":
        v.append(Violation(where, "overconfident-candidate",
                           f"CONFIDENCE {conf} on a candidate. Either close the missing "
                           f"link and confirm, or lower the confidence."))
    return v


RE_ROUND_HEADER = re.compile(r"^## (?P<slug>.+?) — Round (?P<n>\d+)", re.MULTILINE)
RE_ISOLATION = re.compile(r"-\s*Isolation:\s*(.+)", re.IGNORECASE)
RE_GATE = re.compile(r"\*\*Gate:\s*(PASS|FAIL)", re.IGNORECASE)
RE_CONCLUSION = re.compile(r"\*\*Conclusion", re.IGNORECASE)
LIVE_INSTANCE_MENTION = re.compile(r"live (instance|server|environment|deployment)", re.IGNORECASE)
PROOF_CHECK_MENTION = re.compile(r"isolated_proof_check|PURE-SHAPED|IMPURE", re.IGNORECASE)
SELF_ASSESSMENT = re.compile(r"self-assessment", re.IGNORECASE)
GENUINE_ISOLATION = re.compile(r"isolated invocation", re.IGNORECASE)
DEFAULT_MAX_ROUNDS = 5


def check_loop_discipline(hunt_dir: Path, max_rounds: int) -> list[Violation]:
    """Enforce the hunt-loop rules against 07_payability_review.md's round
    structure. Exists because a real hunt spent three consecutive rounds citing
    'no live instance' as the blocker for a candidate that was, on inspection,
    a pure function -- and nothing checked whether that excuse had been earned."""
    v: list[Violation] = []
    path = hunt_dir / "07_payability_review.md"
    if not path.is_file():
        return v
    text = path.read_text(encoding="utf-8", errors="replace")

    # Split into per-hypothesis round blocks by slug.
    headers = list(RE_ROUND_HEADER.finditer(text))
    by_slug: dict[str, list[tuple[int, int, int]]] = {}  # slug -> [(round_n, start, end)]
    for i, m in enumerate(headers):
        slug = m.group("slug").strip()
        end = headers[i + 1].start() if i + 1 < len(headers) else len(text)
        by_slug.setdefault(slug, []).append((int(m.group("n")), m.start(), end))

    for slug, rounds in by_slug.items():
        rounds.sort(key=lambda r: r[0])
        where = f"07_payability_review.md :: {slug}"
        bodies = [text[s:e] for _, s, e in rounds]

        if len(rounds) > max_rounds and not RE_CONCLUSION.search(bodies[-1]):
            v.append(Violation(where, "loop-exceeded-max-rounds",
                               f"{len(rounds)} rounds (> max {max_rounds}) with no terminal "
                               f"'Conclusion' in the final round. A loop must stop with a stated "
                               f"disposition (PASS, or a named structural block), not trail off."))

        # These two checks judge whether the CURRENT disposition is earned, so
        # they apply only to the final round -- an earlier round that made the
        # mistake and a later round that fixed it is the loop working as
        # intended, not a violation to flag forever. (The wasted-round and
        # round-cap checks below are about the process across all rounds, so
        # they still look at every round.)
        final_idx = len(bodies) - 1
        gate = RE_GATE.search(bodies[final_idx])
        iso = RE_ISOLATION.search(bodies[final_idx])
        if gate and gate.group(1).upper() == "PASS" and iso and SELF_ASSESSMENT.search(iso.group(1)):
            v.append(Violation(where, "self-assessed-pass",
                               f"Round {rounds[final_idx][0]} (final) records Gate: PASS but "
                               f"Isolation is self-assessment, not a genuine isolated pass. A "
                               f"PASS must rest on fresh isolation -- self-assessment only tells "
                               f"you what to fix before the next real round."))
        if LIVE_INSTANCE_MENTION.search(bodies[final_idx]) and not PROOF_CHECK_MENTION.search(bodies[final_idx]):
            v.append(Violation(where, "unchecked-live-instance-excuse",
                               f"Round {rounds[final_idx][0]} (final) cites a live-instance/server "
                               f"gap without any reference to scripts/isolated_proof_check.py or a "
                               f"PURE-SHAPED/IMPURE verdict. Run the check before accepting this as "
                               f"the blocker -- see references/isolated-proof.md."))

        # Wasted-round detector: two consecutive rounds with near-identical text
        # mean the loop made no progress -- either close the gap or stop.
        for i in range(1, len(bodies)):
            a = set(re.findall(r"\w+", bodies[i - 1].lower()))
            b = set(re.findall(r"\w+", bodies[i].lower()))
            if a and b:
                jaccard = len(a & b) / len(a | b)
                if jaccard > 0.92:
                    v.append(Violation(where, "wasted-loop-round",
                                       f"Round {rounds[i][0]} is >{jaccard:.0%} textually identical "
                                       f"to Round {rounds[i-1][0]} -- no evident progress. State what "
                                       f"changed, or stop the loop with a disposition."))
    return v


def check_package(hunt_dir: Path, strict_artifacts: bool,
                  max_loop_rounds: int = DEFAULT_MAX_ROUNDS) -> tuple[list[Violation], dict]:
    violations: list[Violation] = []
    md = sorted(p for p in hunt_dir.glob("*.md"))
    names = {p.name for p in md}

    records: list[Record] = []
    for p in md:
        records.extend(parse_records(p))
    for rec in records:
        violations.extend(check_record(rec))

    violations.extend(check_loop_discipline(hunt_dir, max_loop_rounds))

    reports = [p for p in md if p.name.startswith("report-")]
    payability = hunt_dir / "07_payability_review.md"

    if reports:
        if not payability.is_file():
            violations.append(Violation(
                "package", "ungated-report",
                f"{len(reports)} report-*.md exist but 07_payability_review.md is missing. "
                f"No report may be written before the payability gate runs."))
        else:
            gate_text = payability.read_text(encoding="utf-8", errors="replace").lower()
            for r in reports:
                slug = r.stem[len("report-"):]
                # The filename carries a YYYYMMDD- prefix; a gate entry may key on
                # either the full slug or just the bug slug. Accept both.
                bare = re.sub(r"^\d{8}-", "", slug)
                idx = -1
                for cand in (slug.lower(), bare.lower()):
                    idx = gate_text.find(cand)
                    if idx != -1:
                        break
                if idx == -1:
                    violations.append(Violation(
                        r.name, "ungated-report",
                        f"no entry for '{slug}' (or '{bare}') in 07_payability_review.md"))
                    continue
                window = gate_text[idx: idx + 600]
                if "pass" not in window:
                    violations.append(Violation(
                        r.name, "failed-gate-report",
                        f"payability entry for '{slug}' does not record a PASS"))

    # Complacency guard: a hunt may NEVER emit an all-clear. "hardened / clean /
    # no vulnerabilities / secure" is not an earned conclusion -- the honest
    # negative is "no finding in the surface examined" plus a coverage number.
    # This exists because a real hunt declared a 45k-file codebase "hardened"
    # after examining 0% of its own sink inventory.
    for p in md:
        if p.name.startswith("report-"):
            continue
        for i, raw in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            low = raw.lower()
            if not COMPLACENCY.search(low):
                continue
            # Allowed when the line is explicitly hedged or is quoting the rule.
            if re.search(r"not\s+(a\s+)?(safety|clean|hardened|secure)|under-explored"
                         r"|absence of (findings|analysis)|never (conclude|emit|earned)"
                         r"|not earned|is not a|reflects absence", low):
                continue
            violations.append(Violation(
                f"{p.name}:{i}", "unearned-all-clear",
                f"complacent conclusion ('{raw.strip()[:70]}'). A hunt cannot call a "
                f"codebase clean/hardened/secure. State 'no finding in the examined "
                f"surface' with the coverage_ledger.py number, or keep hunting."))

    # Unaccounted-negative guard: a hunt that concludes with NO confirmed finding
    # and NO live candidate is a negative result, and a negative is only honest
    # with a coverage number. Require 08_coverage_ledger.md. "diff-surface-
    # complete" is not coverage -- it is the phrase the failed hunt hid behind
    # while examining 0% of the sink inventory.
    # Fire on package SHAPE, not record format: a hunt that produced hypothesis/
    # strategy artifacts but no report-*.md is a negative result, whether or not
    # it used the structured VERDICT: format. (The failed hunt used freeform prose,
    # so every record-based check above silently no-op'd -- this one cannot.)
    has_hunt = any(n in names for n in
                   ("06_hypotheses.md", "05_final_strategy.md", "03_hunter_attack_plan.md"))
    ledger = hunt_dir / "08_coverage_ledger.md"
    if has_hunt and not reports and not ledger.is_file():
        violations.append(Violation(
            "package", "unaccounted-negative",
            "this hunt produced no report-*.md (a negative result) but has no "
            "08_coverage_ledger.md. A negative is not shippable without the coverage "
            "number (run scripts/coverage_ledger.py). 'diff-surface-complete' is not "
            "coverage; absence of findings is not absence of bugs."))

    if strict_artifacts:
        for required in ("00_target_profile.md", "00b_sink_inventory.md"):
            if required not in names:
                violations.append(Violation(
                    "package", "missing-artifact",
                    f"{required} absent. An empty artifact that explains why is "
                    f"acceptable; a missing one is not."))

    stats = {
        "artifacts": len(md),
        "records": len(records),
        "confirmed": sum(1 for r in records if r.is_confirmed),
        "candidates": sum(1 for r in records if r.verdict == "candidate"),
        "reports": len(reports),
        "violations": len(violations),
    }
    return violations, stats


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--hunt-dir", required=True, type=Path, help="directory holding the hunt artifacts")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict-artifacts", action="store_true",
                    help="also require the baseline artifacts to be present")
    ap.add_argument("--max-loop-rounds", type=int, default=DEFAULT_MAX_ROUNDS,
                    help=f"payability-gate rounds allowed per hypothesis before a terminal "
                         f"disposition is required (default {DEFAULT_MAX_ROUNDS})")
    args = ap.parse_args(argv)

    if not args.hunt_dir.is_dir():
        print(f"error: --hunt-dir {args.hunt_dir} is not a directory", file=sys.stderr)
        return 2

    violations, stats = check_package(args.hunt_dir, args.strict_artifacts, args.max_loop_rounds)

    if args.json:
        print(json.dumps({
            "stats": stats,
            "violations": [v.__dict__ for v in violations],
        }, indent=2))
    else:
        print(f"hunt lint :: {args.hunt_dir}")
        print(f"  artifacts={stats['artifacts']} records={stats['records']} "
              f"confirmed={stats['confirmed']} candidates={stats['candidates']} "
              f"reports={stats['reports']}")
        print()
        for v in violations:
            print(v)
        print()
        if violations:
            print(f"RESULT: FAIL -- {len(violations)} discipline violation(s).")
            print("Fix the evidence or downgrade the verdict. Do not ship the package as-is.")
        else:
            print("RESULT: PASS -- no structural discipline violations found.")
            print("Note: this checks that the evidence SHAPE is complete, not that the")
            print("evidence is correct. Correctness still needs verify_citations.py + a reader.")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
