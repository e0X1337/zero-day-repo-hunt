#!/usr/bin/env python3
"""
score.py -- measure the hunt against known ground truth.

This exists because the single largest credibility gap for a prose-driven
methodology is that nobody has ever measured whether it works. RepoAudit
publishes precision (78.4%) and cost. Vulnhuntr has disclosed CVEs. A skill that
publishes neither is asking to be trusted on style alone.

The scorer deliberately REFUSES to score a target whose ground truth is not
marked `"verified": true`. Unverified ground truth produces a number that looks
authoritative and means nothing -- exactly the failure this skill exists to
prevent. Verify the commit and the vulnerable location yourself, flip the flag,
then measure.

Usage:
    score.py --targets targets.json --findings run1/findings.json
    score.py --targets targets.json --findings run1/ --json

`findings.json` is a list of objects, minimally:
    {"target": "<target id>", "file": "src/a.py", "line": 42,
     "class": "command-injection", "verdict": "confirmed"}

Exit codes: 0 scored, 1 nothing scorable, 2 usage/IO error.
Stdlib only. No network.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

SCORABLE_VERDICTS = {"confirmed", "accepted", "confirmed/accepted"}


@dataclass
class Match:
    target: str
    truth_id: str
    finding: dict
    how: str  # exact-file | file-and-class | dir-only


@dataclass
class Score:
    target: str
    tp: int = 0
    fp: int = 0
    fn: int = 0
    matches: list[Match] = field(default_factory=list)
    unmatched_findings: list[dict] = field(default_factory=list)
    missed_truths: list[str] = field(default_factory=list)

    @property
    def precision(self) -> float | None:
        d = self.tp + self.fp
        return self.tp / d if d else None

    @property
    def recall(self) -> float | None:
        d = self.tp + self.fn
        return self.tp / d if d else None

    @property
    def f1(self) -> float | None:
        p, r = self.precision, self.recall
        if p is None or r is None or (p + r) == 0:
            return None
        return 2 * p * r / (p + r)


def load_findings(path: Path) -> list[dict]:
    out: list[dict] = []
    files = sorted(path.rglob("*.json")) if path.is_dir() else [path]
    for f in files:
        data = json.loads(f.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data = data.get("findings", [])
        out.extend(data)
    return out


def norm(p: str) -> str:
    return p.replace("\\", "/").lstrip("./").lower()


def score_target(target: dict, findings: list[dict], any_verdict: bool) -> Score:
    tid = target["id"]
    sc = Score(target=tid)
    truths = target.get("ground_truth", [])
    mine = [f for f in findings if f.get("target") == tid]
    if not any_verdict:
        mine = [f for f in mine if str(f.get("verdict", "")).lower() in SCORABLE_VERDICTS]

    claimed: set[int] = set()
    for t in truths:
        t_files = {norm(x) for x in t.get("files", [])}
        t_class = str(t.get("class", "")).lower()
        hit = None
        for i, f in enumerate(mine):
            if i in claimed:
                continue
            ff = norm(str(f.get("file", "")))
            if not ff:
                continue
            file_match = ff in t_files or any(ff.endswith(tf) or tf.endswith(ff) for tf in t_files)
            if not file_match:
                continue
            fclass = str(f.get("class", "")).lower()
            how = "file-and-class" if t_class and t_class in fclass else "exact-file"
            hit = Match(tid, t.get("id", "?"), f, how)
            claimed.add(i)
            break
        if hit:
            sc.tp += 1
            sc.matches.append(hit)
        else:
            sc.fn += 1
            sc.missed_truths.append(t.get("id", "?"))

    for i, f in enumerate(mine):
        if i not in claimed:
            sc.fp += 1
            sc.unmatched_findings.append(f)
    return sc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--targets", required=True, type=Path)
    ap.add_argument("--findings", required=True, type=Path)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--any-verdict", action="store_true",
                    help="score candidates too, not only confirmed/accepted")
    ap.add_argument("--allow-unverified", action="store_true",
                    help="score targets whose ground truth is not verified (produces a "
                         "number you must NOT publish)")
    args = ap.parse_args(argv)

    try:
        targets = json.loads(args.targets.read_text(encoding="utf-8"))["targets"]
        findings = load_findings(args.findings)
    except (OSError, KeyError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    scored: list[Score] = []
    skipped: list[str] = []
    for t in targets:
        if not t.get("verified") and not args.allow_unverified:
            skipped.append(t["id"])
            continue
        scored.append(score_target(t, findings, args.any_verdict))

    agg = Score(target="ALL")
    for s in scored:
        agg.tp += s.tp
        agg.fp += s.fp
        agg.fn += s.fn

    if args.json:
        print(json.dumps({
            "skipped_unverified": skipped,
            "per_target": [{
                "target": s.target, "tp": s.tp, "fp": s.fp, "fn": s.fn,
                "precision": s.precision, "recall": s.recall, "f1": s.f1,
                "missed": s.missed_truths,
            } for s in scored],
            "aggregate": {
                "tp": agg.tp, "fp": agg.fp, "fn": agg.fn,
                "precision": agg.precision, "recall": agg.recall, "f1": agg.f1,
            },
        }, indent=2))
    else:
        print("benchmark score")
        print(f"  scorable targets: {len(scored)}; skipped as unverified: {len(skipped)}")
        if skipped:
            print(f"  skipped: {', '.join(skipped)}")
            print("  -> verify the commit and vulnerable location, set \"verified\": true, re-run.")
        print()
        for s in scored:
            def pct(v): return "n/a" if v is None else f"{v:.1%}"
            print(f"  {s.target}: TP={s.tp} FP={s.fp} FN={s.fn} "
                  f"precision={pct(s.precision)} recall={pct(s.recall)} f1={pct(s.f1)}")
            if s.missed_truths:
                print(f"      missed: {', '.join(s.missed_truths)}")
        print()
        if scored:
            def pct(v): return "n/a" if v is None else f"{v:.1%}"
            print(f"  AGGREGATE: TP={agg.tp} FP={agg.fp} FN={agg.fn}")
            print(f"  precision={pct(agg.precision)} recall={pct(agg.recall)} f1={pct(agg.f1)}")
            print()
            print("  Report these numbers WITH the corpus size and target list. A precision")
            print("  figure from 3 targets is not comparable to one from 15.")
        else:
            print("  RESULT: nothing scored. No target has verified ground truth yet.")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
