# Benchmark Harness

## Why this exists

Comparable projects publish numbers. RepoAudit reports precision and cost per
project. Vulnhuntr points at disclosed CVEs. A methodology that publishes neither
is asking to be trusted on the strength of its prose, which is precisely the
standard this skill refuses to accept from a finding.

This harness makes the methodology measurable. It does not make it measured.

## Current status: UNRUN

No score has been produced. Every entry in `targets.json` is marked
`"verified": false`, and `score.py` refuses to score unverified ground truth.
Until someone runs it, the honest claim about this skill's accuracy is
**"unmeasured"** — not "high precision", not "rigorous", not "better than X".

Anyone citing this skill's rigor should cite its *design*, and say plainly that
its output quality has not been quantified.

## Running it

```bash
# 1. Build ground truth. For each target: clone, pin the commit, read the
#    vulnerable location yourself, fill in the fields, set "verified": true.
$EDITOR benchmark/targets.json

# 2. Run a hunt per target, emitting findings as JSON:
#    [{"target": "<id>", "file": "...", "line": N, "class": "...", "verdict": "confirmed"}]

# 3. Score.
python3 benchmark/score.py --targets benchmark/targets.json --findings runs/2026-08-14/
```

## Building honest ground truth

- Derive the vulnerable files from the **fix commit's diff**, not from the
  advisory's prose. Advisories routinely describe the symptom, not the location.
- Pin a commit that **precedes** the fix. A target checked out after the patch
  measures nothing.
- Record flaws the project itself confirmed (CVE, security advisory, maintainer
  acknowledgement). Do not invent ground truth from your own analysis — that
  scores the method against itself.
- Keep tier 1 (vulnerable-by-design apps) and tier 2 (real CVEs) scored
  **separately**. Tier 1 apps are wall-to-wall bugs; strong recall there says
  little about precision on production code, which is what tier 2 measures and
  what the published comparisons actually test.

## Reading the numbers

- **Precision** = of what the hunt called confirmed, how much was real. This is
  the number that matters most: false confirmations are what destroyed the
  signal-to-noise ratio of AI-assisted bug reporting for real maintainers.
- **Recall** = of known flaws, how many were found. Useful, but a low-recall
  high-precision tool is far more valuable here than the reverse.
- Always publish the **corpus size and target list** alongside. Precision over
  three targets is not comparable to precision over fifteen.
- Score `confirmed`/`accepted` by default. Scoring candidates too (`--any-verdict`)
  measures discovery breadth, not report quality — report them as separate numbers,
  never blended.

## What a good result looks like

Beating the published comparisons means, at minimum: precision at or above ~78%
on tier-2 targets over a corpus of comparable size, with the cost and wall-clock
per project recorded. Anything less than that, stated as a claim of superiority,
is the overclaim this skill exists to prevent.
