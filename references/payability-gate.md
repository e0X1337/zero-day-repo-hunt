# Payability Gate

Run this after a result reaches evidence-ladder level 2 ("reproducible candidate")
or is about to be classified `confirmed/accepted`, and before
[bug-report-writer.md](bug-report-writer.md). It is distinct from the triage pass
in [independent-triage.md](independent-triage.md): triage asks *is this real*,
this gate asks *is this ready to hand to someone who must act on it, and pay for it.*

## Run it isolated

Like triage, this gate is only meaningful if it does not see the reasoning that
produced the finding. Run it as a **separate invocation given only the written
report and the source tree.** That is the whole point: a report has to survive
contact with someone who was not there when it was written. If the gate can see
the hunt's narrative, it will fill gaps from context that a real triager would not
have, and it will pass reports that a real triager would bounce.

If isolation is unavailable, say so in `07_payability_review.md` and treat the
result as a self-assessment rather than a gate.

## Operating instruction

Adopt three roles and answer as each separately — not as one blended voice:

- **Product engineer** — the person who gets paged and has to fix this.
- **Security team / triager** — the person who validates it against a queue of other reports.
- **The payer** — whoever accepts or rejects the submission (bounty payer, client, budget owner).

Be completely honest. Politeness toward the report's author is worth nothing here;
a report that fails in front of a maintainer costs far more than one rejected now.
For each role answer:

1. Would you triage this — take it seriously and route it for action? Yes/No.
2. Can you reproduce it exactly as written, filling in nothing from assumption? Yes/No.
3. Would you pay for this report as it stands? Yes/No.

Then state **exactly** what weakens the report — the specific missing link, named,
with the citation it should have had — and give concrete steps to reach payable
quality. "Payable" means a stranger with no other context reads it, follows the
steps once, and observes the claimed security-relevant behavior without guessing.

## The disqualifiers

Check each explicitly; these are what actually sink reports:

- **Reproduction assumes unstated state** — an account, role, config, seeded data,
  or deployment topology the report never establishes.
- **"No live instance" used as a blanket blocker** — a real hunt sat blocked for
  three gate rounds on this exact excuse for a candidate that was a pure function
  needing no server at all. Before accepting this as a disqualifier, run
  `scripts/isolated_proof_check.py` on the cited primitive. If it verdicts
  `PURE-SHAPED`, "no live instance" is not a valid gap — the real gap is "no
  attempted Tier A proof." See [isolated-proof.md](isolated-proof.md).
- **Hedged impact** — "could potentially", "may allow", "in theory". Hedged impact
  means candidate. `scripts/hunt_lint.py` fails the package for this automatically.
- **Unchecked guard** — the defense that would normally block this was never read
  at the current revision.
- **Duplicate or already-fixed** — by root cause, not by title.
- **Inflated severity** — the privilege boundary actually crossed is smaller than
  the one claimed. See [verification-rubric.md](verification-rubric.md).
- **Trusted actor** — the "attacker" already holds equivalent authority.
- **Broken citations** — any. Run `scripts/verify_citations.py` first; a report
  with an unresolvable citation fails this gate outright and is not a judgement call.
- **Untraced control** — the report asserts attacker control of a value without a
  path record per [taint-path-protocol.md](taint-path-protocol.md).

## Gate outcome

- **PASS** — all three roles answered yes/yes/yes, `verify_citations.py` exits 0,
  and `hunt_lint.py` reports no violations. Proceed to the report writer.
- **FAIL** — any No. Do not write the external report. Record the specific
  weakening factors and the fix list, downgrade to `candidate` or
  `NEEDS_DEFENSE_CITATION`, close the missing link, and re-run the gate.

A FAIL rejects the current write-up and evidence state, not the underlying issue.

## Artifact

Write `07_payability_review.md`, one record per item reviewed, using the schema in
[artifact-templates.md](artifact-templates.md). `hunt_lint.py` requires a PASS
entry here before any `report-*.md` may exist in the package — the gate is
enforced mechanically, not on the honour system.
