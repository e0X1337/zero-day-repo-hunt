# The Hunt Loop: Target Right, Loop Bounded, Prove at the Cheapest Tier

This ties together three fixes born from the same real hunt (`0day-analysis`
against `src-2.4.9`): it looped three payability-gate rounds on one candidate
while ~1,700 admin entry points and 895 unauth GraphQL resolvers sat unopened
(wrong *targeting*), the loop had no structure telling it when to stop or how to
build on the prior round instead of re-deriving from scratch (wrong *loop
shape*), and it defaulted to "needs a live instance" for a pure function,
discovering the real blocker — no PHP interpreter in the sandbox — only after
spending a fourth round generating a harness it couldn't run (wrong *proof tier,
checked too late*).

A loop is a real force-multiplier for exactly one thing: **closing a specific,
named missing link on a candidate that's already worth the budget.** It is not a
substitute for picking the right candidate, and it is not an excuse to skip
checking what's actually needed to prove it. Do all three, in order.

## 1. Target first — the shortlist, not whatever you noticed

Before any loop starts:

```
python3 scripts/entrypoint_inventory.py --repo <path> --out 00a_entrypoint_inventory.md
python3 scripts/env_capabilities.py --primary-ext <dominant-language> > env.txt
python3 scripts/hunt_shortlist.py --entrypoints 00a_entrypoint_inventory.md \
  --fix-completeness <fix_completeness.py --json output, if patch-diff mode> \
  --boost-files <hand-extracted CVE-relevant paths, if any> \
  --top 25 --out 00d_hunt_shortlist.md
```

`hunt_shortlist.py` ranks by: boosted (CVE-correlated / a `fix_completeness.py`
lead) first, then mutation-shaped names (`Assign`, `Cancel`, `Create`, `Reset`,
`Submit`, …) over read-only formatters, then actor (`unauth` > `customer` >
`admin`), then class (`config-backend-model`/`graphql-resolver`/`webapi-route`
outrank `admin-controller`/`cli-command`). A naive actor-only ranking put every
trivial read-only GraphQL field formatter first purely by alphabetical accident
— the mutation-shaped-name pass exists because that happened and was caught by
testing against a real inventory, not assumed to work.

Work the shortlist top-down. A loop spent on shortlist row 1 is worth more than
the same budget spent on whatever the hunter happened to read first.

## 2. Check what proving it will cost — before you commit budget

Run `scripts/env_capabilities.py --primary-ext <lang>` **at scope time (step 1
of the workflow), once, and record the result in `00_target_profile.md`.** This
tells you upfront whether a Tier A proof (see
[isolated-proof.md](isolated-proof.md)) can be executed natively or only
hand-traced in this environment — a fact that changes what "closing the gap"
even means for every candidate in the shortlist, discovered once instead of
rediscovered per-candidate after budget is already spent.

## 3. The bounded, incremental loop

Per shortlisted candidate:

1. **Hunter round.** Trace ingress → primitive → chain → impact per
   [taint-path-protocol.md](taint-path-protocol.md) and the ExploitGym ladder in
   [exploitgym.md](exploitgym.md). Name the exact missing link, if any.
2. **Isolated triage round.** Fresh invocation, no narrative — per
   [independent-triage.md](independent-triage.md). It either closes the missing
   link, finds a new one, or finds a refuting guard.
3. **If a gap remains:** the NEXT round must **close that specific gap**, not
   re-verify the whole chain from scratch. State the delta explicitly ("Round N
   addresses: <gap Round N-1 named>"). `hunt_lint.py` now flags two consecutive
   rounds that are >92% textually identical as a wasted round — re-deriving what
   was already proven is not progress.
4. **Before citing "no live instance" as the residual gap:** run
   `scripts/isolated_proof_check.py` on the cited primitive. `hunt_lint.py`
   fails a round that mentions a live-instance/server blocker with no reference
   to this check. If `PURE-SHAPED`, attempt the Tier A harness before accepting
   the block.
5. **Payability gate.** A `PASS` must rest on a genuinely fresh isolated round —
   never a self-assessment. `hunt_lint.py` fails a `PASS` whose Isolation line
   says "self-assessment."
6. **Stop condition, one of:**
   - **PASS** → write the report.
   - **Structurally blocked**, named precisely (e.g. "PURE-SHAPED, harness
     generated, no interpreter available — see `env_capabilities.py` output")
     — not "no live instance" as a bare, unexamined excuse.
   - **Round cap reached** (`hunt_lint.py --max-loop-rounds`, default 5) with no
     resolution → downgrade to `candidate`/`NEEDS_DEFENSE_CITATION` and move to
     the next shortlist row. A loop that never terminates is not rigor, it's a
     stuck process consuming budget the rest of the shortlist needed.

## 4. What "high accuracy" actually means here

Not "loop until confident." **Confidence is not evidence.** High accuracy means:

- the promoted candidate survived a genuinely independent isolated round (not a
  self-assessment) that was actively hunting for a refuting guard, not merely
  confirming;
- every citation resolves (`verify_citations.py`);
- the reproduction is at the cheapest tier the primitive actually needs
  ([isolated-proof.md](isolated-proof.md)) — not over-proven with unnecessary
  infrastructure, not under-proven by skipping a tier that was available;
- the write-up survives [payability-gate.md](payability-gate.md) from a reader
  who was not there when it was written.

A single well-targeted, well-proven candidate that clears all four beats ten
loops that circle the same unresolved gap.
