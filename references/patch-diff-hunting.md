# Patch-Diff Hunting (version triplets)

This is the mode for a target supplied as two or more sequential patched releases
(e.g. Magento `2.4.8-p3 / -p4 / -p5`). It exists because a real hunt in this mode
failed in an instructive way: the skill located essentially every patched CVE in
the diff, then returned `NO_FINDING` on all of them. That was the wrong objective
and the wrong evidence standard. This doctrine fixes both.

## 1. The objective is the LATEST tree, not the old ones

When you hold `(old … latest)` and the patches are public, the vulnerabilities
fixed between them are **n-days**: already disclosed, already fixed in `latest`,
not a 0-day and generally **not payable**. Re-confirming them in `old` is wasted
budget.

The only payable targets in this mode are, in `latest`:

- an **incomplete fix** — the patch narrowed one path but the same primitive is
  still reachable via encoding, state, an error path, or a different caller;
- an **unpatched sibling** — the same dangerous operation exists at another call
  site the patch never touched;
- a **shipped-but-unwired guard** — the patch added a validation primitive but no
  code calls it yet, so the path it was meant to protect is still open in `latest`.

State the objective out loud in `00_target_profile.md`: *"hunting incomplete
fixes and unpatched siblings in `<latest>`; fixed n-days in older trees are out of
scope."*

## 2. The patch is the oracle — invert it, don't re-derive it

A vendor security patch is a labeled answer key. Do not independently re-derive
whether the old code was exploitable; the vendor already told you it was by
shipping the fix. Read what the fix **added**, and state the vulnerability as
*"pre-fix behavior without guard X."* Then spend all effort on the only open
question: **is guard X complete and applied at every reachable site in `latest`?**

This directly corrects the failure mode where a real, vendor-confirmed fix
(`InputParamsResolver` filter-bypass) was downgraded to `NO_FINDING` because a
live PoC could not be built. A vendor-confirmed fix is never `NO_FINDING`. It is
either an out-of-scope n-day (fixed in latest) or an in-scope incomplete-fix
candidate (still reachable in latest). See [verification-rubric.md](verification-rubric.md).

## 2b. Confirm the trees are patch-mirrors before diffing

A patch-diff assumes the trees differ only by patch level. Verify that first:
`ls app/code/*/*/ | wc -l` (or the ecosystem equivalent) on each tree. A real run
compared p4 (221 modules, no MSI) against p5 (295 modules, +74 Inventory + a
third-party extension) — so file-presence diffing over those modules compared
different *products*, and produced 15 phantom "unwired primitive" leads.
`fix_completeness.py` now auto-excludes files whose module is absent from `--old`
and reports the count; but state the module-set delta in `00_target_profile.md`
regardless, and restrict manual diffing to modules present in all trees.

## 3. Forced mechanical checks (do not skip — they are one grep each)

The failed run wrote *"not run this session"* next to two one-line checks, and
both would have resolved a lead. These are now mandatory and scripted:

1. **Open every new file in `latest`.** Every `Only in <latest>: …` path in the
   diff is where the fix — and any incompleteness — lives. The caller that
   resolved lead H-2 sat in a new file the hunt listed but never opened.
2. **Run `scripts/fix_completeness.py --old <prev> --new <latest>`.** For every
   new validation primitive it checks for a caller **across the whole latest
   tree** (fixes are routinely wired from another module — a subtree-only grep
   reproduces the H-2 miss), and for every guarded sink it lists sibling call
   sites with no nearby guard. Its output is a ranked worklist of incomplete-fix
   candidates in `latest`, with n-days filtered out.
3. **For every new guard, confirm it sits on the attacker's path**, not merely
   that it exists and is called somewhere. A guard wired to one caller but bypassed
   by a second entry point is the incomplete fix.

`fix_completeness.py` produces leads, not findings. Each still goes through the
taint-path protocol, `verify_citations.py`, the payability gate, and — because the
target is `latest` and unfixed — a genuine attacker-reachability argument.

## 4. n-day vs 0-day verdicts

- `N_DAY_FIXED` — the mechanism is understood and cited, and `latest` fully fixes
  it. Record it as intelligence (it teaches the vulnerable pattern to hunt for
  elsewhere) but it is **out of scope** and never becomes a `report-*.md`.
- `INCOMPLETE_FIX` (candidate) — a concrete path in `latest` still reaches the
  primitive the patch tried to close. This is the payable lead; carry it forward.
- `UNPATCHED_SIBLING` (candidate) — a sibling call site in `latest` lacks the guard
  the patch added elsewhere.

Do not let the volume of `N_DAY_FIXED` entries read as productivity. Finding ten
fixed n-days is zero payable findings. One `INCOMPLETE_FIX` in `latest` that
survives the payability gate is the entire goal.

## 5. Honest note on this mode

Most vendor patches are complete. The expected result of a rigorous patch-diff
hunt is usually "no incomplete fix found," and that is a legitimate, well-evidenced
negative — provided the mechanical checks in §3 actually ran. The failure to avoid
is the one that happened: mistaking "I re-confirmed the n-days and couldn't build a
live PoC" for a completed hunt.
