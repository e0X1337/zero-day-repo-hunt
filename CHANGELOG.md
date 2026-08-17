# Changelog

What changed, and — more importantly — *why it changed that way*. This project was
built by repeatedly running the skill against real targets, watching it fail, and
fixing the failure. Every entry below is a lesson paid for with a bad result.

The format is chronological by working session, not by semver, because the story is
the point.

---

## The arc, in one sentence

It began as a well-written methodology document, and it became a set of mechanical
gates — because every time the methodology relied on the model's good judgment, the
model's good judgment failed in a new and confident way.

---

## Session 1 — Comparative review

**What:** Reviewed the skill against public equivalents (ClaudSkills "Zero Day",
claude-bug-bounty, transilienceai, Anthropic's security-review, Vulnhuntr,
RepoAudit).

**Why it mattered:** The skill's *design* was strong — the evidence ladder and
verdict taxonomy were more disciplined than most public skills. But it had no
empirical validation and no enforcement: it was prose a model could ignore under
pressure. That gap set the entire direction that followed.

## Session 2 — New gated stages

**What:** Added the payability gate (three-role adversarial review) and the external
bug-report writer, plus an expanded attack-class checklist.

**Why:** LLM vuln-hunting's dominant failure is confident over-claiming — the same
thing that flooded real bug-bounty programs with AI slop. The gate exists to make
"would a triager actually pay for this?" a required step, not an afterthought.

## Session 3 — From prose to code

**What:** Built the first enforcement scripts: `verify_citations.py`,
`hunt_lint.py`, `sink_inventory.py`, `selfcheck.py`, and a benchmark harness.

**Why:** Three axes were structurally unfixable by writing better prose —
enforcement, tooling, and empirical proof. They needed programs. Dogfooding
immediately paid off: `sink_inventory.py`'s first draft matched `def open(...)` as a
sink and silently skipped `.github/workflows` (killing the entire CI/CD category).
The tooling caught its own bugs — which is exactly why it had to exist.

## Session 4 — First real-code reality check

**What:** Ran the scanner against the Python 3.14 stdlib and against
`anthropics/claude-code-action`.

**Why it hurt (and helped):** On real code the scanner was **72% noise**, and on a
TypeScript repo full of `execFileSync`/Bun `$` shell calls it reported
`command-exec: 0 hits`. Every lead in that hunt came from manual grep; the tool
contributed nothing. This produced `leads_attribution.py` (measure what fraction of
leads the scanner actually surfaces) and an honest downgrade of the tooling score.
The lesson: **impressive-looking output is not coverage.**

## Session 5 — The axios benchmark

**What:** Built verified ground truth from three real axios CVE fix-commits and
measured scanner recall.

**Why it was sobering:** Before pattern fixes: **0/3** — the SSRF pattern used
Go-style `http.Get` and missed Node entirely; there were no prototype-pollution
patterns at all. After fixes: 3/3, but at **1.4–2.1× lift over flagging a random
line** — the flaws were "found" by flagging half the file. Recorded in
`benchmark/RESULTS.md` with an explicit warning not to cite it as evidence the skill
finds bugs. The lesson: **regex is near its ceiling; buying recall by flagging more
is the cheapest and least valuable kind of recall.**

## Session 6 — n8n, and a self-inflicted wound

**What:** Installed the skill into `~/.claude/skills` (symlink, to prevent drift) and
ran it against n8n (287k LOC).

**Why:** The first scan produced **89,698 hits** — a pattern added in the prior
session matched every `//` line comment. One bad regex silently destroyed a whole
scan and nothing caught it but a human. Fixed (−96%), and `verify_citations.py`'s
per-citation `rglob` was rewritten to a one-time index after it timed out on 26k
files. The lesson: **the scanner is fragile enough that a single pattern can void a
run — the gates check evidence shape, not scanner coverage.**

## Session 7 — Stripe, and the build-output trap

**What:** A hunt against `stripe-node` (run in another session) was audited.

**Why:** 67% of its hits were compiled `cjs/`+`esm/` build output — every real
finding triplicated, and real source findings truncated out of the display. Added
`cjs`/`esm`/`umd` to the excludes and a mirrored-tree detector. The lesson:
**scanning generated output buries the source it was generated from.**

## Session 8 — Magento p3/p4/p5, and the cardinal sin

**What:** A patch-triplet hunt concluded the target was "hardened / no finding /
clean."

**Why this was the worst failure and the most important fix:** The hunt anchored
100% on the diff, generated a 628-hit surface map of the latest tree, and then
**examined 0% of it** — while declaring the codebase clean. That is a false negative
dressed as an all-clear: the one output the skill's entire ethos forbids.

This drove the deepest changes:
- **`references/adversarial-mindset.md`** — assume-vulnerable prior; the diff is one
  lead source, not the hunt; you may never conclude "clean."
- **`coverage_ledger.py`** — quantifies examined-vs-total surface; on that hunt it
  printed the damning **0% examined**.
- **`hunt_lint.py` complacency + unaccounted-negative guards** — a hunt that emits
  "hardened/clean," or reaches no report without a coverage ledger, now **fails**.
- **`references/patch-diff-hunting.md`** — reframed the objective: on a patched
  triplet the payable target is an *incomplete fix or unpatched sibling in the latest
  tree*; fixed bugs in old versions are n-days, not the goal. New verdicts
  `N_DAY_FIXED` / `INCOMPLETE_FIX` / `UNPATCHED_SIBLING` stop vendor-confirmed fixes
  from collapsing to `NO_FINDING`.
- **`fix_completeness.py`** — mechanizes the two "one-grep" checks the hunt wrote
  "not run this session" next to: does a new guard have a caller (cross-module), and
  are there unpatched siblings.

## Session 9 — The re-run, and the module-mirror bug

**What:** Re-ran under the updated skill. It behaved correctly for the first time:
reclassified the n-day, resolved the cross-module caller, and honestly reported
**2% examined, UNDER-EXPLORED, no report** instead of "clean."

**Why one more fix followed:** The re-run caught a real flaw — `fix_completeness.py`
was comparing p4 (221 modules, no MSI) against p5 (295 modules, +74 Inventory + a
third-party extension), so file-presence diffing over those modules compared
different *products* and produced 15 phantom leads. Mechanized the fix: the tool now
auto-excludes files whose module is absent from `--old`. The lesson: **confirm the
trees are patch-mirrors before diffing them.**

## Session 10 — The wrong map

**What:** Re-ingested the Magento hunt folder and analyzed its own artifacts,
including the strong CVE-intelligence pass it had added (correlating APSB26-49's 15
CVEs against the diff).

**Why it was the deepest finding yet:** Cross-checking the CVE-fix files against the
sink inventory showed **8 of 9 had zero sink hits** — while the sink inventory was
68 hits of a vendored WYSIWYG editor's minified JS, plus jQuery and lockfiles. The
entire methodology had been orbiting the wrong map. A keyword-regex sink scan finds
leaf operations; it does not find the framework glue (controllers, web-API routes,
GraphQL resolvers, config-backend models) where authorization and input CVEs live.
The coverage ledger was measuring against a denominator that excluded the bugs — a
hunt could reach 100% sink coverage and 0% CVE-location coverage.

**The fix:**
- **`entrypoint_inventory.py`** — a new first-class map of the *attack surface*: the
  actor-classified ingresses an attacker starts from. On p5 it found 2,377 entry
  points (352 unauth controllers, 158 unauth GraphQL resolvers, 82 config-backend
  models — the exact SSRF CVE class the sinks missed).
- **`coverage_ledger.py`** now takes `--entrypoints` and makes entry-point coverage
  the headline. Re-run on the Magento hunt, the honest number dropped from a
  misleading "5% of sinks" to the true **"1 of 1,384 entry-point files (0%)."**
- **Doctrine:** "sinks are leaves; entry points are the surface" added to
  `adversarial-mindset.md`; the workflow now maps the surface (step 3) before the
  sinks and hunts the low-privilege rows first.

The lesson: **an honest coverage number is worthless if it counts the wrong
surface.** The skill was measuring diligence against a map that didn't include the
territory where bugs are found.

---

## Where this leaves the project

The **integrity layer is strong**: the skill can no longer lie, overclaim, declare
victory before earning it, or measure diligence against the wrong surface. The
**capability layer is unproven**: four real targets, zero findings, a regex
detection core near its ceiling. Session 10 fixed the map (entry points, not
sinks) — which is necessary for any hunt to reach the right files — but pointing at
the right surface is not the same as finding a bug in it. The honest next step is
still the one experiment never yet run: hide a known CVE, point the full loop at it
depth-first on one unauth entry point, and see whether it independently reaches
`confirmed`. Until that passes, "does this find 0-days?" is an open question, and
this changelog will say so plainly.
