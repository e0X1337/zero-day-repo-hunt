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

## Session 11 — Blocked for the wrong reason

**What:** Analyzed `0day-analysis`, a hunt run under the entry-point-aware skill
against `src-2.4.9`. This was, by a wide margin, the best-executed hunt yet: a
three-round, self-correcting, genuinely isolated payability-gate process that
caught its own wrong citations, found and confirmed a refuting guard in GraphQL
code, and narrowed a hypothesis to a precisely-scoped, fully-cited candidate
(`H-1`: `QuoteAddressValidationService::isAddressComplete()` skips required-field
validation on the shipping address for specific empty-field input, reachable
unauthenticated via REST). Still, no report — blocked at the payability gate for
the same reason, three rounds running: *"no captured HTTP execution against a
live instance."*

**Why that reason was wrong:** `isAddressComplete()` and its full local call chain
(`hasEstimationFields`, `hasPersonalOrAddressDetails`, `hasPersonalDetails`,
`hasAddressDetails`) are pure functions over a plain data object — no database, no
network, no session, no framework bootstrap. The claim could have been proven or
refuted with a disposable, ten-line, no-server script, fully inside the skill's own
safe-execution posture. Nothing in the skill told the hunter that a live instance
was not the only available proof tier, so three consecutive rounds defaulted to the
most expensive tier without ever attempting the cheapest one.

**The fix:**
- **`isolated_proof_check.py`** — extracts a cited method and its local call chain,
  scans for external-state markers (DB/ORM, network, filesystem, global/static
  state, DI lookup, env vars), and verdicts `PURE-SHAPED` or `IMPURE`. Tested
  against the actual blocked candidate: correctly verdicts `isAddressComplete()`
  `PURE-SHAPED` across its full 5-method chain, and correctly verdicts a real
  network client (`Curl::get()`) `IMPURE` with exact line-level markers, as a
  negative control.
- **`references/isolated-proof.md`** — the tier ladder (pure in-process → local
  bootstrap → full live instance), with harness examples, and the rule: match the
  proof to what the primitive needs, don't default to the most expensive tier.
- **Payability gate + verification rubric** — "no live instance" is no longer an
  acceptable disqualifier on its own; the gate must run the check first, and a
  `PURE-SHAPED` verdict makes "no attempted Tier A proof" the real gap.

The lesson: **an evidence-gate that is stricter than the evidence actually requires
is not rigor, it's a self-inflicted dead end.** Three rounds of genuine, careful
verification work were wasted reaching for a live server that a five-method,
side-effect-free call chain never needed.

## Session 12 — Loop it, but bounded, targeted, and self-correcting

**What:** Designed a real hunter/triager loop, per the user's explicit request:
keep cycling ExploitGym-style rounds against a candidate until it clears the
payability gate with high accuracy, building on prior rounds instead of
re-deriving from scratch each time.

**Before designing the loop, fixed what a loop alone can't fix — targeting.**
`hunt_shortlist.py` ranks entry-point-inventory rows into a queue: CVE-boosted
first, then **mutation-shaped names** (`Assign`, `Cancel`, `Reset`, `Submit`, …)
over read-only formatters, then actor, then class. The first version, ranked by
actor/class alone, put every trivial read-only `Bundle*` field-formatter first —
purely alphabetical accident, and exactly the low-risk class a real hunt's own
coverage ledger had flagged. Tested against the real inventory, the fixed
version's top rows are `ConfirmEmail`, `GenerateCustomerToken`, `ResetPassword`,
`RequestGuestOrderCancel` — the account-takeover-shaped surface a hunter should
actually loop on.

**While building loop-discipline enforcement, live evidence arrived mid-session:**
a session with the skill already loaded (via the `~/.claude/skills` symlink) had
picked up the prior session's `isolated-proof.md` doctrine on its own and run a
Round 4 on the still-open Magento candidate — generated the correct Tier A
harness, then discovered no PHP interpreter existed in the sandbox, fell back to
a hand-translated Python re-implementation, and correctly refused to call that a
PASS (flagging the exact PHP-`"0"`-is-falsy divergence risk). This is the
strongest validation the project has produced: the previous session's fix worked
exactly as designed, in the wild, unprompted.

**What that revealed:** the interpreter gap was discoverable in one second at
the start of the hunt, not after 4 rounds of budget. `env_capabilities.py`
checks PHP/Python/Node/Ruby/Go/Java/Docker availability and, given
`--primary-ext`, tested on this machine reproduces the exact finding ("php: no")
that cost a real hunt a full extra round to discover.

**The loop-discipline enforcement**, added to `hunt_lint.py` by parsing
`07_payability_review.md`'s round structure:
- a `PASS` may never rest on a self-assessment round — only genuine isolation;
- "no live instance" cited as the blocker, with no reference to
  `isolated_proof_check.py`, fails;
- two consecutive rounds >92% textually identical (no progress) fails;
- a hypothesis past `--max-loop-rounds` (default 5) with no terminal disposition
  fails.

Both new checks apply only to a hypothesis's **final** round — an early round
that made the mistake and a later round that fixed it is the loop working, not
a violation to flag forever. First draft flagged every round including ones a
later round had already corrected, which would make the gate unpassable once
any mistake was on record; caught by testing against the real, still-evolving
Magento hunt file and fixed before shipping. Verified with a synthetic negative
control (final round still broken) to confirm the narrowing didn't neuter the
check entirely.

**`references/hunt-loop.md`** ties it together: shortlist first, check
interpreters up front, loop incrementally (state the delta each round, don't
re-verify what's already proven), stop on PASS / a named structural block / the
round cap — and "high accuracy" means surviving genuine independent review at
the cheapest sufficient proof tier, not "loop until confident."

The lesson: **a loop amplifies whatever it's pointed at.** Pointed at the wrong
candidate, it wastes rounds precisely instead of carelessly. Pointed at the
right one, with a bounded, incremental structure and the proof-tier check from
the session before, it did — unprompted, in the wild — exactly what it was
designed to do: attempt the cheap proof, hit a real environmental wall, and
report that wall honestly instead of either giving up or overclaiming.

---

## Where this leaves the project

The **integrity layer is strong**: the skill can no longer lie, overclaim, declare
victory before earning it, measure diligence against the wrong surface, reach for
a live server it doesn't need, or loop forever without a bounded, stated exit.
The **capability layer is closer than it was, and for once that claim has live
evidence**: Session 11's `isolated_proof_check.py` fix was picked up, unprompted,
by a separate session running the skill through its symlinked install, and did
exactly what it was designed to do — attempted the cheap proof, hit a genuine
environmental wall (no PHP interpreter), and reported that wall honestly instead
of overclaiming a PASS. That is the first evidence in this whole project that a
fix shipped in one session changed real hunt behavior in another, without
anyone re-explaining it. Four real targets, zero *shipped* reports — but the
honest reason has moved twice now: from "the hunt gave up" (Session 8), to "the
gate was stricter than the evidence required" (Session 11), to "the proof ran
into a real infrastructure gap the hunt now knows about on minute one instead
of discovering four rounds in" (Session 12). The experiment worth running next
is unchanged: give a hunt a working interpreter for its target language and see
whether a `PURE-SHAPED` candidate actually clears the gate end to end. Until
that happens, "does this find 0-days?" is still open, and this changelog will
keep saying so plainly.
