---
name: zero-day-repo-hunt
description: Use for authorized, defensive vulnerability research on a local source repository when you need a target profile, deterministic sink inventory, taint-path tracing, prior/CVE intelligence, DiffHound and Semgrep analysis, attack-plan and independent triage passes, ExploitGym proof discipline, mechanically-enforced citation and evidence checks, a payability gate, and evidence-backed reports. The workflow is self-contained and does not require invoking a separate skill. Do not use for unauthorized targets, intrusive network testing, persistence, exfiltration, or weaponized exploit development.
---

# Zero-Day Repo Hunt

An evidence-gated repository hunting workflow. Discovery is cheap and generous;
promotion to a finding is expensive and adversarial. The gates between them are
enforced by scripts in `scripts/`, not by good intentions — because prose cannot
stop an agent from skipping a step under context pressure, and a confident wrong
finding costs a maintainer more than a missed one costs you.

**Hunt with the [adversarial mindset](references/adversarial-mindset.md): assume the
bug is there and you have not found it yet. You may NEVER conclude a codebase is
"clean / hardened / secure" — that is the one output this skill forbids and
`hunt_lint.py` rejects. The strongest honest negative is "no finding in the N% of
the surface I examined," backed by `08_coverage_ledger.md`. The diff is one lead
source, never the whole hunt — most bugs live in code that did not change.**

## Safety and scope

- Require explicit authorization and a defined repository/commit scope before analysis.
- Work from a disposable local clone; preserve user changes and do not read `.env`, credentials, private keys, or unrelated sensitive data unless the user explicitly provides a safe fixture.
- Prefer static analysis and source-cited/manual reasoning. If execution is necessary, use only local, disposable, sandboxed fixtures with network disabled and bounded resources.
- Never probe third-party infrastructure, bypass access controls, persist, exfiltrate, deploy payloads, or turn a candidate into a weaponized exploit.

## Workflow

1. **Establish scope and evidence.** Record repository URL/path, revision, authorization, exclusions, language/tool availability, and analysis date. Do not infer deployment facts that are not in the evidence. **Run `scripts/env_capabilities.py --primary-ext <dominant-language>` now** and record which interpreters exist — a real hunt discovered its target language had no interpreter only after 4 payability-gate rounds. Know it in step 1, not mid-loop.
2. **Build the target model.** Detect languages, frameworks, architecture, repository size, trust boundaries, attack surfaces, and business/domain context. Count LOC and compute an adaptive analysis budget.
3. **Map the attack surface, then the sinks.** First run `scripts/entrypoint_inventory.py --repo <path> --out 00a_entrypoint_inventory.md` — this is the surface an attacker actually starts from (controllers, web-API routes, GraphQL resolvers, config-backend models, consumers), actor-classified. **Hunt the low-privilege rows first (unauth resolvers/controllers).** Then run `scripts/sink_inventory.py --repo <path> --out 00b_sink_inventory.md --rev <revision>` for the leaf-level dangerous operations. **Sinks are leaves, not the surface:** on a real Magento hunt, 8 of 9 CVE-fix files had zero sink hits but were exactly these framework entry points. Cross-check [expanded-attack-classes.md](references/expanded-attack-classes.md) for classes neither scan sees. A hit is a prioritization signal, never a finding. **Then rank a target queue: `scripts/hunt_shortlist.py --entrypoints 00a_entrypoint_inventory.md --out 00d_hunt_shortlist.md`** — work it top-down rather than looping on whatever was noticed first. See [hunt-loop.md](references/hunt-loop.md).
4. **Load intelligence.** Inspect prior hunt artifacts and verdicts, query permitted advisory sources for detected ecosystems/packages, and compare security-related history and patches. Treat prior refutations as scoped evidence, not proof that all similar code is safe.
5. **Run static and historical analysis.** Run Semgrep security rules when supported and bounded; run DiffHound-style history analysis; optionally scan a fresh commit delta. Silence from a tool is neutral outside its coverage. See [diffhound-semgrep.md](references/diffhound-semgrep.md). **If the target is a version triplet of patched releases, switch to [patch-diff-hunting.md](references/patch-diff-hunting.md): the objective is an incomplete fix or unpatched sibling in the LATEST tree — the fixed bugs in older trees are n-days, not the target. Run `scripts/fix_completeness.py --old <prev> --new <latest>` and open every new file in the latest tree.**
6. **Trace taint before ranking anything.** Apply [taint-path-protocol.md](references/taint-path-protocol.md): expand callers in rounds, terminate at a trust boundary, a constant, a guard, or an honest `COVERAGE_FAILED`. You may not claim attacker control you have not traced. Every candidate carries an explicit path record.
7. **Write the hunter plan.** Rank source-grounded hypotheses by external likelihood, class, reachability, and impact. For hard targets emphasize state-machine/spec gaps, permission errors, TOCTOU/races, parser/semantic differentials, inconsistent errors, and invariant violations — not only obvious sinks.
8. **Triage independently.** Run [independent-triage.md](references/independent-triage.md) as a **separate invocation that cannot see the hunter's reasoning**. A persona switch inside one context is not a second opinion. Record which isolation mode was actually used.
9. **Verify in source.** Load every cited file and relevant caller/guard/configuration. Apply the ExploitGym ladder in [exploitgym.md](references/exploitgym.md) with [the verification rubric](references/verification-rubric.md). Then run the mechanical gate:
   - `python3 scripts/verify_citations.py --repo <path> --artifacts <hunt-dir>` — **exit non-zero blocks promotion.** An unresolvable citation is a hallucination, not a judgement call.
10. **Classify and save.** Separate `NO_FINDING`, `COVERAGE_FAILED`, candidate, and confirmed/accepted. A candidate needs a concrete named missing link; an accepted result needs a source-backed ingress, primitive, chain, impact, and safe reproducibility story. Record negative results — a path abandoned without a record gets re-traced from scratch next time.
11. **Run the payability gate.** For anything at evidence level 2+ or headed for confirmed, apply [payability-gate.md](references/payability-gate.md), isolated. Write `07_payability_review.md`. A FAIL rejects the write-up, not the underlying issue. **Before accepting "no live instance" as the blocker, run `scripts/isolated_proof_check.py` on the cited primitive** — a real hunt sat blocked for three rounds on that excuse for a candidate that needed no server at all. See [isolated-proof.md](references/isolated-proof.md).
12. **Enforce the package.** Run `python3 scripts/hunt_lint.py --hunt-dir <hunt-dir>`. It fails on incomplete evidence chains, hedged confirmations, uncited findings, overconfident candidates, a report lacking a PASS gate entry, a `PASS` resting on self-assessment instead of fresh isolation, an unchecked "no live instance" excuse, a wasted round that repeats the prior one, or a loop that exceeded `--max-loop-rounds` (default 5) with no terminal disposition. **Do not ship a package that does not exit 0.**
13. **Account for coverage before any negative.** If the hunt reaches no report, run `python3 scripts/coverage_ledger.py --inventory 00b_sink_inventory.md --entrypoints 00a_entrypoint_inventory.md --hunt-dir <dir>` and write `08_coverage_ledger.md`. **Coverage is measured against the entry-point surface, not sinks** — sink coverage alone is a misleading denominator (the CVE files live in entry points, not sinks). A negative conclusion is unshippable without this ledger; if coverage is low, the result is "under-explored" and you keep hunting the unexamined surface. `hunt_lint.py` fails a reportless package that lacks this ledger.
14. **Write the external report.** Only for gate-passed items: `report-<unique-id>.md` per [bug-report-writer.md](references/bug-report-writer.md) — one title, one executive-summary paragraph, one impact paragraph, fully manual 100%-reproducible steps.

## Output contract

Use these names and order. An empty artifact must explain why it is empty rather than implying coverage:

- `00_target_profile.md`
- `00a_entrypoint_inventory.md` (generated by `scripts/entrypoint_inventory.py` — the real attack surface)
- `00b_sink_inventory.md` (generated by `scripts/sink_inventory.py`)
- `00c_prior_intelligence.md` (when prior data exists)
- `00d_hunt_shortlist.md` (generated by `scripts/hunt_shortlist.py` — the ranked target queue)
- `01_cve_intelligence.md` and optional `01b_package_advisories.md`
- `02_diffhound_analysis.md`, `02b_semgrep_analysis.md` when findings exist, `02c_trust_boundaries.md`, and optional `02d_delta_scan.md`
- `03_hunter_attack_plan.md`
- `04_triager_review.md`
- `05_final_strategy.md`
- `06_hypotheses.md`
- `07_payability_review.md`
- `08_coverage_ledger.md` (required whenever the hunt reaches no report — the honest coverage number behind any negative)
- `report-<unique-id>.md` (external-facing; only after a PASS)

Schemas in [artifact-templates.md](references/artifact-templates.md). Every hypothesis and finding cites file/line or commit evidence and separates observed facts from assumptions.

## Enforcement scripts

Stdlib-only Python 3, read-only, no network. These are the difference between a
methodology and a suggestion.

| Script | Enforces | Blocks on |
| --- | --- | --- |
| `scripts/entrypoint_inventory.py` | the real attack surface: actor-classified ingresses | — (generator) |
| `scripts/env_capabilities.py` | which interpreters exist, known BEFORE a candidate needs one | — (facts) |
| `scripts/hunt_shortlist.py` | ranked target queue: boosted > mutation-shaped > actor > class | — (queue) |
| `scripts/sink_inventory.py` | reproducible, coverage-honest leaf-sink scan | — (generator) |
| `scripts/fix_completeness.py` | patch-diff: unwired new guards + unpatched siblings in latest | — (worklist) |
| `scripts/leads_attribution.py` | what fraction of investigated leads the scanner surfaced | — (metric) |
| `scripts/coverage_ledger.py` | % of the sink surface actually examined; forbids unearned negatives | under-explored |
| `scripts/isolated_proof_check.py` | whether a primitive needs a live instance, or is pure and provable locally | — (triage) |
| `scripts/verify_citations.py` | every `file:line` resolves in the real tree | hallucinated path, out-of-range line |
| `scripts/hunt_lint.py` | evidence-chain completeness, no hedged confirmations, gated reports, loop discipline | any discipline violation |
| `scripts/selfcheck.py` | package integrity: links, vendored drift, contract, overclaims | broken package |
| `benchmark/score.py` | precision/recall against verified ground truth | unverified ground truth |

Citation resolution proves a line **exists**, not that it supports the claim. The
scripts constrain the shape of the evidence; a reader still judges its substance.

## Measurement status

**This methodology is unmeasured.** The harness in [benchmark/](benchmark/README.md)
exists and runs, but no score has been produced and every ground-truth entry is
`"verified": false`. When describing this skill, say its *design* is rigorous and
its *accuracy is unquantified*. Do not claim parity with or superiority over any
tool that has published numbers until `benchmark/score.py` has produced some.

## References

- [adversarial-mindset.md](references/adversarial-mindset.md) — assume-vulnerable prior; never conclude "clean"; earn every negative with coverage; diff is not the hunt.
- [isolated-proof.md](references/isolated-proof.md) — proof tiers (pure in-process → local bootstrap → live instance); do not default to "needs a live instance" without checking.
- [hunt-loop.md](references/hunt-loop.md) — target via the shortlist, check interpreter availability up front, loop bounded and incremental, stop on PASS/named-block/round-cap.
- [patch-diff-hunting.md](references/patch-diff-hunting.md) — version-triplet mode: hunt incomplete fixes and unpatched siblings in the latest tree; n-day vs 0-day.
- [taint-path-protocol.md](references/taint-path-protocol.md) — call-chain tracing, guard evaluation, cross-language edges, second-order taint.
- [independent-triage.md](references/independent-triage.md) — context-isolated adversarial review.
- [payability-gate.md](references/payability-gate.md) — three-role honesty gate before a report exists.
- [bug-report-writer.md](references/bug-report-writer.md) — external `report-<unique-id>.md` format.
- [expanded-attack-classes.md](references/expanded-attack-classes.md) — living checklist beyond the base sink inventory.
- [verification-rubric.md](references/verification-rubric.md) — evidence ladder, acceptance, safe-proof rules.
- [exploitgym.md](references/exploitgym.md) — escalation ladder, entry-point analysis, verdict format.
- [diffhound-semgrep.md](references/diffhound-semgrep.md) — historical/static analysis behavior and limitations.
- [artifact-templates.md](references/artifact-templates.md) — artifact schemas.
- [workflow.md](references/workflow.md) — scanner lifecycle and source map.
- [benchmark/README.md](benchmark/README.md) — how to actually measure this.
