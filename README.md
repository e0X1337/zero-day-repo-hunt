# zero-day-repo-hunt

An evidence-gated, enforcement-backed workflow for **authorized, defensive
vulnerability research** on a local source repository — packaged as a skill for
Claude Code / Codex.

It is built on one conviction: the most damaging thing a vulnerability hunt can do
is lie — either by promoting an unproven idea to a "finding," or by declaring a
codebase "clean" after barely looking. This skill is engineered so a language model
running it **cannot** do either quietly. The discipline is enforced by scripts, not
by good intentions.

> **Status, stated honestly (because the skill demands it):** this is a strong
> hunting *discipline* with a *detection core that has not yet been shown to find a
> real vulnerability.* Across four real targets it has produced zero confirmed
> findings. That is reported here for the same reason the skill reports it in every
> hunt: absence of findings is not evidence of safety, and honesty about capability
> is the whole point. See [CHANGELOG.md](CHANGELOG.md) for the full arc.

## What it does

Given an authorized local clone, it runs a repeatable loop:

1. **Profile** the target and build a threat model.
2. **Map the attack surface** (`scripts/entrypoint_inventory.py`) — the actor-classified
   ingresses an attacker actually starts from (controllers, web-API routes, GraphQL
   resolvers, config-backend models), then **inventory sinks** (`scripts/sink_inventory.py`)
   for the leaf-level dangerous operations. Entry points are the surface; sinks are leaves.
3. **Trace taint** from ingress to sink; you may not claim attacker control you have
   not traced.
4. **Triage independently** — a second pass that does not see the first's reasoning.
5. **Gate mechanically** before anything is called a finding:
   - `verify_citations.py` — every `file:line` must resolve in the real tree
     (deterministic anti-hallucination).
   - `hunt_lint.py` — rejects incomplete evidence chains, hedged confirmations,
     ungated reports, **and any "the codebase is clean/hardened" conclusion.**
   - `coverage_ledger.py` — computes what % of the attack surface was actually
     examined; forbids an unearned negative.
6. **Payability gate** — three adversarial roles (engineer / triager / payer) decide
   if a report is real and reproducible before it is written.
7. **Report** — only gate-passed findings, in a strict one-title / one-impact /
   fully-reproducible-steps format.

## The enforcement scripts

Stdlib-only Python 3, read-only, no network. These are the difference between a
methodology and a suggestion.

| Script | Enforces | Fails on |
| --- | --- | --- |
| `entrypoint_inventory.py` | the real attack surface: actor-classified ingresses | — (generator) |
| `sink_inventory.py` | reproducible, coverage-honest leaf-sink scan | — (generator) |
| `verify_citations.py` | every `file:line` resolves in the real tree | hallucinated path / stale line |
| `hunt_lint.py` | evidence-chain completeness; no all-clear conclusions | any discipline violation |
| `coverage_ledger.py` | % of sink surface examined | unearned negative (under-explored) |
| `fix_completeness.py` | patch-diff: unwired guards + unpatched siblings in latest | — (worklist) |
| `isolated_proof_check.py` | whether a primitive needs a live instance, or is pure and provable locally | — (triage) |
| `hunt_shortlist.py` | ranked target queue: boosted > mutation-shaped > actor > class | — (queue) |
| `env_capabilities.py` | which interpreters exist, known before a candidate needs one | — (facts) |
| `leads_attribution.py` | what fraction of leads the scanner actually surfaced | — (metric) |
| `selfcheck.py` | package integrity (links, drift, overclaims) | broken package |

## Core doctrine (in `references/`)

- **[adversarial-mindset.md](references/adversarial-mindset.md)** — assume the bug is
  there; never conclude "clean"; earn every negative with a coverage number; the diff
  is one lead source, not the hunt; **sinks are leaves, entry points are the surface.**
- **[hunt-loop.md](references/hunt-loop.md)** — target via a ranked shortlist, check
  interpreter availability up front, loop bounded and incremental (not "loop until
  confident" — confidence is not evidence), stop on PASS / a named structural
  block / a round cap.
- **[verification-rubric.md](references/verification-rubric.md)** — the 0→3 evidence
  ladder; nothing is promoted on confidence or scanner severity alone.
- **[taint-path-protocol.md](references/taint-path-protocol.md)** — call-chain tracing,
  guard evaluation, cross-language edges, second-order taint.
- **[patch-diff-hunting.md](references/patch-diff-hunting.md)** — version-triplet mode:
  hunt incomplete fixes and unpatched siblings in the *latest* tree; n-day vs 0-day.
- **[payability-gate.md](references/payability-gate.md)** — would a triager pay for
  this report, right now, as written?
- **[expanded-attack-classes.md](references/expanded-attack-classes.md)** — the class
  checklist beyond the base sinks (agentic/LLM, CI/CD supply chain, IDOR/BOLA, cloud/IaC).

## Safety and scope

Authorized, defensive use only. Requires explicit authorization and a defined
repository/commit scope. Static-analysis-first; any execution is local, disposable,
network-denied, and resource-bounded. Never probe third-party infrastructure,
bypass access controls, persist, exfiltrate, or weaponize a candidate. Not for
unauthorized targets.

## Install

Claude Code:

```bash
git clone <this-repo> ~/.claude/skills/zero-day-repo-hunt
# restart Claude Code; invoke with /zero-day-repo-hunt
```

Codex: place under `~/.codex/skills/zero-day-repo-hunt` and invoke
`$zero-day-repo-hunt`.

## Honest limitations

- **Detection is regex-level.** Benchmarked at ~1.4–2.1× lift over random on known
  CVEs — it localizes a file, it does not follow dataflow. Real dataflow/AST analysis
  is the known next step, and it is not built yet.
- **Never independently rediscovered a known bug.** The one test that would prove the
  path — hide a known CVE, point the full loop at it, see if it reaches `confirmed` —
  has not been passed. See [benchmark/](benchmark/README.md).
- The scripts *measure and gate* a hunt; a human/model still does the reasoning.

This file says all of that on purpose. A security tool that oversells itself is the
first thing its own methodology would reject.
