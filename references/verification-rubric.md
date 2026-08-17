# Verification and Acceptance Rubric

Use this rubric after discovery and before calling a result confirmed. It is intentionally conservative: a useful candidate with a clear missing proof link is better than an overclaimed vulnerability.

## Evidence ladder

| Level | Meaning | Minimum evidence |
| --- | --- | --- |
| 0 — lead | Interesting signal only | sink, keyword, tool match, or intuition |
| 1 — candidate | Concrete but incomplete | current source citation plus plausible attacker-controlled path or violated invariant; one or more links remain unverified |
| 2 — reproducible candidate | Local/manual reproduction is deterministic and harmless | exact input/value, route/function/command, current citations, and observed security-relevant behavior in an authorized fixture |
| 3 — confirmed/accepted | Review-ready finding | external attacker ingress, primitive, reachable chain, realistic impact, no effective defense, non-duplicate status, and reproducibility or a documented safe reason execution is unnecessary |

Do not promote a level merely because a model assigns high confidence or a scanner reports high severity.

### Patch-diff addendum (version-triplet targets)

A vendor security patch is a labeled answer key, and it changes how these levels
apply. Do **not** collapse a vendor-confirmed fixed bug to `NO_FINDING` merely
because you could not build a live PoC — the vendor already confirmed it was real
by shipping the fix. Classify instead:

- `N_DAY_FIXED` — mechanism understood and cited; the latest tree fully fixes it.
  Out of scope, never a report. Keep it as intelligence about the vulnerable pattern.
- `INCOMPLETE_FIX` / `UNPATCHED_SIBLING` (Level 1 candidate, minimum) — a concrete
  path or sibling call site in the **latest** tree still reaches the primitive the
  patch tried to close. This is the only payable outcome in this mode; carry it to
  the payability gate. See [patch-diff-hunting.md](patch-diff-hunting.md).

The trap to avoid: re-confirming n-days in the old trees and reporting that as a
completed hunt. Ten fixed n-days is zero findings.

## Required checks

### Threat model and boundary

- Who controls the input and through what exact interface?
- What privilege does that actor have before and after the path?
- Is the operation intentionally available to an admin, trusted module, build job, or peer with equivalent authority?
- Is the claimed impact a new security boundary crossing, or merely same-trust behavior?

### Source and reachability

- Read the current revision, not only a historical snippet.
- Cite the ingress, transformation, sink/primitive, relevant guards, and impact path.
- Follow wrappers, callers, feature flags, configuration, build/runtime conditions, error paths, and sibling implementations as needed.
- Confirm the code is in a relevant production path; label test, example, benchmark, generated, and CI-only code.

### Defense and novelty

- Search for validation, normalization, authorization, canonicalization, escaping, resource limits, locking, transactionality, and error handling.
- Re-read before claiming a check is absent.
- Compare current code with relevant CVE/security fixes and prior accepted/refuted findings.
- Deduplicate by root cause and affected boundary, not just title or file.

### Reproduction

A manual/local proof must name the concrete input/value, exact route/function/command, deterministic mechanism, expected security property, and citations to code actually read. Do not fill missing deployment or artifact details with assumptions. If a proof would require unsafe live interaction, stop at candidate and state the authorization/safety blocker.

**Before declaring a proof blocked on "no live instance," check whether it needed one.** A real hunt sat blocked for three rounds on that exact excuse for a candidate that was, on inspection, a pure function over a data object. Run `scripts/isolated_proof_check.py --file <path> --method <name>` first. See [isolated-proof.md](isolated-proof.md) for the tier ladder (pure in-process → local bootstrap → full live instance) and match the proof to what the primitive actually needs, not to the most expensive tier by default.

## Verdict guidance

- `NO_FINDING`: the reviewed path is adequately defended or the claimed impact is contradicted by source.
- `COVERAGE_FAILED`: the relevant code/tool/runtime was not available or the path could not be assessed; do not use it as a refutation.
- `NEEDS_DEFENSE_CITATION`: a claim may be valid but the analyst has not checked the current guard or relevant caller.
- `DUPLICATE` / `CROSS_SCAN_REFUTED`: an existing finding or a higher-quality prior analysis covers/refutes the same root cause in the same revision/scope.
- `SEVERITY_GATED`: a real weakness may exist but does not meet the task's impact/acceptance threshold; retain evidence and uncertainty.
- `candidate`: plausible and source-grounded but one or more required links remain unproven.
- `confirmed/accepted`: all Level 3 checks pass and the result is within authorized scope.

## Safe execution posture

Static/manual reasoning is the default. If the local implementation provides an opt-in harness, require explicit authorization, a disposable clone/temp directory, network denial, wall-clock/CPU/memory bounds, limited rounds, and harmless inputs. The newer llamaIQ controls include `LLAMAIQ_HARNESS=1` plus timeout/memory/round/finding limits; manual POC simulation is separately opt-in (`LLAMAIQ_POC_PROOF=1`). Treat the older CursedIQ shell-interpolated Docker runner as legacy and do not copy it. Stop on crashes, hangs, unexpected writes, or scope expansion.
