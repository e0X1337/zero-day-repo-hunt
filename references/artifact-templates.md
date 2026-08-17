# Hunt Artifact Templates

Use these as compact schemas. Keep the artifacts auditable: report commands/tools and scope, cite evidence, and distinguish observed facts, hypotheses, and unresolved assumptions.

## Common header

```markdown
# <Artifact title>

- Target: <repository/path and revision>
- Scope/authorization: <authorized scope>
- Generated: <UTC timestamp>
- Coverage: <tools, exclusions, failures, truncation>
```

## `00_target_profile.md`

Include:

```markdown
## Architecture
- Type/pattern: ...
- Frameworks/runtimes: ...
- Languages and LOC: ...
- Domain/business context: ...

## Threat model
- External actors: ...
- Assets: ...
- Trust boundaries: ...
- Primary threats: ...

## Attack surface
- Network/API: ...
- Parsers/file formats: ...
- CLI/jobs/plugins/CI: ...
- Native/FFI/serialization: ...

## Adaptive budget
- Depth/rounds: ...
- Reason for adjustment: ...
```

## `00b_sink_inventory.md`

Use one record per useful sink or a clearly labeled category table:

```markdown
## <Category> — <total count; displayed count>
| File:line | Sink type | Production/test/CI | Evidence |
| --- | --- | --- | --- |
| `src/a.js:42` | path operation | production? | `...short excerpt...` |
```

Cover memory safety; command/code execution; SQL/NoSQL; XSS/rendering; eval/dynamic execution; filesystem/path; SSRF/HTTP; auth/session/crypto; serialization/deserialization; and CI/CD/GitHub Actions as relevant to the languages. Do not label every match exploitable.

## `00c_prior_intelligence.md`

Summarize accepted findings, candidates, verdict index, cleared/refuted sinks, and prior strategy. Include scan identifiers/revisions and the reason a prior result is or is not reusable.

## `01_cve_intelligence.md` / `01b_package_advisories.md`

For each advisory, include identifier, source URL or database, affected package/version range, current revision/package evidence, severity when available, fixed version/commit, and a “current-code comparison” note. State “no data”, “tool unavailable”, or “not applicable” explicitly.

## `02_diffhound_analysis.md`

```markdown
## Security-related history
| Commit | Date | Files | Security signal | Relevance |
| --- | --- | --- | --- | --- |

## Patch observations
- Removed/added checks: <citations>
- Changed validation or parser behavior: <citations>
- Sibling call sites to compare: ...

## Follow-up hypotheses
- <bounded, source-grounded hypothesis and exact files/greps>
```

## `02b_semgrep_analysis.md`

Report Semgrep version/ruleset, scope, findings, rule/severity/confidence/CWE, file/line, category, taint status, and errors/timeouts. If no finding is written, explain whether it was a clean run or unsupported/omitted coverage; silence is never a universal safety claim.

## `02c_trust_boundaries.md` / `02d_delta_scan.md`

List each boundary or changed-code item with source citation, actor/data crossing it, expected invariant, observed checks, and follow-up. For delta scans include base selection and changed files/functions.

## `03_hunter_attack_plan.md`

Use:

```markdown
### PRIORITY 1: <short title>
**LIKELIHOOD: 1-10/10**
**CLASS: <slug>**

**REASON:**
<attacker, path, missing invariant, and impact with citations>

**POC:**
<safe local/manual reproduction approach; exact route/function/command; no invented deployment facts>
```

For a consciously deprioritized class:

```markdown
### SKIP: <class>
**REASON:** <bounded evidence and residual uncertainty>
```

## `04_triager_review.md`

```markdown
### MISSED 1: <title>
**CLASS: <slug>**
**LIKELIHOOD: 1-10/10**

**APPROACH:**
<entry point, evidence, and safe reproduction>

### PRIORITY 1 REASSESSED: <title>
**LIKELIHOOD: 1-10/10**
<why the score changed, what is proven, and what remains>
```

## `06_hypotheses.md` and `05_final_strategy.md`

`06_hypotheses.md` is a sorted, bounded list (normally at most 15) of extracted hypothesis records: title, confidence/likelihood, class, statement/reason, files/lines/greps, POC/approach, and origin (`Semgrep`, hunter, triager, DiffHound, invariant, race, etc.). Put high-confidence Semgrep-derived hypotheses first only when they remain source-grounded.

`05_final_strategy.md` orders the hypotheses and gives intelligence counts such as LOC, sink count, CVE/advisory count, security-patch count, coverage failures, and unresolved assumptions. It is a plan, not a declaration that all listed hypotheses are vulnerabilities.

## `07_payability_review.md`

One record per item that reached the gate in [payability-gate.md](payability-gate.md). The slug must match the eventual `report-<unique-id>.md` so `scripts/hunt_lint.py` can join them; the linter refuses to accept a report with no PASS entry here.

```markdown
## <bug-slug>

- Isolation: <isolated invocation | self-assessment (isolation unavailable)>
- verify_citations.py: <PASS/FAIL, N citations>
- hunt_lint.py: <PASS/FAIL, N violations>

| Role | Triage it? | Reproduce it? | Pay for it? |
| --- | --- | --- | --- |
| Product engineer | yes/no | yes/no | yes/no |
| Security team / triager | yes/no | yes/no | yes/no |
| Payer | yes/no | yes/no | yes/no |

**Gate: PASS | FAIL**

**What weakens this report:**
- <specific missing link, with the citation it should have had>

**To reach payable quality:**
- <concrete step>
```

A `FAIL` record stays in the artifact. The history of what was rejected and why is the most reusable output a hunt produces.

## `08_coverage_ledger.md`

Required whenever a hunt reaches no report. Paste the output of `scripts/coverage_ledger.py` and state the honest headline: production sink files examined vs total, the coverage %, and the highest-value surfaces still unexamined. If coverage is below the bar, the conclusion is "under-explored," not "no finding." Never present "diff-surface-complete" as a coverage figure — give the sink-surface percentage. See [adversarial-mindset.md](adversarial-mindset.md).

## `report-<unique-id>.md`

External-facing, one per passed finding. Format and rules in [bug-report-writer.md](bug-report-writer.md). Not part of the internal numbered set and never written before a PASS exists above.
