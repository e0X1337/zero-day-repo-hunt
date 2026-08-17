# Repository Hunt Workflow

This is the reusable behavior extracted from the `llamaIQ` and `CursedIQ` implementations. It is a methodology reference, not a requirement to run those projects or contact a live target.

## 1. Scanner lifecycle

The newer `llamaIQ` flow is orchestrated approximately as follows:

1. `scanner.js` accepts the target and configuration, creates a timestamped hunt directory, and initializes `findings/`, `accepted/`, and `strategy/` output areas.
2. It records scan metadata in SQLite, forks `hunt-worker.js`, relays phase/activity/finding/verdict/completion events, and loads prior findings, strategy, and verdict intelligence.
3. `hunt-worker.js` runs profiling, intelligence collection, strategy generation, hypothesis extraction, source verification, deduplication, acceptance gating, and optional proof. It writes strategy artifacts as phases complete.
4. Later analysis can revisit trust boundaries, invariants, differential behavior, race opportunities, compositions, callers, and instances. Those passes should be bounded and should not silently turn static ideas into confirmed findings.

The exact implementation may omit an artifact when its data source is unavailable. The report should record that limitation.

## 2. Source-map to behavior

| Component | Responsibility | Reusable behavior |
| --- | --- | --- |
| `profiler.js` | Clone/profile target; detect languages/frameworks/architecture; count LOC; inventory sinks; run Semgrep; detect trust boundaries | Build an evidence map before asking for hypotheses; increase budgets for large, systems-language, or difficult targets |
| `cve-fetcher.js` | Query NVD, GitHub advisories/GHSA, OSV, and package/repository metadata | Correlate ecosystem/package identity with relevant CVEs, advisories, and fix commits |
| `hunt-worker.js` | Coordinate reports, prompts, source loading, verification, dedupe, and verdicts | Keep discovery separate from proof; cite the current source and persist negative/coverage outcomes |
| `hunting-upgrades.js` | Deep DiffHound, race/composition/instance analysis, feedback weighting, model selection, ExploitGym prompts | Generate novel but testable hypotheses from patches, invariants, and trust-boundary crossings |
| `exec-harness.js` (newer `llamaIQ`) | Optional local proof harness | Only opt in for authorized disposable code; deny network and impose time/memory/round limits |

## 3. Target profile and sink inventory

`profiler.generateProfile()` and `formatProfileReport()` produce `00_target_profile.md`. Include architecture/type/patterns, frameworks, languages and LOC, business/domain context, threat level/model, primary threats, attack surface, sink counts, trust boundaries, and the adaptive budget.

`buildSinkInventory()` produces `00b_sink_inventory.md`. Search language-aware patterns, then retain useful entries with:

- category and sink type;
- file and line;
- a short source snippet;
- an indication of whether the location is production, test, example, generated, or CI code when known.

Group by category and cap displayed entries per category if output is large, but preserve total counts and say that display truncation occurred. A sink is a prioritization signal, not a vulnerability: prove attacker control, guards, reachability, and impact later.

## 4. Prior intelligence and CVEs

When prior scans exist, write `00c_prior_intelligence.md` with accepted findings, candidates, compact verdict index, cleared/refuted sinks, and strategy summaries. Group verdicts into accepted, candidate, and refuted/no-finding/coverage-failed. Use it to avoid duplicate accepted findings, deprioritize high-confidence cleared sinks, revisit unresolved candidates, and focus on unexplored surfaces.

`cve-fetcher.js` detects ecosystems and package names from the clone and queries, where permitted, NVD keyword/CPE search, GitHub repository/global advisories, OSV package queries, and OSV commit queries. Write `01_cve_intelligence.md` with sources, dates, target/ecosystems, relevant CVEs/advisories, affected ranges, fixes, and a comparison task for current code. `npm audit --json` may produce `01b_package_advisories.md` for a repository with `package.json`; record tool failure or unavailable credentials rather than fabricating results.

CVE presence is not proof that the current revision is vulnerable. Compare the fixing commit and affected code; CVE absence is not proof of safety.

## 5. Strategy and verification loop

The worker gives the hunter the profile, sinks, intelligence, security-history patches, file tree, Semgrep hypotheses, trust boundaries, prior results, cleared surface, and optional delta scan. The hunter returns ranked priorities with likelihood, class, reason, and a concrete safe POC/approach. A triager independently reassesses likelihood, missed vectors, overlap, and reproduction.

The verification loop then:

1. optionally pre-screens and rejects malformed or unsupported ideas;
2. loads cited files and relevant sink windows;
3. rejects hallucinated/nonexistent paths;
4. performs deep source analysis and challenges high-confidence `NO_FINDING` results;
5. extracts structured findings and deduplicates within and across scans;
6. verifies sinks, guards, production reachability, callers, and relevant configuration;
7. checks CVE collisions, current fixes, Semgrep corroboration, trust boundaries, and attack preconditions;
8. applies confidence/tier and acceptance gates;
9. saves candidate/accepted artifacts and only then considers bounded local proof;
10. may run later bounded evolution, race, differential, composition, and caller-instance passes.

Typical verdicts are `PRE-SCREEN_REJECTED`, `HALLUCINATED_FILES`, `COVERAGE_FAILED`, `NO_FINDING`, `NEEDS_DEFENSE_CITATION`, `SEVERITY_GATED`, `DUPLICATE`, `CROSS_SCAN_REFUTED`, candidate, and confirmed/accepted.

## 6. llamaIQ versus CursedIQ

`CursedIQ/lib/hunting-upgrades.js` contains an older Docker-oriented execution-proof implementation with language build strategies for JavaScript/TypeScript, Python, Rust, Go, and C. It constructs shell-interpolated Docker commands and should be treated as legacy, not as a default safety pattern.

The newer `llamaIQ` path removed the old default Docker sandbox. Manual POC simulation is citation-locked and disabled by default; the optional execution harness is also opt-in. The safe default is static/manual proof, with local execution only when explicitly authorized and sandboxed. When porting the methodology, preserve this newer safety posture rather than copying the legacy runner.

## 7. Optional fresh-commit analysis

Enable only when a focused delta is useful (`freshCommits === true`, `freshCommits === "1"`, or `LLAMAIQ_FRESH_COMMITS=1`). Select an explicit base, a bounded date such as `30d`, the latest tag, or a documented fallback range. Compare changed files/functions and ask whether the delta introduced regressions, missing checks, new reachability, violated invariants, or sibling call sites missed by a fix.
