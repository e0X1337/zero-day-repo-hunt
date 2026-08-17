# DiffHound and Semgrep Guidance

## DiffHound-style history analysis

Start with bounded Git history. Search commit subjects/bodies and patches for security signals such as `fix`, `security`, `CVE`, `patch`, `sanitiz`, `inject`, `XSS`, `SSRF`, `bypass`, overflow, UAF, authentication, authorization, parser, and deserialization. Preserve commit IDs and inspect the actual added/removed lines.

The basic worker pass records security-related logs and a limited patch sample. The deeper `hunting-upgrades.js` pass filters security/fix commits and generates follow-up hypotheses from:

- **incomplete or bypassable fixes:** a check narrows one path but not equivalent input, encoding, state, or error path;
- **unpatched siblings:** the same dangerous operation or abstraction is used by another caller not covered by the fix;
- **control-flow regressions:** ordering, return-value, cleanup, or error-handling changes violate a security invariant.

For each hypothesis identify the fixed invariant, the exact changed lines, the sibling/current implementation to compare, and a bounded way to falsify it. A security-themed commit is a lead, not evidence that the current revision is vulnerable.

## Semgrep analysis

`profiler.runSemgrepTaint()` locates Semgrep, normally runs a bounded `p/security-audit` ruleset, requests JSON, and records rule, severity, confidence, CWE, file/line, category, and taint status. It skips very large repositories by default when a run could hang or overwhelm resources. Findings are converted into hypotheses by `semgrepToHypotheses()` when severity/confidence merit follow-up.

Report:

1. executable/version and ruleset;
2. revision and included/excluded paths;
3. command outcome, duration, timeout, and errors;
4. each finding and exact source location;
5. mapping to a hypothesis and subsequent source verification.

Do not treat Semgrep silence as a clean bill of health when the language, rule, vulnerability class, generated/native code, runtime behavior, or excluded file is outside coverage. Conversely, a Semgrep match is not accepted until the current source, attacker control, guards, reachability, and impact are verified.

## Combining the signals

Use CVE/fix history, DiffHound, Semgrep, sink inventory, trust boundaries, and prior verdicts as independent prioritization signals. Strong evidence is convergent and source-cited; no single tool can establish exploitability. Preserve negative results and coverage failures so later hunts do not mistake missing analysis for refutation.

## Hard-target novelty generators

When obvious sinks are exhausted, inspect:

- recently changed code and fix-adjacent siblings;
- inferred invariants at state transitions and authorization decisions;
- parser/serializer or cross-language semantic differentials;
- TOCTOU and race windows;
- composition of individually safe operations;
- caller and instance enumeration around an interesting helper.

Each generator must still produce an explicit actor, entry point, violated property, citation, and falsification step.
