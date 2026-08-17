# Expanded Attack-Class Checklist

Use this alongside the base sink inventory in [workflow.md](workflow.md#3-target-profile-and-sink-inventory) and SKILL.md step 3. It exists because a fixed category list will always lag the field; treat it as a living checklist to re-run against, not a guarantee that every class is covered. When a hunt surfaces a security-relevant class not listed here, add it here rather than treating the omission as evidence of completeness.

## Classes not explicit in the base sink inventory

### Agentic / LLM system classes (when the target embeds or calls an LLM)
Map to OWASP Agentic Security Initiative (ASI01–ASI10) and standard LLM app risks:
- prompt injection (direct, and indirect via tool/document/web output)
- excessive agency / unconfirmed high-impact tool calls
- tool/plugin permission boundary violations
- memory or context poisoning across sessions/users
- system prompt or credential extraction
- insecure output handling (LLM output fed unsanitized into a downstream sink)
- model/tool selection or routing manipulation

### CI/CD and supply chain (beyond a generic "CI/CD" sink search)
- untrusted input reaching `run:`/expression contexts (GitHub Actions expression injection)
- `pull_request_target` or other cross-fork checkout of untrusted code
- unpinned third-party actions/images (tag vs. digest), missing provenance/SLSA checks
- artifact and cache poisoning between jobs/workflows
- secrets exposure via logs, forked-PR workflows, or third-party actions
- dependency confusion / typosquatting / build-script (`postinstall`, etc.) tampering

### Authorization specifics (beyond generic "auth/session/crypto")
- IDOR / BOLA (object-level authorization missing on an otherwise authenticated route)
- mass assignment / over-posting into privileged fields
- privilege escalation via role, claim, or scope confusion
- multi-tenant boundary crossing (cross-tenant object access)

### Business logic and concurrency
- TOCTOU / race conditions across individually-safe operations — cross-reference [diffhound-semgrep.md](diffhound-semgrep.md#hard-target-novelty-generators)
- workflow/state-machine step-skipping or replay
- quantity/price/limit manipulation, double-spend-style logic

### Cloud and infrastructure (when the repo contains IaC or deployment config)
- cloud metadata SSRF (e.g. `169.254.169.254`) reachable from an application sink
- overly broad IAM policies or role-assumption paths defined in-repo
- public-by-default storage/queue configuration in Terraform/CloudFormation/Kubernetes manifests

### Protocol-specific
- GraphQL: introspection exposure, missing field-level authorization, batching/aliasing abuse
- OAuth/OIDC: redirect URI validation, state/PKCE handling, token audience confusion
- mobile/IPC: exported components, deep-link handling, insecure local storage (only when the repo is mobile)

## Depth extension: exploit/PoC work

The base workflow stays static/manual-proof by default per [verification-rubric.md](verification-rubric.md#safe-execution-posture). If a hunt is explicitly authorized for deeper proof work (patch diffing against upstream, a bounded local fuzz/crash-triage harness), apply the bundled ExploitGym method in [exploitgym.md](exploitgym.md) while preserving local-only, network-disabled, resource-bounded proof boundaries. The standalone `$exploitgym` skill remains available for focused reviews, but the combined workflow does not depend on it.

## Honesty note

This checklist was assembled from a comparative review of publicly documented vulnerability-hunting skills/tools (bug-bounty, pentest, and repo-auditing projects) as of 2026-08-14, plus standard OWASP taxonomies. It closes the specific gaps that review surfaced. It cannot be certified complete — new vulnerability classes and attack surfaces appear continuously. Report which classes were actually checked and which were out of scope or unsupported for the target; never report "100% coverage" as a conclusion drawn from this file.
