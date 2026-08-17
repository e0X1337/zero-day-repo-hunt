# External Bug Report Writer

Use only for an item that has passed [payability-gate.md](payability-gate.md). Produces a single, standalone, shareable file — separate from the internal `0X_*.md` hunt artifacts — meant to be read by someone with no other context.

## Trigger

"Create `report-<unique-id>.md` for this bug that has one good title, one paragraph executive summary, one paragraph impact, and manual steps to reproduce that are 100% reproducible."

## Filename

`report-<unique-id>.md`, saved next to the other hunt artifacts. Generate `<unique-id>` as `<YYYYMMDD>-<short-kebab-slug-of-the-bug>` (e.g. `report-20260814-idor-invoice-download.md`). Use a distinct slug per finding so filenames never collide within a hunt; if two findings would produce the same slug, append `-2`, `-3`, etc.

## Required structure

```markdown
# <One good title>

## Executive Summary
<Exactly one paragraph. What the issue is, where it lives, who is affected, in plain language a non-specialist reader can follow.>

## Impact
<Exactly one paragraph. The concrete, proven consequence — not the theoretical worst case. State the privilege/boundary crossed and what an attacker actually gains, grounded in what was verified, not assumed.>

## Steps to Reproduce
1. <Exact starting state: account/role, URL, or command — no unstated assumptions>
2. <Exact action: request/route/function/input, verbatim>
3. <Expected (secure) behavior vs. observed (actual) behavior>
4. ...
```

Every reproduction step must be literally followable by someone who has never seen the code. If a step depends on something not in evidence (e.g. a deployment fact), stop and say so instead of inventing it — do not ship a report with a reproduction gap.

## Title rules

- Names the vulnerability class and the concrete location (endpoint, function, file) — not a generic phrase like "Security Issue Found."
- No severity adjectives ("Critical", "Devastating") in the title — let the impact paragraph carry that.

## Non-negotiable rule

Do not generate this file for anything that hasn't cleared [payability-gate.md](payability-gate.md) with all "yes" answers. If asked to write one anyway, say why it isn't ready and point back to the gate's fix-it list instead of producing a weak report.
