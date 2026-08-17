# Adversarial Mindset

This skill exists to hunt like an attacker who assumes the bug is there and has not
found it yet — not like an auditor looking for a reason to sign off. A real hunt
declared a 45,000-file codebase "hardened / no finding / clean" after examining
**0% of its own sink inventory**. That is the failure this document forbids. The
other references tell you how to *prove* a lead without overclaiming; this one tells
you how to *not quit early and not lie about coverage*.

## The one rule

**You may never conclude that a codebase is clean, hardened, secure, or
well-defended.** Those are not conclusions a hunt can reach. The strongest honest
negative is: *"no finding in the surface I examined, which was N% of the attack
surface."* `scripts/hunt_lint.py` fails any package that emits an all-clear, and
fails any negative hunt with no `08_coverage_ledger.md`. This is not a style
preference — a false all-clear is the most damaging output a hunt can produce,
because it tells the owner to stop looking.

## Assume-vulnerable prior

Start from "this code has an exploitable bug and my job is to find it or honestly
report how far I got," not "let me confirm it's fine." Every mature web codebase of
this size has latent vulnerabilities; the null hypothesis is *not* safety. When a
path looks defended, your next move is to attack the defense (encoding, order,
second entry point, error path), not to record it as clean and move on.

## Sinks are leaves; entry points are the surface

The deepest coverage trap this skill hit: the whole hunt orbited a regex *sink*
inventory, and on a real Magento target **8 of the 9 files where Adobe's CVEs were
actually fixed had zero sink hits** — while the sink inventory was padded with 68
hits of a vendored WYSIWYG editor's minified JS. A keyword regex finds leaf-level
dangerous calls (`exec`, `unserialize`); it does not find the framework glue —
controllers, web-API routes, GraphQL resolvers, admin blocks, config-backend
models — where authorization and input-handling bugs are assigned CVE numbers.

So start from `scripts/entrypoint_inventory.py`, not the sinks. An attacker begins
at an **ingress they can reach** and pushes inward; enumerate those ingresses,
classify them by the actor who can reach them, and hunt the **unauthenticated and
customer-reachable** rows first. The coverage ledger measures against this surface
precisely because sink coverage is a fiction: you can examine 100% of sinks and 0%
of where the bugs live. A hunt that never opened an entry-point file has not
started, regardless of how many sinks it cleared.

## Diff is a lead source, not the hunt

The single worst habit the failed run showed: it anchored entirely on the
p3→p4→p5 diff. A diff can only reveal incomplete fixes of *already-known* bugs. The
vulnerabilities that pay live in code that **did not change** — the code nobody has
looked at in years. "Diff-surface-complete" is a coverage claim about a rounding
error. Treat the diff as one of several lead generators, alongside:

- the full-tree sink inventory (process it — do not generate it and ignore it);
- the known-CVE-class checklist in [expanded-attack-classes.md](expanded-attack-classes.md);
- entry-point enumeration: every controller, GraphQL resolver, webapi route, CLI
  command, cron, plugin, and message consumer is an ingress until proven guarded;
- framework-specific sinks the regex scanner mislabels or misses (e.g. a scanner
  that flags 354 `->unserialize` JSON calls as "php deserialization" is noise;
  the real object-injection sink is bare `unserialize(`, which may be zero — check).

## Earn the negative

Before any no-finding conclusion, run `scripts/coverage_ledger.py` and put the
number in `08_coverage_ledger.md`. If coverage is low, the honest headline is
"under-explored," and the next action is to keep hunting the unexamined surface —
not to write a summary. A negative is a measurement, and an unmeasured negative is
just fatigue with a confident voice.

## Do not confuse "I proved it safe" with "I stopped looking"

The verification rubric is deliberately strict so you do not overclaim a finding.
That strictness must never flow backward into overclaiming *safety*. "I could not
build a PoC in this session" means the lead is unproven, not that the code is
secure. "The patch looked complete" for the three files you read says nothing about
the three hundred you did not. Keep the two ledgers separate: proof-of-finding is
strict; proof-of-safety is effectively unreachable and you should never assert it.

## When you genuinely find nothing

That is a legitimate outcome — say it honestly: *"Examined X% of the attack surface
(ledger attached); the highest-value unexamined surfaces are A, B, C; no finding in
what I examined; this is not a safety claim."* That sentence is powerful and true.
"The codebase is hardened" is neither.
