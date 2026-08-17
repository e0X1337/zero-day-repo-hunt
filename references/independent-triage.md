# Independent Triage

## The problem this fixes

Telling one model to "now act as a triager" does not produce a second opinion. It
produces the same model, holding the same context, with a new label — and it will
tend to ratify the reasoning it just generated. Persona-switching inside a single
context is theatre, not review. Every self-review step in this skill is subject to
that failure, and it is the weakest link in an otherwise strict evidence chain.

## The fix: context isolation

Triage runs as a **separate invocation that cannot see the hunt's reasoning.**

Give the triager:

- the target source tree (read access);
- the candidate record: verdict, class, path record, citations, claimed impact;
- the prior-verdict index, if one exists.

Withhold from the triager:

- the hunter's narrative, confidence score, and ranking;
- how exciting the finding seemed;
- how much effort went into producing it;
- any Semgrep/tool severity label attached to it.

The triager's job is not to agree or disagree with an argument. It is to
**re-derive the conclusion from source** and report what it finds. If it cannot
reconstruct the path from the citations alone, that is a finding about the report.

## Triager mandate

For each candidate, answer from source only:

1. **Re-trace.** Follow the path record's arrows in the actual tree. Does each edge
   exist? Use [taint-path-protocol.md](taint-path-protocol.md).
2. **Attack the ingress.** Is the entry point genuinely reachable by the claimed
   actor, or does it require authentication, a flag, an admin role, or a
   deployment the evidence does not establish?
3. **Hunt for the guard the hunter missed.** Search the codebase for validation of
   this value by every name it travels under. Middleware, decorators, framework
   defaults, and reverse-proxy config count.
4. **Challenge the boundary.** Is this a privilege crossing, or same-trust
   behavior dressed up as one? An admin doing admin things is not escalation.
5. **Look for what was not looked at.** Which entry points, sibling call sites, or
   classes did the hunt not cover? Missing coverage is reportable.
6. **Check novelty.** Is this a duplicate by root cause, already-refuted, or
   already fixed upstream?

## Output

```
TRIAGE: <UPHELD | DOWNGRADED | REFUTED | COVERAGE_FAILED>
RE-DERIVED: <yes | no -- could not reconstruct from citations alone>
BROKEN EDGES: <arrows that do not exist in source, with citations>
GUARDS FOUND: <defenses the hunt missed, with citations>
BOUNDARY: <is the claimed crossing real>
MISSED SURFACE: <entry points/classes not covered by the hunt>
REVISED VERDICT: <verdict + confidence, independent of the hunter's>
```

A `DOWNGRADED` or `REFUTED` outcome is a successful triage, not a failed hunt.
The purpose is to be wrong here, cheaply, instead of in front of the maintainer.

## When true isolation is unavailable

If the run cannot spawn an isolated invocation, say so in
`04_triager_review.md` rather than pretending the pass was independent. Then apply
the strongest partial mitigation available:

- re-read every cited file **before** re-reading the hunter's argument;
- write the re-derivation first, and only then compare it to the original claim;
- treat any conclusion you cannot reach from source alone as unsupported.

Record which mode was used. A triage pass whose independence is unknown should not
be cited as if it were a second opinion.
