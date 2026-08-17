# Taint-Path Protocol

A sink inventory tells you where dangerous operations live. It does not tell you
whether an attacker can reach one. This protocol closes that gap. It is the
discipline that separates a grep hit from a finding, and it is where most
LLM-driven hunts fail: they see `exec(x)`, assume `x` is attacker-controlled, and
write a report.

The rule: **you may not claim attacker control you have not traced.**

## Iterative context refinement

Do not analyze a sink from a fixed window of surrounding lines. Trace outward in
rounds, requesting exactly the code you need next:

1. **Round 0 — anchor.** Read the sink and its enclosing function in full. Write
   down the parameter that reaches the dangerous operation. That parameter is the
   current *frontier*.
2. **Round N — expand the frontier.** For each frontier value, find every caller
   that supplies it (`grep` the function name; include indirect dispatch, route
   tables, decorators, DI registrations, event handlers, and reflection where the
   language allows it). Read each caller. The frontier becomes the values *those*
   callers pass.
3. **Terminate** when the frontier reaches one of:
   - a **trust boundary** (HTTP handler, message consumer, CLI arg, file parser,
     env var, plugin entry) → you have an ingress; record it;
   - a **constant or internally-derived value** → this path is not attacker
     controlled; record it and stop;
   - a **guard** that constrains the value (validation, allowlist, cast,
     canonicalization, authorization) → evaluate the guard, do not assume it works;
   - **an unresolvable edge** (dynamic dispatch you cannot pin down, a framework
     internal you have not read) → this is `COVERAGE_FAILED` for that path. Say so.
     Do not fill the gap with a plausible guess.

Record the round count. A path traced in one round is weaker evidence than one
traced to a real handler in four.

## The path record

Every candidate carries an explicit path, not a narrative:

```
INGRESS   POST /api/v1/docs/import        routes/docs.py:88   (unauthenticated)
  -> arg  payload["template"]              routes/docs.py:94
  -> call render_template(tpl)             services/render.py:31
  -> call _compile(tpl, unsafe=True)       services/render.py:57
SINK      Template(tpl).render()           services/render.py:63
GUARDS    none found on this path; validate_template() exists at
          services/render.py:20 but is only called from the CLI path (cli.py:44)
```

Every arrow is a line you actually read. If you cannot fill an arrow, the record
is a candidate with a named missing edge — never a confirmed finding.

## Guard evaluation

A guard on the path does not end the analysis. For each guard ask:

- **Order** — does it run before the sink on *this* path, or only on a sibling path?
- **Completeness** — does it constrain every input that reaches the sink, or one field?
- **Semantic match** — does it validate the property that matters? A length check
  does not stop injection; an `isalnum()` check does not stop path traversal if the
  value is later URL-decoded.
- **Transform-after-check** — is the value decoded, normalized, concatenated, or
  re-parsed *after* validation? This is the single most productive question in the
  whole protocol.
- **Bypassable encoding** — double encoding, unicode normalization, null bytes,
  case, alternate separators, integer overflow/truncation.
- **Failure mode** — what happens when the guard throws or returns an error? Does
  the caller proceed anyway?

Before writing "no validation exists," re-read the file and grep the codebase for
the value's name and the sink's name. Absence claims are the easiest thing to get
wrong and the most damaging to a report's credibility.

## Cross-boundary and cross-language edges

Taint does not stop at a language boundary; your trace usually does. Explicitly
mark and handle:

- FFI / native extension calls (Python C-ext, JNI, cgo, Node N-API, WASM)
- serialization hops (JSON/protobuf/msgpack across a queue or RPC)
- template and query builders that re-parse a string
- shell-outs where quoting is the only barrier
- ORM escape hatches (`raw`, `literal`, `unsafe`)
- config and IaC values that become runtime behavior

At each of these, either continue the trace on the other side or declare
`COVERAGE_FAILED` for the crossing. Silently stepping over one and still claiming
end-to-end control is the most common way a confident report turns out wrong.

## Second-order and stored taint

A value that is written now and read later is still attacker-controlled. Trace:
database writes read back into a sink, cache and session entries, log lines
consumed by another job, file uploads later parsed, message-queue payloads,
and LLM outputs later fed into a sink (see the agentic classes in
[expanded-attack-classes.md](expanded-attack-classes.md)). Record the write path
and the read path as separate legs of the same chain.

## Negative results are results

When a trace terminates in "not attacker controlled" or "guard is effective,"
write it down with the citation. That is a `NO_FINDING` with evidence, and it is
worth more to the next hunt than silence. A path you abandoned without recording
will be re-traced from scratch by the next run.

## Handoff

A completed path record feeds directly into the ExploitGym ladder in
[exploitgym.md](exploitgym.md): INGRESS and the arrows become the chain, the sink
becomes the primitive, and the guard analysis is what makes the impact claim
survive [payability-gate.md](payability-gate.md). Verify every citation in the
record with `scripts/verify_citations.py` before the record leaves discovery.
