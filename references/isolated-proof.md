# Isolated Proof Tiers

This exists because a real hunt found a fully-traced, source-verified logic bug —
a validation guard (`isAddressComplete()`) that deterministically returns `false`
and skips a required-field check under specific empty-field input — and it sat
blocked for **three consecutive payability-gate rounds**, every round citing the
same single gap: *"no captured HTTP execution against a live instance."* The
method in question touches no database, no network, no session, no filesystem. It
is a pure function of a data object. It could have been proven or refuted with a
disposable, ten-line, no-server script in seconds — fully inside the skill's own
safe-execution posture — and nobody tried, because nothing told the hunter a live
instance was not the only available proof tier.

**Do not default to "I need a live instance."** Match the proof to what the
primitive actually needs. Run `scripts/isolated_proof_check.py --file <path>
--method <name>` before writing "requires live execution" as a gap — it is a
mechanical check, not a judgment call, and it tells you which tier applies.

## The tiers, cheapest first

### Tier A — Pure in-process proof (no bootstrap, no DB, no network)

Applies when the claimed primitive is a pure function/method: input in, output
out, no I/O. `isolated_proof_check.py` verdicts this `PURE-SHAPED` when the
method and its local call chain touch no database/ORM, network/HTTP, filesystem,
global/static state, environment variable, or DI/service-locator call.

Harness shape: construct the minimal input object directly (`new`, a literal
dict/struct, a mock satisfying only the interface the method reads from — never
the framework's real DI container), call the method, assert the output. No
network, no disk writes outside a scratch temp dir, no framework bootstrap.
Language examples:

```php
// PHP: a pure validator/guard method on a data object.
$address = new \Magento\Quote\Model\Quote\Address();
$address->setCountryId('US'); $address->setRegionId(0);
$address->setFirstname(''); $address->setLastname('');
$address->setCity(''); $address->setTelephone('');
// call the target method via Reflection if it's private, exactly as cited
$ref = new ReflectionMethod($service, 'isAddressComplete');
$ref->setAccessible(true);
var_dump($ref->invoke($service, $address)); // observe the exact claimed return
```

```python
# Python: same idea -- construct the object, call the pure method, assert.
from mymodule import is_address_complete
addr = Address(country_id="US", firstname="", lastname="", city="", telephone="")
assert is_address_complete(addr) is False
```

This tier is **sufficient reproduction** for Level 2/3 per
[verification-rubric.md](verification-rubric.md)'s "or a documented safe reason
execution is unnecessary" clause — a pure, deterministic function IS that
documented safe reason once its purity is shown, not merely asserted.

### Tier B — Local bootstrap, still no network/DB

Applies when the primitive needs real framework wiring (a real DI container, a
real class graph) but not a live server or database — e.g. a service class
constructed through the actual bootstrap with an in-memory/sqlite/fixture
backing store instead of the target's real DB. More expensive than Tier A, still
fully disposable/network-denied/bounded per
[verification-rubric.md](verification-rubric.md#safe-execution-posture).

### Tier C — Full live instance (DB + HTTP)

Only when the primitive itself cannot manifest without runtime state a mock
cannot stand in for: a session/auth flow, a race condition, an actual HTTP
request/response cycle, a persisted row read back by a second process. This is
the tier the failed hunt defaulted to for a Tier A candidate. Reserve it for
primitives that are genuinely impure — `isolated_proof_check.py` verdicts
`IMPURE` and names the exact external-state marker when this tier is required.

## Using this at the payability gate

Before writing "no live instance available" as a disqualifier in
[payability-gate.md](payability-gate.md):

1. Run `isolated_proof_check.py` on the cited primitive.
2. If `PURE-SHAPED`: attempt the Tier A harness. A candidate is not blocked on
   "no live instance" when a live instance was never the requirement — attempting
   and failing to write the harness is a real gap; not attempting it is not.
3. If `IMPURE`: the named markers tell you exactly what a harness would need to
   fake (a stub HTTP client, a fixture DB row) before deciding Tier C is truly
   required, rather than assuming it up front.

A candidate that reaches `PURE-SHAPED` and still has no attempted Tier A proof in
the write-up should be sent back for that proof before the gate rules on it —
that is now the correct disqualifier, not "no live instance," when the tool says
a live instance was never needed.
