# Benchmark Results

## Run 1 — 2026-08-14 — axios CVE corpus (scanner recall only)

**What was measured:** whether `scripts/sink_inventory.py` surfaces the location
of a known CVE at the last revision that still contained it.

**What was NOT measured:** end-to-end hunt precision. Ground truth here was built
by reading the fix-commit diffs, so the same operator cannot then run a blind
hunt on these targets. Any precision number from this run would be contaminated.
That measurement still requires an operator who has not seen these diffs.

### Corpus

| Target | CVE | Pre-fix commit | Vulnerable file |
| --- | --- | --- | --- |
| axios-cve-2024-39338 | CVE-2024-39338 | `07a661a` | `lib/helpers/isAbsoluteURL.js` |
| axios-cve-2023-45857 | CVE-2023-45857 | `7d45ab2` | `lib/adapters/xhr.js` |
| axios-proto-pollution-ssrf | — | `7b3369a` | `lib/adapters/http.js` |

Ground truth read from `git show <fix_commit>`; vulnerable line numbers taken
from the diff hunk headers, not from advisory prose.

### Result before pattern fixes

**0 / 3.** The scanner produced zero hits in all three vulnerable files.

Root causes, each a real gap:
- the SSRF pattern used Go-style `http.Get`/`http.Post` and had nothing for
  Node's `http.request` / `https.request` / `follow-redirects`;
- there were **no prototype-pollution patterns at all**;
- there was nothing for URL-validation helpers (`isAbsoluteURL`, `combineURLs`),
  the parser-differential class the 2024 CVE belongs to.

### Result after pattern fixes

**3 / 3 at line level (±5 lines) — and the number is close to meaningless.**

| File | Lines | Hits in file | % of file within ±5 of a hit | Lift over random |
| --- | --- | --- | --- | --- |
| `isAbsoluteURL.js` | 15 | 5 | 73% | **1.4×** |
| `xhr.js` | 258 | 41 | 71% | **1.4×** |
| `http.js` | 1226 | 138 | 47% | **2.1×** |

Lift is how much better the scanner does than flagging a random line in the same
file. At 1.4–2.1× it is barely better than chance: the flaw is "localized" mostly
because 47–73% of the file was flagged.

Worse, at file level the socketPath flaw (`http.js:793`) was **not** flagged at
all — 138 hits in that file and none on the vulnerable line. The ±5-line window
credited it only because of hit density.

### Honest conclusion

Recall went 0/3 → 3/3 and **precision got worse in the process**. Total hits per
target rose from 366/340/861 to 1033/971/538. The pattern additions bought recall
by flagging more, which is the cheapest and least valuable way to buy it.

A regex scanner appears to be near its ceiling here. Localizing a flaw inside a
1200-line file at 2× lift is not useful to an analyst. Meaningful improvement
needs dataflow/AST analysis — the thing Vulnhuntr and RepoAudit actually do —
not more patterns.

**Do not cite this run as evidence the skill finds vulnerabilities.** It shows the
scanner can be made to flag the right file, at a noise cost that makes the signal
weak. That is the honest state.

## Reproducing

```bash
git clone --filter=blob:none https://github.com/axios/axios.git /tmp/bench/axios
cd /tmp/bench/axios && git checkout 07a661a2a6b9092c4aa640dcc7f724ec5e65bdda
python3 scripts/sink_inventory.py --repo . --rev 07a661a \
  --out /tmp/out.md --exclude tests docs sandbox examples --max-per-category 100000
grep -E '^\| `lib/helpers/isAbsoluteURL.js:' /tmp/out.md
```
