#!/usr/bin/env python3
"""
isolated_proof_check.py -- can this be proven without a live instance?

Motivation: a real hunt reached a fully-traced, deterministically-verified logic
bug (Magento QuoteAddressValidationService::isAddressComplete() -- an input-
validation guard that returns false and skips required-field checks under a
specific empty-field combination) and was blocked for THREE consecutive
payability-gate rounds by "no captured HTTP execution against a live Magento
instance." The method under scrutiny is a PURE function over a plain data
object: no DB, no network, no framework bootstrap, no session. It could have
been proven or refuted with a ~10-line disposable script in seconds -- fully
inside the skill's own safe-execution posture (disposable, network-denied,
bounded, harmless). Nobody attempted it because nothing in the skill told the
hunter that a live server was not the only available proof tier.

This script is that missing check. It extracts the target method -- and, one
hop out, any private/local helper methods it calls in the same file -- and
flags whether the merged body touches external state: database/ORM calls,
HTTP/network clients, filesystem I/O, global/static registries or singletons,
environment variables, or a DI/service-locator lookup. If none of those appear,
the method is PURE-SHAPED: a local, isolated, no-server proof is almost
certainly sufficient and should be attempted BEFORE declaring a candidate
blocked on "no live instance." If markers ARE found, they are named with line
numbers, so the hunter knows exactly what a harness would need to fake or avoid.

This does not execute anything -- it is a static heuristic that tells you which
proof tier to reach for. See references/isolated-proof.md for the tiers and how
to write the actual disposable harness once this says PURE-SHAPED.

Exit codes: 0 pure-shaped, 1 impure/mixed, 2 usage/not-found. Stdlib only. No network.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# Markers of external/impure state, deliberately broad and cross-language.
# Grouped so the report can say WHAT kind of dependency was found.
IMPURE_MARKERS: list[tuple[str, str]] = [
    ("database/ORM", r"->query\(|->fetch|->save\(\)|->load\(|SELECT\s|INSERT\s|UPDATE\s|"
                     r"\bPDO\b|getConnection\(\)|ResourceModel|EntityManager|\.execute\(|"
                     r"\.query\(|cursor\(\)|session\.query|db\.(get|set|query)|Model::"),
    ("network/HTTP", r"curl_|file_get_contents\(['\"]https?:|Guzzle|HttpClient|->request\(|"
                     r"\bfetch\(|axios\.|requests\.(get|post)|urlopen|socket\.|http\.request|"
                     r"\.send\(\)|WebApiClient"),
    ("filesystem", r"\bfopen\(|\bfwrite\(|file_put_contents|readFile|writeFile|"
                   r"\bopen\([^)]*['\"][wra]\b|Filesystem::|DirectoryList"),
    ("global/static state", r"Registry::|ObjectManager::getInstance\(\)|"
                            r"\bstatic\s+\$\w+\s*=|Session::|\$GLOBALS|singleton\(\)|"
                            r"getInstance\(\)"),
    ("environment", r"getenv\(|\$_ENV|\$_SERVER|os\.environ|process\.env"),
    ("DI/service locator", r"ObjectManagerInterface|->create\(['\"]|Container::get\("),
]

# How to find "def/function NAME(...) { body }" per language family, and how a
# call to another method looks so we can follow one hop.
BRACE_LANG_EXT = {"php", "js", "ts", "tsx", "jsx", "java", "go", "cs", "rs", "c", "cpp", "h"}
PY_EXT = {"py"}


def compiled_markers():
    return [(name, re.compile(pat)) for name, pat in IMPURE_MARKERS]


def extract_brace_method(text: str, name: str) -> tuple[str, int] | None:
    """Find `function NAME(...) {` / `NAME(...) {` and return (body, start_line)."""
    sig = re.compile(
        r"(?:function\s+" + re.escape(name) + r"\s*\([^)]*\)[^{;]*\{"
        r"|\b" + re.escape(name) + r"\s*\([^)]*\)\s*(?::\s*\w[\w<>\[\],\s|?]*)?\s*\{)"
    )
    m = sig.search(text)
    if not m:
        return None
    start = m.end() - 1  # position of the opening brace
    depth = 0
    i = start
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                body = text[m.start():i + 1]
                line = text.count("\n", 0, m.start()) + 1
                return body, line
        i += 1
    return None


def extract_py_method(text: str, name: str) -> tuple[str, int] | None:
    lines = text.splitlines()
    pat = re.compile(r"^(\s*)def\s+" + re.escape(name) + r"\s*\(")
    for i, ln in enumerate(lines):
        m = pat.match(ln)
        if not m:
            continue
        indent = len(m.group(1))
        j = i + 1
        body_lines = [ln]
        while j < len(lines):
            if lines[j].strip() == "":
                body_lines.append(lines[j])
                j += 1
                continue
            cur_indent = len(lines[j]) - len(lines[j].lstrip())
            if cur_indent <= indent:
                break
            body_lines.append(lines[j])
            j += 1
        return "\n".join(body_lines), i + 1
    return None


def find_local_calls(body: str, exclude: str) -> set[str]:
    """Names that look like calls to a sibling method in the same file/class."""
    calls = set()
    for m in re.finditer(r"(?:this->|self->|self\.|this\.)([A-Za-z_]\w{2,})\s*\(", body):
        if m.group(1) != exclude:
            calls.add(m.group(1))
    return calls


def extract(text: str, name: str, ext: str) -> tuple[str, int] | None:
    if ext in PY_EXT:
        return extract_py_method(text, name)
    return extract_brace_method(text, name)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", required=True, type=Path)
    ap.add_argument("--method", required=True, help="the target function/method name")
    ap.add_argument("--depth", type=int, default=2, help="how many hops of local calls to follow")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    if not args.file.is_file():
        print(f"error: {args.file} not found", file=sys.stderr)
        return 2

    ext = args.file.suffix.lstrip(".").lower()
    text = args.file.read_text(encoding="utf-8", errors="replace")

    found = extract(text, args.method, ext)
    if not found:
        print(f"error: could not locate method/function '{args.method}' in {args.file}", file=sys.stderr)
        print("       (heuristic extraction failed -- verify the name, or this signature "
              "shape isn't supported yet)", file=sys.stderr)
        return 2

    root_body, root_line = found
    merged = {args.method: (root_body, root_line)}
    frontier = find_local_calls(root_body, args.method)
    seen = {args.method}
    for _ in range(max(0, args.depth - 1)):
        nxt: set[str] = set()
        for name in frontier:
            if name in seen:
                continue
            seen.add(name)
            hit = extract(text, name, ext)
            if hit:
                merged[name] = hit
                nxt |= find_local_calls(hit[0], name)
        frontier = nxt
        if not frontier:
            break

    markers = compiled_markers()
    hits: list[tuple[str, str, str, int]] = []  # (method, category, line-text, line-no)
    for mname, (body, start_line) in merged.items():
        for i, ln in enumerate(body.splitlines()):
            for cat, rx in markers:
                if rx.search(ln):
                    hits.append((mname, cat, ln.strip()[:100], start_line + i))

    # Calls detected in the root method that we couldn't extract in this file --
    # likely inherited/interface/external. Note as an honest gap, not a false PURE.
    unresolved = find_local_calls(root_body, args.method) - merged.keys()

    is_pure = not hits

    if args.json:
        import json
        print(json.dumps({
            "file": str(args.file), "method": args.method,
            "methods_analyzed": list(merged.keys()),
            "pure_shaped": is_pure,
            "impure_markers": [{"method": m, "category": c, "line": ln, "text": t}
                              for m, c, t, ln in hits],
            "unresolved_calls": sorted(unresolved),
        }, indent=2))
        return 0 if is_pure else 1

    print(f"isolated-proof check :: {args.file}::{args.method}")
    print(f"  methods analyzed (this + {len(merged) - 1} local call(s), depth={args.depth}): "
          f"{', '.join(merged)}")
    if unresolved:
        print(f"  unresolved calls (not found in this file -- likely inherited/interface/"
              f"external, not analyzed): {', '.join(sorted(unresolved))}")
    print()
    if is_pure:
        print("  VERDICT: PURE-SHAPED.")
        print("  No database, network, filesystem, global-state, or DI-lookup marker found in")
        print("  this method or its local call chain. A live instance is very likely NOT")
        print("  required to prove this primitive -- attempt an isolated, disposable")
        print("  construct-and-call harness (see references/isolated-proof.md) BEFORE")
        print("  declaring the candidate blocked on 'no live instance.'")
        if unresolved:
            print(f"  Caveat: {len(unresolved)} call(s) above were not resolved in this file --")
            print("  verify they are also pure (e.g. read from an interface/base class) before")
            print("  trusting this verdict fully.")
    else:
        print(f"  VERDICT: IMPURE -- {len(hits)} external-state marker(s) found:")
        for m, cat, t, ln in hits[:15]:
            print(f"    [{cat}] {args.file.name}:{ln} (in {m}) -- {t}")
        if len(hits) > 15:
            print(f"    ... and {len(hits) - 15} more")
        print()
        print("  A local/disposable environment that provides the touched dependency (a fake")
        print("  DB row, a stubbed HTTP client, a temp file) may still avoid a full live")
        print("  instance -- but a pure in-process call is not enough on its own.")
    return 0 if is_pure else 1


if __name__ == "__main__":
    sys.exit(main())
