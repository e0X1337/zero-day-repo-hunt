#!/usr/bin/env python3
"""
fix_completeness.py -- turn a vendor patch into the two questions that actually matter.

Motivation: on the Magento p3/p4/p5 triplet, the skill located essentially every
patched CVE in the diff, then reached NO_FINDING on all of them. It failed for a
structural reason this script fixes: when you hold (vulnerable, fixed) trees, the
fixed bug is an n-day and is not the target. The only payable target is

    * a NEW validation primitive the patch shipped but never WIRED UP
      (the guard exists, the vulnerable path is still unprotected in latest), or
    * a SIBLING call site of the same dangerous operation the patch did NOT touch.

Both are one-grep questions. The skill wrote "not run this session" next to both.
This runs them mechanically.

Given --old (vulnerable) and --new (fixed) trees, for each changed source file it:
  1. extracts guard/validation calls and new methods the fix ADDED (patch-as-oracle);
  2. for every new primitive, checks whether it has a caller in the NEW tree
     -> zero callers = "shipped but unwired: still-unpatched path may remain";
  3. for every dangerous operation the fix guarded, finds sibling call sites of the
     same operation elsewhere in the NEW tree and flags ones with no nearby guard
     -> candidate unpatched sibling.

Output is a ranked worklist of candidate incomplete-fixes in the LATEST tree --
exactly the 0-day-shaped leads, with the n-days filtered out.

Exit codes: 0 ok, 2 usage/IO error. Stdlib only. No network. Read-only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

# What an added line that INSTALLS a guard tends to look like, across languages.
GUARD_ADD = re.compile(
    r"(throw\s+new|\bthrow\b"
    r"|is_uploaded_file|realpath|basename|preg_match|escapeshellarg|htmlspecialchars"
    r"|->validate\w*|->isValid\w*|->filter\w*|->assert\w*|->check\w*"
    r"|startsWith|endsWith|allowlist|denylist|sanitiz|canonicaliz|normaliz)",
    re.IGNORECASE,
)

# A newly-added callable that may be a hardening primitive. Only PUBLIC/PROTECTED
# methods qualify: a new `private` helper is called via $this-> within its own
# file by construction, so "no external caller" is expected and not a signal.
# (An earlier version flagged every private helper -- 5 false positives on the
# Magento Catalog fix alone.) A bare `function name(` with no visibility keyword
# (JS/Python/Go) is treated as externally callable.
NEW_METHOD = re.compile(
    r"\b(?:(?P<vis>public|protected)\s+(?:static\s+)?function|function|def|fn|func)\s+"
    r"(?P<name>[a-zA-Z_]\w{3,})\s*\(",
)
PRIVATE_METHOD = re.compile(r"\bprivate\s+(?:static\s+)?function\s+([a-zA-Z_]\w{3,})\s*\(")

# Dangerous operations worth sibling-hunting when a fix guards one of them.
SINKS = [
    "unserialize", "simplexml_load_string", "file_get_contents", "fopen", "readfile",
    "include", "require", "exec", "system", "passthru", "eval", "extractall",
    "move_uploaded_file", "copy", "rename", "unlink", "curl_exec", "createElement",
    "innerHTML", "dangerouslySetInnerHTML", "child_process", "execSync",
]

CODE_EXT = {"php", "js", "ts", "tsx", "jsx", "py", "rb", "go", "java", "rs"}
SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "generated",
             "var", "pub", ".turbo", "cjs", "esm"}
IS_TEST = re.compile(r"(^|/)(tests?|Test|__tests__|spec|_files|fixtures?)(/|\.|$)", re.I)


@dataclass
class Lead:
    kind: str            # unwired-primitive | unpatched-sibling
    where: str
    detail: str
    severity: int        # rough rank, higher = look first
    evidence: list[str] = field(default_factory=list)


def module_key(rel: str) -> str:
    """Coarse module identity for a repo-relative path.

    A file that is 'new in latest' is only a PATCH if its module already existed
    in old. If the whole module is absent from old, the file is a different
    product (e.g. Magento MSI / a third-party extension installed only in p5),
    and file-presence diffing over it compares products, not patch levels --
    which is pure noise. This key lets us tell the two apart.
    """
    parts = rel.replace("\\", "/").split("/")
    if len(parts) >= 3 and parts[0] == "app" and parts[1] == "code":
        return "/".join(parts[:4])          # app/code/<Vendor>/<Module>
    return "/".join(parts[:2])              # coarse fallback


def rel_files(root: Path) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            ext = fn.rsplit(".", 1)[-1].lower() if "." in fn else ""
            if ext in CODE_EXT:
                p = Path(dp) / fn
                out[str(p.relative_to(root))] = p
    return out


def added_lines(old: Path | None, new: Path) -> list[str]:
    """Lines present in new but not in old (order-insensitive, cheap)."""
    new_lines = new.read_text(encoding="utf-8", errors="replace").splitlines()
    if old is None or not old.is_file():
        return new_lines
    old_set = set(old.read_text(encoding="utf-8", errors="replace").splitlines())
    return [ln for ln in new_lines if ln not in old_set]


def count_callers(new_index: dict[str, Path], name: str, defining_rel: str) -> list[str]:
    """Files in the new tree that CALL `name`, including same-file callers.

    Same-file wiring counts: a new public method reached only by a sibling method
    in its own class is still wired. We exclude only the definition line itself.
    """
    hits: list[str] = []
    # Must match call syntax `->name(`, `.name(`, `name(` -- do NOT exclude a
    # leading `>`/`.`; those ARE the call operators. The define-line filter below
    # keeps the definition itself from counting as its own caller.
    call = re.compile(r"\b" + re.escape(name) + r"\s*\(")
    define = re.compile(r"\bfunction\s+" + re.escape(name) + r"\s*\(")
    for rel, p in new_index.items():
        if IS_TEST.search(rel):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for ln in text.splitlines():
            if call.search(ln) and not define.search(ln):
                hits.append(rel)
                break
    return hits


def sibling_sites(new_index: dict[str, Path], sink: str, guarded_rel: str) -> list[str]:
    """Other production files calling the same sink, with no guard token nearby."""
    out: list[str] = []
    call = re.compile(r"(?<![\w>])" + re.escape(sink) + r"\s*\(", re.IGNORECASE)
    for rel, p in new_index.items():
        if rel == guarded_rel or IS_TEST.search(rel):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        for i, ln in enumerate(lines):
            if call.search(ln):
                window = "\n".join(lines[max(0, i - 4): i + 5])
                if not GUARD_ADD.search(window):
                    out.append(f"{rel}:{i + 1}")
                    break
    return out


def analyze(old_root: Path, new_root: Path, changed: list[str] | None,
            max_siblings: int, target_index: dict[str, Path] | None = None,
            old_target_index: dict[str, Path] | None = None,
            allow_new_modules: bool = False,
            excluded_out: list[str] | None = None) -> list[Lead]:
    # `new_index`/`old_index` are the FULL trees -- caller and sibling searches
    # must see the whole codebase, because a fix in module A is routinely wired
    # from module B (this is exactly what defeated the manual H-2 check: the
    # caller of isValidPath lived in Catalog, not in Filter). `target_index` is
    # the possibly-subtree-scoped set of CHANGED files we actually analyze.
    old_index = rel_files(old_root)
    new_index = rel_files(new_root)
    t_new = target_index if target_index is not None else new_index
    t_old = old_target_index if old_target_index is not None else old_index

    if changed:
        targets = [c for c in changed if c in t_new]
    else:
        # Auto: files that are new, or whose bytes differ between the trees.
        targets = []
        for rel, p in t_new.items():
            op = t_old.get(rel)
            if op is None:
                targets.append(rel)
            else:
                try:
                    if p.stat().st_size != op.stat().st_size or \
                       p.read_bytes() != op.read_bytes():
                        targets.append(rel)
                except OSError:
                    targets.append(rel)

    # Drop files whose MODULE is absent from old -- new product, not a patch.
    # (This is the H-5 scoping fix, mechanized: p4 had 0 Inventory modules, p5
    # had 74, so diffing them produced 15 phantom "unwired primitive" leads.)
    if not allow_new_modules:
        old_modules = {module_key(r) for r in old_index}
        kept = []
        for rel in targets:
            if rel in old_index or module_key(rel) in old_modules:
                kept.append(rel)
            elif excluded_out is not None:
                excluded_out.append(rel)
        targets = kept

    leads: list[Lead] = []
    seen_methods: set[str] = set()

    for rel in targets:
        if IS_TEST.search(rel):
            continue
        new_p = t_new[rel]
        old_p = t_old.get(rel)
        adds = added_lines(old_p, new_p)
        if not adds:
            continue
        add_blob = "\n".join(adds)
        private_names = set(PRIVATE_METHOD.findall(add_blob))

        # (2) New primitives -> are they wired up in latest?
        for m in NEW_METHOD.finditer(add_blob):
            name = m.group("name")
            # Skip private helpers: same-file-by-construction, not a wiring signal.
            if name in seen_methods or name in private_names or \
               name in {"__construct", "function"}:
                continue
            # Only bother with names that read like a guard.
            if not re.search(r"valid|check|filter|sanitiz|verif|assert|allow|safe|path|escap",
                             name, re.I):
                continue
            seen_methods.add(name)
            callers = count_callers(new_index, name, rel)
            if not callers:
                leads.append(Lead(
                    kind="unwired-primitive",
                    where=f"{rel} :: {name}()",
                    detail=(f"fix introduced `{name}()` but NO caller exists in the latest "
                            f"tree. Either dead code, or the vulnerable path it should guard "
                            f"is still unprotected in latest -- open the path and confirm."),
                    severity=9,
                    evidence=[f"defined in {rel}", "callers found: none"],
                ))
            else:
                leads.append(Lead(
                    kind="wired-primitive",
                    where=f"{rel} :: {name}()",
                    detail=(f"`{name}()` is wired to {len(callers)} caller(s): "
                            f"{', '.join(callers[:3])}. Verify EVERY attack path reaches one "
                            f"of them; an unguarded call site is the incomplete-fix lead."),
                    severity=4,
                    evidence=callers[:6],
                ))

        # (3) Sink the fix guarded -> unpatched siblings elsewhere in latest?
        for sink in SINKS:
            if re.search(r"(?<![\w>])" + re.escape(sink) + r"\s*\(", add_blob, re.I) and \
               GUARD_ADD.search(add_blob):
                sibs = sibling_sites(new_index, sink, rel)
                if sibs:
                    leads.append(Lead(
                        kind="unpatched-sibling",
                        where=f"{sink}() guarded in {rel}",
                        detail=(f"the fix added a guard around `{sink}()` here, but "
                                f"{len(sibs)} other production call site(s) of `{sink}()` "
                                f"in latest have no guard nearby -- candidate unpatched "
                                f"siblings the patch missed."),
                        severity=8,
                        evidence=sibs[:max_siblings],
                    ))

    order = {"unwired-primitive": 0, "unpatched-sibling": 1, "wired-primitive": 2}
    leads.sort(key=lambda l: (order.get(l.kind, 9), -l.severity))
    return leads


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--old", required=True, type=Path, help="vulnerable (pre-fix) tree")
    ap.add_argument("--new", required=True, type=Path, help="fixed (latest) tree -- hunt target")
    ap.add_argument("--changed", type=Path,
                    help="optional file listing changed relative paths (one per line); "
                         "omit to auto-derive by comparing the trees")
    ap.add_argument("--subtree", default="",
                    help="restrict to a relative subtree, e.g. app/code/Magento/Catalog")
    ap.add_argument("--max-siblings", type=int, default=8)
    ap.add_argument("--allow-new-modules", action="store_true",
                    help="do NOT exclude files whose module is absent from --old "
                         "(default excludes them: they are new products, not patches)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    for label, root in (("--old", args.old), ("--new", args.new)):
        if not root.is_dir():
            print(f"error: {label} {root} is not a directory", file=sys.stderr)
            return 2

    changed = None
    if args.changed:
        changed = [l.strip() for l in args.changed.read_text().splitlines() if l.strip()]

    # Caller/sibling search always spans the FULL trees. --subtree only narrows
    # which CHANGED files we analyze, never which files can satisfy a caller.
    target_index = None
    old_target_index = None
    if args.subtree:
        sub_new = args.new / args.subtree
        sub_old = args.old / args.subtree
        if not sub_new.is_dir():
            print(f"error: --subtree {sub_new} is not a directory", file=sys.stderr)
            return 2
        target_index = {str((args.new / args.subtree / Path(k).relative_to(args.subtree)) if False else k): v
                        for k, v in rel_files(sub_new).items()}
        # rel_files returns paths relative to sub_new; re-key to be relative to new root
        target_index = {f"{args.subtree}/{k}": v for k, v in rel_files(sub_new).items()}
        old_target_index = {f"{args.subtree}/{k}": v for k, v in rel_files(sub_old).items()} \
            if sub_old.is_dir() else {}

    excluded: list[str] = []
    leads = analyze(args.old, args.new, changed, args.max_siblings,
                    target_index=target_index, old_target_index=old_target_index,
                    allow_new_modules=args.allow_new_modules, excluded_out=excluded)

    if args.json:
        print(json.dumps({"excluded_new_module_files": len(excluded),
                          "leads": [l.__dict__ for l in leads]}, indent=2))
        return 0

    print(f"fix-completeness :: old={args.old.name} new={args.new.name}"
          + (f" subtree={args.subtree}" if args.subtree else ""))
    if excluded:
        mods = sorted({module_key(e) for e in excluded})
        print(f"  excluded {len(excluded)} file(s) in {len(mods)} module(s) absent from "
              f"{args.old.name} -- new products, not patches (use --allow-new-modules to keep).")
        for mk in mods[:6]:
            print(f"    - {mk}")
        if len(mods) > 6:
            print(f"    ... and {len(mods) - 6} more")
        print()
    unwired = [l for l in leads if l.kind == "unwired-primitive"]
    sibs = [l for l in leads if l.kind == "unpatched-sibling"]
    print(f"  candidate incomplete-fix leads: {len(unwired)} unwired primitive(s), "
          f"{len(sibs)} unpatched-sibling group(s)")
    print()
    if not leads:
        print("  No incomplete-fix leads. Either the patch is clean, or the changed set")
        print("  was empty. This is NOT proof the latest tree is safe -- see the rubric.")
        return 0
    for l in leads:
        if l.kind == "wired-primitive":
            continue
        print(f"  [{l.kind}] {l.where}")
        print(f"      {l.detail}")
        for e in l.evidence[:6]:
            print(f"        - {e}")
        print()
    print("Each lead is a CANDIDATE in the latest tree, not a finding. Open the cited")
    print("path, confirm attacker reachability, then run verify_citations.py + the")
    print("payability gate. n-days already fixed in latest are out of scope by design.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
