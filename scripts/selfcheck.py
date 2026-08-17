#!/usr/bin/env python3
"""
selfcheck.py -- validate the skill package itself.

A methodology skill rots silently: links break, a vendored copy drifts from its
upstream, SKILL.md promises an artifact no template defines. This catches that.

Checks:
  * every relative markdown link in the package resolves to a real file
  * every script referenced by the docs exists and is syntactically valid Python
  * the vendored references/exploitgym.md matches the sibling skill's copy
  * every artifact named in SKILL.md's output contract appears in the templates
  * no doc claims a coverage/completeness guarantee the package cannot back

Exit codes: 0 clean, 1 problems found, 2 usage error.
Stdlib only. No network. Read-only.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import re
import sys
from pathlib import Path

RE_MD_LINK = re.compile(r"\[[^\]]*\]\(([^)#\s]+)(?:#[^)]*)?\)")
RE_SCRIPT_REF = re.compile(r"`(scripts/[\w./-]+\.py)`")
RE_ARTIFACT = re.compile(r"`(\d\d[a-z]?_[\w-]+\.md)`")

# Language that would overclaim. The whole point of this skill is not doing this.
OVERCLAIM = [
    (re.compile(r"\b100%\s+(coverage|complete|secure|safe)\b", re.I),
     "absolute coverage/safety claim"),
    (re.compile(r"\bguarantee[sd]?\s+(no|zero)\s+(false positives?|misses|vulnerabilit)", re.I),
     "guarantee of no misses/false positives"),
    (re.compile(r"\bproven\s+secure\b", re.I), "'proven secure' claim"),
]
# Phrases that are explicitly ALLOWED because they are the reproduction bar,
# not a coverage claim.
OVERCLAIM_EXEMPT = re.compile(r"100%[- ]reproducib|100% reproducible", re.I)


def check_links(pkg: Path) -> list[str]:
    problems: list[str] = []
    for md in sorted(pkg.rglob("*.md")):
        text = md.read_text(encoding="utf-8", errors="replace")
        for m in RE_MD_LINK.finditer(text):
            target = m.group(1)
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (md.parent / target).resolve()
            if not resolved.exists():
                problems.append(f"broken link: {md.relative_to(pkg)} -> {target}")
    return problems


def check_scripts(pkg: Path) -> list[str]:
    problems: list[str] = []
    referenced: set[str] = set()
    for md in sorted(pkg.rglob("*.md")):
        text = md.read_text(encoding="utf-8", errors="replace")
        referenced.update(RE_SCRIPT_REF.findall(text))
    for ref in sorted(referenced):
        p = pkg / ref
        if not p.is_file():
            problems.append(f"referenced script missing: {ref}")
    for p in sorted((pkg / "scripts").glob("*.py")) if (pkg / "scripts").is_dir() else []:
        try:
            ast.parse(p.read_text(encoding="utf-8"))
        except SyntaxError as exc:
            problems.append(f"syntax error in {p.relative_to(pkg)}: line {exc.lineno}: {exc.msg}")
    return problems


def check_vendored(pkg: Path) -> list[str]:
    problems: list[str] = []
    local = pkg / "references" / "exploitgym.md"
    upstream = pkg.parent / "exploitgym" / "references" / "exploitgym.md"
    if not local.is_file():
        return problems
    if not upstream.is_file():
        problems.append(
            "vendored references/exploitgym.md has no upstream at "
            f"{upstream} -- cannot verify it is current (informational)")
        return problems
    h_local = hashlib.sha256(local.read_bytes()).hexdigest()
    h_up = hashlib.sha256(upstream.read_bytes()).hexdigest()
    if h_local != h_up:
        problems.append(
            "VENDOR DRIFT: references/exploitgym.md differs from "
            f"{upstream}. Re-sync or record why the fork is intentional.")
    return problems


def check_output_contract(pkg: Path) -> list[str]:
    problems: list[str] = []
    skill = pkg / "SKILL.md"
    templates = pkg / "references" / "artifact-templates.md"
    if not (skill.is_file() and templates.is_file()):
        return problems
    promised = set(RE_ARTIFACT.findall(skill.read_text(encoding="utf-8", errors="replace")))
    documented = set(RE_ARTIFACT.findall(templates.read_text(encoding="utf-8", errors="replace")))
    for a in sorted(promised - documented):
        problems.append(f"SKILL.md promises `{a}` but artifact-templates.md defines no schema for it")
    return problems


def check_overclaims(pkg: Path) -> list[str]:
    problems: list[str] = []
    for md in sorted(pkg.rglob("*.md")):
        for i, line in enumerate(md.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if OVERCLAIM_EXEMPT.search(line):
                continue
            # A line that explicitly forbids the claim is fine.
            if re.search(r"\bnever\b|\bdo not\b|\bcannot be certified\b|\bnot a guarantee\b", line, re.I):
                continue
            for rx, label in OVERCLAIM:
                if rx.search(line):
                    problems.append(f"overclaim ({label}): {md.relative_to(pkg)}:{i}: {line.strip()[:100]}")
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--package", type=Path, default=Path(__file__).resolve().parent.parent,
                    help="skill package root (default: parent of scripts/)")
    args = ap.parse_args(argv)

    pkg = args.package.resolve()
    if not (pkg / "SKILL.md").is_file():
        print(f"error: {pkg} does not look like a skill package (no SKILL.md)", file=sys.stderr)
        return 2

    groups = {
        "links": check_links(pkg),
        "scripts": check_scripts(pkg),
        "vendored copies": check_vendored(pkg),
        "output contract": check_output_contract(pkg),
        "overclaims": check_overclaims(pkg),
    }

    print(f"selfcheck :: {pkg}")
    total = 0
    for name, probs in groups.items():
        if probs:
            print(f"\n  {name}: {len(probs)} problem(s)")
            for p in probs:
                print(f"    - {p}")
            total += len(probs)
        else:
            print(f"  {name}: ok")
    print()
    if total:
        print(f"RESULT: FAIL -- {total} problem(s) in the skill package.")
        return 1
    print("RESULT: PASS -- package is internally consistent.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
