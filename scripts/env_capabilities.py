#!/usr/bin/env python3
"""
env_capabilities.py -- know what you can prove before you start hunting.

Motivation: a real hunt reached a fully-traced, PURE-SHAPED candidate, generated
a correct Tier A harness per isolated-proof.md, and only THEN discovered no PHP
interpreter existed in the sandbox -- after three payability-gate rounds and a
fourth spent producing a harness it couldn't run. It fell back to a hand-translated
Python re-implementation and correctly refused to call that a PASS, flagging the
exact PHP-truthiness divergence risk (`"0"` is falsy in PHP). That fallback was
honest and well-reasoned, but it was also avoidable: the interpreter gap was
discoverable in one second at the start of the hunt, not after the budget was
already spent finding it out the hard way.

Run this in step 1 (scope) and record its output in `00_target_profile.md`. It
answers one question: for each interpreter/runtime this target's language needs,
is it available RIGHT NOW in this environment? That tells the hunt, before any
loop starts, whether Tier A proofs (see isolated-proof.md) can be executed
natively or only hand-traced -- so "no interpreter" is a known constraint from
minute one, not a surprise found mid-gate.

Exit codes: 0 always (this reports facts, it doesn't gate anything itself).
Stdlib only. No network.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys

# name -> (executable candidates, version flag)
INTERPRETERS: dict[str, tuple[list[str], str]] = {
    "php": (["php", "php8.3", "php8.2", "php8.1"], "--version"),
    "python3": (["python3", "python"], "--version"),
    "node": (["node", "nodejs"], "--version"),
    "ruby": (["ruby"], "--version"),
    "go": (["go"], "version"),
    "java": (["java"], "-version"),
    "dotnet": (["dotnet"], "--version"),
    "rustc": (["rustc"], "--version"),
    "docker": (["docker"], "--version"),  # last resort for Tier B/C, noted separately
}

# Which language a target's sink/entry-point inventory implies -> which
# interpreter matters most. Kept simple and easy to extend.
EXT_TO_INTERPRETER = {
    "php": "php", "py": "python3", "js": "node", "ts": "node", "jsx": "node",
    "tsx": "node", "rb": "ruby", "go": "go", "java": "java", "cs": "dotnet",
    "rs": "rustc",
}


def probe(names: list[str], flag: str) -> dict | None:
    for exe in names:
        path = shutil.which(exe)
        if not path:
            continue
        try:
            out = subprocess.run([exe, flag], capture_output=True, text=True, timeout=5)
            version = (out.stdout or out.stderr).splitlines()[0].strip() if (out.stdout or out.stderr) else ""
        except (OSError, subprocess.SubprocessError):
            version = ""
        return {"executable": exe, "path": path, "version": version}
    return None


def detect_primary_language(repo_ext_counts: dict[str, int] | None) -> str | None:
    if not repo_ext_counts:
        return None
    best = max(repo_ext_counts.items(), key=lambda kv: kv[1], default=(None, 0))
    return EXT_TO_INTERPRETER.get(best[0])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--primary-ext", help="dominant source extension of the target "
                    "(e.g. php, py, js) -- highlights the interpreter that matters most")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    results = {name: probe(names, flag) for name, (names, flag) in INTERPRETERS.items()}
    available = {k: v for k, v in results.items() if v}
    missing = [k for k, v in results.items() if not v]

    primary = EXT_TO_INTERPRETER.get(args.primary_ext) if args.primary_ext else None

    if args.json:
        print(json.dumps({
            "available": available, "missing": missing, "primary_interpreter": primary,
            "primary_available": bool(primary and primary in available),
        }, indent=2))
        return 0

    print("environment capabilities")
    print(f"  {'interpreter':<10} {'available':<10} version")
    for name in INTERPRETERS:
        v = results[name]
        print(f"  {name:<10} {'yes' if v else 'no':<10} {v['version'] if v else '-'}")
    print()
    if primary:
        if primary in available:
            print(f"  Target's dominant language ({args.primary_ext}) -> `{primary}` is "
                  f"AVAILABLE. Tier A/B proofs (isolated-proof.md) can be executed natively.")
        else:
            print(f"  Target's dominant language ({args.primary_ext}) -> `{primary}` is "
                  f"NOT AVAILABLE. Tier A proofs for this target can only be hand-traced "
                  f"(cross-language re-implementation), never natively executed, in this "
                  f"environment -- state this constraint in 00_target_profile.md NOW, not")
            print(f"  after a candidate is already blocked on it. A hand-trace is weaker")
            print(f"  evidence than native execution and must say so explicitly (see the")
            print(f"  language-truthiness-divergence caveat in isolated-proof.md).")
            if "docker" in available:
                print(f"  `docker` IS available -- a disposable, network-denied container with")
                print(f"  the real interpreter may close this gap; consider it before falling")
                print(f"  back to a hand-trace.")
    else:
        print("  Pass --primary-ext <ext> (e.g. --primary-ext php) to get a target-specific")
        print("  verdict on whether Tier A proofs can run natively.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
