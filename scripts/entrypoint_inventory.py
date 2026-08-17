#!/usr/bin/env python3
"""
entrypoint_inventory.py -- map the attack SURFACE, not the leaf sinks.

This exists because analyzing a real Magento hunt proved the sink inventory is the
wrong map. Of the nine files that Adobe's APSB26-49 CVEs were fixed in, EIGHT had
zero hits in the deterministic sink inventory -- while that inventory was 68 hits
of a vendored WYSIWYG editor's minified JS, plus jQuery and lockfiles. A keyword
regex finds leaf-level dangerous calls; it does not find the framework glue
(controllers, web-API routes, GraphQL resolvers, admin blocks, config backend
models) where authorization and input-handling CVEs actually get assigned.

An attacker does not start at a sink. They start at an INGRESS -- a route they can
reach -- and push inward. This script enumerates those ingresses and, critically,
labels each with the ACTOR who can reach it (unauthenticated / customer / admin),
because the payable bugs are the ones an external or low-privilege actor can hit.

Emits `00a_entrypoint_inventory.md`. Every entry point is an ingress until proven
guarded -- that is the point, and the coverage ledger should measure against this
surface, not (only) against the sink inventory.

Exit codes: 0 ok, 2 usage/IO error. Stdlib only. No network. Read-only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

# Each rule: (class, actor, filename/path regex, optional content regex, note)
# actor is the DEFAULT reachability; refine per-hit where the path tells us more.
PHP_RULES = [
    ("admin-controller", "admin",
     r"/Controller/Adminhtml/.*\.php$", None,
     "admin-authenticated HTTP action (ACL-gated, but ACL gaps are a CVE class)"),
    ("storefront-controller", "unauth/customer",
     r"/Controller/(?!Adminhtml/).*\.php$", None,
     "storefront HTTP action -- reachable pre-auth unless the action gates itself"),
    ("graphql-resolver", "unauth/customer",
     r"/Model/Resolver/.*\.php$|GraphQl/.*Resolver.*\.php$",
     r"implements\s+ResolverInterface|function\s+resolve\s*\(",
     "GraphQL resolver -- unauthenticated unless it checks context->getUserId()"),
    ("webapi-route", "varies",
     r"/etc/webapi\.xml$", None,
     "REST/SOAP route table -- read <resources> for the ACL on each <route>"),
    ("config-backend-model", "admin",
     r"/Model/Config/Backend/.*\.php$", None,
     "processes admin config input on save -- the Fedex/USPS SSRF CVEs lived here"),
    ("message-consumer", "varies",
     r"/etc/(queue_consumer|communication)\.xml$", None,
     "async message consumer -- input crosses a trust boundary via the queue"),
    ("plugin-interceptor", "varies",
     r"/etc/(di|adminhtml/di|frontend/di|webapi_rest/di|graphql/di)\.xml$",
     r"<plugin\b", "DI plugins -- around/before/after wrap another class's methods"),
    ("observer", "varies",
     r"/etc/(events|adminhtml/events|frontend/events)\.xml$", None,
     "event observers -- run on dispatched events, some carry attacker data"),
    ("cli-command", "local",
     r"/Console/Command/.*\.php$", None,
     "CLI command -- local actor, lower priority unless run by a privileged job"),
    ("cron-job", "system",
     r"/etc/crontab\.xml$", None,
     "scheduled job -- attacker-influenced only via the data it processes"),
]

# Generic (non-Magento) ingress heuristics, so this is not Magento-only.
GENERIC_CONTENT = [
    ("http-route", "unauth/customer",
     r"@app\.(route|get|post|put|delete)|@router\.(get|post|put|delete)"
     r"|app\.(get|post|put|delete|use)\s*\(|router\.(get|post|put|delete)\s*\("
     r"|@(Get|Post|Put|Delete|RequestMapping|GetMapping|PostMapping)\b"
     r"|http\.HandleFunc|mux\.Handle|\.route\(",
     "declared HTTP route / handler"),
    ("graphql-generic", "unauth/customer",
     r"buildSchema|makeExecutableSchema|@Resolver\b|gql`|type\s+Query\b",
     "GraphQL schema / resolver"),
    ("event-handler", "varies",
     r"addEventListener\(|\.on\(['\"]|messageHandler|onMessage",
     "event / message handler"),
]

CODE_EXT = {"php", "py", "js", "ts", "tsx", "jsx", "go", "java", "rb"}
SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "generated",
             "var", "pub", ".turbo", "cjs", "esm", "lib/web"}
IS_TEST = re.compile(r"(^|/)(tests?|Test|__tests__|spec|_files|fixtures?|Mftf)(/|\.|$)", re.I)
# Vendored front-end that pollutes any inventory -- never an app entry point.
VENDORED = re.compile(r"lib/web/(hugerte|jquery|requirejs|prototype|underscore|legacy-build)"
                      r"|\.min\.js$|swagger-ui", re.I)


@dataclass
class Entry:
    cls: str
    actor: str
    path: str
    line: int
    note: str
    evidence: str = ""


@dataclass
class Result:
    root: str
    entries: list[Entry] = field(default_factory=list)
    files_scanned: int = 0


def compile_rules():
    php = [(c, a, re.compile(pr), re.compile(cr) if cr else None, n)
           for c, a, pr, cr, n in PHP_RULES]
    gen = [(c, a, re.compile(cr), n) for c, a, cr, n in GENERIC_CONTENT]
    return php, gen


def refine_actor(cls: str, rel: str, snippet: str) -> str:
    """Only called for the two 'unauth/customer' classes; sharpen the default."""
    low = (rel + " " + snippet).lower()
    if cls == "storefront-controller":
        # A storefront controller that implements the customer-account guard is
        # customer-only; otherwise treat as pre-auth (the dangerous default).
        if "requirescustomer" in low or "\\customer\\account" in low or "account/login" in low:
            return "customer"
        return "unauth"
    if cls == "graphql-resolver":
        if "getuserid" in low or "getextensionattributes" in low or "currentuser" in low:
            return "customer (checks context)"
        return "unauth (no visible context check)"
    return "unauth/customer"


def scan(root: Path) -> Result:
    php_rules, gen_rules = compile_rules()
    res = Result(root=str(root))
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        rel_dir = str(Path(dp).relative_to(root))
        if "lib/web" in rel_dir.replace("\\", "/"):
            continue
        for fn in files:
            fp = Path(dp) / fn
            rel = str(fp.relative_to(root)).replace("\\", "/")
            if VENDORED.search(rel) or IS_TEST.search(rel):
                continue
            ext = fn.rsplit(".", 1)[-1].lower() if "." in fn else ""
            is_xml = fn.endswith(".xml")
            if ext not in CODE_EXT and not is_xml:
                continue
            res.files_scanned += 1

            # Path-based PHP/framework rules.
            for cls, actor, prx, crx, note in php_rules:
                if not prx.search("/" + rel):
                    continue
                if crx is not None:
                    try:
                        text = fp.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    m = crx.search(text)
                    if not m:
                        continue
                    line = text.count("\n", 0, m.start()) + 1
                    snippet = text.splitlines()[line - 1].strip()[:100] if text else ""
                else:
                    line, snippet = 1, ""
                act = actor
                if actor in ("unauth/customer",) and ext == "php":
                    try:
                        head = fp.read_text(encoding="utf-8", errors="replace")[:4000]
                    except OSError:
                        head = ""
                    act = refine_actor(cls, rel, head)
                res.entries.append(Entry(cls, act, rel, line, note, snippet))
                break  # one class per file for path rules

            # Content-based generic rules (only for code files, cheap first-match).
            if ext in {"py", "js", "ts", "tsx", "jsx", "go", "java", "rb"}:
                try:
                    text = fp.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for cls, actor, crx, note in gen_rules:
                    m = crx.search(text)
                    if m:
                        line = text.count("\n", 0, m.start()) + 1
                        snip = text.splitlines()[line - 1].strip()[:100]
                        res.entries.append(Entry(cls, actor, rel, line, note, snip))
                        break
    return res


def render(res: Result) -> str:
    from datetime import datetime, timezone
    by_cls: dict[str, list[Entry]] = defaultdict(list)
    for e in res.entries:
        by_cls[e.cls].append(e)
    actor_counts = Counter(e.actor for e in res.entries)

    out = ["# 00a Entry-Point Inventory", ""]
    out.append(f"- Target: `{res.root}`")
    out.append(f"- Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    out.append(f"- Tool: `scripts/entrypoint_inventory.py` (attack-surface map, not leaf sinks)")
    out.append(f"- Files considered: {res.files_scanned}; entry points: {len(res.entries)}")
    out.append("")
    out.append("> This is the surface an attacker actually starts from. Every entry below is an")
    out.append("> ingress until proven guarded. The regex sink inventory is downstream of these;")
    out.append("> a real Magento hunt found 8/9 CVE-fix files were in NONE of the sinks but are")
    out.append("> exactly this kind of framework entry point.")
    out.append("")
    out.append("## Reachability mix (hunt the low-privilege rows first)")
    out.append("")
    for actor, n in actor_counts.most_common():
        out.append(f"- `{actor}`: {n}")
    out.append("")
    # Prioritise the classes most associated with real CVEs.
    order = ["graphql-resolver", "webapi-route", "storefront-controller",
             "config-backend-model", "admin-controller", "message-consumer",
             "plugin-interceptor", "observer", "http-route", "graphql-generic",
             "event-handler", "cli-command", "cron-job"]
    for cls in sorted(by_cls, key=lambda c: order.index(c) if c in order else 99):
        rows = by_cls[cls]
        out.append(f"## {cls} — {len(rows)}")
        out.append(f"_{rows[0].note}_")
        out.append("")
        out.append("| Actor | File:line | Evidence |")
        out.append("| --- | --- | --- |")
        for e in sorted(rows, key=lambda x: (x.actor, x.path))[:200]:
            ev = e.evidence.replace("|", "\\|") if e.evidence else ""
            out.append(f"| {e.actor} | `{e.path}:{e.line}` | {ev} |")
        if len(rows) > 200:
            out.append(f"| … | _{len(rows) - 200} more not displayed_ | |")
        out.append("")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", required=True, type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--subtree", default="")
    args = ap.parse_args(argv)

    root = (args.repo / args.subtree) if args.subtree else args.repo
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2

    res = scan(root)
    if args.json:
        text = json.dumps({"root": res.root, "files_scanned": res.files_scanned,
                           "entries": [e.__dict__ for e in res.entries]}, indent=2)
    else:
        text = render(res)

    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.out} ({len(res.entries)} entry points, {res.files_scanned} files)")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
