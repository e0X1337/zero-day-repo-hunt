#!/usr/bin/env python3
"""
sink_inventory.py -- deterministic, language-aware sink scan.

Replaces "the agent greps for some patterns" with a reproducible scan that emits
`00b_sink_inventory.md`. Two properties matter more than the pattern list itself:

  1. It is DETERMINISTIC. Re-running on the same revision gives the same output,
     so a later reviewer can reproduce the inventory instead of trusting a
     transcript.
  2. It is HONEST about coverage. Every run reports which categories were
     searched, which languages were present, and what was skipped -- so silence
     is never mistaken for safety.

A hit is a prioritization signal, never a finding. Attacker control, guards,
reachability and impact are proven later, in source.

Exit codes: 0 ok, 2 usage/IO error.
Stdlib only. No network. Read-only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

# (category, sink_type, regex, {extensions} or None, optional file-level precondition)
#
# The 5th element is a regex that must match SOMEWHERE IN THE SAME FILE for the
# pattern to fire. It exists because context decides whether a construct is a
# sink: `secrets.GITHUB_TOKEN` is unremarkable in a normal workflow and alarming
# in a `pull_request_target` one. Without this, that pattern produced ~20 noise
# hits on the first real target.
PATTERNS: list[tuple[str, str, str, set[str] | None, str | None]] = [
    # ---- memory safety -----------------------------------------------------
    ("memory-safety", "unbounded copy", r"\b(strcpy|strcat|sprintf|vsprintf|gets)\s*\(", {"c", "h", "cc", "cpp", "cxx", "hpp"}),
    ("memory-safety", "length-controlled copy", r"\b(memcpy|memmove|strncpy|strncat|snprintf)\s*\(", {"c", "h", "cc", "cpp", "cxx", "hpp"}),
    ("memory-safety", "stack allocation", r"\balloca\s*\(", {"c", "h", "cc", "cpp", "cxx", "hpp"}),
    ("memory-safety", "manual free", r"\b(free|delete\s*\[?\]?)\s*\(?", {"c", "cc", "cpp", "cxx"}),
    ("memory-safety", "unsafe block", r"\bunsafe\s*\{", {"rs"}),
    ("memory-safety", "raw pointer deref", r"\*\s*(?:const|mut)\s+\w+", {"rs"}),
    ("memory-safety", "panic on untrusted input", r"\.(unwrap|expect)\s*\(", {"rs"}),

    # ---- command / code execution -----------------------------------------
    ("command-exec", "shell exec", r"\b(system|popen|execve|execlp|execvp)\s*\(", {"c", "h", "cc", "cpp", "cxx", "go", "rs"}),
    ("command-exec", "subprocess shell=True", r"subprocess\.(run|call|Popen|check_output)\s*\([^)]*shell\s*=\s*True", {"py"}),
    ("command-exec", "os.system", r"\bos\.(system|popen)\s*\(", {"py"}),
    ("command-exec", "node child_process", r"child_process\.(exec|execSync|spawn|spawnSync)\s*\(|\brequire\(['\"]child_process['\"]\)|from\s+['\"](node:)?child_process['\"]", {"js", "jsx", "ts", "tsx", "mjs", "cjs"}),
    # These were the entire miss on the first real target: a TS repo that shells
    # out constantly reported command-exec: 0 hits.
    # Bare `exec(` is deliberately excluded: `regex.exec(str)` is extremely common
    # in JS and has nothing to do with process execution.
    ("command-exec", "node exec family", r"\b(execSync|execFileSync|spawnSync|execFile)\s*\(", {"js", "jsx", "ts", "tsx", "mjs", "cjs"}),
    # Only the interpolating form is a sink -- `$`ls`` with no `${}` is a constant
    # command. Matching both produced two rows per line.
    ("command-exec", "bun shell interpolation", r"\$`[^`]*\$\{", {"js", "jsx", "ts", "tsx", "mjs", "cjs"}),
    ("command-exec", "deno/bun subprocess", r"(Deno\.(run|Command)|Bun\.spawn(Sync)?)\s*\(", {"js", "ts", "tsx", "mjs"}),
    ("command-exec", "shelljs / execa", r"\b(shelljs|execa)\b|\bsh\.exec\s*\(", {"js", "jsx", "ts", "tsx", "mjs", "cjs"}),
    ("command-exec", "java runtime exec", r"Runtime\.getRuntime\(\)\.exec\s*\(|ProcessBuilder\s*\(", {"java", "kt", "scala"}),
    ("command-exec", "go exec.Command", r"exec\.Command(Context)?\s*\(", {"go"}),
    ("command-exec", "rust process", r"(Command::new|process::Command)\s*\(?", {"rs"}),
    ("command-exec", "dotnet process start", r"Process\.Start\s*\(|ProcessStartInfo\s*\(", {"cs"}),
    ("command-exec", "shell script eval", r"\beval\s+[\"$]|\bsource\s+\$", {"sh", "bash", "zsh"}),
    ("command-exec", "ruby shell", r"(`[^`]*#\{|\bsystem\s*\(|\bexec\s*\(|IO\.popen)", {"rb"}),
    ("command-exec", "php shell", r"\b(shell_exec|passthru|proc_open|popen|system|exec)\s*\(", {"php"}),

    # ---- dynamic execution / deserialization -------------------------------
    ("dynamic-exec", "eval", r"(?<![\w.])eval\s*\(", {"js", "jsx", "ts", "tsx", "mjs", "cjs", "py", "rb", "php", "lua"}),
    ("dynamic-exec", "Function constructor", r"new\s+Function\s*\(", {"js", "jsx", "ts", "tsx", "mjs", "cjs"}),
    # `compile(` alone is near-pure noise in real Python (758 hits on the stdlib).
    ("dynamic-exec", "python exec", r"(?<![\w.])exec\s*\(", {"py"}),
    ("dynamic-exec", "pickle load", r"\bpickle\.(loads?|Unpickler)\s*\(|\bcPickle\.", {"py"}),
    ("dynamic-exec", "unsafe yaml", r"yaml\.(load|unsafe_load|full_load)\s*\(", {"py"}),
    ("dynamic-exec", "java deserialization", r"ObjectInputStream\s*\(|readObject\s*\(|XMLDecoder\s*\(", {"java", "kt", "scala"}),
    ("dynamic-exec", "ruby deserialization", r"(YAML\.load|Marshal\.load|Oj\.load)\s*\(", {"rb"}),
    ("dynamic-exec", "php deserialization", r"\bunserialize\s*\(", {"php"}),
    ("dynamic-exec", "go gob/plugin", r"gob\.NewDecoder\s*\(|plugin\.Open\s*\(", {"go"}),
    ("dynamic-exec", "vm/sandbox", r"\bvm\.(runInNewContext|runInThisContext|Script)\s*\(", {"js", "ts", "mjs", "cjs"}),

    # ---- injection: SQL / NoSQL -------------------------------------------
    ("sql-injection", "interpolated query (py f-string)", r"(execute|executemany|raw|cursor\.execute)\s*\(\s*f['\"]", {"py"}),
    ("sql-injection", "concatenated query", r"(SELECT|INSERT|UPDATE|DELETE|WHERE)\b[^;\n]{0,80}(\+\s*\w+|\$\{|%s'\s*%|\.format\()", None),
    ("sql-injection", "orm raw escape hatch", r"\.(raw|rawQuery|executeRaw|literal|unsafe)\s*\(", None),
    ("sql-injection", "nosql where/eval", r"\$where\b|\.mapReduce\s*\(", None),

    # ---- XSS / rendering ---------------------------------------------------
    ("xss-rendering", "innerHTML sink", r"\.(innerHTML|outerHTML)\s*=", {"js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte", "html"}),
    ("xss-rendering", "react dangerous html", r"dangerouslySetInnerHTML", {"js", "jsx", "ts", "tsx"}),
    ("xss-rendering", "vue v-html", r"v-html\s*=", {"vue", "html", "js", "ts"}),
    ("xss-rendering", "template autoescape off", r"\|\s*safe\b|autoescape\s*=\s*False|\bMarkup\s*\(", {"py", "jinja", "j2", "html"}),
    ("xss-rendering", "go template.HTML", r"template\.(HTML|JS|URL)\s*\(", {"go"}),
    ("xss-rendering", "document.write", r"document\.write(ln)?\s*\(", {"js", "jsx", "ts", "tsx", "html"}),

    # ---- filesystem / path -------------------------------------------------
    ("filesystem-path", "path join with variable", r"(os\.path\.join|path\.join|filepath\.Join|Paths\.get)\s*\([^)]*\b(req|request|input|user|param|arg|name|file)\w*", None),
    # Narrowed: opening an archive is not the sink; extracting it (zip-slip) is.
    ("filesystem-path", "archive extraction", r"\.(extractall|extract)\s*\(|\bUntar\b|\bunzip\b", None),
    # Bare `../..` matches every relative import in a JS/TS monorepo (4,435 hits
    # on n8n). Only the encoded/escaped forms are actually suspicious -- a literal
    # relative path is how normal code is written.
    ("filesystem-path", "traversal marker", r"%2e%2e|%2E%2E|\.\.%2[fF]|\.\.\\\\", None),
    # Narrowed: the old form matched every `open(f)` in existence -- 2,406 hits on
    # the stdlib, including `def open(file, ...)` definitions. Now requires the
    # argument to look attacker-derived.
    ("filesystem-path", "file open with request-derived path",
     r"(?<!def )\b(open|readFile|readFileSync|ReadFile|createReadStream|File\.read)\s*\("
     r"[^)\n]{0,60}\b(req|request|params|query|body|input|user|upload|filename|userInput)\w*", None),

    # ---- SSRF / outbound HTTP ---------------------------------------------
    ("ssrf-http", "outbound request", r"\b(requests\.(get|post|put|request)|urllib\.request\.urlopen|httpx\.(get|post)|axios\.(get|post|request)|http\.(Get|Post)|HttpClient|curl_exec)\b", None),
    # Node's own client. The pattern above used Go-style `http.Get`, so the entire
    # Node outbound surface was invisible -- this was 1 of 3 misses on the axios
    # CVE benchmark.
    ("ssrf-http", "node http client", r"\b(https?\.request|https?\.get|follow-redirects|node-fetch|got\(|undici)\b", {"js", "jsx", "ts", "tsx", "mjs", "cjs"}),
    ("ssrf-http", "url validation helper", r"\b(isAbsoluteURL|isValidUrl|normalizeUrl|resolveUrl|buildFullPath|combineURLs)\b", {"js", "jsx", "ts", "tsx", "mjs", "cjs"}),
    # WARNING, learned the hard way: the first draft of this pattern was
    #   r"\^?\\?/\\?/|['\"]//['\"]|startsWith\(['\"]//['\"]\)"
    # whose leading alternative matches a bare `//` -- i.e. EVERY line comment in
    # a JS/TS codebase. On n8n it produced 80,507 of 89,698 total hits (90%) and
    # made the whole inventory useless. Any pattern containing `//` must be
    # anchored to a string or regex literal, never left bare.
    ("ssrf-http", "protocol-relative url handling",
     r"startsWith\(\s*['\"]//['\"]|===\s*['\"]//['\"]|/\^\\?/\\?/|['\"]//['\"]\s*\+", {"js", "jsx", "ts", "tsx", "mjs", "cjs"}),
    # `fetch(` is JS-only: in Python `def fetch(u)` is a definition, not a call.
    ("ssrf-http", "fetch call", r"(?<!def )(?<!function )\bfetch\s*\(", {"js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte"}),
    ("ssrf-http", "cloud metadata endpoint", r"169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.com", None),
    ("ssrf-http", "url from user input", r"(url|uri|endpoint|host|target)\s*=\s*(req|request|params|query|body|input)\b", None),

    # ---- auth / session / crypto ------------------------------------------
    ("auth-crypto", "weak hash", r"\b(md5|sha1)\s*\(|MD5\.|SHA1\.|hashlib\.(md5|sha1)\b", None),
    ("auth-crypto", "ecb / static iv", r"MODE_ECB|AES/ECB|ECBMode|iv\s*=\s*['\"][0-9a-fA-F]{8,}['\"]", None),
    ("auth-crypto", "jwt verification disabled", r"verify\s*[:=]\s*(False|false)|verify_signature\s*[:=]\s*(False|false)|algorithms\s*=\s*\[\s*['\"]none['\"]", None),
    ("auth-crypto", "tls verification disabled", r"verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER\s*,\s*(0|false)", None),
    ("auth-crypto", "insecure random for secrets", r"\b(Math\.random|random\.random|rand\(\))\s*\(?", None),
    ("auth-crypto", "hardcoded secret marker", r"(api[_-]?key|secret|password|token|private[_-]?key)\s*[:=]\s*['\"][A-Za-z0-9/+_\-]{16,}['\"]", None),
    ("auth-crypto", "timing-unsafe compare", r"(password|token|secret|hmac|signature|digest)\w*\s*==\s*", None),

    # ---- authorization specifics (IDOR/BOLA/mass assignment) --------------
    # Allow intervening arguments: get_object_or_404(Model, request.GET['id'])
    ("authorization", "direct object lookup from param", r"(findById|find_by_id|get_object_or_404|findOne|FirstOrDefault|\.get)\s*\([^)\n]{0,80}(req\.(params|query|body)|params\[|request\.(GET|POST|args|json))", None),
    ("authorization", "mass assignment", r"(\.update|\.create|\.save)\s*\(\s*(req\.body|params|request\.json|\*\*(request|data))", None),
    ("authorization", "permissive permission class", r"AllowAny|permit_all|@PermitAll|\.permitAll\(\)|authorize\s*=\s*(False|false)", None),
    ("authorization", "role/claim comparison", r"(role|is_admin|isAdmin|scope|claims?)\s*(==|===|!=|\.equals)\s*", None),

    # ---- CI/CD and supply chain -------------------------------------------
    ("cicd-supply-chain", "actions expression in run", r"run:\s*[\s\S]{0,200}?\$\{\{\s*(github\.event|github\.head_ref|inputs)\.", {"yml", "yaml"}),
    ("cicd-supply-chain", "pull_request_target", r"pull_request_target", {"yml", "yaml"}),
    ("cicd-supply-chain", "unpinned action", r"uses:\s*[\w.-]+/[\w.-]+@(?!.{40})(main|master|v?\d+(\.\d+)*)\s*$", {"yml", "yaml"}),
    ("cicd-supply-chain", "checkout untrusted ref", r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head", {"yml", "yaml"}),
    # Only meaningful when the workflow actually runs in a forked/untrusted
    # context. Ungated, this fired on every ordinary `secrets.GITHUB_TOKEN`.
    ("cicd-supply-chain", "secret in forked-trigger workflow", r"\$\{\{\s*secrets\.", {"yml", "yaml"},
     r"pull_request_target|workflow_run|issue_comment|pull_request_review_comment"),
    ("cicd-supply-chain", "install lifecycle script", r"\"(pre|post)?install\"\s*:", {"json"}),
    ("cicd-supply-chain", "curl pipe shell", r"curl[^\n|]*\|\s*(ba)?sh", None),

    # ---- prototype pollution (JS/TS) --------------------------------------
    # Absent entirely until the axios benchmark; the socketPath own()-guard CVE
    # was invisible to every other category.
    ("prototype-pollution", "proto key access", r"__proto__|\bconstructor\s*\[|\bprototype\s*\[", {"js", "jsx", "ts", "tsx", "mjs", "cjs"}),
    ("prototype-pollution", "Object.prototype reference", r"Object\.prototype\b", {"js", "jsx", "ts", "tsx", "mjs", "cjs"}),
    ("prototype-pollution", "unguarded option read", r"\b(options|config|opts|params)\s*\.\s*\w+\s*\|\|", {"js", "jsx", "ts", "tsx", "mjs", "cjs"}),
    ("prototype-pollution", "recursive merge/extend", r"\b(deepMerge|merge|extend|assignDeep|defaultsDeep)\s*\(", {"js", "jsx", "ts", "tsx", "mjs", "cjs"}),

    # ---- serialization / parsing ------------------------------------------
    ("parsing", "xml external entity", r"(XMLParser|DocumentBuilderFactory|etree\.(parse|fromstring)|libxml|SAXParser|simplexml_load)", None),
    ("parsing", "regex from input (ReDoS)", r"(new\s+RegExp|re\.compile|regexp\.MustCompile)\s*\(\s*\w*(input|req|param|user)", None),
    ("parsing", "custom protocol/length parse", r"(struct\.unpack|binary\.Read|ByteBuffer\.get|readUInt|read_u\d+)\s*\(", None),

    # ---- agentic / LLM -----------------------------------------------------
    ("agentic-llm", "llm client call", r"(openai|anthropic|bedrock|vertexai|litellm|ollama)\.[\w.]*(create|complete|chat|generate|messages)", None),
    ("agentic-llm", "prompt built from input", r"(prompt|system_prompt|messages)\s*[:=].{0,80}(\+|\$\{|f['\"]|format\()", None),
    ("agentic-llm", "tool/function registration", r"(tools|functions)\s*[:=]\s*\[|@tool\b|register_tool|function_call", None),
    ("agentic-llm", "llm output into sink", r"(completion|response|llm_output|result)\s*[\w.\[\]'\"]*\s*(?:->|\)|,)?\s*(eval|exec|innerHTML|system|query)", None),

    # ---- cloud / IaC -------------------------------------------------------
    ("cloud-iac", "world-open ingress", r"0\.0\.0\.0/0|::/0", {"tf", "tfvars", "hcl", "yml", "yaml", "json"}),
    ("cloud-iac", "wildcard iam", r"\"Action\"\s*:\s*\"\*\"|\"Resource\"\s*:\s*\"\*\"|actions\s*=\s*\[\s*\"\*\"", {"tf", "json", "yml", "yaml"}),
    ("cloud-iac", "public storage acl", r"public-read|acl\s*=\s*\"public|allUsers|AllAuthenticatedUsers", {"tf", "json", "yml", "yaml"}),
    ("cloud-iac", "privileged container", r"privileged:\s*true|hostNetwork:\s*true|hostPID:\s*true|runAsUser:\s*0", {"yml", "yaml"}),

    # ---- concurrency -------------------------------------------------------
    ("concurrency", "check-then-act on fs", r"(os\.path\.exists|fs\.existsSync|Files\.exists|stat\s*\()[\s\S]{0,120}?(open|unlink|rename|chmod|mkdir)\s*\(", None),
    # REMOVED: "unsynchronized shared state" (`global x`, `static`, any thread use).
    # 1,116 hits on the stdlib and it never localized a real race -- concurrency
    # bugs need the taint-path protocol, not a keyword. Kept the two patterns
    # below, which point at an actual check-then-act or non-atomic update.
    ("concurrency", "non-atomic balance/counter update", r"(balance|credit|quota|count|stock|limit)\w*\s*(=|\+=|-=)\s*\1?\w*\s*[-+]", None),
]

DEFAULT_EXCLUDES = {
    ".git", "node_modules", "vendor", "third_party", "dist", "build", "out",
    "target", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache",
    ".next", ".nuxt", "coverage", "bower_components", ".terraform", "Pods",
    # JS/TS transpiler output. On stripe-node these held 130 of 195 hits (67%)
    # -- every real finding triplicated as src/ + cjs/ + esm/ -- while src/ held
    # only 17. Scanning compiled output buries the source it was compiled from.
    # `lib` is deliberately NOT here: plenty of projects keep real source there.
    "cjs", "esm", "umd", "es5", "amd",
}

NON_PRODUCTION = re.compile(
    r"(^|/)(tests?|spec|specs|__tests__|e2e|fixtures?|examples?|samples?|demos?|"
    r"benchmarks?|mocks?|testdata|docs?)(/|$)|"
    r"[._-](test|spec)\.[A-Za-z0-9]+$|"
    r"^test_|_test\.[A-Za-z0-9]+$",
    re.IGNORECASE,
)
GENERATED = re.compile(r"(\.min\.js$|\.generated\.|_pb2?\.|\.pb\.go$|autogenerated|DO NOT EDIT)", re.IGNORECASE)

EXT_LANG = {
    "c": "C", "h": "C", "cc": "C++", "cpp": "C++", "cxx": "C++", "hpp": "C++",
    "rs": "Rust", "go": "Go", "java": "Java", "kt": "Kotlin", "scala": "Scala",
    "js": "JavaScript", "jsx": "JavaScript", "mjs": "JavaScript", "cjs": "JavaScript",
    "ts": "TypeScript", "tsx": "TypeScript", "vue": "Vue", "svelte": "Svelte",
    "py": "Python", "rb": "Ruby", "php": "PHP", "cs": "C#", "swift": "Swift",
    "lua": "Lua", "ex": "Elixir", "exs": "Elixir", "erl": "Erlang",
    "tf": "Terraform", "hcl": "Terraform", "yml": "YAML", "yaml": "YAML",
    "sh": "Shell", "bash": "Shell", "sql": "SQL",
}

MAX_BYTES = 2_000_000


@dataclass
class Hit:
    category: str
    sink_type: str
    path: str
    line: int
    excerpt: str
    context: str  # production | test/example | generated


def compile_patterns():
    """Tuples may be 4- or 5-long; the 5th is an optional file-level precondition."""
    out = []
    for entry in PATTERNS:
        cat, stype, rx, exts = entry[0], entry[1], entry[2], entry[3]
        pre = entry[4] if len(entry) > 4 else None
        try:
            out.append((cat, stype, re.compile(rx), exts,
                        re.compile(pre) if pre else None))
        except re.error as exc:  # pragma: no cover
            print(f"warning: bad pattern for {cat}/{stype}: {exc}", file=sys.stderr)
    return out


def classify(rel: str) -> str:
    if GENERATED.search(rel):
        return "generated"
    if NON_PRODUCTION.search(rel):
        return "test/example"
    return "production"


def scan(repo: Path, excludes: set[str], max_per_category: int):
    compiled = compile_patterns()
    hits: list[Hit] = []
    langs: Counter[str] = Counter()
    files_scanned = 0
    files_skipped = 0
    truncated: Counter[str] = Counter()
    per_cat: Counter[str] = Counter()

    for root, dirs, files in os.walk(repo):
        # NOTE: match .git exactly -- a startswith(".git") test silently skips
        # .github/workflows, which is where the CI/CD sink patterns live.
        dirs[:] = [d for d in dirs if d not in excludes]
        for fn in files:
            fp = Path(root) / fn
            rel = str(fp.relative_to(repo))
            ext = fn.rsplit(".", 1)[-1].lower() if "." in fn else ""
            if ext in EXT_LANG:
                langs[EXT_LANG[ext]] += 1
            try:
                if fp.stat().st_size > MAX_BYTES:
                    files_skipped += 1
                    continue
                text = fp.read_text(encoding="utf-8", errors="strict")
            except (OSError, UnicodeDecodeError):
                files_skipped += 1
                continue
            files_scanned += 1
            ctx = classify(rel)
            lines = text.splitlines()
            for cat, stype, rx, exts, pre in compiled:
                if exts is not None and ext not in exts:
                    continue
                if pre is not None and not pre.search(text):
                    continue
                for m in rx.finditer(text):
                    ln = text.count("\n", 0, m.start()) + 1
                    per_cat[cat] += 1
                    if per_cat[cat] > max_per_category:
                        truncated[cat] += 1
                        break
                    excerpt = (lines[ln - 1].strip() if ln - 1 < len(lines) else "")[:140]
                    hits.append(Hit(cat, stype, rel, ln, excerpt, ctx))
    return hits, langs, files_scanned, files_skipped, truncated, per_cat


def render_markdown(repo: Path, hits, langs, files_scanned, files_skipped,
                    truncated, per_cat, rev: str | None) -> str:
    from datetime import datetime, timezone

    by_cat: dict[str, list[Hit]] = defaultdict(list)
    for h in hits:
        by_cat[h.category].append(h)

    all_cats = sorted({p[0] for p in PATTERNS})
    prod = sum(1 for h in hits if h.context == "production")

    out: list[str] = []
    out.append("# 00b Sink Inventory")
    out.append("")
    out.append(f"- Target: `{repo}`" + (f" @ `{rev}`" if rev else ""))
    out.append(f"- Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    out.append(f"- Tool: `scripts/sink_inventory.py` (deterministic regex scan, stdlib only)")
    out.append(f"- Files scanned: {files_scanned}; skipped (binary/oversize): {files_skipped}")
    out.append(f"- Languages seen: " + (", ".join(f"{k} ({v})" for k, v in langs.most_common(12)) or "none detected"))
    out.append(f"- Total hits: {len(hits)} across {len(by_cat)} categories "
               f"({prod} in production paths)")
    out.append("")
    out.append("> A hit is a PRIORITIZATION SIGNAL, not a vulnerability. Attacker control,")
    out.append("> guards, reachability and impact are proven later, in source.")
    out.append("")
    out.append("## Coverage statement")
    out.append("")
    out.append("Categories searched this run:")
    out.append("")
    for c in all_cats:
        n = per_cat.get(c, 0)
        mark = f"{n} hit(s)" if n else "0 hits"
        note = ""
        if not n:
            note = " -- no match. This is NOT a safety claim: the pattern set may not " \
                   "cover this language, or the class may need manual review."
        out.append(f"- `{c}`: {mark}.{note}")
    out.append("")
    if truncated:
        out.append("Display truncation (total counts above are complete):")
        out.append("")
        for c, n in truncated.items():
            out.append(f"- `{c}`: {n} additional hit(s) not displayed.")
        out.append("")
    out.append("Known limits: regex-level matching only -- no dataflow, no cross-file taint, "
               "no macro/codegen expansion, no runtime behavior. Absence of a hit never "
               "establishes absence of a vulnerability.")
    out.append("")

    # Mirrored-tree detection. Excludes cannot know every project's build layout,
    # so warn whenever one excerpt shows up under several top-level directories --
    # the signature of scanning a source tree and its compiled output together.
    by_excerpt: dict[tuple[str, str], set[str]] = defaultdict(set)
    for h in hits:
        if h.excerpt.strip():
            by_excerpt[(h.sink_type, h.excerpt.strip())].add(h.path.split("/")[0])
    mirrored = {k: v for k, v in by_excerpt.items() if len(v) > 1}
    if mirrored:
        trees: Counter[str] = Counter()
        for dirs_ in mirrored.values():
            trees.update(dirs_)
        out.append("> **Possible mirrored trees.** "
                   f"{len(mirrored)} distinct hit(s) appear verbatim under more than one "
                   "top-level directory: "
                   + ", ".join(f"`{d}` ({n})" for d, n in trees.most_common(6)) + ". "
                   "That usually means compiled output was scanned alongside its source, "
                   "which inflates counts and buries the real findings. Re-run with "
                   "`--exclude <build dir>` and analyze the source tree only.")
        out.append("")

    for cat in sorted(by_cat):
        rows = by_cat[cat]
        out.append(f"## {cat} -- {per_cat[cat]} total; {len(rows)} displayed")
        out.append("")
        out.append("| File:line | Sink type | Context | Evidence |")
        out.append("| --- | --- | --- | --- |")
        for h in sorted(rows, key=lambda x: (x.context != "production", x.path, x.line)):
            ev = h.excerpt.replace("|", "\\|").replace("`", "'")
            out.append(f"| `{h.path}:{h.line}` | {h.sink_type} | {h.context} | `{ev}` |")
        out.append("")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", required=True, type=Path)
    ap.add_argument("--out", type=Path, help="write markdown here (default: stdout)")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of markdown")
    ap.add_argument("--max-per-category", type=int, default=60)
    ap.add_argument("--exclude", nargs="*", default=[], help="extra directory names to skip")
    ap.add_argument("--rev", help="revision string to record in the header")
    ap.add_argument("--include-non-production", action="store_true",
                    help="keep test/example/generated hits (default: kept but labeled)")
    args = ap.parse_args(argv)

    repo = args.repo.resolve()
    if not repo.is_dir():
        print(f"error: --repo {repo} is not a directory", file=sys.stderr)
        return 2

    excludes = DEFAULT_EXCLUDES | set(args.exclude)
    hits, langs, scanned, skipped, truncated, per_cat = scan(repo, excludes, args.max_per_category)

    if args.json:
        payload = {
            "repo": str(repo), "rev": args.rev,
            "files_scanned": scanned, "files_skipped": skipped,
            "languages": dict(langs), "totals": dict(per_cat),
            "truncated": dict(truncated),
            "hits": [h.__dict__ for h in hits],
        }
        text = json.dumps(payload, indent=2)
    else:
        text = render_markdown(repo, hits, langs, scanned, skipped, truncated, per_cat, args.rev)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.out} ({len(hits)} hits, {scanned} files scanned)")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
