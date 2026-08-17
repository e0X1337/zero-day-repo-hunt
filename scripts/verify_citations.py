#!/usr/bin/env python3
"""
verify_citations.py -- deterministic anti-hallucination validator.

Extracts every `path:line` citation from hunt artifacts and checks it against the
real source tree. This is a NON-LLM check: an unresolvable citation is a hard
failure, not a judgement call. It is the single strongest defense against the
dominant failure mode of LLM-driven vulnerability research -- confident findings
that cite code which does not exist, or lines that say something else.

Exit codes:
    0  every citation resolved
    1  one or more citations unresolvable (hallucinated path, out-of-range line)
    2  usage/IO error

Stdlib only. No network. Read-only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

# Extensions we accept as plausible source citations when unbackticked.
SOURCE_EXT = {
    "c", "h", "cc", "cpp", "cxx", "hpp", "hh", "m", "mm",
    "rs", "go", "java", "kt", "kts", "scala", "swift",
    "js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte",
    "py", "pyi", "rb", "php", "pl", "pm", "lua", "ex", "exs", "erl",
    "cs", "fs", "vb", "sh", "bash", "zsh", "ps1",
    "sql", "graphql", "gql", "proto",
    "yml", "yaml", "json", "toml", "ini", "cfg", "conf",
    "tf", "tfvars", "hcl", "dockerfile", "gradle", "cmake", "mk",
    "html", "htm", "jinja", "j2", "erb", "hbs", "twig", "tpl",
    "md",
}

# `src/a.js:42` or `src/a.js:42-51`
RE_BACKTICKED = re.compile(r"`([^`\s]+?):(\d+)(?:-(\d+))?`")
# bare src/a.js:42, guarded so URLs (http://h:80) and times (12:30) don't match
RE_BARE = re.compile(
    r"(?<![\w`:/])"
    r"((?:[\w.@+-]+/)+[\w.@+-]+\.([A-Za-z0-9]{1,10}))"
    r":(\d+)(?:-(\d+))?"
    r"(?![\w:])"
)
# Revision recorded in an artifact header, e.g. "- Target: repo @ 1a2b3c4"
RE_REVISION = re.compile(
    r"^\s*[-*]\s*(?:target|revision|commit|rev)\b[^\n]*?\b([0-9a-f]{7,40})\b",
    re.IGNORECASE | re.MULTILINE,
)

PLACEHOLDER_HINTS = (
    "path/to", "example.com", "foo/bar", "<file", "your-repo",
    "src/a.js", "TODO", "TBD", "xxx",
)


@dataclass
class Citation:
    artifact: str
    artifact_line: int
    raw: str
    path: str
    start: int
    end: int | None
    status: str = "unchecked"     # ok | missing_file | line_out_of_range | placeholder | ambiguous
    detail: str = ""
    resolved_path: str | None = None
    excerpt: str = ""


@dataclass
class Result:
    repo: str
    artifacts_scanned: int = 0
    citations: list[Citation] = field(default_factory=list)
    artifact_revisions: list[str] = field(default_factory=list)
    repo_head: str | None = None
    revision_mismatch: bool = False

    @property
    def failures(self) -> list[Citation]:
        return [c for c in self.citations if c.status != "ok"]


def iter_artifacts(paths: Iterable[Path]) -> list[Path]:
    out: list[Path] = []
    for p in paths:
        if p.is_dir():
            out.extend(sorted(q for q in p.rglob("*.md") if q.is_file()))
        elif p.is_file():
            out.append(p)
    return out


def looks_like_placeholder(path: str) -> bool:
    low = path.lower()
    return any(h.lower() in low for h in PLACEHOLDER_HINTS)


def extract(text: str, artifact: str) -> list[Citation]:
    found: dict[tuple[str, int, int | None], Citation] = {}

    def add(raw: str, path: str, start: str, end: str | None, offset: int) -> None:
        line_no = text.count("\n", 0, offset) + 1
        s = int(start)
        e = int(end) if end else None
        key = (path, s, e)
        if key not in found:
            found[key] = Citation(
                artifact=artifact, artifact_line=line_no, raw=raw,
                path=path, start=s, end=e,
            )

    for m in RE_BACKTICKED.finditer(text):
        path = m.group(1)
        ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
        # Backticked citations are trusted as intentional even without a known ext,
        # as long as they look like a path and not a URL or a bare identifier.
        if "://" in path:
            continue
        if "/" not in path and ext not in SOURCE_EXT:
            continue
        add(m.group(0), path, m.group(2), m.group(3), m.start())

    for m in RE_BARE.finditer(text):
        ext = m.group(2).lower()
        if ext not in SOURCE_EXT:
            continue
        add(m.group(0), m.group(1), m.group(3), m.group(4), m.start())

    return list(found.values())


_BASENAME_INDEX: dict[str, list[Path]] | None = None


def basename_index(repo: Path) -> dict[str, list[Path]]:
    """Build the basename -> paths map ONCE.

    The first version rglob'd per unresolved citation. On a 26k-file monorepo
    (n8n) that turned a 2-second check into a >2-minute timeout. Index once,
    reuse for every citation.
    """
    global _BASENAME_INDEX
    if _BASENAME_INDEX is None:
        idx: dict[str, list[Path]] = {}
        skip = {".git", "node_modules", "dist", "build", ".turbo", "vendor", "__pycache__"}
        for root, dirs, files in os.walk(repo):
            dirs[:] = [d for d in dirs if d not in skip]
            for fn in files:
                idx.setdefault(fn, []).append(Path(root) / fn)
        _BASENAME_INDEX = idx
    return _BASENAME_INDEX


def resolve(repo: Path, cit: Citation, search_fallback: bool) -> None:
    if looks_like_placeholder(cit.path):
        cit.status = "placeholder"
        cit.detail = "path looks like a template placeholder, not a real citation"
        return

    candidate = (repo / cit.path)
    if not candidate.is_file() and search_fallback:
        # A citation may be repo-relative while the artifact used a deeper prefix,
        # or vice versa. Try to locate a unique basename match before failing.
        base = os.path.basename(cit.path)
        want = cit.path.lstrip("./")
        matches = [
            p for p in basename_index(repo).get(base, [])
            if str(p.relative_to(repo)).endswith(want)
        ]
        if len(matches) == 1:
            candidate = matches[0]
        elif len(matches) > 1:
            cit.status = "ambiguous"
            cit.detail = f"{len(matches)} files match {base}; cite a repo-relative path"
            return

    if not candidate.is_file():
        cit.status = "missing_file"
        cit.detail = "no such file in the target tree"
        return

    cit.resolved_path = str(candidate.relative_to(repo)) if repo in candidate.parents or candidate.parent == repo else str(candidate)

    try:
        with candidate.open("r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError as exc:  # pragma: no cover - unreadable file
        cit.status = "missing_file"
        cit.detail = f"unreadable: {exc}"
        return

    last = cit.end or cit.start
    if cit.start < 1 or last > len(lines):
        cit.status = "line_out_of_range"
        cit.detail = f"file has {len(lines)} lines; citation points at {cit.start}" + (
            f"-{cit.end}" if cit.end else ""
        )
        return

    cit.status = "ok"
    cit.excerpt = lines[cit.start - 1].rstrip("\n")[:160]


def git_head(repo: Path) -> str | None:
    try:
        out = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() or None if out.returncode == 0 else None


def render_text(res: Result, show_ok: bool) -> str:
    lines: list[str] = []
    lines.append(f"citation check :: repo={res.repo} artifacts={res.artifacts_scanned} "
                 f"citations={len(res.citations)}")
    if res.revision_mismatch:
        lines.append(
            f"  WARN revision drift: artifacts cite {', '.join(res.artifact_revisions)} "
            f"but HEAD is {res.repo_head}. Citations were checked against the CURRENT tree."
        )
    for c in res.citations:
        if c.status == "ok" and not show_ok:
            continue
        mark = "ok  " if c.status == "ok" else "FAIL"
        span = f"{c.start}" + (f"-{c.end}" if c.end else "")
        lines.append(f"  [{mark}] {c.path}:{span}  ({c.artifact}:{c.artifact_line})")
        if c.status != "ok":
            lines.append(f"         {c.status}: {c.detail}")
        elif c.excerpt:
            lines.append(f"         | {c.excerpt}")
    bad = res.failures
    lines.append("")
    if bad:
        lines.append(f"RESULT: FAIL -- {len(bad)} of {len(res.citations)} citations did not resolve.")
        lines.append("Unresolvable citations must be corrected or the finding downgraded to")
        lines.append("HALLUCINATED_FILES / COVERAGE_FAILED before any report is written.")
    else:
        lines.append(f"RESULT: PASS -- all {len(res.citations)} citations resolve against the tree.")
        lines.append("Note: resolution proves the cited line EXISTS. It does not prove the line")
        lines.append("supports the claim. A human/second pass still reads the excerpt.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", required=True, type=Path, help="root of the analyzed source tree")
    ap.add_argument("--artifacts", required=True, nargs="+", type=Path,
                    help="artifact file(s) or directory of .md artifacts")
    ap.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    ap.add_argument("--show-ok", action="store_true", help="list passing citations too")
    ap.add_argument("--no-search-fallback", action="store_true",
                    help="require exact repo-relative paths; do not try to locate by basename")
    ap.add_argument("--allow-empty", action="store_true",
                    help="exit 0 when no citations were found (default: that is a failure)")
    args = ap.parse_args(argv)

    repo = args.repo.resolve()
    if not repo.is_dir():
        print(f"error: --repo {repo} is not a directory", file=sys.stderr)
        return 2

    artifacts = iter_artifacts(args.artifacts)
    if not artifacts:
        print("error: no artifact files found", file=sys.stderr)
        return 2

    res = Result(repo=str(repo))
    revisions: set[str] = set()

    for a in artifacts:
        try:
            text = a.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"error: cannot read {a}: {exc}", file=sys.stderr)
            return 2
        res.artifacts_scanned += 1
        revisions.update(m.group(1) for m in RE_REVISION.finditer(text))
        res.citations.extend(extract(text, a.name))

    for c in res.citations:
        resolve(repo, c, search_fallback=not args.no_search_fallback)

    res.artifact_revisions = sorted(revisions)
    res.repo_head = git_head(repo)
    if res.repo_head and res.artifact_revisions:
        res.revision_mismatch = not any(
            res.repo_head.startswith(r) or r.startswith(res.repo_head[:7])
            for r in res.artifact_revisions
        )

    if args.json:
        print(json.dumps({
            "repo": res.repo,
            "artifacts_scanned": res.artifacts_scanned,
            "repo_head": res.repo_head,
            "artifact_revisions": res.artifact_revisions,
            "revision_mismatch": res.revision_mismatch,
            "total": len(res.citations),
            "failed": len(res.failures),
            "citations": [c.__dict__ for c in res.citations],
        }, indent=2))
    else:
        print(render_text(res, args.show_ok))

    if not res.citations:
        return 0 if args.allow_empty else 1
    return 1 if res.failures else 0


if __name__ == "__main__":
    sys.exit(main())
