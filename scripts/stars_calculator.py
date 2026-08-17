#!/usr/bin/env python3
"""
stars_calculator.py -- star-growth trend for a GitHub repo.

Fetches the full stargazer history (with starred-at timestamps) via the GitHub
REST API and reports the trend: total, per-period growth, recent velocity, and a
compact ASCII sparkline. Optionally writes a self-contained HTML chart.

Auth: reads a token from --token or $GITHUB_TOKEN or `gh auth token`. Unauthenticated
requests are heavily rate-limited (60/hr) and cap at 40,000 stars either way (the
API stops paginating past page 400).

Usage:
    stars_calculator.py --repo owner/name
    stars_calculator.py --repo owner/name --bucket week --html stars.html

Exit codes: 0 ok, 2 usage/network error. Stdlib only.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone

API = "https://api.github.com"
STAR_ACCEPT = "application/vnd.github.star+json"  # includes starred_at


def get_token(explicit: str | None) -> str | None:
    if explicit:
        return explicit
    import os
    if os.environ.get("GITHUB_TOKEN"):
        return os.environ["GITHUB_TOKEN"]
    try:
        out = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=10)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def api_get(url: str, token: str | None, accept: str = "application/vnd.github+json"):
    req = urllib.request.Request(url, headers={
        "Accept": accept,
        "User-Agent": "stars-calculator",
        "X-GitHub-Api-Version": "2022-11-28",
        **({"Authorization": f"Bearer {token}"} if token else {}),
    })
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode()), r.headers


def fetch_stargazers(repo: str, token: str | None) -> list[datetime]:
    stamps: list[datetime] = []
    page = 1
    while True:
        url = f"{API}/repos/{repo}/stargazers?per_page=100&page={page}"
        # Let the caller decide how to message failures -- it holds the repo
        # metadata total and can fall back to it cleanly.
        data, _ = api_get(url, token, accept=STAR_ACCEPT)
        if not data:
            break
        for row in data:
            ts = row.get("starred_at") if isinstance(row, dict) else None
            if ts:
                stamps.append(datetime.fromisoformat(ts.replace("Z", "+00:00")))
        if len(data) < 100 or page >= 400:
            break
        page += 1
    return sorted(stamps)


def bucket_key(dt: datetime, bucket: str) -> str:
    if bucket == "day":
        return dt.strftime("%Y-%m-%d")
    if bucket == "month":
        return dt.strftime("%Y-%m")
    iso = dt.isocalendar()
    return f"{iso[0]}-W{iso[1]:02d}"


SPARK = "▁▂▃▄▅▆▇█"


def sparkline(values: list[int]) -> str:
    if not values:
        return ""
    lo, hi = min(values), max(values)
    if hi == lo:
        return SPARK[0] * len(values)
    return "".join(SPARK[int((v - lo) / (hi - lo) * (len(SPARK) - 1))] for v in values)


def render_html(repo: str, series: list[tuple[str, int, int]]) -> str:
    labels = [s[0] for s in series]
    cumulative = [s[2] for s in series]
    pts = ""
    if cumulative:
        mx = max(cumulative) or 1
        w, h = 720, 240
        step = w / max(1, len(cumulative) - 1)
        pts = " ".join(f"{i*step:.1f},{h - (v/mx)*h:.1f}" for i, v in enumerate(cumulative))
    return f"""<!doctype html><meta charset=utf-8>
<title>{repo} stars</title>
<style>body{{font:14px system-ui;margin:2rem;max-width:780px}}
svg{{background:#0d1117;border-radius:8px}}polyline{{fill:none;stroke:#e3b341;stroke-width:2}}
h1{{font-size:1.1rem}}small{{color:#666}}</style>
<h1>{repo} — {cumulative[-1] if cumulative else 0} stars</h1>
<svg viewBox="0 0 720 240" width="720" height="240"><polyline points="{pts}"/></svg>
<p><small>{len(series)} periods · {labels[0] if labels else '-'} → {labels[-1] if labels else '-'}</small></p>
"""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", required=True, help="owner/name")
    ap.add_argument("--bucket", choices=["day", "week", "month"], default="week")
    ap.add_argument("--token")
    ap.add_argument("--html", help="write a self-contained HTML chart here")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    token = get_token(args.token)

    # Repo total always works even where the stargazer timeline is restricted.
    total_meta = None
    try:
        meta, _ = api_get(f"{API}/repos/{args.repo}", token)
        total_meta = meta.get("stargazers_count")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            print(f"error: repo {args.repo} not found (or private + no token)", file=sys.stderr)
            return 2
    except urllib.error.URLError:
        pass

    stamps: list[datetime] = []
    try:
        stamps = fetch_stargazers(args.repo, token)
    except urllib.error.HTTPError as e:
        # Timeline endpoint restricted (some tokens/proxies 404 it) -- fall back
        # to the total from repo metadata rather than failing outright.
        if total_meta is not None:
            print(f"stars :: {args.repo}")
            print(f"  total:            {total_meta}")
            print(f"  trend:            unavailable (stargazer timeline returned HTTP {e.code} "
                  f"for this token; total above is authoritative).")
            return 0
        return 2
    except urllib.error.URLError:
        return 2

    if not stamps:
        n = total_meta if total_meta is not None else 0
        print(f"{args.repo}: {n} stars"
              + (" (none recorded with timestamps yet)." if n else " — brand-new repo, no trend yet."))
        return 0

    counts: Counter[str] = Counter(bucket_key(s, args.bucket) for s in stamps)
    keys = sorted(counts)
    series: list[tuple[str, int, int]] = []
    run = 0
    for k in keys:
        run += counts[k]
        series.append((k, counts[k], run))

    total = len(stamps)
    now = datetime.now(timezone.utc)
    last_30 = sum(1 for s in stamps if (now - s).days <= 30)
    last_7 = sum(1 for s in stamps if (now - s).days <= 7)

    if args.json:
        print(json.dumps({
            "repo": args.repo, "total": total, "first": keys[0], "last": keys[-1],
            "last_7_days": last_7, "last_30_days": last_30,
            "series": [{"period": k, "new": n, "cumulative": c} for k, n, c in series],
        }, indent=2))
    else:
        print(f"stars :: {args.repo}")
        print(f"  total:            {total}")
        print(f"  first / last:     {keys[0]}  →  {keys[-1]}")
        print(f"  last 7 / 30 days: +{last_7}  /  +{last_30}")
        print(f"  peak {args.bucket}:      {max(series, key=lambda s: s[1])[0]} "
              f"(+{max(s[1] for s in series)})")
        print(f"  trend ({args.bucket}, new stars per period):")
        print(f"    {sparkline([s[1] for s in series])}")
        tail = series[-12:]
        print(f"  recent {min(12, len(series))} periods:")
        for k, n, c in tail:
            print(f"    {k:>10}  +{n:<4} = {c}")

    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(render_html(args.repo, series))
        print(f"\n  wrote {args.html}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
