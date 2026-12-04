#!/usr/bin/env python3
"""Harvest the known-bad model feed from the HuggingFace Hub's own verdicts.

The Hub scans every file and labels the dangerous ones — but when a malicious
repository is later deleted, that knowledge goes with it, and a copy someone
downloaded earlier looks clean forever. This script turns the Hub's verdicts
into something that outlives the repository: the SHA-256 of each flagged file,
with where and when it was seen.

What goes in. A file is recorded when the Hub marks it `unsafe` AND at least
one scanner other than the pickle-import heuristic agrees (Protect AI, JFrog,
ClamAV, VirusTotal). Pickle-import flags on their own are common on harmless
research checkpoints and would make a blocklist nobody can use; pass
`--include-uncorroborated` to take them anyway.

What comes out. `src/purser/data/known_bad_models.txt` — one digest per line
with a provenance comment, the same format `denylist.files` already reads:

    sha256:<hex>  # hf://org/name@<commit> <path> | flagged-by=... | seen=YYYY-MM-DD

Entries are only ever added. A digest stays after its repository is gone:
that is the point of the feed.

How repositories are found. The Hub has no "list flagged models" query, so
discovery is a sweep: the most recently modified models (`--sweep N`), plus
any repositories named in `--repos` / `--repos-file`. Each one costs a
metadata request, and the sweep is throttled (`--rate`, requests per second).
Coverage is therefore partial by construction — a sample of recent activity,
growing run by run — and the feed says so in its header.

Nothing is executed and nothing flagged is written to disk: an LFS file's
digest comes straight from the Hub's listing; a small non-LFS file is streamed
through SHA-256 in memory (capped by `--max-fetch-mb`).

Usage:
    python scripts/harvest_known_bad.py --sweep 1500
    python scripts/harvest_known_bad.py --repos org/model other/model --dry-run
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FEED = ROOT / "src/purser/data/known_bad_models.txt"
HUB = (os.environ.get("HF_ENDPOINT") or "https://huggingface.co").rstrip("/")
HEADER = "# purser known-bad model feed"

# The Hub's own demonstration repository: inert files its scanners flag on
# purpose. Kept in the feed, labelled, so anyone can check their setup works
# (the EICAR idea).
TEST_FIXTURE_REPOS = {"mcpotato/42-eicar-street"}
DEFAULT_REPOS = sorted(TEST_FIXTURE_REPOS)

# Scanners whose `unsafe` counts as corroboration. `pickleImportScan` is the
# import-list heuristic and does not count on its own.
CORROBORATING = ("protectAiScan", "jFrogScan", "avScan", "virusTotalScan")
_BAD = {"unsafe", "malicious", "dangerous"}

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_LINE = re.compile(r"^(?:sha256:)?([a-fA-F0-9]{64})\b\s*(?:#\s*(.*))?$")


class Hub:
    """Throttled, retrying JSON client for the handful of endpoints used."""

    def __init__(self, rate: float, token: str | None = None) -> None:
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self.token = (token or os.environ.get("HF_TOKEN", "")).strip()
        self._last = 0.0
        self.requests = 0

    def _open(self, url: str, payload: dict | None = None):
        wait = self.interval - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        headers = {"Accept": "application/json",
                   "User-Agent": "purser-known-bad-harvester"}
        data = None
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(url, data=data, headers=headers)
        for attempt in range(4):
            self._last = time.monotonic()
            self.requests += 1
            try:
                return urllib.request.urlopen(req, timeout=30)  # nosec B310
            except urllib.error.HTTPError as exc:
                if exc.code == 429 and attempt < 3:
                    retry = exc.headers.get("Retry-After", "")
                    time.sleep(min(float(retry) if retry.isdigit() else 60.0, 300.0))
                    continue
                raise
        raise RuntimeError("unreachable")

    def json(self, url: str, payload: dict | None = None):
        with self._open(url, payload) as resp:
            return json.loads(resp.read().decode()), resp.headers

    def sha256_of(self, url: str, cap: int) -> str | None:
        """Stream a file through SHA-256 without storing it. None if over cap."""
        digest = hashlib.sha256()
        seen = 0
        with self._open(url) as resp:
            while chunk := resp.read(1024 * 1024):
                seen += len(chunk)
                if seen > cap:
                    return None
                digest.update(chunk)
        return digest.hexdigest()


def recent_repos(hub: Hub, count: int) -> list[str]:
    """Ids of the most recently modified public models."""
    out: list[str] = []
    url = f"{HUB}/api/models?sort=lastModified&direction=-1&limit=100"
    while url and len(out) < count:
        page, headers = hub.json(url)
        out.extend(str(m["id"]) for m in page if isinstance(m, dict) and m.get("id"))
        m = re.search(r'<([^>]+)>;\s*rel="next"', headers.get("Link", "") or "")
        url = m.group(1) if m else ""
    return out[:count]


def flagged_by(status: dict) -> list[str]:
    """Scanners that call the file bad, by the name the Hub gives them."""
    return sorted(name for name, sub in status.items()
                  if isinstance(sub, dict)
                  and str(sub.get("status", "")).lower() in _BAD)


def harvest_repo(hub: Hub, repo: str, *, corroborated_only: bool,
                 max_fetch: int, log) -> list[dict]:
    """Known-bad entries for one repository (empty when nothing qualifies)."""
    quoted = urllib.parse.quote(repo, safe="/")
    try:
        info, _ = hub.json(f"{HUB}/api/models/{quoted}?securityStatus=true&blobs=true")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        log(f"  ! {repo}: metadata unavailable ({exc})")
        return []
    status = info.get("securityRepoStatus") or {}
    issues = [i for i in status.get("filesWithIssues") or []
              if isinstance(i, dict) and str(i.get("level", "")).lower() in _BAD]
    if not issues:
        return []
    commit = str(info.get("sha") or "")
    canonical = str(info.get("id") or repo)
    paths = [str(i["path"]) for i in issues if i.get("path")][:200]
    try:
        detail, _ = hub.json(
            f"{HUB}/api/models/{quoted}/paths-info/{commit or 'main'}",
            payload={"paths": paths, "expand": True})
    except (urllib.error.URLError, OSError, ValueError) as exc:
        log(f"  ! {repo}: per-file verdicts unavailable ({exc})")
        return []

    entries = []
    for item in detail if isinstance(detail, list) else []:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path", ""))
        scanners = flagged_by(item.get("securityFileStatus") or {})
        corroborated = [s for s in scanners if s in CORROBORATING]
        if corroborated_only and not corroborated:
            log(f"  - skip {canonical}/{path}: only {scanners or ['overall status']}")
            continue
        lfs = item.get("lfs") if isinstance(item.get("lfs"), dict) else {}
        digest = str(lfs.get("oid") or lfs.get("sha256") or "").lower()
        if not _SHA256.match(digest):
            size = item.get("size") if isinstance(item.get("size"), int) else 0
            if size > max_fetch:
                log(f"  - skip {canonical}/{path}: no listed digest and {size} bytes")
                continue
            url = (f"{HUB}/{quoted}/resolve/{commit or 'main'}/"
                   f"{urllib.parse.quote(path, safe='/')}")
            try:
                digest = hub.sha256_of(url, max_fetch) or ""
            except (urllib.error.URLError, OSError) as exc:
                log(f"  ! {canonical}/{path}: could not hash ({exc})")
                continue
        if not _SHA256.match(digest):
            continue
        entries.append({
            "sha256": digest, "repo": canonical, "commit": commit, "path": path,
            "scanners": scanners, "test": canonical in TEST_FIXTURE_REPOS,
        })
        log(f"  + keep {canonical}/{path} ({', '.join(scanners)})")
    return entries


def _clean(text: str) -> str:
    return "".join(c for c in text if c.isprintable() and c not in "#|").strip()


def render_line(entry: dict, seen: str) -> str:
    note = (f"hf://{_clean(entry['repo'])}@{entry['commit']} {_clean(entry['path'])}"
            f" | flagged-by={','.join(entry['scanners']) or 'hub'} | seen={seen}")
    if entry.get("test"):
        note += " | test-fixture"
    return f"sha256:{entry['sha256']}  # {note}"


def load_feed(path: Path) -> dict[str, str]:
    """digest -> full line, for the entries already in the feed."""
    out: dict[str, str] = {}
    if not path.exists():
        return out
    for line in path.read_text().splitlines():
        m = _LINE.match(line.strip())
        if m and not line.lstrip().startswith("#"):
            out[m.group(1).lower()] = line.strip()
    return out


def render_feed(lines: dict[str, str], today: str) -> str:
    head = [
        HEADER,
        "#",
        "# SHA-256 digests of model-repository files that the HuggingFace Hub's",
        "# scanners marked `unsafe`, corroborated by at least one scanner other",
        "# than the pickle-import heuristic. Harvested from the Hub's public API",
        "# by scripts/harvest_known_bad.py; each line records where and when the",
        "# file was seen. Entries marked `test-fixture` are inert demonstration",
        "# files, kept so the feed can be tested.",
        "#",
        "# This is a SAMPLE, not a census: the Hub offers no query for flagged",
        "# files, so discovery sweeps recently modified repositories. Absence",
        "# from this list means nothing. Presence means the Hub's scanners",
        "# flagged these exact bytes — which can be a false positive.",
        "#",
        "# Format: one digest per line, `#` comments — usable directly as a",
        "# policy `denylist.files` entry, or via `denylist.feed: true`.",
        f"# Last refreshed: {today}",
        f"# Entries: {len(lines)}",
        "",
    ]
    return "\n".join(head + [lines[d] for d in sorted(lines)]) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--sweep", type=int, default=0,
                    help="also check the N most recently modified models")
    ap.add_argument("--repos", nargs="*", default=[], help="repositories to check")
    ap.add_argument("--repos-file", help="file with one repository id per line")
    ap.add_argument("--feed", default=str(FEED))
    ap.add_argument("--rate", type=float, default=1.5,
                    help="requests per second (default 1.5)")
    ap.add_argument("--max-fetch-mb", type=int, default=64,
                    help="largest non-LFS file to hash by streaming")
    ap.add_argument("--include-uncorroborated", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    def log(msg: str) -> None:
        print(msg, file=sys.stderr)

    hub = Hub(args.rate)
    repos = list(DEFAULT_REPOS) + list(args.repos)
    if args.repos_file:
        repos += [ln.strip() for ln in Path(args.repos_file).read_text().splitlines()
                  if ln.strip() and not ln.startswith("#")]
    if args.sweep:
        try:
            repos += recent_repos(hub, args.sweep)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            log(f"! could not list recent models: {exc}")
            return 1
    repos = list(dict.fromkeys(repos))

    feed_path = Path(args.feed)
    lines = load_feed(feed_path)
    before = len(lines)
    today = date.today().isoformat()
    log(f"Checking {len(repos)} repositories ({before} hashes already in the feed)")
    flagged_repos = 0
    for repo in repos:
        entries = harvest_repo(
            hub, repo, corroborated_only=not args.include_uncorroborated,
            max_fetch=args.max_fetch_mb * 1024 * 1024, log=log)
        flagged_repos += bool(entries)
        for entry in entries:
            lines.setdefault(entry["sha256"], render_line(entry, today))
    added = len(lines) - before
    log(f"Done: {hub.requests} requests, {flagged_repos} repositories with "
        f"qualifying files, {added} new hashes, {len(lines)} total")
    if added == 0 and feed_path.exists():
        log("Feed unchanged.")
        return 0
    if args.dry_run:
        log("Dry run: feed not written.")
        return 0
    feed_path.write_text(render_feed(lines, today))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
