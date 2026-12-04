"""End-user intel updates — the `freshclam` analogue for the loader-CVE dataset.

The vendored dataset ships frozen at release time; the repo refreshes weekly,
but a pip/container user shouldn't have to upgrade Purser to get this week's
loader CVEs. `purser update-intel` fetches the latest dataset over HTTPS into
a user-local path that the `loader-cves` source prefers over the vendored
copy:

    resolution order:  PURSER_LOADER_CVES (explicit)
                       → ~/.purser/loader_cves.yaml (updated via this module)
                       → the vendored dataset (ships with the package)

Design constraints, kept deliberately:
  * **Never at scan time.** Fetching happens only when the user runs
    `purser update-intel` — scans stay offline; a stale dataset degrades to
    a *hint*, never a network call.
  * **Data, not code.** The fetched file is parsed as YAML, schema-validated
    (every entry needs cve/framework/affected), and atomically written;
    nothing in it is ever executed. A file that fails validation is rejected
    and the previous dataset stays in place.
  * **Air-gap friendly.** `PURSER_INTEL_URL` can point at an internal mirror;
    or skip the command entirely and drop a file via `PURSER_LOADER_CVES`.
  * **Constrained transport.** Only `https://` is accepted, and `http://`
    only with an explicit `PURSER_INTEL_ALLOW_HTTP=1` opt-in for internal
    mirrors. Every other scheme — `file://`, `ftp://`, `data:` — is
    rejected before the request is made, so a stray `PURSER_INTEL_URL`
    cannot turn a local file into the active dataset. The response is
    size-capped too. Note this constrains *transport*, not *provenance*:
    the dataset is schema-validated but **not signed**, so an
    unauthenticated `http://` mirror is trusted as far as the network is.
    Dataset signing is the real fix and is tracked on the roadmap.
"""

from __future__ import annotations

import re
import urllib.parse
import urllib.request
from datetime import date, datetime
from pathlib import Path

import yaml

from purser.core.env import env_get

DEFAULT_INTEL_URL = ("https://raw.githubusercontent.com/purser-io/purser/"
                     "main/src/purser/data/loader_cves.yaml")

_REFRESH_RE = re.compile(r"Last refreshed:\s*(\d{4}-\d{2}-\d{2})")
STALE_AFTER_DAYS = 90

# The dataset is tens of kilobytes; this cap exists so a hostile or
# misconfigured endpoint can't stream an unbounded body into memory.
MAX_INTEL_BYTES = 8 * 1024 * 1024


def intel_url() -> str:
    return env_get("INTEL_URL", DEFAULT_INTEL_URL) or DEFAULT_INTEL_URL


def _allow_http() -> bool:
    return (env_get("INTEL_ALLOW_HTTP", "") or "").strip().lower() in (
        "1", "true", "yes", "on")


def check_url(url: str) -> str:
    """Return `url` if its scheme is permitted, else raise ValueError.

    Checked *before* the request: `urlopen` honours `file://`, `ftp://` and
    friends, so an unvalidated `PURSER_INTEL_URL` would let a local file
    install itself as the active CVE dataset.
    """
    scheme = urllib.parse.urlparse(url).scheme.lower()
    if scheme == "https":
        return url
    if scheme == "http":
        if _allow_http():
            return url
        raise ValueError(
            "refusing to fetch intel over plain http: the dataset is "
            "unsigned, so an http mirror is trusted as far as the network "
            "is. Set PURSER_INTEL_ALLOW_HTTP=1 to override for an "
            "internal mirror.")
    raise ValueError(
        f"unsupported intel URL scheme {scheme or '(none)'!r}: only "
        "https (or http with PURSER_INTEL_ALLOW_HTTP=1) is permitted. To "
        "load a local dataset, use PURSER_LOADER_CVES instead of "
        "PURSER_INTEL_URL.")


def user_intel_path() -> Path:
    base = env_get("INTEL_DIR", "")
    root = Path(base) if base else Path.home() / ".purser"
    return root / "loader_cves.yaml"


def validate_dataset(text: str) -> list[dict]:
    """Parse + schema-check a dataset; raises ValueError on anything off."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"not valid YAML: {exc}") from exc
    if not isinstance(data, list) or not data:
        raise ValueError("dataset must be a non-empty list of entries")
    entries = []
    for i, e in enumerate(data):
        if not isinstance(e, dict):
            raise ValueError(f"entry {i} is not a mapping")
        for key in ("cve", "framework", "affected"):
            if not e.get(key):
                raise ValueError(f"entry {i} missing required key {key!r}")
        entries.append(e)
    return entries


def refreshed_on(text: str) -> date | None:
    m = _REFRESH_RE.search(text)
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1), "%Y-%m-%d").date()
    except ValueError:
        return None


def update(url: str | None = None, dest: Path | None = None) -> dict:
    """Fetch, validate, atomically install. Returns a summary dict."""
    url = check_url(url or intel_url())
    dest = dest or user_intel_path()
    req = urllib.request.Request(url, headers={"Accept": "text/plain"})
    # nosec B310 — scheme constrained by check_url above
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read(MAX_INTEL_BYTES + 1)
    if len(raw) > MAX_INTEL_BYTES:
        raise ValueError(
            f"intel dataset exceeds {MAX_INTEL_BYTES} bytes — refusing "
            "to install; check PURSER_INTEL_URL points at the dataset")
    text = raw.decode()
    entries = validate_dataset(text)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".tmp")
    tmp.write_text(text)
    tmp.replace(dest)
    stamp = refreshed_on(text)
    return {"path": str(dest), "entries": len(entries),
            "refreshed": stamp.isoformat() if stamp else "unknown",
            "url": url}


def active_dataset() -> tuple[str, str]:
    """(description, text) of the dataset the loader-cves source will use."""
    override = env_get("LOADER_CVES", "")
    if override:
        return f"env:{override}", Path(override).read_text()
    user = user_intel_path()
    if user.exists():
        return f"user:{user}", user.read_text()
    from importlib import resources
    return "vendored", (resources.files("purser.data") / "loader_cves.yaml").read_text()


def staleness_hint() -> str | None:
    """A one-line nudge when the active dataset is old. Never raises."""
    try:
        source, text = active_dataset()
        stamp = refreshed_on(text)
        if stamp is None:
            return None
        age = (date.today() - stamp).days
        if age <= STALE_AFTER_DAYS:
            return None
        return (f"loader-CVE dataset ({source}) is {age} days old — "
                "run `purser update-intel` to refresh")
    except Exception:
        return None


# --- known-bad model feed -------------------------------------------------------
#
# A second refreshable dataset, same rules as above (fetched only by
# `purser update-intel`, never at scan time; data, not code; https only;
# size-capped; validated before it replaces the previous copy):
#
#     resolution order:  PURSER_KNOWN_BAD (explicit path)
#                        → ~/.purser/known_bad_models.txt
#                        → the vendored feed (ships with the package)
#
# One SHA-256 per line with a provenance comment — the same format as
# `denylist.files` and the admission approved list — so the file can also be
# mounted and referenced directly. A policy opts in with `denylist.feed: true`.
#
# The feed can only ever cause a BLOCK. A fetched or overriding copy is
# *added to* the vendored feed, never substituted for it, so a stale, empty
# or hostile copy cannot take a known-bad hash off the list. Whoever controls
# the copy you fetch can therefore never approve a bad model. They can deny
# service: block good models at scan time, and make `purser recheck --revoke`
# withdraw existing approvals (bound that with `--max-revocations`).

DEFAULT_KNOWN_BAD_URL = ("https://raw.githubusercontent.com/purser-io/purser/"
                         "main/src/purser/data/known_bad_models.txt")
KNOWN_BAD_HEADER = "# purser known-bad model feed"
_FEED_LINE = re.compile(r"^(?:sha256:)?([a-fA-F0-9]{64})\b\s*(?:#\s*(.*))?$")


def known_bad_url() -> str:
    return env_get("KNOWN_BAD_URL", DEFAULT_KNOWN_BAD_URL) or DEFAULT_KNOWN_BAD_URL


def user_known_bad_path() -> Path:
    return user_intel_path().with_name("known_bad_models.txt")


def parse_known_bad(text: str) -> dict[str, str]:
    """digest -> provenance note. Raises ValueError on anything that is not
    a feed: a wrong or missing header, or a line that is neither a comment
    nor a digest (an HTML error page must not become an empty denylist)."""
    lines = text.splitlines()
    if not lines or not lines[0].strip().lower().startswith(KNOWN_BAD_HEADER):
        raise ValueError("not a purser known-bad feed (missing header line)")
    out: dict[str, str] = {}
    for n, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = _FEED_LINE.match(stripped)
        if not m:
            raise ValueError(f"line {n} is neither a comment nor a SHA-256")
        out[m.group(1).lower()] = (m.group(2) or "").strip()
    return out


def active_known_bad() -> tuple[str, str]:
    """(description, text) of the feed a `denylist.feed: true` policy uses."""
    override = env_get("KNOWN_BAD", "")
    if override:
        return f"env:{override}", Path(override).read_text()
    user = user_known_bad_path()
    if user.exists():
        return f"user:{user}", user.read_text()
    return "vendored", vendored_known_bad()


def vendored_known_bad() -> str:
    from importlib import resources
    return (resources.files("purser.data") / "known_bad_models.txt").read_text()


def known_bad_entries() -> dict[str, str]:
    """digest -> note: the vendored feed plus the active (env / user) copy.
    Never raises: an unreadable or invalid copy contributes nothing, and the
    vendored entries and the policy's own still apply."""
    out: dict[str, str] = {}
    for read in (vendored_known_bad, lambda: active_known_bad()[1]):
        try:
            out.update(parse_known_bad(read()))
        except Exception:
            continue
    return out


def update_known_bad(url: str | None = None, dest: Path | None = None) -> dict:
    """Fetch, validate, atomically install the known-bad feed."""
    url = check_url(url or known_bad_url())
    dest = dest or user_known_bad_path()
    req = urllib.request.Request(url, headers={"Accept": "text/plain"})
    # nosec B310 — scheme constrained by check_url above
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read(MAX_INTEL_BYTES + 1)
    if len(raw) > MAX_INTEL_BYTES:
        raise ValueError(f"known-bad feed exceeds {MAX_INTEL_BYTES} bytes")
    text = raw.decode()
    entries = parse_known_bad(text)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".tmp")
    tmp.write_text(text)
    tmp.replace(dest)
    stamp = refreshed_on(text)
    return {"path": str(dest), "entries": len(entries),
            "refreshed": stamp.isoformat() if stamp else "unknown", "url": url}
