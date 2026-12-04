"""Hub repository identity as a signal: is this the repo we think it is?

The Hub's scanners answer "is this file malicious?". They do not answer "is
`org/model` still the repository it was last time?" — and on the Hub a name is
not an identity:

  * **Namespace reuse** (Unit 42, September 2025): an author name that was
    deleted or transferred can be re-registered, and a different model served
    under the same `org/model` path.
  * **Redirects**: a renamed or transferred repo keeps answering at its old
    id. The old id is exactly the name that can later be re-registered.
  * **Moving revisions**: `main` is a branch. What was scanned is not
    necessarily what a later `from_pretrained("org/model")` fetches.

Findings:

    HF_NAMESPACE_REUSED     HIGH  the id now resolves to a different repository
                                  than the one first recorded for it
    HF_REPO_REDIRECTED      LOW   the requested id is not the canonical id
    HF_REVISION_UNPINNED    LOW   scanned a moving ref (opt-in:
                                  ``PURSER_HF_REQUIRE_PINNED=1``)

Namespace reuse is detected trust-on-first-use: the first scan of a repo id
records the Hub's repository object id and creation time in a small local
ledger (``~/.purser/hub_identities.json``; ``PURSER_HUB_LEDGER`` overrides,
``PURSER_HUB_LEDGER=off`` disables). A later scan that sees a *different*
repository behind the same id raises the finding, and keeps raising it until
an operator accepts the new identity (`purser hub-identities --forget ID`).
A first scan therefore proves nothing about history — it only starts the
record.

This source makes no network call of its own: it reads the metadata the Hub
scan path already fetched (`SignalContext.extra["hub_info"]`), so it is silent
on local scans and wherever that metadata is unavailable.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from purser.core.env import env_get
from purser.core.findings import Finding, Severity
from purser.core.hub import HubRepoInfo
from purser.signals import SignalContext

_TRUTHY = ("1", "true", "yes", "on")
_OFF = ("0", "off", "false", "no", "none")


def require_pinned() -> bool:
    return (env_get("HF_REQUIRE_PINNED", "") or "").strip().lower() in _TRUTHY


# --- ledger ---------------------------------------------------------------------

def ledger_path() -> Path | None:
    """Where repo identities are remembered; None when the ledger is off."""
    raw = (env_get("HUB_LEDGER", "") or "").strip()
    if raw.lower() in _OFF and raw:
        return None
    if raw:
        return Path(raw)
    base = env_get("INTEL_DIR", "")
    root = Path(base) if base else Path.home() / ".purser"
    return root / "hub_identities.json"


def load_ledger(path: Path | None = None) -> dict[str, dict[str, Any]]:
    path = path or ledger_path()
    if path is None:
        return {}
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    repos = doc.get("repos") if isinstance(doc, dict) else None
    if not isinstance(repos, dict):
        return {}
    return {str(k): v for k, v in repos.items() if isinstance(v, dict)}


def save_ledger(repos: dict[str, dict[str, Any]], path: Path | None = None) -> bool:
    """Atomic rewrite. Returns False (never raises) when the ledger cannot be
    written — a read-only filesystem must not break a scan."""
    path = path or ledger_path()
    if path is None:
        return False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".")
        with os.fdopen(fd, "w") as fh:
            json.dump({"version": 1, "repos": repos}, fh, indent=2, sort_keys=True)
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def ledger_key(endpoint: str, repo_id: str) -> str:
    return f"{endpoint.rstrip('/')}|{repo_id.lower()}"


def forget(repo_id: str, path: Path | None = None) -> int:
    """Drop every ledger entry for a repo id (any endpoint). Returns the count."""
    repos = load_ledger(path)
    wanted = repo_id.lower()
    doomed = [k for k in repos if k.split("|", 1)[-1] == wanted]
    for k in doomed:
        del repos[k]
    if doomed:
        save_ledger(repos, path)
    return len(doomed)


def _same_repo(entry: dict[str, Any], info: HubRepoInfo) -> bool:
    """Compare on the Hub's repository object id; fall back to the creation
    time when either side lacks one. Unknown on both counts is not a mismatch."""
    old_oid, new_oid = entry.get("oid"), info.oid
    if old_oid and new_oid:
        return old_oid == new_oid
    old_created, new_created = entry.get("created_at"), info.created_at
    if old_created and new_created:
        return old_created == new_created
    return True


# --- source ---------------------------------------------------------------------

class HFIdentitySource:
    """Repository identity checks from already-fetched Hub metadata."""

    name = "hf-identity"

    def available(self, ctx: SignalContext) -> bool:
        return (ctx.source == "huggingface"
                and isinstance(ctx.extra.get("hub_info"), HubRepoInfo))

    def collect(self, ctx: SignalContext) -> list[Finding]:
        info: HubRepoInfo = ctx.extra["hub_info"]
        scanner = f"signals.{self.name}"
        findings: list[Finding] = []

        if info.redirected and "/" in info.requested_id:
            findings.append(Finding(
                rule_id="HF_REPO_REDIRECTED",
                severity=Severity.LOW,
                title=f"`{info.requested_id}` redirects to `{info.repo_id}`",
                detail="The repository was renamed or transferred and the Hub "
                       "is redirecting the old id. An abandoned namespace can "
                       "be re-registered and made to serve a different model "
                       "at that id. Reference the canonical id instead.",
                scanner=scanner,
                tags=["provenance"],
                evidence={"requested_id": info.requested_id,
                          "canonical_id": info.repo_id},
            ))

        if require_pinned() and not info.pinned:
            findings.append(Finding(
                rule_id="HF_REVISION_UNPINNED",
                severity=Severity.LOW,
                title=f"Scanned a moving revision "
                      f"(`{info.requested_revision or 'main'}`)",
                detail="This verdict covers commit "
                       f"{info.sha or 'unknown'} only. A later download of "
                       "the same ref can return different files. Pin the "
                       "commit: --revision " + (info.sha or "<commit-sha>"),
                scanner=scanner,
                tags=["provenance"],
                evidence={"requested_revision": info.requested_revision or "main",
                          "resolved_revision": info.sha},
            ))

        findings.extend(self._check_ledger(info, scanner))
        return findings

    def _check_ledger(self, info: HubRepoInfo, scanner: str) -> list[Finding]:
        path = ledger_path()
        if path is None or not (info.oid or info.created_at):
            return []
        repos = load_ledger(path)
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        findings: list[Finding] = []
        changed = False
        # Record under the requested id as well as the canonical one: the
        # attack re-registers the *old* name, which then stops redirecting.
        for repo_id in dict.fromkeys([info.requested_id, info.repo_id]):
            key = ledger_key(info.endpoint, repo_id)
            entry = repos.get(key)
            if entry is None:
                repos[key] = {
                    "oid": info.oid, "created_at": info.created_at,
                    "author": info.author, "canonical_id": info.repo_id,
                    "first_seen": now, "last_seen": now, "last_sha": info.sha,
                }
                changed = True
            elif _same_repo(entry, info):
                entry["last_seen"] = now
                entry["last_sha"] = info.sha or entry.get("last_sha")
                changed = True
            else:
                # Deliberately NOT updated: the mismatch must keep firing
                # until a human accepts the new identity.
                findings.append(Finding(
                    rule_id="HF_NAMESPACE_REUSED",
                    severity=Severity.HIGH,
                    title=f"`{repo_id}` is not the repository first seen at "
                          "this id",
                    detail="The Hub now serves a different repository under "
                           f"this id (first seen {entry.get('first_seen', '?')}, "
                           f"created {entry.get('created_at', '?')}; now "
                           f"created {info.created_at or '?'}). The original "
                           "was deleted or moved and the name registered "
                           "again. If this is expected, accept it with "
                           f"`purser hub-identities --forget {repo_id}`.",
                    scanner=scanner,
                    tags=["provenance"],
                    evidence={
                        "repo_id": repo_id,
                        "recorded_oid": entry.get("oid"),
                        "current_oid": info.oid,
                        "recorded_created_at": entry.get("created_at"),
                        "current_created_at": info.created_at,
                        "recorded_author": entry.get("author"),
                        "current_author": info.author,
                        "first_seen": entry.get("first_seen"),
                    },
                ))
        if changed:
            save_ledger(repos, path)
        # One finding is enough when both ids disagree with the same record.
        return findings[:1]
