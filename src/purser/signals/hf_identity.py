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
``PURSER_HUB_LEDGER=off`` disables; ``PURSER_HUB_LEDGER_CONFIGMAP`` keeps it
in a ConfigMap so replicas share it and it survives restarts). A later scan that sees a *different*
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
from purser.core.k8s import ConfigMapKey
from purser.signals import SignalContext, unavailable_finding

_TRUTHY = ("1", "true", "yes", "on")
_OFF = ("0", "off", "false", "no", "none")


def require_pinned() -> bool:
    return (env_get("HF_REQUIRE_PINNED", "") or "").strip().lower() in _TRUTHY


# --- ledger ---------------------------------------------------------------------

LEDGER_KEY = "hub_identities.json"


def _dump(repos: dict[str, dict[str, Any]]) -> str:
    return json.dumps({"version": 1, "repos": repos}, indent=2, sort_keys=True)


class LedgerUnreadable(RuntimeError):
    """The ledger exists (or may exist) but could not be read. Distinct from
    "nothing recorded yet": treating the two alike would let one failed read
    turn a takeover into a fresh first sighting and overwrite the record."""


def _parse(text: str) -> dict[str, dict[str, Any]]:
    """Empty text is an empty ledger; anything else must be a ledger."""
    if not text.strip():
        return {}
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise LedgerUnreadable(f"ledger is not valid JSON: {exc}") from exc
    repos = doc.get("repos") if isinstance(doc, dict) else None
    if not isinstance(repos, dict):
        raise LedgerUnreadable("ledger has no `repos` mapping")
    return {str(k): v for k, v in repos.items() if isinstance(v, dict)}


def _identity(entry: dict[str, Any]) -> tuple[Any, Any]:
    return entry.get("oid"), entry.get("created_at")


class FileLedger:
    """The ledger as a local JSON file. Fine for a workstation or one CI
    runner with a persistent home; lost with the pod in a cluster."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def describe(self) -> str:
        return str(self.path)

    def load(self) -> dict[str, dict[str, Any]]:
        """Recorded identities; `{}` when no ledger exists yet. Raises
        `LedgerUnreadable` when one exists but cannot be read."""
        try:
            text = self.path.read_text()
        except (FileNotFoundError, NotADirectoryError):
            return {}
        except (OSError, UnicodeDecodeError) as exc:
            raise LedgerUnreadable(f"cannot read {self.path}: {exc}") from exc
        return _parse(text)

    def save(self, repos: dict[str, dict[str, Any]], *,
             replace: bool = False) -> bool:
        """Atomic rewrite. False (never raises) when it cannot be written —
        a read-only filesystem must not break a scan."""
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=str(self.path.parent),
                                       prefix=self.path.name + ".")
            with os.fdopen(fd, "w") as fh:
                fh.write(_dump(repos))
            os.replace(tmp, self.path)
            return True
        except OSError:
            return False


class ConfigMapLedger:
    """The ledger in one key of a ConfigMap, so every replica and every
    scheduled job shares one record and it survives restarts.

    Read-modify-write without locking: two replicas recording at the same
    moment can drop one first-sighting, which is then simply recorded on the
    next scan. A recorded identity is never overwritten by a different one:
    a read that fails raises instead of looking like an empty ledger, and
    `save` re-reads and keeps whatever identity is already on record.
    """

    def __init__(self, name: str) -> None:
        self._cm = ConfigMapKey(
            name,
            env_get("HUB_LEDGER_CONFIGMAP_KEY", LEDGER_KEY) or LEDGER_KEY,
            env_get("HUB_LEDGER_NAMESPACE", "") or None)

    def describe(self) -> str:
        return self._cm.describe()

    def load(self) -> dict[str, dict[str, Any]]:
        """`{}` when the ConfigMap or key is absent; raises `LedgerUnreadable`
        on any API or parse failure."""
        try:
            text = self._cm.read()
        except Exception as exc:
            raise LedgerUnreadable(
                f"cannot read {self._cm.describe()}: {exc}") from exc
        return _parse(text)

    def save(self, repos: dict[str, dict[str, Any]], *,
             replace: bool = False) -> bool:
        """Write the ledger. Unless `replace` (an operator's `--forget`),
        entries another writer recorded meanwhile are kept, and an identity
        already on record wins over a different one in `repos`."""
        try:
            if not replace:
                current = self.load()
                merged = {**current, **repos}
                for key, entry in current.items():
                    if key in repos and _identity(repos[key]) != _identity(entry):
                        merged[key] = entry
                repos = merged
            self._cm.write(_dump(repos))
            return True
        except Exception:
            return False


def ledger() -> FileLedger | ConfigMapLedger | None:
    """The configured ledger, or None when it is switched off.

    ``PURSER_HUB_LEDGER_CONFIGMAP=<name>`` selects the in-cluster backend;
    otherwise ``PURSER_HUB_LEDGER`` is a file path (``off`` disables), default
    ``~/.purser/hub_identities.json``.
    """
    raw = (env_get("HUB_LEDGER", "") or "").strip()
    if raw and raw.lower() in _OFF:
        return None
    cm = (env_get("HUB_LEDGER_CONFIGMAP", "") or "").strip()
    if cm:
        return ConfigMapLedger(cm)
    if raw:
        return FileLedger(Path(raw))
    base = env_get("INTEL_DIR", "")
    root = Path(base) if base else Path.home() / ".purser"
    return FileLedger(root / LEDGER_KEY)


def load_ledger() -> dict[str, dict[str, Any]]:
    """Raises `LedgerUnreadable` when a ledger exists but cannot be read."""
    backend = ledger()
    return backend.load() if backend else {}


def ledger_key(endpoint: str, repo_id: str) -> str:
    return f"{endpoint.rstrip('/')}|{repo_id.lower()}"


def forget(repo_id: str) -> int:
    """Drop every ledger entry for a repo id (any endpoint). Returns the count."""
    backend = ledger()
    if backend is None:
        return 0
    repos = backend.load()
    wanted = repo_id.lower()
    doomed = [k for k in repos if k.split("|", 1)[-1] == wanted]
    for k in doomed:
        del repos[k]
    if doomed:
        backend.save(repos, replace=True)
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
        return ctx.source == "huggingface" and (
            isinstance(ctx.extra.get("hub_info"), HubRepoInfo)
            or bool(ctx.extra.get("hub_error")))

    def collect(self, ctx: SignalContext) -> list[Finding]:
        info = ctx.extra.get("hub_info")
        if not isinstance(info, HubRepoInfo):
            # The scan went ahead without metadata: nothing was pinned and
            # the repository's identity was not checked. Say so, so the
            # result is not a clean PASS that gets approved automatically.
            return [unavailable_finding(
                self.name,
                "the Hub's metadata could not be fetched "
                f"({ctx.extra.get('hub_error')}); the download was not pinned "
                "to a commit and the repository's identity was not checked")]
        scanner = f"signals.{self.name}"
        findings: list[Finding] = []
        if not info.sha:
            findings.append(unavailable_finding(
                self.name,
                "the Hub did not report which commit this revision resolves "
                "to; the download could not be pinned"))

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
        backend = ledger()
        if backend is None or not (info.oid or info.created_at):
            return []
        try:
            repos = backend.load()
        except LedgerUnreadable as exc:
            # Do not record anything: an unreadable ledger is not an empty one.
            return [unavailable_finding(
                self.name,
                f"the repository-identity ledger could not be read ({exc}); "
                "namespace reuse was not checked for this scan")]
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
            backend.save(repos)
        # One finding is enough when both ids disagree with the same record.
        return findings[:1]
