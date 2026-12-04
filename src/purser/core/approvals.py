"""Approval store — the piece that closes the scan→approve→admit loop.

The admission webhook (`purser.admission`) enforces an approved-model-digest
list, but until now an operator had to maintain that list by hand (ConfigMap /
GitOps). This module lets a scan verdict *populate* it automatically:

  * a report whose verdict is in ``PURSER_AUTO_APPROVE_VERDICTS`` (default:
    ``PASS``) **approves** the SHA-256 of every scanned file;
  * a ``FAIL`` / ``BLOCKED`` verdict **revokes** those digests — a model that
    was approved once and later fails a re-scan loses its approval.

Two backends, selected by environment:

  ``PURSER_APPROVALS_PATH``       a plain text file (one digest per line, the
                                  exact format `admission.load_approved_digests`
                                  reads). Fits CI + GitOps: commit/sync the file
                                  into the webhook's ConfigMap.
  ``PURSER_APPROVALS_CONFIGMAP``  the name of a ConfigMap to patch in-cluster
                                  via the Kubernetes API (stdlib HTTP with the
                                  pod's ServiceAccount token — no client dep).
                                  The webhook mounts the same ConfigMap, so a
                                  PASS at `/v1/scan/*` becomes deployable
                                  without an operator hop.

Everything is **opt-in** (``PURSER_AUTO_APPROVE=1``): auto-approval is a policy
decision, not a default. Recording never raises — a store failure must not
break a scan — and every action is reported in the scan's
``metadata["approvals"]`` so it lands in the audit log.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from purser.core.env import env_get
from purser.core.findings import ScanReport, Verdict
from purser.core.k8s import ConfigMapKey

_log = logging.getLogger("purser.approvals")

_HEX64 = re.compile(r"(?:sha256:)?([a-fA-F0-9]{64})")

_REVOKE_VERDICTS = {Verdict.FAIL, Verdict.BLOCKED}


def parse_digests(text: str) -> set[str]:
    """Digests from approved-list text (same format the webhook reads)."""
    out: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _HEX64.search(line)
        if m:
            out.add(m.group(1).lower())
    return out


def parse_entries(text: str) -> dict[str, str]:
    """Digest -> note from approved-list text (notes follow a ``#``)."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = _HEX64.search(stripped)
        if not m:
            continue
        note = stripped.split("#", 1)[1].strip() if "#" in stripped else ""
        out[m.group(1).lower()] = note
    return out


def render_digests(digests: dict[str, str]) -> str:
    """Render digest -> note as the file format the webhook reads."""
    lines = ["# Purser approved model digests — managed by auto-approval",
             "# (sha256 per line; comments record provenance)"]
    for d in sorted(digests):
        note = digests[d]
        lines.append(f"sha256:{d}" + (f"  # {note}" if note else ""))
    return "\n".join(lines) + "\n"


def _clean_note(s: str) -> str:
    return "".join(c for c in s.replace("\n", " ").replace("\r", " ")
                   if c.isprintable())[:240]


def source_ref(report: ScanReport) -> str:
    """Where the approved bytes came from, in a form `purser recheck` can
    parse back: ``hf://org/name@<commit>`` for a Hub scan, else the target."""
    hf = report.metadata.get("hf")
    if isinstance(hf, dict) and hf.get("repo_id"):
        ref = f"hf://{hf['repo_id']}"
        if hf.get("resolved_revision"):
            ref += f"@{hf['resolved_revision']}"
        return ref
    return report.target


def _overrides(report: ScanReport) -> str:
    """An origin/publisher the caller asserted for this scan, so that
    `purser recheck` re-evaluates the policy with the same inputs."""
    from urllib.parse import quote
    explicit = report.metadata.get("explicit_provenance") or {}
    return "".join(f" {k}={quote(str(explicit[k]), safe='')[:60]}"
                   for k in ("origin", "publisher") if explicit.get(k))


# --- backends -----------------------------------------------------------------

class FileApprovals:
    """Digest list in a plain file; atomic rewrite on change."""

    def __init__(self, path: str) -> None:
        self.path = Path(path)

    def describe(self) -> str:
        return f"file:{self.path}"

    def load(self) -> dict[str, str]:
        """Approved digest -> note."""
        if not self.path.exists():
            return {}
        return parse_entries(self.path.read_text())

    def apply(self, approve: dict[str, str], revoke: set[str]) -> None:
        current = self.load()
        for d, note in approve.items():
            current[d] = note
        for d in revoke:
            current.pop(d, None)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(render_digests(current))
        tmp.replace(self.path)


class ConfigMapApprovals:
    """Digest list in one key of a ConfigMap, patched via the K8s API.

    Uses the pod's ServiceAccount credentials with stdlib HTTP — needs RBAC
    ``get`` + ``patch`` on that one ConfigMap (the Helm chart ships the Role).
    """

    def __init__(self, name: str) -> None:
        self._cm = ConfigMapKey(
            name,
            env_get("APPROVALS_CONFIGMAP_KEY", "approved.txt") or "approved.txt",
            env_get("APPROVALS_NAMESPACE", "") or None)
        self.name = name
        self.key = self._cm.key
        self.namespace = self._cm.namespace

    def describe(self) -> str:
        return self._cm.describe()

    def load(self) -> dict[str, str]:
        """Approved digest -> note."""
        return parse_entries(self._cm.read())

    def apply(self, approve: dict[str, str], revoke: set[str]) -> None:
        current = self.load()
        for d, note in approve.items():
            current[d] = note
        for d in revoke:
            current.pop(d, None)
        self._cm.write(render_digests(current))


# --- recording ------------------------------------------------------------------

def auto_approve_enabled() -> bool:
    return (env_get("AUTO_APPROVE", "") or "").strip().lower() in ("1", "true", "yes", "on")


def approve_verdicts() -> set[str]:
    raw = env_get("AUTO_APPROVE_VERDICTS", "PASS") or "PASS"
    return {v.strip().upper() for v in raw.split(",") if v.strip()}


def configured_store() -> FileApprovals | ConfigMapApprovals | None:
    """The approvals store selected by the environment, if any."""
    return _store()


def _store() -> FileApprovals | ConfigMapApprovals | None:
    path = env_get("APPROVALS_PATH", "")
    if path:
        return FileApprovals(path)
    cm = env_get("APPROVALS_CONFIGMAP", "")
    if cm:
        return ConfigMapApprovals(cm)
    return None


def record_report(report: ScanReport) -> dict[str, Any] | None:
    """Approve/revoke the report's file digests per its verdict. Never raises.

    Returns a summary dict (also useful for `metadata["approvals"]`), or None
    when auto-approval is disabled / not configured / not applicable.
    """
    if not auto_approve_enabled():
        return None
    store = _store()
    if store is None:
        return {"error": "PURSER_AUTO_APPROVE=1 but no approvals store is "
                         "configured (PURSER_APPROVALS_PATH or "
                         "PURSER_APPROVALS_CONFIGMAP)"}
    digests = {fr.sha256.lower() for fr in report.files if fr.sha256 and not fr.error}
    if not digests:
        return None
    verdict = report.verdict
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    note = _clean_note(f"{verdict.value} {source_ref(report)} "
                       f"policy={report.policy_name}{_overrides(report)} {stamp}")
    try:
        if verdict.value in approve_verdicts():
            store.apply({d: note for d in digests}, set())
            action = "approved"
        elif verdict in _REVOKE_VERDICTS:
            store.apply({}, digests)
            action = "revoked"
        else:
            return None
    except Exception as exc:
        # Detail goes to the server log only — the summary lands in the API
        # response via metadata.approvals, and exception text can leak paths
        # or backend error bodies to external clients.
        _log.warning("approvals store update failed (%s): %s",
                     store.describe(), exc)
        return {"error": "approvals store update failed (see server logs)",
                "store": store.describe()}
    return {"action": action, "digests": sorted(digests),
            "store": store.describe(), "verdict": verdict.value}


def maybe_record(report: ScanReport) -> None:
    """Record approvals and surface the outcome on the report metadata."""
    summary = record_report(report)
    if summary is not None:
        report.metadata["approvals"] = summary
