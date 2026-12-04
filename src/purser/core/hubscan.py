"""The Hub scan path: resolve → decide → (only then) download → scan.

`scan_hub_repo` is the single entry point for scanning a HuggingFace repo
(the CLI's `hf://` targets and `POST /v1/scan/huggingface` both call it):

  1. **Resolve.** One metadata call (`core.hub`) turns the requested revision
     into the commit it points at. Everything after uses that commit, so the
     listing, the upstream verdicts, the download and the report all describe
     the same bytes — and the report records which commit that was.
  2. **Decide before downloading.** Much of a policy is decidable from
     metadata alone: the model's name, its publisher, its declared licence
     and base model, a denylisted content
     hash (the Hub publishes each LFS file's SHA-256), the Hub's own `unsafe`
     verdicts, a repository that is no longer the one first seen. If those
     already yield `BLOCKED` or `FAIL`, no model byte is fetched.
  3. **Download and scan** the pinned commit otherwise.

Why step 2 is sound: a download can only *add* findings (signals never
downgrade; content findings only raise severity), so a metadata-only `FAIL`
or `BLOCKED` cannot turn into a pass. The one exception is provenance — a
signature or provenance sidecar inside the repo can change the publisher and
origin the policy sees — so when the listing contains one, the
provenance-dependent policy dimensions are left for the full scan.

A metadata-only verdict never *passes* a model: `PASS`/`WARN` at this stage
just means "nothing decisive yet", and the download proceeds.

``PURSER_HF_PREFLIGHT=0`` (or `preflight=False` / `--no-preflight`) skips
step 2 and always downloads — for when you want Purser's own content findings
on a model you already know is blocked.
"""

from __future__ import annotations

import copy
import dataclasses
import shutil
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from purser.core import atlas, audit, card, compliance, metrics
from purser.core.env import env_get
from purser.core.findings import NOT_DOWNLOADED, FileResult, ScanReport, Verdict
from purser.core.hf import download_repo
from purser.core.hub import (
    HubError,
    HubRepoInfo,
    fetch_repo_info,
    valid_repo_id,
    valid_revision,
)
from purser.core.policy import Policy
from purser.core.provenance import resolve as resolve_provenance
from purser.core.scanner import scan_target
from purser.signals import SignalContext, collect_signals

_FALSY = ("0", "false", "no", "off")

# Files that can change the publisher/origin the policy evaluates (see
# core/signing.py, core/sigstore_verify.py, core/provenance.py).
_PROVENANCE_NAMES = {"model.sig", "model.sigstore.json", "model.sigstore",
                     "provenance.yaml"}
_PROVENANCE_SUFFIXES = (".sig", ".sigstore.json", ".sigstore", ".provenance.yaml")

DECISIVE = (Verdict.BLOCKED, Verdict.FAIL)

# "A signal could not be gathered" is a gap in coverage, not evidence about
# the model. A strict policy may fail a scan on it, but it must never end a
# scan early or revoke an approval: a Hub outage would otherwise do both.
_COVERAGE_GAP = "SIGNAL_UNAVAILABLE"


def decided(report: ScanReport) -> bool:
    """True when a metadata-only report settles the matter: the verdict is
    `FAIL`/`BLOCKED` and would be without any coverage-gap finding."""
    return bool((report.metadata.get("preflight") or {}).get("decided"))


def preflight_enabled() -> bool:
    return (env_get("HF_PREFLIGHT", "1") or "1").strip().lower() not in _FALSY


def has_provenance_sidecar(info: HubRepoInfo) -> bool:
    for f in info.files:
        name = f.path.rsplit("/", 1)[-1].lower()
        if name in _PROVENANCE_NAMES or name.endswith(_PROVENANCE_SUFFIXES):
            return True
    return False


def _without_provenance_rules(policy: Policy) -> Policy:
    """The policy minus every dimension a signature/provenance file could
    still change. Used when the repo carries such a file."""
    return dataclasses.replace(
        policy, origin_mode="off", require_signed=False,
        publishers_blocked=[], publishers_allowed=[],
        identity_mode="off", denylist_publishers=[],
    )


def _signal_context(info: HubRepoInfo, target: Path | None = None) -> SignalContext:
    return SignalContext(
        target=target, repo_id=info.repo_id,
        revision=info.sha or info.requested_revision,
        source="huggingface", extra={"hub_info": info},
    )


def preflight_report(info: HubRepoInfo, policy: Policy, *,
                     origin: str | None = None,
                     publisher: str | None = None) -> ScanReport:
    """Evaluate the policy over Hub metadata alone. Downloads nothing.

    The returned verdict is authoritative only when it is `BLOCKED` or
    `FAIL` *and* `decided(report)` is true; anything else means the content
    still has to be scanned.
    """
    started = time.monotonic()
    report = ScanReport(
        target=f"hf://{info.requested_id}",
        started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    report.metadata["repo_id"] = info.repo_id
    report.metadata["hf"] = info.summary()

    sidecar = has_provenance_sidecar(info)
    prov = resolve_provenance(explicit_origin=origin, publisher=publisher,
                              repo_id=info.repo_id)
    report.origin = prov.origin
    report.publisher = prov.publisher
    report.provenance_verified = False
    report.metadata["provenance_source"] = prov.source
    _note_overrides(report, origin, publisher)
    report.metadata["signature_status"] = "undetermined" if sidecar else "unsigned"
    report.metadata["sigstore_status"] = "undetermined" if sidecar else "unsigned"

    report.metadata["card"] = card.resolve(
        hub_card=info.card, hub_tags=info.tags).to_dict()

    report.files = [
        FileResult(path=f.path, format=NOT_DOWNLOADED, size=f.size,
                   sha256=f.sha256 or "")
        for f in info.files
    ]
    report.signal_findings = collect_signals(_signal_context(info))

    effective = _without_provenance_rules(policy) if sidecar else policy
    gaps = [f for f in report.signal_findings if f.rule_id == _COVERAGE_GAP]
    probe = None
    if gaps:
        probe = copy.deepcopy(report)
        probe.signal_findings = [f for f in probe.signal_findings
                                 if f.rule_id != _COVERAGE_GAP]
        probe = effective.evaluate(probe)
    report = effective.evaluate(report)
    atlas.tag_report(report)
    compliance.tag_report(report)
    report.metadata["preflight"] = {
        "decided": (probe or report).verdict in DECISIVE,
        "downloaded": False,
        "files_listed": len(info.files),
        "provenance_rules_deferred": sidecar,
    }
    report.duration_seconds = time.monotonic() - started
    return report


def _note_overrides(report: ScanReport, origin: str | None,
                    publisher: str | None) -> None:
    """Remember what the caller asserted, for the approval note."""
    explicit = {k: v for k, v in (("origin", origin), ("publisher", publisher)) if v}
    if explicit:
        report.metadata["explicit_provenance"] = explicit


def _relativize(report: ScanReport, root: Path) -> None:
    """Report repo-relative paths: the download directory is temporary and is
    gone by the time anyone reads the report."""
    prefix = str(root).rstrip("/") + "/"

    def rel(value: str) -> str:
        return value[len(prefix):] if value.startswith(prefix) else value

    for fr in report.files:
        fr.path = rel(fr.path)
    for f in report.all_findings:
        if f.file:
            f.file = rel(f.file)
        if prefix in f.detail:
            f.detail = f.detail.replace(prefix, "")


def scan_hub_repo(
    repo_id: str,
    *,
    policy: Policy | None = None,
    revision: str | None = None,
    origin: str | None = None,
    publisher: str | None = None,
    token: str | None = None,
    preflight: bool | None = None,
    notify: Callable[[str], None] | None = None,
) -> ScanReport:
    """Scan a Hub repo, deciding from metadata first where the policy allows.

    Raises whatever the download raises (`HFNotAvailable`, network errors) —
    unchanged from the previous behaviour, so callers keep their handling.
    """
    if not valid_repo_id(repo_id):
        raise ValueError(f"not a valid Hub repo id: {repo_id!r}")
    if not valid_revision(revision):
        raise ValueError(f"not a valid revision: {revision!r}")
    policy = policy or Policy.default()
    say = notify or (lambda _msg: None)
    use_preflight = preflight_enabled() if preflight is None else preflight

    info: HubRepoInfo | None = None
    hub_error: str | None = None
    try:
        info = fetch_repo_info(repo_id, revision=revision, token=token)
    except HubError as exc:
        hub_error = exc.reason

    if info is not None and use_preflight:
        early = preflight_report(info, policy, origin=origin, publisher=publisher)
        if decided(early):
            try:
                metrics.record_scan(early)
                audit.record_scan(early)
            except Exception:
                pass  # telemetry must never break a scan
            return early

    pinned_revision = (info.sha if info and info.sha else None) or revision
    canonical_id = info.repo_id if info else repo_id
    if info and info.sha:
        say(f"Downloading {canonical_id} @ {info.sha[:12]} from HuggingFace Hub…")
    else:
        say(f"Downloading {canonical_id} from HuggingFace Hub…")

    workdir = tempfile.mkdtemp(prefix="purser-hf-")
    try:
        local = download_repo(canonical_id, revision=pinned_revision,
                              token=token, cache_dir=workdir)
        ctx = (_signal_context(info) if info else
               SignalContext(repo_id=repo_id, revision=revision,
                             source="huggingface",
                             extra={"hub_error": hub_error or "unknown"}))
        report = scan_target(local, policy=policy, origin=origin,
                             publisher=publisher, repo_id=canonical_id,
                             signal_context=ctx)
        _relativize(report, Path(local))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    report.target = f"hf://{repo_id}"
    _note_overrides(report, origin, publisher)
    if info is not None:
        report.metadata["hf"] = info.summary()
        report.metadata["preflight"] = {
            "decided": False, "downloaded": True,
            "skipped": not use_preflight,
        }
    else:
        report.metadata["hf"] = {
            "repo_id": repo_id, "requested_id": repo_id,
            "requested_revision": revision or "main",
            "resolved_revision": None, "pinned": False,
            "metadata_error": hub_error,
        }
    return report
