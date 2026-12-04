"""Re-check what was already approved.

An approval is a point-in-time decision. Afterwards the world moves: the Hub's
scanners flag a file they passed last month, an IOC feed adds a hash, your
policy starts blocking a publisher, a repository is deleted. Nothing tells the
operator of a model that is *already deployed* — the Hub warns the uploader
and whoever opens the web page.

`recheck` walks the approvals store and asks, for every approved digest,
"would this still be approved today?" — without downloading a model:

  * **Denylist** (offline): the digest is compared against the policy's
    known-bad hashes, including `denylist.files` feeds.
  * **Source re-evaluation** (one Hub metadata call per source): approvals
    recorded from a Hub scan carry their source (`hf://org/name@<commit>`).
    The current policy is re-evaluated over that commit's metadata — fresh
    upstream verdicts, name/publisher rules, repository identity — exactly
    as the pre-download gate does (`core.hubscan.preflight_report`). A
    `FAIL`/`BLOCKED` there revokes every digest approved from that source,
    mirroring what a re-scan does (a scan approves or revokes its files as a
    unit). An `--origin`/`--publisher` given to the approving scan is
    recorded in the note and replayed. A failure that rests only on a signal
    that could not be gathered (the Hub was unreachable) is `attention`,
    never `revoke`; so is an approval with no recorded commit, since the
    bytes approved may not be the bytes now on the default branch.
  * **`full=True`** additionally re-downloads and re-scans each source, which
    also picks up content-dependent changes (new scanner rules, loader-CVE
    intel).

Outcomes per digest:

    ok           still approvable
    revoke       would not be approved today
    attention    cannot be confirmed — the source is gone, disabled or
                 unreachable. Reported, never revoked automatically.
    unverified   no source recorded (a local/upload scan); only the denylist
                 check applied

Nothing is changed unless the caller applies the result (`apply_revocations`,
`purser recheck --revoke`).
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Protocol

from purser.core.findings import ScanReport, Severity
from purser.core.hub import HubError, fetch_repo_info
from purser.core.hubscan import DECISIVE, decided, preflight_report, scan_hub_repo
from purser.core.policy import Policy

OK, REVOKE, ATTENTION, UNVERIFIED = "ok", "revoke", "attention", "unverified"

_SOURCE = re.compile(
    r"hf://(?P<repo>[A-Za-z0-9][\w.\-]*(?:/[\w.\-]+)?)(?:@(?P<rev>[0-9a-f]{40}))?")


class ApprovalStore(Protocol):
    def describe(self) -> str: ...

    def load(self) -> dict[str, str]: ...

    def apply(self, approve: dict[str, str], revoke: set[str]) -> None: ...


def parse_source(note: str) -> tuple[str, str | None] | None:
    """(repo_id, commit-or-None) recorded in an approval note, if any."""
    m = _SOURCE.search(note or "")
    if not m:
        return None
    return m.group("repo"), m.group("rev")


@dataclass
class Item:
    digest: str
    note: str = ""
    source: str | None = None
    status: str = UNVERIFIED
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"digest": self.digest, "source": self.source,
                "status": self.status, "reasons": self.reasons,
                "note": self.note}


@dataclass
class RecheckResult:
    store: str
    policy: str
    items: list[Item] = field(default_factory=list)
    sources_checked: int = 0
    applied: bool = False

    def with_status(self, status: str) -> list[Item]:
        return [i for i in self.items if i.status == status]

    @property
    def revocable(self) -> set[str]:
        return {i.digest for i in self.with_status(REVOKE)}

    def to_dict(self) -> dict[str, Any]:
        counts = {s: len(self.with_status(s))
                  for s in (OK, REVOKE, ATTENTION, UNVERIFIED)}
        return {"store": self.store, "policy": self.policy,
                "sources_checked": self.sources_checked, "counts": counts,
                "revocations_applied": self.applied,
                "items": [i.to_dict() for i in self.items]}


def _reasons(report: ScanReport, limit: int = 4) -> list[str]:
    """The findings that made a report fail, most severe first."""
    findings = sorted(report.all_findings, key=lambda f: -int(f.severity))
    worst = [f for f in findings if f.severity >= Severity.HIGH] or findings
    return [f"{f.rule_id}: {f.title}" for f in worst[:limit]]


_COVERAGE_GAP = "SIGNAL_UNAVAILABLE"


def parse_overrides(note: str) -> tuple[str | None, str | None]:
    """(origin, publisher) the approving scan was given explicitly."""
    origin = re.search(r"(?:^|\s)origin=(\S+)", note or "")
    publisher = re.search(r"(?:^|\s)publisher=(\S+)", note or "")
    return (urllib.parse.unquote(origin.group(1)) if origin else None,
            urllib.parse.unquote(publisher.group(1)) if publisher else None)


def _check_source(repo: str, rev: str | None, policy: Policy, full: bool,
                  origin: str | None = None,
                  publisher: str | None = None) -> tuple[str, list[str]]:
    try:
        info = fetch_repo_info(repo, revision=rev)
    except HubError as exc:
        if exc.gone:
            return ATTENTION, [
                "source repository or commit is no longer available on the "
                f"Hub (HTTP {exc.status}) — removed, made private, or the "
                "namespace changed hands"]
        return ATTENTION, [f"could not check the Hub: {exc}"]

    # Metadata first, even with `full`: a decisive verdict needs no download.
    report = preflight_report(info, policy, origin=origin, publisher=publisher)
    fails = decided(report)
    if not fails and full:
        try:
            report = scan_hub_repo(repo, policy=policy, revision=rev,
                                   origin=origin, publisher=publisher)
        except Exception as exc:  # download/scan trouble is not a verdict
            return ATTENTION, [f"re-scan failed: {exc}"]
        # A full re-scan fails on its merits unless only a missing signal
        # stands between it and a pass.
        fails = report.verdict in DECISIVE and (
            decided(report) or any(
                f.rule_id != _COVERAGE_GAP and f.severity >= Severity.HIGH
                for f in report.all_findings))

    if fails:
        reasons = _reasons(report)
        if not rev:
            # The bytes that were approved are not the bytes just judged.
            return ATTENTION, reasons + [
                "no commit was recorded with this approval, so this is the "
                "repository's current default branch, not necessarily what "
                "was approved — re-scan to decide"]
        return REVOKE, reasons
    if report.verdict in DECISIVE:
        return ATTENTION, [
            "the policy fails this source only because a signal could not "
            "be gathered: " + "; ".join(
                f.detail for f in report.all_findings
                if f.rule_id == _COVERAGE_GAP)[:300]]
    if info.disabled:
        return ATTENTION, ["the Hub has disabled the source repository"]
    return OK, []


def recheck(store: ApprovalStore, policy: Policy | None = None, *,
            full: bool = False) -> RecheckResult:
    """Re-evaluate every approved digest. Reads the store; changes nothing."""
    policy = policy or Policy.default()
    entries = store.load()
    result = RecheckResult(store=store.describe(), policy=policy.name)
    denylisted = policy._denylist_hashes()

    by_source: dict[tuple, list[Item]] = {}
    for digest in sorted(entries):
        note = entries[digest]
        item = Item(digest=digest, note=note)
        parsed = parse_source(note)
        if parsed:
            repo, rev = parsed
            item.source = f"hf://{repo}" + (f"@{rev}" if rev else "")
        result.items.append(item)
        if digest in denylisted:
            item.status = REVOKE
            item.reasons.append("POLICY_DENYLIST_HASH: content is on the "
                                "known-bad denylist")
        elif parsed:
            by_source.setdefault(parsed + parse_overrides(note), []).append(item)
        else:
            item.reasons.append("no source recorded; denylist check only")

    for (repo, rev, origin, publisher), items in by_source.items():
        status, reasons = _check_source(repo, rev, policy, full,
                                        origin=origin, publisher=publisher)
        result.sources_checked += 1
        for item in items:
            item.status = status
            item.reasons.extend(reasons)
    return result


def apply_revocations(store: ApprovalStore, result: RecheckResult) -> int:
    """Remove every `revoke` digest from the store. Returns how many."""
    doomed = result.revocable
    if doomed:
        store.apply({}, doomed)
    result.applied = True
    return len(doomed)
