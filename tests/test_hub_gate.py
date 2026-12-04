"""Tests for the Hub scan path: revision pinning, repository identity, the
pre-download gate, and re-checking approvals.

Network is always mocked. `FakeHub` replaces `urllib.request.urlopen` and
serves the one metadata endpoint Purser calls
(`GET /api/models/{repo}[/revision/{rev}]?securityStatus=true&blobs=true`,
shape verified against the live API on 2026-12-03); `paths-info` returns an
empty list. Downloads are replaced by a function that writes fixture files.
"""

from __future__ import annotations

import io
import json
import pickle
import struct
import urllib.error
from pathlib import Path

import pytest
from typer.testing import CliRunner

from purser.cli import app
from purser.core import approvals, hub, hubscan, metrics, recheck
from purser.core.findings import NOT_DOWNLOADED, Verdict
from purser.core.policy import Policy
from purser.signals import hf_identity
from tests.conftest import EvilOsSystem

SHA_A = "a" * 40
SHA_B = "b" * 40
LFS = "c" * 64
REPO = "acme/model"

runner = CliRunner()


def rules(report):
    return {f.rule_id for f in report.all_findings}


def body(repo=REPO, sha=SHA_A, oid="oid-1", created="2024-01-01T00:00:00.000Z",
         files=None, issues=None, **extra):
    siblings = files if files is not None else [
        {"rfilename": "config.json", "size": 20},
        {"rfilename": "model.safetensors", "size": 64,
         "lfs": {"sha256": LFS, "size": 64}},
    ]
    return {"_id": oid, "id": repo, "sha": sha, "author": repo.split("/")[0],
            "createdAt": created, "siblings": siblings,
            "securityRepoStatus": {"scansDone": True,
                                   "filesWithIssues": issues or []},
            **extra}


class FakeResponse:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode()

    def read(self, *_):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeHub:
    """Serves metadata by requested repo id; unknown repos answer 404."""

    def __init__(self, monkeypatch, repos: dict[str, dict]):
        self.repos = repos
        self.urls: list[str] = []
        monkeypatch.setattr("urllib.request.urlopen", self)

    def __call__(self, req, timeout=0, **_):
        url = req.full_url
        self.urls.append(url)
        if "/paths-info/" in url:
            return FakeResponse([])
        path = url.split("/api/models/", 1)[1].split("?", 1)[0]
        repo = path.split("/revision/", 1)[0]
        if repo not in self.repos:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO())
        return FakeResponse(self.repos[repo])


def safetensors_bytes() -> bytes:
    header = b'{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}'
    return struct.pack("<Q", len(header)) + header + b"\x00" * 4


class DownloadLog(list):
    """Recorded download calls, plus the files a download will produce."""

    def __init__(self) -> None:
        super().__init__()
        self.files: dict[str, bytes] = {"model.safetensors": safetensors_bytes()}


@pytest.fixture
def downloads(monkeypatch):
    """Replace the real download; record every call."""
    calls = DownloadLog()
    files = calls.files

    def fake_download(repo_id, revision=None, token=None, cache_dir=None):
        calls.append({"repo_id": repo_id, "revision": revision,
                      "cache_dir": cache_dir})
        root = Path(cache_dir) / "snapshot"
        root.mkdir(parents=True)
        for name, data in files.items():
            (root / name).write_bytes(data)
        return root

    monkeypatch.setattr(hubscan, "download_repo", fake_download)
    return calls


# -- metadata fetch -------------------------------------------------------------

def test_fetch_repo_info_parses_identity_files_and_verdicts(monkeypatch):
    fake = FakeHub(monkeypatch, {REPO: body(issues=[{"path": "x.pkl", "level": "unsafe"}])})
    info = hub.fetch_repo_info(REPO, revision="main")
    assert info.sha == SHA_A and info.oid == "oid-1"
    assert not info.pinned and not info.redirected
    assert {f.path: f.sha256 for f in info.files} == {
        "config.json": None, "model.safetensors": LFS}
    assert info.security["filesWithIssues"][0]["level"] == "unsafe"
    assert "/revision/main?securityStatus=true&blobs=true" in fake.urls[0]


def test_fetch_repo_info_missing_repo_is_gone(monkeypatch):
    FakeHub(monkeypatch, {})
    with pytest.raises(hub.HubError) as err:
        hub.fetch_repo_info("nobody/nothing")
    assert err.value.gone and err.value.status == 404


def test_commit_sha_is_the_only_pinned_revision():
    assert hub.is_commit_sha(SHA_A)
    assert not hub.is_commit_sha("main")
    assert not hub.is_commit_sha("v1.0")
    assert not hub.is_commit_sha(SHA_A[:12])
    assert not hub.is_commit_sha(None)


# -- item 1: pin + record the revision -------------------------------------------

def test_scan_downloads_the_resolved_commit_and_records_it(monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: body()})
    report = hubscan.scan_hub_repo(REPO)
    assert downloads[0]["revision"] == SHA_A          # not "main"
    hf = report.metadata["hf"]
    assert hf["resolved_revision"] == SHA_A
    assert hf["requested_revision"] == "main" and hf["pinned"] is False
    assert report.target == f"hf://{REPO}"
    assert report.verdict == Verdict.PASS
    assert report.metadata["preflight"] == {
        "decided": False, "downloaded": True, "skipped": False}


def test_pinned_request_is_reported_as_pinned(monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: body()})
    report = hubscan.scan_hub_repo(REPO, revision=SHA_A)
    assert report.metadata["hf"]["pinned"] is True


def test_report_paths_are_repo_relative_and_download_is_removed(monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: body()})
    report = hubscan.scan_hub_repo(REPO)
    assert [fr.path for fr in report.files] == ["model.safetensors"]
    assert not Path(downloads[0]["cache_dir"]).exists()


def test_metadata_failure_falls_back_to_a_plain_download(monkeypatch, downloads):
    FakeHub(monkeypatch, {})
    report = hubscan.scan_hub_repo(REPO, revision="main")
    assert downloads[0]["revision"] == "main"
    assert report.metadata["hf"]["resolved_revision"] is None
    assert "metadata_error" in report.metadata["hf"]
    # the hf-verdicts source reports its own coverage gap
    assert "SIGNAL_UNAVAILABLE" in rules(report)


def test_unpinned_finding_is_opt_in(monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: body()})
    assert "HF_REVISION_UNPINNED" not in rules(hubscan.scan_hub_repo(REPO))
    monkeypatch.setenv("PURSER_HF_REQUIRE_PINNED", "1")
    report = hubscan.scan_hub_repo(REPO)
    assert "HF_REVISION_UNPINNED" in rules(report)
    assert report.verdict == Verdict.WARN
    assert "HF_REVISION_UNPINNED" not in rules(
        hubscan.scan_hub_repo(REPO, revision=SHA_A))


def test_unpinned_can_be_denied_by_policy_before_download(monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: body()})
    monkeypatch.setenv("PURSER_HF_REQUIRE_PINNED", "1")
    pol = Policy.from_dict({"rules": [
        {"id": "HF_REVISION_UNPINNED", "action": "deny"}]})
    report = hubscan.scan_hub_repo(REPO, policy=pol)
    assert report.verdict == Verdict.BLOCKED and not downloads


# -- item 1: repository identity --------------------------------------------------

def test_first_scan_records_identity_and_second_scan_is_quiet(monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: body()})
    assert not rules(hubscan.scan_hub_repo(REPO))
    assert not rules(hubscan.scan_hub_repo(REPO))
    ledger = hf_identity.load_ledger()
    entry = ledger[hf_identity.ledger_key(hub.DEFAULT_ENDPOINT, REPO)]
    assert entry["oid"] == "oid-1" and entry["last_sha"] == SHA_A


def test_reregistered_namespace_fails_before_download(monkeypatch, downloads):
    fake = FakeHub(monkeypatch, {REPO: body()})
    hubscan.scan_hub_repo(REPO)
    downloads.clear()
    fake.repos[REPO] = body(oid="oid-2", sha=SHA_B,
                            created="2026-11-30T00:00:00.000Z")
    report = hubscan.scan_hub_repo(REPO)
    assert "HF_NAMESPACE_REUSED" in rules(report)
    assert report.verdict == Verdict.FAIL
    assert not downloads                              # nothing was fetched
    # The record is not overwritten: the finding repeats until accepted.
    assert "HF_NAMESPACE_REUSED" in rules(hubscan.scan_hub_repo(REPO))
    assert hf_identity.forget(REPO) == 1
    assert "HF_NAMESPACE_REUSED" not in rules(hubscan.scan_hub_repo(REPO))


def test_new_commit_on_the_same_repo_is_not_namespace_reuse(monkeypatch, downloads):
    fake = FakeHub(monkeypatch, {REPO: body()})
    hubscan.scan_hub_repo(REPO)
    fake.repos[REPO] = body(sha=SHA_B)                # same oid, new commit
    assert "HF_NAMESPACE_REUSED" not in rules(hubscan.scan_hub_repo(REPO))


def test_old_name_reregistered_after_a_redirect_is_caught(monkeypatch, downloads):
    """Unit 42's case: `old/model` redirected to `new/model`; then `old` is
    registered again and serves its own `old/model`."""
    fake = FakeHub(monkeypatch, {"old/model": body(repo="new/model")})
    first = hubscan.scan_hub_repo("old/model")
    assert "HF_REPO_REDIRECTED" in rules(first)
    assert downloads[0]["repo_id"] == "new/model"     # canonical id is fetched
    fake.repos["old/model"] = body(repo="old/model", oid="oid-evil",
                                   created="2026-12-01T00:00:00.000Z")
    again = hubscan.scan_hub_repo("old/model")
    assert "HF_NAMESPACE_REUSED" in rules(again)
    assert again.verdict == Verdict.FAIL


def test_ledger_can_be_disabled(monkeypatch, downloads):
    monkeypatch.setenv("PURSER_HUB_LEDGER", "off")
    fake = FakeHub(monkeypatch, {REPO: body()})
    hubscan.scan_hub_repo(REPO)
    fake.repos[REPO] = body(oid="oid-2")
    assert "HF_NAMESPACE_REUSED" not in rules(hubscan.scan_hub_repo(REPO))
    assert hf_identity.load_ledger() == {}


def test_unwritable_ledger_never_breaks_a_scan(monkeypatch, downloads, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    monkeypatch.setenv("PURSER_HUB_LEDGER", str(blocker / "sub" / "ledger.json"))
    FakeHub(monkeypatch, {REPO: body()})
    assert hubscan.scan_hub_repo(REPO).verdict == Verdict.PASS


# -- item 2: decide before downloading -------------------------------------------

def test_name_blocked_model_is_never_downloaded(monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: body()})
    pol = Policy.from_dict({"models": {"mode": "blocklist", "patterns": ["acme/*"]}})
    report = hubscan.scan_hub_repo(REPO, policy=pol)
    assert report.verdict == Verdict.BLOCKED
    assert "POLICY_MODEL_BLOCKED" in rules(report)
    assert not downloads
    pre = report.metadata["preflight"]
    assert pre["decided"] and not pre["downloaded"] and pre["files_listed"] == 2
    assert {fr.format for fr in report.files} == {NOT_DOWNLOADED}


def test_upstream_unsafe_fails_without_download(monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: body(issues=[{"path": "evil.pkl", "level": "unsafe"}])})
    report = hubscan.scan_hub_repo(REPO)
    assert report.verdict == Verdict.FAIL
    assert "HF_UPSTREAM_UNSAFE" in rules(report) and not downloads


def test_upstream_caution_alone_does_not_decide(monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: body(issues=[{"path": "x.py", "level": "caution"}])})
    report = hubscan.scan_hub_repo(REPO)
    assert downloads and report.verdict == Verdict.WARN


def test_denylisted_lfs_hash_blocks_without_download(monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: body()})
    pol = Policy.from_dict({"denylist": {"hashes": [f"sha256:{LFS}"]}})
    report = hubscan.scan_hub_repo(REPO, policy=pol)
    assert report.verdict == Verdict.BLOCKED
    assert "POLICY_DENYLIST_HASH" in rules(report) and not downloads


def test_blocked_publisher_is_decided_early_when_nothing_can_override_it(
        monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: body()})
    pol = Policy.from_dict({"publishers": {"blocked": ["acme"]}})
    assert hubscan.scan_hub_repo(REPO, policy=pol).verdict == Verdict.BLOCKED
    assert not downloads


@pytest.mark.parametrize("sidecar", ["model.sig", "model.sigstore.json",
                                     "provenance.yaml", "weights.bin.sig"])
def test_provenance_rules_wait_for_the_download_when_a_sidecar_exists(
        monkeypatch, downloads, sidecar):
    """A signature can change the publisher the policy sees, so a publisher
    block must not be decided from the repo name when one is present."""
    files = [{"rfilename": "model.safetensors", "size": 64},
             {"rfilename": sidecar, "size": 10}]
    FakeHub(monkeypatch, {REPO: body(files=files)})
    pol = Policy.from_dict({"publishers": {"blocked": ["acme"]},
                            "origin": {"require_signed": True}})
    report = hubscan.scan_hub_repo(REPO, policy=pol)
    assert downloads                                  # had to look at content
    assert report.verdict == Verdict.BLOCKED          # ...and the full scan blocks


def test_require_signed_blocks_early_when_repo_has_no_signature(monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: body()})
    pol = Policy.from_dict({"origin": {"require_signed": True}})
    assert hubscan.scan_hub_repo(REPO, policy=pol).verdict == Verdict.BLOCKED
    assert not downloads


def test_format_allowlist_is_not_applied_to_unfetched_files(monkeypatch, downloads):
    """Format is detected from content, so it cannot be decided from a listing."""
    FakeHub(monkeypatch, {REPO: body()})
    pol = Policy.from_dict({"formats": {"mode": "allowlist", "list": ["safetensors"]}})
    report = hubscan.scan_hub_repo(REPO, policy=pol)
    assert downloads and report.verdict == Verdict.PASS


def test_metadata_never_passes_a_model_on_its_own(monkeypatch, downloads):
    """A clean listing is not a verdict: the payload is only visible in content."""
    downloads.files["model.pkl"] = pickle.dumps(EvilOsSystem())
    FakeHub(monkeypatch, {REPO: body()})
    report = hubscan.scan_hub_repo(REPO)
    assert downloads and report.verdict == Verdict.FAIL
    assert "PICKLE_DANGEROUS_IMPORT" in rules(report)


def test_preflight_can_be_switched_off(monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: body(issues=[{"path": "evil.pkl", "level": "unsafe"}])})
    report = hubscan.scan_hub_repo(REPO, preflight=False)
    assert downloads and report.verdict == Verdict.FAIL
    assert report.metadata["preflight"]["skipped"] is True
    downloads.clear()
    monkeypatch.setenv("PURSER_HF_PREFLIGHT", "0")
    hubscan.scan_hub_repo(REPO)
    assert downloads


def test_unfetched_files_do_not_count_as_scanned_bytes(monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: body()})
    pol = Policy.from_dict({"models": {"mode": "blocklist", "patterns": ["acme/*"]}})
    before = metrics._bytes
    hubscan.scan_hub_repo(REPO, policy=pol)
    assert metrics._bytes == before


def test_cli_reports_an_early_decision(monkeypatch, downloads, tmp_path):
    FakeHub(monkeypatch, {REPO: body()})
    policy = tmp_path / "p.yaml"
    policy.write_text("models: {mode: blocklist, patterns: ['acme/*']}\n")
    result = runner.invoke(app, ["scan", f"hf://{REPO}", "--policy", str(policy)])
    assert result.exit_code == 2
    assert "Decided before download" in result.stdout
    assert not downloads
    forced = runner.invoke(app, ["scan", f"hf://{REPO}", "--policy", str(policy),
                                 "--no-preflight"])
    assert forced.exit_code == 2 and downloads


def test_cli_json_output_is_parseable_and_carries_the_commit(monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: body()})
    result = runner.invoke(app, ["scan", f"hf://{REPO}", "--format", "json"])
    assert result.exit_code == 0
    doc = json.loads(result.stdout)
    assert doc["metadata"]["hf"]["resolved_revision"] == SHA_A


def test_api_hub_scan_uses_the_gate(monkeypatch, downloads, tmp_path):
    from fastapi.testclient import TestClient

    from purser import api

    FakeHub(monkeypatch, {REPO: body(issues=[{"path": "evil.pkl", "level": "unsafe"}])})
    monkeypatch.setenv("PURSER_ENABLE_HF", "1")
    monkeypatch.delenv("PURSER_API_KEY", raising=False)
    r = TestClient(api.app).post("/v1/scan/huggingface", json={"repo_id": REPO})
    assert r.status_code == 200
    doc = r.json()
    assert doc["verdict"] == "FAIL" and doc["target"] == f"hf://{REPO}"
    assert doc["metadata"]["preflight"]["decided"] is True
    assert not downloads


# -- item 3: re-check approvals --------------------------------------------------

D_OK, D_BAD, D_GONE, D_LOCAL, D_DENY = (c * 64 for c in "12345")


def store_with(tmp_path, entries: dict[str, str]) -> approvals.FileApprovals:
    store = approvals.FileApprovals(str(tmp_path / "approved.txt"))
    store.apply(entries, set())
    return store


def test_approval_note_records_the_source_commit(monkeypatch, downloads, tmp_path):
    FakeHub(monkeypatch, {REPO: body()})
    path = tmp_path / "approved.txt"
    monkeypatch.setenv("PURSER_AUTO_APPROVE", "1")
    monkeypatch.setenv("PURSER_APPROVALS_PATH", str(path))
    report = hubscan.scan_hub_repo(REPO)
    approvals.maybe_record(report)
    notes = approvals.FileApprovals(str(path)).load()
    assert len(notes) == 1
    assert recheck.parse_source(next(iter(notes.values()))) == (REPO, SHA_A)


def test_parse_source():
    assert recheck.parse_source(f"PASS hf://a/b@{SHA_A} policy=p") == ("a/b", SHA_A)
    assert recheck.parse_source("PASS hf://a/b policy=p") == ("a/b", None)
    assert recheck.parse_source("PASS hf://gpt2 policy=p") == ("gpt2", None)
    assert recheck.parse_source("PASS /models/x.safetensors policy=p") is None
    assert recheck.parse_source("") is None


def test_recheck_classifies_every_approval(monkeypatch, tmp_path):
    FakeHub(monkeypatch, {
        "good/model": body(repo="good/model"),
        "bad/model": body(repo="bad/model", oid="oid-bad",
                          issues=[{"path": "evil.pkl", "level": "unsafe"}]),
    })
    store = store_with(tmp_path, {
        D_OK: f"PASS hf://good/model@{SHA_A} policy=default",
        D_BAD: f"PASS hf://bad/model@{SHA_A} policy=default",
        D_GONE: f"PASS hf://gone/model@{SHA_A} policy=default",
        D_LOCAL: "PASS /models/local.safetensors policy=default",
        D_DENY: f"PASS hf://good/model@{SHA_A} policy=default",
    })
    pol = Policy.from_dict({"denylist": {"hashes": [D_DENY]}})
    result = recheck.recheck(store, pol)
    status = {i.digest: i.status for i in result.items}
    assert status == {D_OK: "ok", D_BAD: "revoke", D_GONE: "attention",
                      D_LOCAL: "unverified", D_DENY: "revoke"}
    assert result.sources_checked == 3
    assert result.revocable == {D_BAD, D_DENY}
    bad = next(i for i in result.items if i.digest == D_BAD)
    assert any("HF_UPSTREAM_UNSAFE" in r for r in bad.reasons)
    # Read-only until applied.
    assert set(store.load()) == {D_OK, D_BAD, D_GONE, D_LOCAL, D_DENY}
    assert recheck.apply_revocations(store, result) == 2
    assert set(store.load()) == {D_OK, D_GONE, D_LOCAL}


def test_recheck_checks_the_recorded_commit_not_main(monkeypatch, tmp_path):
    fake = FakeHub(monkeypatch, {REPO: body()})
    store = store_with(tmp_path, {D_OK: f"PASS hf://{REPO}@{SHA_B} policy=p"})
    recheck.recheck(store)
    assert f"/revision/{SHA_B}?" in fake.urls[0]


def test_recheck_applies_todays_policy(monkeypatch, tmp_path):
    """A publisher blocked after the approval revokes what was approved."""
    FakeHub(monkeypatch, {REPO: body()})
    store = store_with(tmp_path, {D_OK: f"PASS hf://{REPO}@{SHA_A} policy=old"})
    assert recheck.recheck(store).revocable == set()
    pol = Policy.from_dict({"publishers": {"blocked": ["acme"]}})
    assert recheck.recheck(store, pol).revocable == {D_OK}


def test_recheck_never_downloads_by_default(monkeypatch, downloads, tmp_path):
    FakeHub(monkeypatch, {REPO: body()})
    store = store_with(tmp_path, {D_OK: f"PASS hf://{REPO}@{SHA_A} policy=p"})
    recheck.recheck(store)
    assert not downloads
    downloads.files["model.pkl"] = pickle.dumps(EvilOsSystem())
    result = recheck.recheck(store, full=True)
    assert downloads and result.revocable == {D_OK}


def test_cli_recheck_reports_then_revokes(monkeypatch, tmp_path):
    FakeHub(monkeypatch, {"bad/model": body(
        repo="bad/model", issues=[{"path": "evil.pkl", "level": "unsafe"}])})
    store = store_with(tmp_path, {D_BAD: f"PASS hf://bad/model@{SHA_A} policy=p"})
    path = str(store.path)
    dry = runner.invoke(app, ["recheck", "--store", path, "--format", "json"])
    assert dry.exit_code == 1
    doc = json.loads(dry.stdout)
    assert doc["counts"]["revoke"] == 1 and doc["revocations_applied"] is False
    assert set(store.load()) == {D_BAD}               # report only
    applied = runner.invoke(app, ["recheck", "--store", path, "--revoke"])
    assert applied.exit_code == 1 and store.load() == {}
    clean = runner.invoke(app, ["recheck", "--store", path])
    assert clean.exit_code == 0


def test_cli_recheck_without_a_store_is_an_error(monkeypatch):
    monkeypatch.delenv("PURSER_APPROVALS_PATH", raising=False)
    monkeypatch.delenv("PURSER_APPROVALS_CONFIGMAP", raising=False)
    assert runner.invoke(app, ["recheck"]).exit_code == 3


# -- shared (ConfigMap) identity ledger -------------------------------------------

class FakeConfigMapApi:
    """ConfigMap GET/PATCH/POST double; everything else goes to `hub`."""

    def __init__(self, monkeypatch, hub: FakeHub, existing: dict | None = None):
        self.cm = existing
        self.methods: list[str] = []
        self.hub = hub
        monkeypatch.setattr("urllib.request.urlopen", self)

    def __call__(self, req, timeout=0, context=None, **_):
        if "/configmaps" not in req.full_url:
            return self.hub(req, timeout=timeout)
        method = req.get_method()
        self.methods.append(method)
        if method == "GET":
            if self.cm is None:
                raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, io.BytesIO())
            return FakeResponse(self.cm)
        payload = json.loads(req.data.decode())
        if method == "PATCH":
            self.cm.setdefault("data", {}).update(payload["data"])
        else:
            self.cm = payload
        return FakeResponse(self.cm)


def test_configmap_ledger_is_shared_and_catches_reuse(monkeypatch, downloads):
    monkeypatch.setenv("PURSER_HUB_LEDGER_CONFIGMAP", "purser-hub-identities")
    monkeypatch.setenv("PURSER_HUB_LEDGER_NAMESPACE", "purser")
    hubapi = FakeHub(monkeypatch, {REPO: body()})
    k8s = FakeConfigMapApi(monkeypatch, hubapi,
                           existing={"metadata": {"name": "purser-hub-identities"}})
    hubscan.scan_hub_repo(REPO)
    stored = json.loads(k8s.cm["data"]["hub_identities.json"])
    assert stored["repos"][hf_identity.ledger_key(hub.DEFAULT_ENDPOINT, REPO)]["oid"] == "oid-1"
    assert "PATCH" in k8s.methods
    assert hf_identity.ledger().describe() == (
        "configmap:purser/purser-hub-identities[hub_identities.json]")
    # "Another replica" (same ConfigMap, no local state) sees the takeover.
    hubapi.repos[REPO] = body(oid="oid-2", created="2026-12-01T00:00:00.000Z")
    assert "HF_NAMESPACE_REUSED" in rules(hubscan.scan_hub_repo(REPO))


def test_configmap_ledger_outage_never_breaks_a_scan(monkeypatch, downloads):
    monkeypatch.setenv("PURSER_HUB_LEDGER_CONFIGMAP", "purser-hub-identities")
    hubapi = FakeHub(monkeypatch, {REPO: body()})

    def flaky(req, timeout=0, context=None, **_):
        if "/configmaps" in req.full_url:
            raise urllib.error.URLError("api server unreachable")
        return hubapi(req, timeout=timeout)

    monkeypatch.setattr("urllib.request.urlopen", flaky)
    report = hubscan.scan_hub_repo(REPO)
    # Scanned, but not a clean pass: the identity check did not happen.
    assert report.verdict == Verdict.WARN
    assert rules(report) == {"SIGNAL_UNAVAILABLE"}
    assert downloads


def test_recheck_writes_an_audit_event(monkeypatch, tmp_path, capsys):
    from purser.core import audit

    FakeHub(monkeypatch, {"bad/model": body(
        repo="bad/model", issues=[{"path": "evil.pkl", "level": "unsafe"}])})
    store = store_with(tmp_path, {D_BAD: f"PASS hf://bad/model@{SHA_A} policy=p"})
    monkeypatch.setenv("PURSER_AUDIT", "stdout")
    monkeypatch.setattr(audit, "_current_mode", None)
    result = runner.invoke(app, ["recheck", "--store", str(store.path),
                                 "--format", "json"])
    assert result.exit_code == 1
    events = [json.loads(line) for line in (result.stderr + capsys.readouterr().err).splitlines()
              if line.startswith("{") and '"event"' in line]
    assert events and events[0]["event"] == "approval_recheck"
    assert events[0]["revoke"] == [D_BAD]


# -- review regressions: outages, replayed inputs, ledger integrity ---------------

def no_verdicts(repo=REPO, **kw):
    """Metadata from a Hub that returned no scan status at all."""
    doc = body(repo=repo, **kw)
    del doc["securityRepoStatus"]
    return doc


STRICT_ON_GAPS = {"fail_on": {"severity": "LOW"}}


def test_verdicts_come_from_the_metadata_already_fetched(monkeypatch, downloads):
    hubapi = FakeHub(monkeypatch, {REPO: body(
        issues=[{"path": "evil.pkl", "level": "unsafe"}])})
    report = hubscan.scan_hub_repo(REPO)
    assert "HF_UPSTREAM_UNSAFE" in rules(report)
    assert len([u for u in hubapi.urls if "/paths-info/" not in u]) == 1


def test_a_missing_signal_never_ends_a_scan_early(monkeypatch, downloads):
    FakeHub(monkeypatch, {REPO: no_verdicts()})
    report = hubscan.scan_hub_repo(REPO, policy=Policy.from_dict(STRICT_ON_GAPS))
    # The strict policy still fails the scan, but on a scan that happened.
    assert report.verdict == Verdict.FAIL and downloads
    assert report.metadata["preflight"]["decided"] is False


def test_recheck_does_not_revoke_because_a_signal_was_unavailable(
        monkeypatch, tmp_path):
    FakeHub(monkeypatch, {REPO: no_verdicts()})
    store = store_with(tmp_path, {D_OK: f"PASS hf://{REPO}@{SHA_A} policy=p"})
    result = recheck.recheck(store, Policy.from_dict(STRICT_ON_GAPS))
    assert [i.status for i in result.items] == ["attention"]
    assert not result.revocable


ORIGIN_POLICY = {"origin": {"mode": "allowlist", "countries": ["US"],
                            "unknown_origin": "deny"}}


def test_asserted_origin_is_recorded_and_replayed_by_recheck(
        monkeypatch, downloads, tmp_path):
    FakeHub(monkeypatch, {REPO: body()})
    path = tmp_path / "approved.txt"
    monkeypatch.setenv("PURSER_AUTO_APPROVE", "1")
    monkeypatch.setenv("PURSER_APPROVALS_PATH", str(path))
    pol = Policy.from_dict(ORIGIN_POLICY)
    report = hubscan.scan_hub_repo(REPO, policy=pol, origin="US")
    assert report.verdict == Verdict.PASS
    approvals.maybe_record(report)
    store = approvals.FileApprovals(str(path))
    assert all(" origin=US " in note for note in store.load().values())
    assert [i.status for i in recheck.recheck(store, pol).items] == ["ok"]
    # The same approval without the recorded origin would not stand.
    bare = store_with(tmp_path / "x", {D_OK: f"PASS hf://{REPO}@{SHA_A} policy=p"})
    assert [i.status for i in recheck.recheck(bare, pol).items] == ["revoke"]


def test_approval_without_a_commit_is_attention_not_revoke(monkeypatch, tmp_path):
    FakeHub(monkeypatch, {REPO: body(
        issues=[{"path": "evil.pkl", "level": "unsafe"}])})
    store = store_with(tmp_path, {D_OK: f"PASS hf://{REPO} policy=p"})
    result = recheck.recheck(store)
    assert [i.status for i in result.items] == ["attention"]
    assert any("HF_UPSTREAM_UNSAFE" in r for r in result.items[0].reasons)


def test_max_revocations_withholds_a_mass_revocation(monkeypatch, tmp_path):
    FakeHub(monkeypatch, {})
    store = store_with(tmp_path, {D_OK: "PASS /a", D_BAD: "PASS /b",
                                  D_GONE: "PASS /c"})
    policy = tmp_path / "p.yaml"
    policy.write_text(f"denylist:\n  hashes: [{D_OK}, {D_BAD}]\n")
    args = ["recheck", "--store", str(store.path), "--policy", str(policy),
            "--format", "json", "--revoke", "--max-revocations"]
    held = runner.invoke(app, [*args, "1"])
    assert held.exit_code == 1
    assert set(store.load()) == {D_OK, D_BAD, D_GONE}
    done = runner.invoke(app, [*args, "2"])
    assert done.exit_code == 1
    assert set(store.load()) == {D_GONE}


def test_unreadable_ledger_is_never_treated_as_empty(monkeypatch, downloads, tmp_path):
    ledger = tmp_path / "ledger.json"
    monkeypatch.setenv("PURSER_HUB_LEDGER", str(ledger))
    FakeHub(monkeypatch, {REPO: body(oid="oid-attacker")})
    ledger.write_text("{ truncated")
    report = hubscan.scan_hub_repo(REPO)
    assert "SIGNAL_UNAVAILABLE" in rules(report)
    assert ledger.read_text() == "{ truncated"   # nothing recorded over it
    with pytest.raises(hf_identity.LedgerUnreadable):
        hf_identity.load_ledger()


def test_configmap_ledger_keeps_the_identity_already_on_record(monkeypatch):
    key = hf_identity.ledger_key(hub.DEFAULT_ENDPOINT, REPO)
    other = hf_identity.ledger_key(hub.DEFAULT_ENDPOINT, "other/model")

    class Key:
        text = hf_identity._dump({key: {"oid": "original"},
                                  other: {"oid": "theirs"}})

        def read(self):
            return self.text

        def write(self, text):
            self.text = text

        def describe(self):
            return "configmap:test"

    backend = hf_identity.ConfigMapLedger("cm")
    backend._cm = Key()
    # A writer that never saw the record (its read failed, or it raced).
    assert backend.save({key: {"oid": "attacker"}})
    assert backend.load() == {key: {"oid": "original"}, other: {"oid": "theirs"}}
    # An operator's --forget does replace.
    assert backend.save({other: {"oid": "theirs"}}, replace=True)
    assert key not in backend.load()


@pytest.mark.parametrize("bad", ["../../api/whoami-v2", "a/b/c", "org/..", "",
                                 "org/na me", "/abs"])
def test_path_like_repo_ids_never_reach_the_hub(monkeypatch, bad):
    hubapi = FakeHub(monkeypatch, {})
    with pytest.raises(hub.HubError):
        hub.fetch_repo_info(bad)
    with pytest.raises(ValueError):
        hubscan.scan_hub_repo(bad)
    assert not hubapi.urls


def test_scan_without_metadata_is_not_a_clean_pass(monkeypatch, downloads):
    FakeHub(monkeypatch, {})          # every metadata call answers 404
    monkeypatch.setenv("PURSER_SIGNAL_HF_VERDICTS", "0")
    report = hubscan.scan_hub_repo(REPO)
    assert report.verdict == Verdict.WARN
    assert any("not pinned" in f.detail for f in report.all_findings)


def test_api_rejects_path_like_ids_and_does_not_echo_errors(monkeypatch):
    from fastapi.testclient import TestClient

    from purser import api

    monkeypatch.setenv("PURSER_ENABLE_HF", "1")
    monkeypatch.delenv("PURSER_API_TOKEN", raising=False)
    client = TestClient(api.app)
    bad = client.post("/v1/scan/huggingface", json={"repo_id": "../../etc"})
    assert bad.status_code == 422

    def boom(*_a, **_k):
        raise RuntimeError("https://hub/secret-path?token=hunter2")

    monkeypatch.setattr(api, "scan_hub_repo", boom)
    failed = client.post("/v1/scan/huggingface", json={"repo_id": REPO})
    assert failed.status_code == 502
    assert "hunter2" not in failed.text and "RuntimeError" in failed.text


def test_odd_revisions_are_rejected_before_any_request(monkeypatch):
    hubapi = FakeHub(monkeypatch, {REPO: body()})
    for rev in ("../main", "a b", "x?y=1", "-rf"):
        with pytest.raises(hub.HubError):
            hub.fetch_repo_info(REPO, revision=rev)
    assert not hubapi.urls
    assert hub.fetch_repo_info(REPO, revision="refs/pr/3").sha == SHA_A
