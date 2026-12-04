"""Tests for the known-bad model feed: the harvester, the dataset handling in
`core.intel`, and the `denylist.feed` policy switch. No network."""

from __future__ import annotations

import importlib.util
import struct
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from purser.cli import app
from purser.core import approvals, intel, recheck
from purser.core.findings import Verdict
from purser.core.policy import Policy
from purser.core.scanner import _sha256, scan_target

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


harvest = _load("harvest_known_bad")

LFS_A = "a" * 64
VENDORED = intel.parse_known_bad(intel.vendored_known_bad())
COMMIT = "c" * 40


def file_status(**scanners) -> dict:
    return {"status": "unsafe",
            **{name: {"status": status} for name, status in scanners.items()}}


class FakeHub:
    """Stands in for `harvest.Hub`: canned JSON by URL fragment."""

    def __init__(self, info: dict, detail: list, blobs: dict[str, bytes] | None = None):
        self.info, self.detail, self.blobs = info, detail, blobs or {}
        self.requests = 0
        self.fetched: list[str] = []

    def json(self, url, payload=None):
        self.requests += 1
        return (self.detail if "/paths-info/" in url else self.info), {}

    def sha256_of(self, url, cap):
        import hashlib
        self.fetched.append(url)
        data = self.blobs[url.rsplit("/", 1)[-1]]
        return None if len(data) > cap else hashlib.sha256(data).hexdigest()


def repo_info(*issues) -> dict:
    return {"id": "evil/model", "sha": COMMIT, "securityRepoStatus": {
        "scansDone": True,
        "filesWithIssues": [{"path": p, "level": lvl} for p, lvl in issues]}}


def run(hub, **kw):
    kw.setdefault("corroborated_only", True)
    kw.setdefault("max_fetch", 1024)
    return harvest.harvest_repo(hub, "evil/model", log=lambda _m: None, **kw)


# -- harvester ------------------------------------------------------------------

def test_lfs_file_flagged_by_a_real_scanner_is_recorded_without_download():
    hub = FakeHub(repo_info(("model.bin", "unsafe")), [{
        "path": "model.bin", "size": 10, "lfs": {"oid": LFS_A},
        "securityFileStatus": file_status(protectAiScan="unsafe",
                                          pickleImportScan="unsafe")}])
    (entry,) = run(hub)
    assert entry["sha256"] == LFS_A and entry["commit"] == COMMIT
    assert entry["scanners"] == ["pickleImportScan", "protectAiScan"]
    assert not hub.fetched


def test_pickle_import_flag_alone_is_not_enough():
    hub = FakeHub(repo_info(("ckpt.pkl", "unsafe")), [{
        "path": "ckpt.pkl", "size": 10, "lfs": {"oid": LFS_A},
        "securityFileStatus": file_status(pickleImportScan="unsafe",
                                          protectAiScan="safe")}])
    assert run(hub) == []
    assert len(run(hub, corroborated_only=False)) == 1


def test_caution_level_files_are_ignored():
    hub = FakeHub(repo_info(("x.py", "caution")), [])
    assert run(hub) == [] and hub.requests == 1     # no per-file lookup either


def test_small_non_lfs_file_is_hashed_in_memory():
    import hashlib
    hub = FakeHub(repo_info(("payload.pkl", "unsafe")), [{
        "path": "payload.pkl", "size": 5,
        "securityFileStatus": file_status(avScan="unsafe")}],
        blobs={"payload.pkl": b"hello"})
    (entry,) = run(hub)
    assert entry["sha256"] == hashlib.sha256(b"hello").hexdigest()
    assert hub.fetched[0].endswith(f"/evil/model/resolve/{COMMIT}/payload.pkl")


def test_large_non_lfs_file_is_skipped_not_fetched():
    hub = FakeHub(repo_info(("big.pkl", "unsafe")), [{
        "path": "big.pkl", "size": 10_000,
        "securityFileStatus": file_status(jFrogScan="unsafe")}])
    assert run(hub) == [] and not hub.fetched


def test_feed_is_append_only_and_round_trips(tmp_path):
    feed = tmp_path / "feed.txt"
    entry = {"sha256": LFS_A, "repo": "evil/model", "commit": COMMIT,
             "path": "a # b | c.bin", "scanners": ["avScan"], "test": False}
    lines = {LFS_A: harvest.render_line(entry, "2026-12-01")}
    feed.write_text(harvest.render_feed(lines, "2026-12-01"))
    assert harvest.load_feed(feed) == lines
    parsed = intel.parse_known_bad(feed.read_text())
    assert parsed[LFS_A].startswith(f"hf://evil/model@{COMMIT} a  b  c.bin")
    assert intel.refreshed_on(feed.read_text()).isoformat() == "2026-12-01"


# -- dataset handling -----------------------------------------------------------

def test_vendored_feed_is_valid_and_carries_the_test_fixtures():
    source, text = intel.active_known_bad()
    assert source == "vendored"
    entries = intel.parse_known_bad(text)
    assert any("test-fixture" in note for note in entries.values())
    assert all("hf://" in note for note in entries.values())


@pytest.mark.parametrize("bad", [
    "", "<html>404</html>", "# some other file\nsha256:" + "a" * 64,
    intel.KNOWN_BAD_HEADER + "\nnot-a-digest\n",
])
def test_non_feed_content_is_rejected(bad):
    with pytest.raises(ValueError):
        intel.parse_known_bad(bad)


class FakeHTTP:
    def __init__(self, text):
        self.text = text

    def urlopen(self, req, timeout=0):
        outer = self

        class R:
            def read(self, *_):
                return outer.text.encode()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        return R()


def test_update_installs_a_valid_feed_and_keeps_the_old_one_on_garbage(monkeypatch):
    good = f"{intel.KNOWN_BAD_HEADER}\n# Last refreshed: 2026-12-01\nsha256:{LFS_A}  # x\n"
    monkeypatch.setattr("purser.core.intel.urllib.request.urlopen",
                        FakeHTTP(good).urlopen)
    summary = intel.update_known_bad()
    assert summary["entries"] == 1 and summary["refreshed"] == "2026-12-01"
    assert intel.active_known_bad()[0].startswith("user:")
    monkeypatch.setattr("purser.core.intel.urllib.request.urlopen",
                        FakeHTTP("<html>oops</html>").urlopen)
    with pytest.raises(ValueError):
        intel.update_known_bad()
    assert intel.known_bad_entries()[LFS_A] == "x"


def test_unreadable_feed_contributes_nothing(monkeypatch, tmp_path):
    monkeypatch.setenv("PURSER_KNOWN_BAD", str(tmp_path / "missing.txt"))
    assert intel.known_bad_entries() == VENDORED


def test_a_fetched_feed_adds_to_the_vendored_one_and_cannot_remove_from_it(
        monkeypatch, tmp_path):
    assert VENDORED, "the vendored feed ships at least its test fixtures"
    empty = tmp_path / "feed.txt"
    empty.write_text(intel.KNOWN_BAD_HEADER + "\n")
    monkeypatch.setenv("PURSER_KNOWN_BAD", str(empty))
    assert intel.known_bad_entries() == VENDORED
    empty.write_text(f"{intel.KNOWN_BAD_HEADER}\nsha256:{LFS_A}  # extra\n")
    assert intel.known_bad_entries() == {**VENDORED, LFS_A: "extra"}


# -- policy ---------------------------------------------------------------------

def safetensors(tmp_path: Path) -> Path:
    header = b'{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}'
    p = tmp_path / "model.safetensors"
    p.write_bytes(struct.pack("<Q", len(header)) + header + b"\x00" * 4)
    return p


def feed_listing(tmp_path: Path, monkeypatch, digest: str) -> None:
    feed = tmp_path / "feed.txt"
    feed.write_text(f"{intel.KNOWN_BAD_HEADER}\nsha256:{digest}  "
                    f"# hf://evil/model@{COMMIT} model.safetensors | flagged-by=avScan\n")
    monkeypatch.setenv("PURSER_KNOWN_BAD", str(feed))


def test_feed_blocks_only_when_the_policy_opts_in(tmp_path, monkeypatch):
    model = safetensors(tmp_path)
    feed_listing(tmp_path, monkeypatch, _sha256(model))
    assert scan_target(model).verdict == Verdict.PASS
    report = scan_target(model, policy=Policy.from_dict({"denylist": {"feed": True}}))
    assert report.verdict == Verdict.BLOCKED
    (finding,) = report.policy_findings
    assert finding.rule_id == "POLICY_DENYLIST_HASH"
    assert "hf://evil/model@" in finding.detail      # says where it was seen


def test_feed_switch_round_trips():
    pol = Policy.from_dict({"denylist": {"feed": True}})
    assert Policy.from_dict(pol.to_dict()).denylist_feed is True
    assert Policy.default().denylist_feed is False


def test_recheck_revokes_what_the_feed_learned_later(tmp_path, monkeypatch):
    digest = "d" * 64
    store = approvals.FileApprovals(str(tmp_path / "approved.txt"))
    store.apply({digest: "PASS /models/x.safetensors policy=p"}, set())
    pol = Policy.from_dict({"denylist": {"feed": True}})
    monkeypatch.setenv("PURSER_KNOWN_BAD", str(tmp_path / "none.txt"))
    assert recheck.recheck(store, pol).revocable == set()
    feed_listing(tmp_path, monkeypatch, digest)       # the feed is refreshed
    assert recheck.recheck(store, pol).revocable == {digest}


def test_update_intel_check_reports_the_feed():
    result = runner.invoke(app, ["update-intel", "--check"])
    assert result.exit_code == 0 and "Known-bad feed" in result.stdout
