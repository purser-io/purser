"""Tests for declared-licence and declared-lineage policy (core/card.py)."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from typer.testing import CliRunner

from purser.cli import app
from purser.core import card, hubscan
from purser.core.findings import Verdict
from purser.core.mlbom import to_cyclonedx
from purser.core.policy import Policy, PolicyError
from purser.core.scanner import scan_target
from tests.test_hub_gate import REPO, FakeHub, body, downloads, rules  # noqa: F401

runner = CliRunner()

PERMISSIVE = {"licenses": {"mode": "allowlist", "list": ["apache-2.0", "mit", "bsd-*"],
                           "unknown": "deny"}}
VETTED_BASES = {"lineage": {"mode": "allowlist", "base_models": ["meta-llama/*"]}}


def model_dir(tmp_path: Path, readme: str | None) -> Path:
    header = b'{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}'
    (tmp_path / "model.safetensors").write_bytes(
        struct.pack("<Q", len(header)) + header + b"\x00" * 4)
    if readme is not None:
        (tmp_path / "README.md").write_text(readme)
    return tmp_path


def card_md(**fields) -> str:
    lines = ["---"] + [f"{k}: {v}" for k, v in fields.items()] + ["---", "# model"]
    return "\n".join(lines)


# -- reading the card -----------------------------------------------------------

def test_card_data_scalars_lists_and_custom_licence():
    assert card.from_card_data({"license": "Apache-2.0"}).licenses == ["apache-2.0"]
    assert card.from_card_data({"license": ["MIT", "apache-2.0"]}).licenses == [
        "mit", "apache-2.0"]
    custom = card.from_card_data({"license": "other", "license_name": "Acme-RAIL"})
    assert custom.licenses == ["other", "acme-rail"]
    facts = card.from_card_data({"base_model": ["a/b", "c/d"],
                                 "base_model_relation": "Merge"})
    assert facts.base_models == ["a/b", "c/d"] and facts.relation == "merge"


def test_hub_tags_fill_gaps_only():
    facts = card.from_card_data({}, ["license:mit", "base_model:quantized:meta-llama/x",
                                     "base_model:meta-llama/x", "gguf"])
    assert facts.licenses == ["mit"]
    assert facts.base_models == ["meta-llama/x"] and facts.relation == "quantized"
    declared = card.from_card_data({"license": "apache-2.0"}, ["license:mit"])
    assert declared.licenses == ["apache-2.0"]


def test_nothing_declared_has_no_source():
    assert card.from_card_data({}, ["gguf"]).source == "none"
    assert card.from_card_data(None).source == "none"


@pytest.mark.parametrize("text", [
    "# no front matter", "---\nlicense: mit\n", "---\n- a\n- b\n---\n",
    "---\n{unbalanced: [\n---\n", ""])
def test_malformed_front_matter_is_ignored(text):
    assert card.front_matter(text) == {}


def test_front_matter_is_read_from_a_directory(tmp_path):
    facts = card.from_directory(model_dir(tmp_path, card_md(
        license="mit", base_model="meta-llama/Llama-3-8B")))
    assert facts.licenses == ["mit"] and facts.source == "readme"
    assert facts.base_models == ["meta-llama/Llama-3-8B"]
    assert card.from_directory(tmp_path / "model.safetensors").source == "none"


def test_oversized_readme_is_not_parsed_past_the_cap(tmp_path):
    big = "---\nlicense: mit\n" + ("x: y\n" * 40_000) + "---\n"
    assert card.from_directory(model_dir(tmp_path, big)).licenses == []


# -- licence policy ---------------------------------------------------------------

def test_allowlisted_licence_passes_and_glob_matches(tmp_path):
    pol = Policy.from_dict(PERMISSIVE)
    report = scan_target(model_dir(tmp_path, card_md(license="bsd-3-clause")), policy=pol)
    assert report.verdict == Verdict.PASS
    assert report.metadata["card"]["licenses"] == ["bsd-3-clause"]


def test_licence_outside_the_allowlist_blocks(tmp_path):
    pol = Policy.from_dict(PERMISSIVE)
    report = scan_target(model_dir(tmp_path, card_md(license="cc-by-nc-4.0")), policy=pol)
    assert report.verdict == Verdict.BLOCKED
    assert "POLICY_LICENSE_BLOCKED" in rules(report)


def test_every_declared_licence_must_be_allowed(tmp_path):
    pol = Policy.from_dict(PERMISSIVE)
    readme = "---\nlicense:\n  - mit\n  - agpl-3.0\n---\n"
    assert scan_target(model_dir(tmp_path, readme), policy=pol).verdict == Verdict.BLOCKED


def test_blocklisted_licence_blocks_others_pass(tmp_path):
    pol = Policy.from_dict({"licenses": {"mode": "blocklist", "list": ["*-nc-*", "agpl-*"]}})
    blocked = scan_target(model_dir(tmp_path, card_md(license="cc-by-nc-4.0")), policy=pol)
    assert blocked.verdict == Verdict.BLOCKED
    (tmp_path / "README.md").write_text(card_md(license="mit"))
    assert scan_target(tmp_path, policy=pol).verdict == Verdict.PASS


@pytest.mark.parametrize("unknown,verdict", [
    ("deny", Verdict.BLOCKED), ("warn", Verdict.WARN), ("allow", Verdict.PASS)])
def test_undeclared_licence_follows_policy(tmp_path, unknown, verdict):
    pol = Policy.from_dict({"licenses": {"mode": "allowlist", "list": ["mit"],
                                         "unknown": unknown}})
    assert scan_target(model_dir(tmp_path, None), policy=pol).verdict == verdict


def test_explicit_licence_covers_a_bare_file(tmp_path):
    pol = Policy.from_dict(PERMISSIVE)
    target = model_dir(tmp_path, None) / "model.safetensors"
    assert scan_target(target, policy=pol).verdict == Verdict.BLOCKED
    report = scan_target(target, policy=pol, license="MIT")
    assert report.verdict == Verdict.PASS
    assert report.metadata["card"]["source"] == "explicit"


def test_licence_rules_are_off_by_default(tmp_path):
    report = scan_target(model_dir(tmp_path, card_md(license="agpl-3.0")))
    assert report.verdict == Verdict.PASS


# -- lineage policy ---------------------------------------------------------------

def test_derivative_of_a_vetted_base_passes(tmp_path):
    pol = Policy.from_dict(VETTED_BASES)
    report = scan_target(model_dir(tmp_path, card_md(
        base_model="meta-llama/Llama-3-8B")), policy=pol)
    assert report.verdict == Verdict.PASS


def test_derivative_of_an_unvetted_base_blocks(tmp_path):
    pol = Policy.from_dict(VETTED_BASES)
    report = scan_target(model_dir(tmp_path, card_md(
        base_model="someone/Llama-3-8B-abliterated")), policy=pol)
    assert report.verdict == Verdict.BLOCKED
    assert "POLICY_BASE_MODEL_BLOCKED" in rules(report)


def test_original_model_is_unrestricted_unless_policy_says_otherwise(tmp_path):
    target = model_dir(tmp_path, card_md(license="mit"))
    assert scan_target(target, policy=Policy.from_dict(VETTED_BASES)).verdict == Verdict.PASS
    strict = Policy.from_dict({"lineage": {**VETTED_BASES["lineage"], "undeclared": "deny"}})
    report = scan_target(target, policy=strict)
    assert report.verdict == Verdict.BLOCKED
    assert "POLICY_BASE_MODEL_UNDECLARED" in rules(report)


def test_base_model_blocklist(tmp_path):
    pol = Policy.from_dict({"lineage": {"mode": "blocklist",
                                        "base_models": ["*abliterated*", "*uncensored*"]}})
    report = scan_target(model_dir(tmp_path, card_md(
        base_model="x/Model-Abliterated-v2")), policy=pol)
    assert report.verdict == Verdict.BLOCKED


@pytest.mark.parametrize("doc", [
    {"licenses": {"mode": "allowlist"}},
    {"licenses": {"mode": "sometimes", "list": ["mit"]}},
    {"licenses": {"mode": "allowlist", "list": ["mit"], "unknown": "maybe"}},
    {"lineage": {"mode": "allowlist"}},
    {"lineage": {"mode": "blocklist", "base_models": ["a/*"], "undeclared": "x"}},
])
def test_invalid_policy_is_rejected(doc):
    with pytest.raises(PolicyError):
        Policy.from_dict(doc)


def test_policy_round_trips_and_example_loads():
    pol = Policy.load("policies/permissive-licenses.yaml")
    again = Policy.from_dict(pol.to_dict())
    assert again.licenses_list == pol.licenses_list and again.licenses_unknown == "deny"
    assert again.lineage_base_models == pol.lineage_base_models


# -- decided before download on Hub scans ----------------------------------------

def test_hub_licence_block_needs_no_download(monkeypatch, downloads):  # noqa: F811
    FakeHub(monkeypatch, {REPO: body(cardData={"license": "cc-by-nc-4.0"})})
    report = hubscan.scan_hub_repo(REPO, policy=Policy.from_dict(PERMISSIVE))
    assert report.verdict == Verdict.BLOCKED and not downloads
    assert "POLICY_LICENSE_BLOCKED" in rules(report)
    assert report.metadata["card"]["source"] == "hub"


def test_hub_lineage_block_needs_no_download(monkeypatch, downloads):  # noqa: F811
    FakeHub(monkeypatch, {REPO: body(
        tags=["base_model:quantized:someone/odd-model", "license:mit"])})
    report = hubscan.scan_hub_repo(REPO, policy=Policy.from_dict(VETTED_BASES))
    assert report.verdict == Verdict.BLOCKED and not downloads


def test_hub_permitted_licence_still_scans_content(monkeypatch, downloads):  # noqa: F811
    FakeHub(monkeypatch, {REPO: body(cardData={"license": "mit"})})
    report = hubscan.scan_hub_repo(REPO, policy=Policy.from_dict(PERMISSIVE))
    assert downloads and report.verdict == Verdict.PASS
    assert report.metadata["card"]["licenses"] == ["mit"]


# -- surfaces ---------------------------------------------------------------------

def test_cli_license_flag_and_table_line(tmp_path):
    target = model_dir(tmp_path, card_md(license="mit", base_model="meta-llama/x"))
    policy = tmp_path / "p.yaml"
    policy.write_text("licenses: {mode: allowlist, list: [apache-2.0], unknown: deny}\n")
    blocked = runner.invoke(app, ["scan", str(target), "--policy", str(policy)])
    assert blocked.exit_code == 2 and "Declared licence" in blocked.stdout
    ok = runner.invoke(app, ["scan", str(target), "--policy", str(policy),
                             "--license", "apache-2.0"])
    assert ok.exit_code == 0


def test_mlbom_records_declared_licence_and_base(tmp_path):
    report = scan_target(model_dir(tmp_path, card_md(
        license="mit", base_model="meta-llama/x")))
    props = {p["name"]: p["value"] for p in to_cyclonedx(report)["metadata"]["properties"]}
    assert props["purser:declared-license"] == "mit"
    assert props["purser:declared-base-model"] == "meta-llama/x"


def test_a_symlinked_card_outside_the_scanned_directory_is_ignored(tmp_path):
    from purser.core import card

    outside = tmp_path / "elsewhere.md"
    outside.write_text("---\nlicense: mit\n---\n")
    model = tmp_path / "model"
    model.mkdir()
    (model / "README.md").symlink_to(outside)
    assert card.from_directory(model).licenses == []
    (model / "README.md").unlink()
    (model / "README.md").write_text("---\nlicense: mit\n---\n")
    assert card.from_directory(model).licenses == ["mit"]
