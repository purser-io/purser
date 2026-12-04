"""Purser live demo — a HuggingFace Space.

Runs the real Purser scanner + policy engine on an uploaded model file or a
Hub repo id. The Space is a thin UI: everything security-relevant happens in
the `purser` package exactly as it does in the CLI/API/admission webhook.

Needs purser >= 0.4.0 (the Hub scan path that pins the revision and decides
from metadata before downloading).
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

import gradio as gr

from purser.core.findings import ScanReport
from purser.core.hub import HubError, fetch_repo_info
from purser.core.hubscan import DECISIVE, preflight_report, scan_hub_repo
from purser.core.policy import Policy
from purser.core.scanner import scan_target

MAX_UPLOAD_MB = 200          # Space disk/CPU is small; keep the demo snappy
MAX_REPO_MB = 500

# The Space's filesystem is ephemeral and shared by every visitor, so a
# trust-on-first-use identity record would be both short-lived and misleading.
os.environ.setdefault("PURSER_HUB_LEDGER", "off")

VERDICT_BADGE = {
    "PASS": "🟢 **PASS**",
    "WARN": "🟡 **WARN**",
    "FAIL": "🔴 **FAIL**",
    "BLOCKED": "⛔ **BLOCKED**",
    "ERROR": "🟣 **ERROR**",
}

# Small policies that show what "your policy" means. In a real deployment
# this is a YAML file you own.
POLICIES: dict[str, dict] = {
    "Default (fail on HIGH findings)": {"name": "default"},
    "Strict (fail on MEDIUM, no pickle, known-bad feed)": {
        "name": "strict",
        "fail_on": {"severity": "MEDIUM"},
        "formats": {"mode": "blocklist",
                    "list": ["pickle", "joblib", "pytorch_legacy", "numpy"]},
        "denylist": {"feed": True},
    },
    "Permissive licences only (blocks non-commercial / unlicensed)": {
        "name": "permissive-licenses",
        "licenses": {"mode": "allowlist", "unknown": "deny",
                     "list": ["apache-2.0", "mit", "bsd-*", "cc0-1.0",
                              "unlicense"]},
    },
    "No abliterated / uncensored models or derivatives": {
        "name": "no-abliterated",
        "models": {"mode": "blocklist",
                   "patterns": ["*abliterated*", "*uncensored*"]},
        "lineage": {"mode": "blocklist",
                    "base_models": ["*abliterated*", "*uncensored*"]},
    },
}
DEFAULT_POLICY = next(iter(POLICIES))


def _policy(name: str) -> Policy:
    return Policy.from_dict(POLICIES.get(name) or POLICIES[DEFAULT_POLICY])


def _render(report: ScanReport) -> tuple[str, list[list[str]], str]:
    badge = VERDICT_BADGE.get(report.verdict.value, report.verdict.value)
    pre = report.metadata.get("preflight") or {}
    scanned = ("**decided before download** — "
               f"{pre.get('files_listed', 0)} file(s) listed, none fetched"
               if pre.get("decided") else f"{len(report.files)} file(s) scanned")
    head = (f"{badge} — policy `{report.policy_name}` · {scanned} · "
            f"{report.duration_seconds:.2f}s")
    hf = report.metadata.get("hf") or {}
    if hf.get("resolved_revision"):
        pin = "pinned" if hf.get("pinned") else (
            f"moving ref `{hf.get('requested_revision')}` — this verdict covers "
            "that commit only")
        head += f"\n\nCommit `{hf['resolved_revision']}` ({pin})"
    card = report.metadata.get("card") or {}
    if card.get("licenses") or card.get("base_models"):
        head += (f"\n\nDeclared licence: `{', '.join(card.get('licenses') or []) or '-'}`"
                 f" · declared base model: "
                 f"`{', '.join(card.get('base_models') or []) or '-'}`")
    rows = [
        [f.severity.name, f.rule_id, f.title, Path(f.file).name if f.file else "-"]
        for f in sorted(report.all_findings, key=lambda x: -int(x.severity))
    ] or [["-", "-", "No findings", "-"]]
    return head, rows, json.dumps(report.to_dict(), indent=2)


def scan_upload(file, policy_name: str) -> tuple[str, list[list[str]], str]:
    if file is None:
        return "Upload a model file first.", [], ""
    # Gradio stages uploads under the system temp dir; confine the scan to
    # that staging area so a crafted path can't point the scanner elsewhere.
    # realpath + startswith is the normalize-then-check guard (symlinks
    # resolved before the prefix comparison).
    staging = os.path.realpath(tempfile.gettempdir())
    normalized = os.path.realpath(str(file))
    if not normalized.startswith(staging + os.sep):
        return "Rejected: upload is outside the staging directory.", [], ""
    src = Path(normalized)
    if not src.is_file():
        return "Upload not found.", [], ""
    if src.stat().st_size > MAX_UPLOAD_MB * 1024 * 1024:
        return f"File exceeds the demo's {MAX_UPLOAD_MB} MB limit.", [], ""
    return _render(scan_target(src, policy=_policy(policy_name)))


def scan_repo(repo_id: str, revision: str,
              policy_name: str) -> tuple[str, list[list[str]], str]:
    repo_id = (repo_id or "").strip().removeprefix("hf://")
    if not repo_id or "/" not in repo_id:
        return "Enter a repo id like `org/model`.", [], ""
    policy = _policy(policy_name)
    revision = (revision or "").strip() or None
    try:
        # Metadata first: it answers "is this already blocked?" and "how big
        # is it?" without fetching a single model file.
        info = fetch_repo_info(repo_id, revision=revision)
        early = preflight_report(info, policy)
        if early.verdict in DECISIVE:
            return _render(early)
        size = sum(f.size for f in info.files)
        if size > MAX_REPO_MB * 1024 * 1024:
            return (f"Nothing in this repo's metadata fails the policy, but it "
                    f"is {size // (1024 * 1024)} MB and the demo downloads at "
                    f"most {MAX_REPO_MB} MB — run Purser locally to scan its "
                    "contents.", [], "")
        return _render(scan_hub_repo(repo_id, policy=policy, revision=revision))
    except HubError as exc:
        if exc.gone:
            return (f"`{repo_id}` was not found on the Hub (or is private or "
                    "gated — the demo has no token).", [], "")
        return f"Could not look up `{repo_id}`: {exc}", [], ""
    except Exception as exc:
        return f"Could not fetch `{repo_id}`: {exc}", [], ""


FINDING_HEADERS = ["Severity", "Rule", "Finding", "File"]

with gr.Blocks(title="Purser — model supply-chain control plane") as demo:
    gr.Markdown(
        "# ⚓ Purser\n"
        "**Model supply-chain control plane** — policy, provenance, and "
        "enforcement for ML model artifacts. This demo runs the real scanner "
        "+ policy engine; models are **never loaded or executed**.\n\n"
        "[GitHub](https://github.com/purser-io/purser) · "
        "`pip install purser` · "
        "[Why, if Hugging Face already scans?]"
        "(https://github.com/purser-io/purser/blob/main/docs/huggingface-already-scans.md)")
    policy_choice = gr.Dropdown(choices=list(POLICIES), value=DEFAULT_POLICY,
                                label="Policy (in real use, a YAML file you own)")
    with gr.Tab("Scan a Hub repo"):
        repo = gr.Textbox(label="Repo id", placeholder="org/model")
        rev = gr.Textbox(label="Revision (optional — a commit SHA pins the scan)",
                         placeholder="main")
        btn_r = gr.Button("Check, then scan", variant="primary")
        out_r = gr.Markdown()
        tbl_r = gr.Dataframe(headers=FINDING_HEADERS, interactive=False)
        json_r = gr.Code(language="json", label="Full report")
        btn_r.click(scan_repo, inputs=[repo, rev, policy_choice],
                    outputs=[out_r, tbl_r, json_r])
        gr.Markdown(
            "The Hub labels dangerous files but still serves them. Purser "
            "asks for the repo's metadata first and **stops before "
            "downloading** when the policy already fails.\n\n"
            "- `mcpotato/42-eicar-street` — the Hub's own demo of flagged "
            "files: fails on upstream verdicts, nothing fetched.\n"
            "- `facebook/musicgen-small` with the *permissive licences* "
            "policy — blocked on its declared non-commercial licence.\n"
            "- `prajjwal1/bert-tiny` — nothing decisive in metadata, so it is "
            "downloaded at a pinned commit and scanned.")
    with gr.Tab("Scan an upload"):
        up = gr.File(label=f"Model file (≤{MAX_UPLOAD_MB} MB)", type="filepath")
        btn_u = gr.Button("Scan", variant="primary")
        out_u = gr.Markdown()
        tbl_u = gr.Dataframe(headers=FINDING_HEADERS, interactive=False)
        json_u = gr.Code(language="json", label="Full report")
        btn_u.click(scan_upload, inputs=[up, policy_choice],
                    outputs=[out_u, tbl_u, json_u])

if __name__ == "__main__":
    demo.launch()
