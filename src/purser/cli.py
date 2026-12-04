"""Purser CLI."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from purser import __version__
from purser.core import approvals
from purser.core.findings import ScanReport, Severity
from purser.core.hf import HFNotAvailable, parse_hf_uri
from purser.core.hubscan import scan_hub_repo
from purser.core.mlbom import to_cyclonedx
from purser.core.policy import Policy, PolicyError
from purser.core.provenance import origin_db
from purser.core.scanner import EXIT_CODES, scan_target
from purser.core.signing import (
    SigningError,
    generate_keypair,
    load_trust_store,
    verify_target,
    write_signature,
)

app = typer.Typer(help="Purser — model supply-chain control plane: scan, verify "
                       "provenance, and enforce policy over ML model artifacts.",
                  no_args_is_help=True)
console = Console(stderr=False)

SEV_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "dim",
}
VERDICT_STYLE = {
    "PASS": "bold green",
    "WARN": "bold yellow",
    "FAIL": "bold red",
    "BLOCKED": "bold white on red",
    "ERROR": "bold magenta",
}


def _load_policy(policy_path: str | None) -> Policy:
    if policy_path is None:
        return Policy.default()
    try:
        return Policy.load(policy_path)
    except (OSError, PolicyError) as exc:
        console.print(f"[bold red]Policy error:[/] {exc}")
        raise typer.Exit(3)


def _render_table(report: ScanReport) -> None:
    style = VERDICT_STYLE.get(report.verdict.value, "")
    console.print(f"\n[bold]Target:[/] {report.target}")
    if report.metadata.get("repo_id"):
        console.print(f"[bold]Repo:[/] {report.metadata['repo_id']}")
    hf = report.metadata.get("hf") or {}
    if hf.get("resolved_revision"):
        requested = hf.get("requested_revision") or "main"
        pin = ("[green]pinned[/]" if hf.get("pinned") else
               f"[yellow]moving ref `{requested}`[/] — pin with "
               f"--revision {hf['resolved_revision']}")
        console.print(f"[bold]Revision:[/] {hf['resolved_revision']} ({pin})")
    pre = report.metadata.get("preflight") or {}
    if pre.get("decided"):
        console.print(f"[bold]Decided before download:[/] "
                      f"{pre.get('files_listed', 0)} file(s) listed, none "
                      "fetched (--no-preflight to download and scan anyway)")
    if report.provenance_verified:
        prov = "[bold green]✓ signature-verified[/]"
    else:
        prov = report.metadata.get("provenance_source", "unknown")
    console.print(f"[bold]Policy:[/] {report.policy_name}"
                  f"    [bold]Publisher:[/] {report.publisher or '-'}"
                  f"    [bold]Origin:[/] {report.origin or 'unknown'}"
                  f" ({prov})")
    declared = report.metadata.get("card") or {}
    if declared.get("licenses") or declared.get("base_models"):
        bases = ", ".join(declared.get("base_models") or []) or "-"
        relation = declared.get("base_model_relation")
        console.print(
            f"[bold]Declared licence:[/] "
            f"{', '.join(declared.get('licenses') or []) or '-'}"
            f"    [bold]Base model:[/] {bases}"
            + (f" ({relation})" if relation and bases != "-" else ""))
    scanned = 0 if pre.get("decided") else len(report.files)
    console.print(f"[bold]Files scanned:[/] {scanned}"
                  f"    [bold]Duration:[/] {report.duration_seconds:.2f}s")

    findings = report.all_findings
    if findings:
        table = Table(title=None, expand=False, show_lines=False)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Rule")
        table.add_column("Finding")
        table.add_column("File", overflow="fold")
        for f in sorted(findings, key=lambda x: -int(x.severity)):
            table.add_row(
                f"[{SEV_STYLE.get(f.severity.name, '')}]{f.severity.name}[/]",
                f.rule_id,
                f.title,
                Path(f.file).name if f.file else "-",
            )
        console.print(table)
    else:
        console.print("[green]No findings.[/]")

    counts = {k: v for k, v in report.severity_counts().items() if v}
    if counts:
        console.print("[bold]Counts:[/] " + "  ".join(f"{k}={v}" for k, v in counts.items()))
    console.print(f"\n[bold]Verdict:[/] [{style}] {report.verdict.value} [/]\n")


def _to_sarif(report: ScanReport) -> dict:
    sev_to_level = {
        Severity.CRITICAL: "error", Severity.HIGH: "error",
        Severity.MEDIUM: "warning", Severity.LOW: "note", Severity.INFO: "note",
    }
    rules: dict[str, dict] = {}
    results = []
    for f in report.all_findings:
        rules.setdefault(f.rule_id, {
            "id": f.rule_id,
            "shortDescription": {"text": f.title[:120]},
        })
        results.append({
            "ruleId": f.rule_id,
            "level": sev_to_level[f.severity],
            "message": {"text": f"{f.title}. {f.detail}".strip()},
            "properties": {"severity": f.severity.name, "tags": f.tags},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file or report.target},
                }
            }],
        })
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Purser",
                "version": __version__,
                "rules": list(rules.values()),
            }},
            "results": results,
            "properties": {"verdict": report.verdict.value, "policy": report.policy_name},
        }],
    }


def _emit(report: ScanReport, fmt: str, output: str | None) -> None:
    if fmt == "json":
        text = json.dumps(report.to_dict(), indent=2)
    elif fmt == "sarif":
        text = json.dumps(_to_sarif(report), indent=2)
    elif fmt == "cyclonedx":
        text = json.dumps(to_cyclonedx(report), indent=2)
    else:
        if output:
            Path(output).write_text(json.dumps(report.to_dict(), indent=2))
        _render_table(report)
        return
    if output:
        Path(output).write_text(text)
        console.print(f"Report written to {output}")
    else:
        print(text)


@app.command()
def scan(
    target: str = typer.Argument(..., help="File, directory, or hf://org/repo to scan"),
    policy: str = typer.Option(None, "--policy", "-p", help="Path to policy YAML"),
    origin: str = typer.Option(None, "--origin", help="Explicit country of origin (ISO 3166-1 alpha-2)"),
    publisher: str = typer.Option(None, "--publisher", help="Model publisher (e.g. HF org)"),
    repo_id_opt: str = typer.Option(None, "--repo-id", help="Logical model id/name for policy matching (e.g. org/name), for local scans"),
    fmt: str = typer.Option("table", "--format", "-f",
                            help="Output: table | json | sarif | cyclonedx"),
    output: str = typer.Option(None, "--output", "-o", help="Write report to file"),
    revision: str = typer.Option(None, "--revision", help="HF revision when scanning hf:// targets (a commit SHA pins the scan)"),
    license_opt: str = typer.Option(None, "--license", help="Licence id for a local model whose card does not state one (e.g. apache-2.0); used by `licenses:` policy rules"),
    no_preflight: bool = typer.Option(False, "--no-preflight", help="hf:// only: always download and scan, even when Hub metadata alone already fails the policy"),
):
    """Scan a model artifact, directory, or HuggingFace repo."""
    pol = _load_policy(policy)
    hf_repo = parse_hf_uri(target)              # only hf:// touches the network
    if hf_repo is not None:
        # Progress goes to stderr so `--format json` on stdout stays parseable.
        status = Console(stderr=True)
        try:
            report = scan_hub_repo(
                hf_repo, policy=pol, revision=revision, origin=origin,
                publisher=publisher,
                preflight=False if no_preflight else None,
                notify=status.print)
        except HFNotAvailable as exc:
            console.print(f"[bold red]{exc}[/]")
            raise typer.Exit(3)
        except Exception as exc:
            console.print(f"[bold red]Download failed:[/] {exc}")
            raise typer.Exit(3)
    else:
        report = scan_target(Path(target), policy=pol, origin=origin,
                             publisher=publisher, repo_id=repo_id_opt,
                             license=license_opt)
    approvals.maybe_record(report)
    if summary := report.metadata.get("approvals"):
        # Keep machine-readable stdout clean: the note goes to stderr unless
        # the human-readable table was asked for.
        out = console if fmt == "table" else Console(stderr=True)
        if "error" in summary:
            out.print(f"[yellow]Approvals: {summary['error']}[/]")
        else:
            out.print(f"Approvals: {summary['action']} "
                      f"{len(summary['digests'])} digest(s) → {summary['store']}")
    _emit(report, fmt, output)
    from purser.core.intel import staleness_hint
    if fmt == "table" and (hint := staleness_hint()):
        console.print(f"[dim]{hint}[/]")
    raise typer.Exit(EXIT_CODES[report.verdict])


@app.command("policy-check")
def policy_check(policy: str = typer.Argument(..., help="Path to policy YAML")):
    """Validate a policy file and print its effective configuration."""
    pol = _load_policy(policy)
    console.print_json(json.dumps(pol.to_dict()))
    console.print("[green]Policy is valid.[/]")


@app.command()
def origins(publisher: str = typer.Argument(None, help="Look up one publisher")):
    """Show the publisher -> country origin database."""
    db = origin_db()
    if publisher:
        code = db.get(publisher.lower())
        if code:
            console.print(f"{publisher.lower()} -> {code}")
        else:
            console.print(f"[yellow]{publisher}: unknown origin[/]")
            raise typer.Exit(1)
        return
    table = Table()
    table.add_column("Publisher")
    table.add_column("Country")
    for pub, code in sorted(db.items()):
        table.add_row(pub, code)
    console.print(table)


@app.command()
def keygen(
    out: str = typer.Option("purser", "--out", "-o", help="Output filename prefix"),
):
    """Generate an Ed25519 signing keypair (<out>.key private, <out>.pub public)."""
    try:
        priv_pem, pub_pem = generate_keypair()
    except SigningError as exc:
        console.print(f"[bold red]{exc}[/]")
        raise typer.Exit(3)
    priv_path = Path(f"{out}.key")
    pub_path = Path(f"{out}.pub")
    priv_path.write_bytes(priv_pem)
    priv_path.chmod(0o600)
    pub_path.write_bytes(pub_pem)
    console.print(f"Private key: [bold]{priv_path}[/] (keep secret, chmod 600)")
    console.print(f"Public key:  [bold]{pub_path}[/] (add to trust_store.yaml)")


@app.command()
def sign(
    target: str = typer.Argument(..., help="Model file or directory to sign"),
    key: str = typer.Option(..., "--key", "-k", help="Path to the private key (PEM)"),
    key_id: str = typer.Option(..., "--key-id", help="Key id recorded in the signature"),
):
    """Sign a model artifact, producing a detached signature sidecar."""
    from datetime import datetime, timezone
    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        out = write_signature(Path(target), Path(key).read_bytes(), key_id,
                              created=created)
    except (SigningError, OSError) as exc:
        console.print(f"[bold red]Signing failed:[/] {exc}")
        raise typer.Exit(3)
    console.print(f"[green]Signed[/] {target} -> {out} (key_id={key_id})")


@app.command()
def verify(
    target: str = typer.Argument(..., help="Model file or directory to verify"),
    trust_store: str = typer.Option(None, "--trust-store", "-t",
                                    help="Path to trust_store.yaml"),
):
    """Verify a model's provenance: the Ed25519 trust store and/or a Sigstore
    (Fulcio/Rekor) bundle. Exits 0 if either verifies."""
    from purser.core.sigstore_verify import verify as verify_sigstore

    def _style(status: str, ok: bool) -> str:
        return "bold green" if ok else ("yellow" if status == "unsigned" else "bold red")

    store = load_trust_store(trust_store) if trust_store else load_trust_store()
    result = verify_target(Path(target), store)
    console.print(f"Ed25519 trust store — [{_style(result.status, result.verified)}]"
                  f"{result.status.upper()}[/]: {result.reason}")
    if result.verified:
        console.print(f"  key_id:    {result.key_id}")
        console.print(f"  publisher: {result.publisher}")
        console.print(f"  origin:    {result.origin}")

    ident = verify_sigstore(Path(target))
    console.print(f"Sigstore identity — [{_style(ident.status, ident.verified)}]"
                  f"{ident.status.upper()}[/]: {ident.reason}")
    if ident.verified:
        console.print(f"  issuer:   {ident.issuer}")
        console.print(f"  identity: {ident.identity}")

    raise typer.Exit(0 if (result.verified or ident.verified) else 1)


@app.command("update-intel")
def update_intel(
    url: str = typer.Option(None, "--url", help="Dataset URL (default: the project repo; PURSER_INTEL_URL overrides)"),
    check: bool = typer.Option(False, "--check", help="Show the active datasets' source/age without fetching"),
    known_bad_url: str = typer.Option(None, "--known-bad-url", help="Known-bad feed URL (default: the project repo; PURSER_KNOWN_BAD_URL overrides)"),
):
    """Refresh Purser's intel datasets without upgrading Purser.

    Fetches the loader-CVE dataset and the known-bad model feed over HTTPS,
    validates each, and installs them to ~/.purser/ where scans prefer them
    over the vendored copies. Scans themselves never fetch — this command is
    the only network path. Air-gapped: point PURSER_INTEL_URL /
    PURSER_KNOWN_BAD_URL at an internal mirror, or drop files via
    PURSER_LOADER_CVES / PURSER_KNOWN_BAD."""
    from purser.core import intel

    if check:
        source, text = intel.active_dataset()
        stamp = intel.refreshed_on(text)
        entries = len(intel.validate_dataset(text))
        console.print(f"Active dataset: [bold]{source}[/] · {entries} entries "
                      f"· refreshed {stamp or 'unknown'}")
        if hint := intel.staleness_hint():
            console.print(f"[yellow]{hint}[/]")
        try:
            kb_source, kb_text = intel.active_known_bad()
            console.print(
                f"Known-bad feed: [bold]{kb_source}[/] · "
                f"{len(intel.parse_known_bad(kb_text))} hashes · refreshed "
                f"{intel.refreshed_on(kb_text) or 'unknown'} "
                "(used by policies with `denylist.feed: true`)")
        except Exception as exc:
            console.print(f"[yellow]Known-bad feed unreadable: {exc}[/]")
        return
    try:
        summary = intel.update(url=url)
    except ValueError as exc:
        console.print(f"[bold red]Rejected fetched dataset:[/] {exc} — "
                      "the previous dataset remains in place.")
        raise typer.Exit(3)
    except Exception as exc:
        console.print(f"[bold red]Update failed:[/] {exc}")
        raise typer.Exit(3)
    console.print(f"[green]Updated[/] {summary['path']} — "
                  f"{summary['entries']} entries, refreshed {summary['refreshed']} "
                  f"(from {summary['url']})")
    # The feed is a second, independent dataset: a problem with it is
    # reported but does not undo the loader-CVE update above.
    try:
        kb = intel.update_known_bad(url=known_bad_url)
    except Exception as exc:
        console.print(f"[yellow]Known-bad feed not updated:[/] {exc} — "
                      "the previous feed remains in place.")
        raise typer.Exit(3 if known_bad_url else 0)
    console.print(f"[green]Updated[/] {kb['path']} — {kb['entries']} hashes, "
                  f"refreshed {kb['refreshed']} (from {kb['url']})")


def _short_source(source: str | None) -> str:
    """`hf://org/name@<40-hex>` with the commit abbreviated, for the table."""
    if not source:
        return "-"
    ref, _, rev = source.partition("@")
    return f"{ref}@{rev[:12]}" if rev else ref


_RECHECK_STYLE = {"ok": "green", "revoke": "bold red",
                  "attention": "yellow", "unverified": "dim"}


@app.command()
def recheck(
    policy: str = typer.Option(None, "--policy", "-p", help="Path to policy YAML"),
    store: str = typer.Option(None, "--store", help="Approved-digests file (default: the store configured by PURSER_APPROVALS_PATH / PURSER_APPROVALS_CONFIGMAP)"),
    revoke: bool = typer.Option(False, "--revoke", help="Remove digests that would no longer be approved (default: report only)"),
    full: bool = typer.Option(False, "--full", help="Also re-download and re-scan each Hub source (slow; needs purser[hf])"),
    max_revocations: int = typer.Option(None, "--max-revocations", min=0, help="With --revoke: remove nothing if more than this many digests would be revoked (a bad feed or policy edit should not empty the store unattended)"),
    fmt: str = typer.Option("table", "--format", "-f", help="Output: table | json"),
    output: str = typer.Option(None, "--output", "-o", help="Write the JSON result to file"),
):
    """Re-check already-approved model digests against today's intelligence.

    Compares every approved digest with the policy's known-bad denylist and,
    for approvals that came from a HuggingFace scan, re-evaluates the policy
    over the Hub's current metadata for that exact commit (fresh upstream scan
    verdicts, name/publisher rules, repository identity) — no model download.

    Exit codes: 0 every approval still stands · 1 one or more would be (or
    were) revoked · 3 error.
    """
    from purser.core import recheck as rc

    pol = _load_policy(policy)
    backend = approvals.FileApprovals(store) if store else approvals.configured_store()
    if backend is None:
        console.print("[bold red]No approvals store:[/] pass --store or set "
                      "PURSER_APPROVALS_PATH / PURSER_APPROVALS_CONFIGMAP")
        raise typer.Exit(3)
    try:
        result = rc.recheck(backend, pol, full=full)
        withheld = (revoke and max_revocations is not None
                    and len(result.revocable) > max_revocations)
        if revoke and not withheld:
            rc.apply_revocations(backend, result)
    except Exception as exc:
        console.print(f"[bold red]Recheck failed:[/] {exc}")
        raise typer.Exit(3)
    from purser.core import audit
    audit.record_event("approval_recheck", {
        "store": result.store, "policy": result.policy,
        "counts": result.to_dict()["counts"],
        "revocations_applied": result.applied,
        "revocations_withheld": bool(withheld),
        "revoke": sorted(result.revocable)[:200],
        "attention": [i.digest for i in result.with_status(rc.ATTENTION)][:200],
    })

    doc = result.to_dict()
    doc["revocations_withheld"] = bool(withheld)
    if withheld:
        Console(stderr=True).print(
            f"[bold red]Nothing was revoked:[/] {len(result.revocable)} "
            f"digest(s) would be, more than --max-revocations "
            f"{max_revocations}. Review the result, then re-run with a "
            "higher limit.")
    if output:
        Path(output).write_text(json.dumps(doc, indent=2))
    if fmt == "json":
        if not output:
            print(json.dumps(doc, indent=2))
    else:
        console.print(f"\n[bold]Store:[/] {result.store}    [bold]Policy:[/] "
                      f"{result.policy}    [bold]Hub sources checked:[/] "
                      f"{result.sources_checked}")
        if result.items:
            table = Table(expand=False)
            table.add_column("Status", no_wrap=True)
            table.add_column("Digest", no_wrap=True)
            table.add_column("Source", overflow="fold")
            table.add_column("Why", overflow="fold")
            order = {"revoke": 0, "attention": 1, "unverified": 2, "ok": 3}
            for it in sorted(result.items, key=lambda i: order[i.status]):
                table.add_row(
                    f"[{_RECHECK_STYLE[it.status]}]{it.status}[/]",
                    it.digest[:16] + "…", _short_source(it.source),
                    "; ".join(it.reasons) or "-")
            console.print(table)
        else:
            console.print("The store holds no approved digests.")
        counts = doc["counts"]
        console.print("[bold]Counts:[/] " + "  ".join(
            f"{k}={v}" for k, v in counts.items()))
        n = counts["revoke"]
        if n and revoke and not withheld:
            console.print(f"[bold red]Revoked {n} digest(s).[/]")
        elif n and withheld:
            pass  # explained above
        elif n:
            console.print(f"[bold yellow]{n} digest(s) would be revoked.[/] "
                          "Re-run with --revoke to remove them.")
    raise typer.Exit(1 if result.revocable else 0)


@app.command("hub-identities")
def hub_identities(
    forget: str = typer.Option(None, "--forget", help="Drop the recorded identity for this repo id, accepting whatever the Hub serves there next"),
):
    """Show (or reset) the repository identities recorded for hf:// scans.

    The first scan of a repo id records which Hub repository it is; a later
    scan that finds a different repository at the same id raises
    HF_NAMESPACE_REUSED until the record is reset here."""
    from purser.signals import hf_identity

    backend = hf_identity.ledger()
    if backend is None:
        console.print("[yellow]The identity ledger is disabled "
                      "(PURSER_HUB_LEDGER=off).[/]")
        raise typer.Exit(1)
    if forget:
        try:
            n = hf_identity.forget(forget)
        except hf_identity.LedgerUnreadable as exc:
            console.print(f"[bold red]Ledger unreadable:[/] {exc}")
            raise typer.Exit(3)
        console.print(f"Forgot {n} record(s) for {forget} in {backend.describe()}")
        raise typer.Exit(0 if n else 1)
    try:
        repos = backend.load()
    except hf_identity.LedgerUnreadable as exc:
        console.print(f"[bold red]Ledger unreadable:[/] {exc}")
        raise typer.Exit(3)
    console.print(f"[bold]Ledger:[/] {backend.describe()}")
    if not repos:
        console.print("No repositories recorded yet.")
        return
    table = Table()
    for col in ("Repo id", "Created", "First seen", "Last commit"):
        table.add_column(col)
    for key in sorted(repos):
        e = repos[key]
        table.add_row(key.split("|", 1)[-1], str(e.get("created_at") or "-"),
                      str(e.get("first_seen") or "-"),
                      str(e.get("last_sha") or "-")[:12])
    console.print(table)


@app.command()
def version():
    """Print version."""
    console.print(f"purser {__version__}")


def main() -> None:  # console_scripts entry point
    app()


if __name__ == "__main__":
    main()
