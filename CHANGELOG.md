# Changelog

All notable changes to Purser are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Per-release
GitHub notes are generated automatically; this file is the curated summary.

## [Unreleased]

## [0.4.1] - 2026-12-04

### Fixed
- **Container images and Helm chart for the 0.4 line.** 0.4.0 reached PyPI
  only: its image builds stopped at the release vulnerability gate (four
  fixed HIGH OpenSSL CVEs in the pinned Wolfi base), so no `0.4.0` images,
  chart or GitHub Release exist. 0.4.1 is the same code on a refreshed base
  image. Use `0.4.1` for images and the chart.

## [0.4.0] - 2026-12-04

### Fixed
- **Payload before a broken pickle stream is now reported.** A pickle whose
  stream was deliberately malformed *after* a dangerous call was reported only
  as `PICKLE_UNPARSEABLE` (MEDIUM); the imports parsed before the break were
  discarded. The unpickler executes opcodes as it reads them, so that payload
  runs on load (the "nullifAI" evasion). The scanner now also classifies
  everything parsed up to the break, so such a file gets
  `PICKLE_DANGEROUS_IMPORT` alongside `PICKLE_UNPARSEABLE`.

### Changed
- **Hub scans go through one path** (`core/hubscan.py`) for both the CLI
  (`hf://`) and `POST /v1/scan/huggingface`. Visible differences:
  - one metadata request to the Hub precedes any download, and the download
    is of the **commit that request resolved**, not of the moving ref;
  - a scan whose metadata already fails the policy returns `FAIL`/`BLOCKED`
    **without downloading** (see *Added*). To get Purser's own content
    findings for such a model, pass `--no-preflight` or set
    `PURSER_HF_PREFLIGHT=0`;
  - file paths in a Hub scan report are **repo-relative** (`model.bin`), no
    longer paths into a temporary directory;
  - the temporary download is always deleted, including the blob store the
    snapshot symlinks into (the CLI previously left it behind, and the API
    removed only the symlinks);
  - the CLI's progress line and, for non-table formats, the approvals note go
    to stderr, so `--format json` output is parseable as-is;
  - when the Hub redirects a renamed repo, policy and publisher rules see the
    canonical id as well as the one requested.
- **Approval notes record their source.** Auto-approval entries from a Hub
  scan now read `hf://org/name@<commit>` (previously a temporary path), and
  notes may be up to 240 characters. The file format the admission webhook
  reads is unchanged.

### Added
- **Pinned, recorded Hub revisions.** Every Hub scan reports the commit it
  covered (`metadata.hf.resolved_revision`, shown as `Revision:` in the
  table) and whether the request was pinned. Opt-in
  `PURSER_HF_REQUIRE_PINNED=1` reports a scan of a moving ref as
  `HF_REVISION_UNPINNED` (LOW) for policies that want to deny it.
- **Namespace-reuse detection** (signal source `hf-identity`). The first scan
  of a repo id records the Hub's repository object id; a later scan that
  finds a different repository at that id fails with `HF_NAMESPACE_REUSED`
  (HIGH) until accepted via `purser hub-identities --forget ID`. A redirected
  (renamed/transferred) id is reported as `HF_REPO_REDIRECTED` (LOW). Trust
  on first use; ledger at `~/.purser/hub_identities.json`
  (`PURSER_HUB_LEDGER`, `off` to disable). Makes no request of its own.
- **Pre-download decisions.** Model-name rules, publisher/origin/signing
  rules, denylisted LFS content hashes and upstream `unsafe` verdicts are
  evaluated from Hub metadata; a resulting `FAIL`/`BLOCKED` ends the scan
  with no model file fetched (`metadata.preflight.decided`, files listed with
  format `not-downloaded`). Metadata never passes a model, and rules a
  signature or provenance file could change are left to the full scan when
  the repo lists one.
- **Hub repo ids and revisions are validated** before any request is made;
  a path-like value is rejected (`POST /v1/scan/huggingface` answers 422).
  That endpoint's 502 no longer includes the underlying exception text,
  which is logged server-side instead.
- **`purser recheck`.** Re-evaluates every approved digest against the
  policy's hash denylist and, for approvals from a Hub scan, against the
  Hub's current metadata for the recorded commit — no download (`--full`
  re-scans too). Reports `ok` / `revoke` / `attention` / `unverified`; exits
  1 when anything would be revoked; `--revoke` removes those digests from
  the approvals store (file or ConfigMap backend), and
  `--max-revocations N` removes none when more than `N` would go. A Hub
  outage, a signal that could not be gathered, or an approval with no
  recorded commit is `attention`, never `revoke`. An `--origin` /
  `--publisher` given to the approving scan is recorded in the approval
  note and replayed.
- **Known-bad model feed.** `denylist.feed: true` blocks content whose
  SHA-256 is on a feed of files the Hugging Face Hub's scanners marked
  `unsafe` and a second scanner corroborated — so a copy downloaded before a
  malicious repository was removed is still recognised, and `purser recheck`
  revokes an approval whose digest is added later. Vendored at
  `src/purser/data/known_bad_models.txt`, refreshed by `purser update-intel`
  (`PURSER_KNOWN_BAD`, `PURSER_KNOWN_BAD_URL`), grown by
  `scripts/harvest_known_bad.py` on a weekly reviewed PR
  (`known-bad-refresh.yml`, `make known-bad`). Off unless a policy opts in;
  `policies/strict.yaml` now does. Ships with three inert test-fixture
  hashes only: the first sweep found no other corroborated file. A sample of recent Hub activity, not a
  complete list.
- **Licence and lineage policy** (`licenses:` and `lineage:` blocks). Allow or
  block models by the licence their card declares and by the `base_model` a
  fine-tune, quantisation, adapter or merge names
  (`POLICY_LICENSE_BLOCKED`, `POLICY_LICENSE_UNKNOWN`,
  `POLICY_BASE_MODEL_BLOCKED`, `POLICY_BASE_MODEL_UNDECLARED`). Read from the
  Hub's card on `hf://` scans and decided before download; from `README.md`
  front matter for a scanned directory; or from the new `--license` flag.
  These are the publisher's claims and are not verified. The report carries
  them under `metadata.card`, the CycloneDX output as
  `purser:declared-license` / `purser:declared-base-model`. Example:
  `policies/permissive-licenses.yaml`.
- **Recheck and the identity record now work in a cluster.** Helm
  `admission.recheck.enabled` adds a CronJob that runs `purser recheck`
  against the approvals ConfigMap (revoking by default; a failed Job means
  something was revoked or the run errored) plus a `PurserRecheckFailed`
  alert. `PURSER_HUB_LEDGER_CONFIGMAP` (Helm `hf.identityLedger.enabled`)
  keeps the namespace-reuse record in a ConfigMap shared by every replica
  instead of a per-pod file. `purser recheck` also writes an
  `approval_recheck` audit record when `PURSER_AUDIT` is set.
- **Roadmap: "Beyond the Hub"** — the eight-item plan for adding value on top
  of what Hugging Face provides, with items 1–3 shipped here.
- **Docs: "Hugging Face already scans models. Why would we need Purser?"**
  (`docs/huggingface-already-scans.md`) — a sourced, gap-by-gap answer with a
  two-minute demo and an explicit list of what Purser does not do.

## [0.3.0] - 2026-08-02
### Changed
- **Repositioned as a model supply-chain control plane.** README, roadmap,
  package/CLI/API descriptions now lead with what differentiates Purser —
  policy + provenance + enforcement across CI and Kubernetes admission, with
  scanning as one signal input. No functional change; the never-execute
  guarantee and "clean scan ≠ safe" scope statements are unchanged.

### Added
- **Pluggable signal sources (`purser.signals`).** External intelligence about
  a scanned artifact now plugs into the policy engine as a first-class signal:
  findings land on a new `signal_findings` report channel, count toward the
  verdict, honor policy `rules:` overrides, and third-party sources register
  via the `purser.signals` entry-point group (a plugin that fails to load
  surfaces as a `SIGNAL_UNAVAILABLE` coverage-gap finding, never an error).
  Gates: `PURSER_SIGNALS=0` (all), `PURSER_SIGNAL_<NAME>=0` (per source),
  `PURSER_SIGNAL_TIMEOUT_SECONDS` (default 10).
- **HuggingFace upstream scan-verdict ingestion** (signal source
  `hf-verdicts`). Scans on the `-hf` path (`hf://` targets,
  `POST /v1/scan/huggingface`) also read the Hub's own scan results
  (`securityRepoStatus` via `?securityStatus=true`, per-scanner detail via
  `paths-info` — verified against the live API) — inheriting its picklescan /
  ClamAV / Protect AI / JFrog / VirusTotal scans — and surface upstream
  `unsafe` / `caution` as corroborating `HF_UPSTREAM_UNSAFE` (HIGH) /
  `HF_UPSTREAM_SUSPICIOUS` (MEDIUM) findings, with the flagging scanners
  recorded as evidence. An upstream `safe` verdict never downgrades Purser's
  own analysis, and plain local scans remain fully offline
  (regression-tested). Honors `HF_ENDPOINT` and `HF_TOKEN`.
- **Model-card / eval-attestation gate** (signal source `card-attestations`,
  opt-in via `PURSER_CARD_ATTESTATIONS=1`) — the first `purser-eval` slice,
  static by design. On hub scans it reads the declared model card and
  `model-index` eval results and reports their *absence* (`CARD_MISSING`,
  `CARD_NO_EVAL_RESULTS`, both LOW) so policy can require documented models
  (`rules: {id: CARD_MISSING, action: deny}` blocks them). Attestation
  presence is deliberately not a finding and never improves a verdict.
- **MITRE ATLAS technique tagging** (`core/atlas.py`, `PURSER_ATLAS=0` to
  disable). Findings carry `atlas:AML.T####` tags from a vendored rule-id →
  technique mapping (`data/atlas_map.yaml`): unsafe-artifact rules →
  AML.T0011, exfiltration → AML.T0025, deep gadget/stego → AML.T0018, plus
  the AML.T0010.003 supply-chain umbrella. Additive enrichment only — tags
  are appended so the metrics category (first tag) is unchanged.
- **Hub verdict-lookup caching** (`PURSER_SIGNAL_CACHE_TTL`, default 300 s).
  `hf-verdicts` lookups are cached per process: immutable 40-hex commit-sha
  revisions for the process lifetime, mutable refs for the TTL; failures and
  incomplete upstream scans are never cached, and cache hits return copies,
  never shared finding objects.
- **Loader-CVE mapping** (signal source `loader-cves`, **offline** — the
  first signal that runs on local scans). Maps the framework version an
  artifact itself declares — `keras_version` in `.keras`/`.h5`, or
  `transformers_version` in an HF `config.json` — to a vendored,
  **model-scoped** dataset of load-time vulnerabilities regenerated from
  **OSV.dev** (`scripts/refresh_loader_cves.py`: only tracked loader
  packages, only load-time CWEs — deserialization/code-exec/traversal/
  load-bombs; ReDoS-class noise filtered; 21 entries across Keras +
  transformers at import). One aggregated LOW `LOADER_CVE` advisory per
  file (matched CVEs in evidence + the `clear_at` version that clears every
  range) — no blanket per-format noise — stating that the loader, not the
  artifact, is exposed. Refresh cadence: `make loader-cves` +
  a weekly workflow (`loader-cve-refresh.yml`) that opens a human-reviewed
  PR with the filter's keep/skip report on drift; operators can point
  `PURSER_LOADER_CVES` at a fresher dataset without upgrading. Signals now
  run on every scan with per-source applicability (network sources still
  gate to hub scans; local scans still make zero network calls,
  regression-tested). Benchmarks pin `PURSER_SIGNALS=0` so published
  numbers keep measuring the static core.
- **`purser update-intel`** — end-user intel refresh without upgrading.
  Fetches the latest loader-CVE dataset over HTTPS (`PURSER_INTEL_URL`,
  default: the project repo; point at an internal mirror when air-gapped),
  schema-validates it (a bad fetch is rejected and the previous dataset
  stays), and installs to `~/.purser/` (`PURSER_INTEL_DIR`), which scans
  prefer over the vendored copy. Scans themselves never fetch; when the
  active dataset is >90 days old, table-format scans print a one-line
  `update-intel` hint. `--check` shows the active dataset's source, entry
  count, and age.
- **Known-bad denylist policy dimension** (`denylist:` block). Exact
  file-content SHA-256s, publisher globs, and repo/name globs that always
  `BLOCK` (`POLICY_DENYLIST_HASH` / `_PUBLISHER` / `_MODEL`), plus
  `denylist.files` — external hash-feed files re-read on every evaluation so
  a refreshed feed (remounted ConfigMap, synced IOC list) takes effect
  without a policy reload. The offline AV-signature analogue for model
  artifacts; generalizes the existing publisher/name blocklists with content
  hashes.
- **Scan→approve→admit loop** (`core/approvals.py`, opt-in
  `PURSER_AUTO_APPROVE=1`). Verdicts now populate the admission webhook's
  approved-digest list automatically: verdicts in
  `PURSER_AUTO_APPROVE_VERDICTS` (default `PASS`) approve each scanned file's
  SHA-256, and `FAIL`/`BLOCKED` revokes previously-approved digests. Two
  backends: a plain file (`PURSER_APPROVALS_PATH`, the exact format the
  webhook reads — GitOps it into the ConfigMap) or an in-cluster ConfigMap
  patched through the Kubernetes API with the pod's ServiceAccount (stdlib
  HTTP, no client dependency; Helm `admission.autoApprove.enabled` wires the
  env + a Role scoped to that one ConfigMap). Every action is surfaced in the
  report's `metadata.approvals` and audit log; store failures degrade to a
  recorded error, never a broken scan.
- **HuggingFace Space live demo** (`demo/hf-space/`, push-ready): Gradio app
  running the real scanner + policy engine on uploads or Hub repos, with
  upstream-verdict ingestion; deploy instructions in `DEPLOY.md`.
- **Launch + foundation docs:** a control-plane launch-post draft
  (`docs/launch-control-plane.md`) and a CNCF Sandbox application draft with
  explicit readiness gates (`docs/cncf-sandbox-application.md`).
- **Dataflow/taint analysis of bundled Python source.** A per-scope,
  intraprocedural taint pass catches trust-remote-code payloads assembled or
  resolved at runtime that a literal call-name match misses: a dangerous callable
  **aliased** to a variable then invoked (`sink = os.system; sink(cmd)` — formerly
  undetected), a callable **dynamically resolved** from a decoded / char-assembled
  name (`getattr(os, decoded)(...)`), and **deobfuscated data** flowing into a
  code-execution / os-command / native sink (`exec(b64decode(...))`). New findings
  `PY_DYNAMIC_CALL` and `PY_TAINTED_FLOW`. Analysis is per-scope (a name in one
  function can't taint a sibling's) and narrowed to the code-execution surface —
  verified to fire only twice over a 4,854-file real-Python corpus (both genuine
  `ctypes.WinDLL` aliases), and the benign model corpus is unaffected.
- **Detect protocol-0/1 (ASCII) pickles disguised under a structured-binary
  extension.** An ASCII pickle renamed `.onnx`/`.pb`/`.tflite`/`.pte`/`.pdmodel`
  is now confirmed with a `pickletools.genops` trial-parse and scanned as the
  pickle it is (previously only flagged as a format mismatch, not classified by
  payload). Real protobuf/flatbuffer models are never misrouted — they begin with
  field tags (`0x08`/`0x0a`) or a flatbuffer offset and must parse cleanly to a
  pickle `STOP` — verified 0 misroutes over the real-model corpus (incl. a 418 MB
  ONNX). Closes the corresponding adversarial-evasion residual (recall 16/16).

## [0.2.1] - 2026-07-28
### Fixed
- **Upload scans no longer block the event loop.** `POST /v1/scan/upload` is an
  async handler but ran the synchronous, CPU-bound `scan_target` inline, which
  stalled the single uvicorn worker for the whole scan — so `/metrics`,
  `/healthz`, and the liveness probe hung while a scan ran (a large scan could
  time out Prometheus scrapes and trip a pod restart), and the
  `purser_scans_in_progress` gauge could never be scraped as non-zero. The scan
  now runs via `run_in_threadpool`, keeping the loop responsive, making the
  in-flight gauge observable, and letting `PURSER_MAX_CONCURRENT_SCANS`
  genuinely gate concurrency. (`scan_path`, a sync `def`, was already offloaded
  by Starlette.) Guarded by a regression test that asserts `/metrics` responds
  mid-scan.

## [0.2.0] - 2026-07-27
### Added
- **Foundation readiness (roadmap #1).** Added a full **OpenSSF Best Practices** *passing*-criteria self-assessment (`docs/openssf-best-practices.md`) — every MUST mapped to in-repo evidence, two justified N/A; the badge is earned by the owner self-certifying at bestpractices.dev. Also a prepared **CNCF Landscape** entry (`docs/cncf-landscape-entry.md`), submission deferred until the landscape's traction/organization inclusion bar is met.
- **Validation benchmark corpus expanded to 75 real models** (roadmap #1). The benign negative set grew from 14 to **75 pinned HuggingFace models** — a broad architecture sweep (encoders, causal/seq2seq LMs, vision, audio, multimodal) across pickle / safetensors / ONNX / Keras incl. int8-quantized ONNX — re-measured at **0% FPR** (0/79), TPR 100%. `fetch_benign.py` now pins one representative ONNX per repo (primary + quantized) rather than every quantization variant, keeping the corpus CI-friendly.
- **Format breadth → ~35 identified formats.** New detection for **TorchServe `.mar`** (`MAR_HANDLER_CODE` — bundled `handler.py` runs on serve), **MLflow** `MLmodel` (`MLFLOW_PYFUNC_LOADER` — `python_function` loader/code runs on load), and **Caffe** `.prototxt`/`.caffemodel` (`CAFFE_PYTHON_LAYER` — `PythonLayer` runs at inference) — all real code-execution surfaces, so they get dedicated scanners. Plus data-only identification (policy-allowlist + exfil) for **NeMo `.nemo`**, **H2O MOJO**, **Darknet `.weights`**, **LightGBM** native, and **Torch7 `.t7`** (NeMo/MOJO archives recursed).
- **Per-format scanner depth** (roadmap #2): Keras scanning now flags **non-`Lambda` custom layers** — the model config is walked for layer classes whose `module` is outside the Keras/TF namespaces (v3) or that aren't builtin (legacy H5), i.e. layers that run external code on load (`KERAS_CUSTOM_LAYER`); works with or without h5py. A new **OpenVINO IR** scanner safely parses the `.xml` graph and flags DOCTYPE/entity declarations (XXE / entity-expansion) and references to host shared libraries or absolute paths (`OPENVINO_XXE`, `OPENVINO_EXTERNAL_REF`). **TF SavedModel** op coverage broadened to queue-based host file readers, and **CoreML** now flags the `CustomModel` backend (`COREML_CUSTOM_MODEL`, whole-model native code) in addition to custom layers. Verified 0% FPR over the real HuggingFace models. This completes roadmap #2 for what a static, no-load scanner can do — `declared`-vs-`reachable` dataflow (framework-load-dependent) is out of scope.
- **Sigstore verified-identity provenance** (`purser[sigstore]`): verify a model's Sigstore (Fulcio/Rekor) bundle — a `.sigstore.json` sidecar — **offline** against a vendored trust root, deriving a *verified external-root identity* (OIDC issuer + SAN) instead of the operator-asserted Ed25519 trust store. A verified identity satisfies `require_signed`; a new `identity` policy block pins allowed/blocked issuers + SAN globs. Covers cosign keyless and HuggingFace Sigstore-based model signing; signing stays external. `purser verify` reports the identity. Refresh the vendored root with `make sigstore-trust-root`. (Roadmap #2.)
- **base85 exfiltration decoding:** the exfil engine now decodes base85 (RFC 1924) blobs and re-analyzes them, alongside the existing base64/hex/base32 + one gzip/zlib layer. Flagged only when the decoded bytes resolve to a real URL/secret/code indicator, so base85's permissive alphabet doesn't raise the false-positive rate. Surfaced and then closed as a measured gap by the Phase-3 evasion suite.
- **Single-byte XOR de-obfuscation:** the exfil engine recovers single-byte-XOR-obfuscated endpoints/commands via a key-invariant delta-signature search (no brute force), confirming a contiguous printable run that contains a *structural* indicator (webhook/URL/code/private-key). Narrow-charset credential regexes are excluded from this path because they alias with quantized weight bytes; verified 0% false-positive rate over the real-model benchmark. Disable with `PURSER_EXFIL_XOR=0`.
- Helm chart: an optional **PrometheusRule** alert set (`metrics.prometheusRule.enabled`) — target-down, scan errors (incl. deep-companion unavailable), FAIL/BLOCKED spike, policy blocks, load-shedding, and auth-failure spikes, wired to the existing `/metrics` series.
- **TensorRT** engine recognition: `.engine`/`.plan`/`.trt` are now identified as a `tensorrt` format (data-only/opaque, like MXNet/GGML) so policy can allow/deny them and reports name them; the format-agnostic exfiltration scan runs over their bytes. Deep graph parsing remains a roadmap candidate.
- **Kubernetes admission webhook** (`purser.admission`, Helm `admission.enabled`): a `ValidatingAdmissionWebhook` that enforces image-digest pinning and approved-model digests at deploy time, closing the scan→deploy TOCTOU gap. Opt-in per namespace/pod, fail-closed by default, with a chart-generated + retained serving cert wired into the webhook `caBundle`.
- **Validation benchmark, Phases 2–4:** a peer-scanner head-to-head comparison (`benchmarks/compare.py` vs picklescan/ModelScan/Fickling/ModelAudit); a Phase-3 adversarial **evasion suite** (`benchmarks/evasion.py`) measuring evasion recall over techniques Purser claims to resist (spoofed extensions, nested archives, `STACK_GLOBAL`/`posix` pickles, encoded/obfuscated exfil) while reporting known-open residuals (packed-binary endpoints, protocol-0 ASCII pickle under a structured extension); regression-gate flags on `run.py` (`--min-tpr`/`--max-fpr`) and `evasion.py` (`--min-recall`); an expanded benign corpus; and a scheduled CI workflow (`benchmark.yml`) that fails on a detection drop, FPR rise, or evasion-recall regression. Published numbers in `benchmarks/README.md`.

## [0.1.3] - 2026-07-24
### Fixed
- Exfiltration false positives on binary/quantized weights: the secret and
  encoded-payload heuristics are now **entropy-gated** (a chance `hf_...` or hex
  run inside weight bytes no longer flags), the HuggingFace-token pattern is
  length-bounded, and `.cache/` directories are skipped. Surfaced by the new
  validation benchmark, where a benign quantized ONNX model was hard-failing.

### Performance
- Faster exfil scanning of large binaries: the secret and encoded-payload
  heuristics skip the short printable runs that cannot contain them (~30% faster
  on a 268 MB quantized ONNX; no detection change).

### Added
- A composite **GitHub Action** (`action.yml`) — `uses: purser-io/purser@<ref>` runs a scan and gates CI on the policy verdict.
- Ship a `py.typed` marker (PEP 561) so type checkers pick up Purser's type
  hints; add project URLs to the package metadata; `CITATION.cff`.

## [0.1.2] - 2026-07-23
### Fixed
- **Resist extension/name disguise.** Magic bytes now beat a spoofed extension:
  a protocol-2+ pickle renamed `model.onnx` / `weights.pb` is detected and
  scanned as the pickle it is (previously a silent PASS), and directory walks
  magic-sniff files hidden under doc/config extensions (e.g. a pickle named
  `README.md`) instead of skipping by name. Real safetensors are disambiguated
  so they are not misrouted.

### Added
- `demo/` directory — a block-China origin policy, a stdlib sample-model
  generator, and a walkthrough README for trying the CLI.

## [0.1.1] - 2026-07-19
### Added
- **PyPI publishing.** The release pipeline builds the sdist + wheel and
  publishes via OIDC Trusted Publishing; the distributions are attached to the
  GitHub Release.

### Changed
- Container images and the Helm chart are public on GHCR; README and site
  install instructions use `pip install purser` and the published images.

## [0.1.0] - 2026-07-19
### Added
- Initial release: static malicious-code and data-exfiltration scanning across
  the major model formats; policy engine (severity / format / publisher / name /
  country-of-origin); Ed25519 signed provenance with a trust store; REST API and
  CLI; Prometheus metrics and an audit log; optional deep-analysis companion;
  digest-pinned Wolfi container images, kustomize manifests, and a Helm chart.

[0.4.1]: https://github.com/purser-io/purser/releases/tag/v0.4.1
[0.4.0]: https://pypi.org/project/purser/0.4.0/
[0.3.0]: https://github.com/purser-io/purser/releases/tag/v0.3.0
[0.2.1]: https://github.com/purser-io/purser/releases/tag/v0.2.1
[0.2.0]: https://github.com/purser-io/purser/releases/tag/v0.2.0
[0.1.3]: https://github.com/purser-io/purser/releases/tag/v0.1.3
[0.1.2]: https://github.com/purser-io/purser/releases/tag/v0.1.2
[0.1.1]: https://github.com/purser-io/purser/releases/tag/v0.1.1
[0.1.0]: https://github.com/purser-io/purser/releases/tag/v0.1.0
