# Configuring a Policy

**Audience:** anyone who wants to control which models Purser allows. No
security background needed. A *policy* is a short YAML file with your team's
rules — like "only allow safe file types" or "block models from these sources."

If there's no policy, Purser still scans and flags dangerous content; a
policy adds **your** rules on top and decides pass/fail.

---

## Fastest start

1. Copy an example from [`policies/`](../policies/) — `default.yaml` (lenient),
   `strict.yaml`, `allowlist-us-eu.yaml`, or `signed-only.yaml`.
2. Check it's valid:
   ```bash
   purser policy-check my-policy.yaml
   ```
3. Use it in a scan:
   ```bash
   purser scan ./model --policy my-policy.yaml
   ```

That's it. Everything below is how to customize the rules.

---

## The one idea to understand: allowlist vs blocklist

Several settings use a **mode**. It has three values:

| Mode | Meaning |
|---|---|
| `off` | This rule is not applied. |
| `blocklist` | Everything is allowed **except** the things you list. |
| `allowlist` | **Only** the things you list are allowed; everything else is blocked. |

- Use **blocklist** to ban a few specific bad things ("block pickle files").
- Use **allowlist** to permit only a known-good set ("only these file types").
  Allowlist is stricter and safer, but remember: **anything you forget to list
  gets blocked.**

---

## The settings

### 1. How strict to be — `fail_on`

Sets the point at which findings make a scan **FAIL**. Findings have a severity:
`INFO` < `LOW` < `MEDIUM` < `HIGH` < `CRITICAL`.

```yaml
fail_on:
  severity: HIGH      # anything HIGH or worse fails the scan
```

Use `HIGH` for a sensible default; `MEDIUM` to be stricter; `CRITICAL` to only
fail on the most serious findings.

### 2. Which file types are allowed — `formats`

Controls "model types." Some formats (like `pickle`) can carry code; others
(like `safetensors`) can't.

```yaml
formats:
  mode: allowlist
  list: [safetensors, gguf, onnx]     # only these are allowed
```

**When to use:** allowlisting the safe formats (`safetensors`, `gguf`, `onnx`) is
the single most effective rule you can set — it side-steps the whole class of
code-in-model attacks.

<details>
<summary>Valid format names</summary>

`pickle`, `pytorch`, `pytorch_legacy`, `pt2`, `executorch`, `joblib`, `numpy`,
`keras_h5`, `keras_v3`, `tf_savedmodel`, `tflite`, `tfjs`, `onnx`,
`safetensors`, `gguf`, `ggml`, `coreml`, `skops`, `flax_msgpack`, `paddle`,
`mxnet`, `openvino`, `pmml`, `gbm_native`, `tensorrt`, `mar`, `mlflow`, `caffe`,
`nemo`, `darknet`, `lightgbm`, `h2o_mojo`, `torch7`, `python_source`, `hf_config`.
</details>

### 3. Country of origin — `origin`

Restrict models by the country they come from (two-letter codes like `US`,
`CN`, `FR`).

```yaml
origin:
  mode: blocklist
  countries: [CN, RU, KP, IR]
  unknown_origin: warn        # what to do when the country is unknown
  require_signed: false       # see "trust" below
```

- `unknown_origin` can be `allow`, `warn`, or `deny`.
- Where does the country come from? In order: a **verified signature** →
  the `--origin` flag → a `provenance.yaml` file next to the model → a built-in
  lookup of ~70 known publishers. See the country database with
  `purser origins`.

> **Important:** without signing (below), the country is a *claim*, not proof.
> For a real guarantee, add `require_signed: true`.

### 4. Trust — `require_signed`

Set inside `origin`. When `true`, a model must carry a valid cryptographic
signature from a key your team trusts, or it is **BLOCKED**.

```yaml
origin:
  require_signed: true
```

This is what turns country-of-origin from a label into an enforced rule. Setup
is in the [DevSecOps guide](devsecops-gitlab.md#step-7--enforce-trusted-models-optional-advanced).

**Verified signer identity — `identity`.** When a model carries a verified
**Sigstore** (Fulcio/Rekor) bundle, its signer identity — the OIDC issuer and
subject (SAN) — is checked against an allow/blocklist, and a verified identity
also satisfies `require_signed`.

```yaml
identity:
  mode: allowlist            # off | allowlist | blocklist
  issuers: ["https://token.actions.githubusercontent.com"]
  identities: ["https://github.com/purser-io/*"]   # SAN globs
```

Needs the `purser[sigstore]` extra; verification is offline against a vendored
trust root. See
[Verified identity via Sigstore](../README.md#verified-identity-via-sigstore-external-trust-root).

### 5. Who published it — `publishers`

Block or allow by publisher (e.g. a Hugging Face organization).

```yaml
publishers:
  blocked: [evilcorp]     # never allow these publishers
  allowed: []             # if non-empty, ONLY these are allowed
```

### 6. Block by model name — `models`

Block or allow specific models by name pattern (`*` matches anything). Matches
against the model's repo id (e.g. `org/name`) and the file/folder name.

```yaml
models:
  mode: blocklist
  patterns:
    - "evilcorp/*"          # any model from this org
    - "*-backdoor"          # any name ending in -backdoor
    - "known-bad-model"     # one exact model
```

For a local file, tag it so the rule can match: `purser scan ./m.pkl
--repo-id org/name`.

### 7. Size limit — `max_file_size_mb`

```yaml
max_file_size_mb: 51200     # 0 (default) = no limit
```

Flags unusually large files. Useful for catching junk or zip-bomb-style files.

### 8. Fine-tuning individual findings — `rules`

Change how one specific finding is treated. Each finding has an ID (shown in
scan output, e.g. `PICKLE_UNKNOWN_IMPORT`).

```yaml
rules:
  - id: PICKLE_UNKNOWN_IMPORT
    action: deny            # deny | warn | ignore
```

- `deny` — always block if this finding appears.
- `warn` — downgrade it so it won't fail the scan.
- `ignore` — hide it entirely (use sparingly).

**Signal findings tune the same way.** Findings from
[signal sources](../README.md#signal-sources-upstream-intelligence) — external
intelligence about the model — go through the same `rules:` overrides:

| Finding ID | Comes from | Default |
|---|---|---|
| `HF_UPSTREAM_UNSAFE` | HuggingFace's own scanners flagged a file *(`hf://` scans)* | HIGH (fails) |
| `HF_UPSTREAM_SUSPICIOUS` | upstream "caution"-level flag *(`hf://` scans)* | MEDIUM |
| `HF_NAMESPACE_REUSED` | the repo id now points at a different repository than the one first scanned *(`hf://` scans)* | HIGH (fails) |
| `HF_REPO_REDIRECTED` | the repo was renamed or moved; you are using its old id *(`hf://` scans)* | LOW |
| `HF_REVISION_UNPINNED` | scanned `main` or a tag instead of a commit *(needs `PURSER_HF_REQUIRE_PINNED=1`)* | LOW |
| `CARD_MISSING` | model has no model card *(needs `PURSER_CARD_ATTESTATIONS=1`)* | LOW |
| `CARD_NO_EVAL_RESULTS` | card declares no eval results *(same opt-in)* | LOW |
| `LOADER_CVE` | the artifact declares a framework version with a known load-time CVE *(offline; any scan)* | LOW |
| `SIGNAL_UNAVAILABLE` | a signal couldn't be fetched (coverage gap) | LOW |

On `hf://` scans, anything in this table that already fails or blocks is
decided **before the model is downloaded**, as are model-name, publisher,
origin, signing, licence, lineage and hash-denylist rules. See
[Hub scans](../README.md#hub-scans-pinned-decided-early-re-checked).

To **require pinned Hub revisions**, set `PURSER_HF_REQUIRE_PINNED=1` and add:

```yaml
rules:
  - id: HF_REVISION_UNPINNED
    action: deny        # hf://org/model without --revision <commit> is BLOCKED
```

For example, to **require documented models** — block anything without a model
card (with the attestation gate enabled and scanning via `hf://`):

```yaml
rules:
  - id: CARD_MISSING
    action: deny
```

### 9. Known-bad list — `denylist`

Block specific *things you already know are bad*, regardless of what the scan
finds: exact file contents (SHA-256), publishers, or model names. Any match is
always **BLOCKED**.

```yaml
denylist:
  hashes:                     # exact file-content digests
    - "sha256:0123abcd…"      #   (64 hex chars; sha256: prefix optional)
  publishers: ["evil-*"]      # publisher patterns
  models: ["*/nullif-ai*"]    # model/repo name patterns
  files:                      # extra hash lists in separate files —
    - /feeds/known-bad.txt    #   one digest per line, `#` comments OK
  feed: true                  # also use Purser's known-bad model feed
```

The `files:` entries are re-read **every scan**, so you can refresh a shared
known-bad list (like antivirus signatures) without touching the policy: drop
in the new file and the next scan uses it. Good sources to populate it from:
Hugging Face `unsafe` verdicts you've confirmed, incident response, or your
security team's curation.

**`feed: true` — Purser's known-bad model feed.** Hugging Face removes
malicious repositories, and the warning disappears with them: a copy
downloaded earlier looks clean from then on. The feed keeps the SHA-256 of
files the Hub's scanners marked `unsafe` (and a second scanner confirmed), each
with the repository and commit where it was seen. It ships with Purser and
refreshes without an upgrade:

```bash
purser update-intel            # also fetches the latest feed
purser update-intel --check    # what is active, and how old
```

A match is **BLOCKED** like any other denylist hash, and the finding says where
the file was seen. Two things to know:

- It **starts nearly empty**. As of 0.4.0 it holds only three inert
  test-fixture hashes: the first sweep (1,200 recently modified
  repositories, 2026-12-03) found no other file that a second scanner
  corroborated. Add your own hashes with `denylist.hashes` or
  `denylist.files`.
- It is a **sample, not a complete list**. Hugging Face offers no way to list
  flagged files, so the feed grows from weekly sweeps of recently changed
  repositories. A file not on it has not been cleared.
- It can contain **false positives**: it records what scanners flagged. If it
  blocks something you trust, leave `feed` off and copy the lines you want into
  your own `files:` list instead (same format).

### 10. Licence — `licenses`

Allow or block models by the licence their model card **declares**.

```yaml
licenses:
  mode: allowlist             # off | allowlist | blocklist
  list: [apache-2.0, mit, "bsd-*"]   # Hugging Face licence ids; * wildcards OK
  unknown: deny               # allow | warn | deny — the card states no licence
```

- `allowlist` — every licence the card lists must be on your list. A model
  listing two licences is blocked if either is missing from it.
- `blocklist` — any listed licence that matches is **BLOCKED**
  (for example `["*-nc-*", "agpl-*"]` for non-commercial and AGPL terms).
- Where does the licence come from? The model card's `license:` field: from
  Hugging Face for `hf://` scans (**decided before the model is downloaded**),
  from `README.md` when you scan a folder, or from `--license apache-2.0` for a
  file you know the terms of.

> **Important:** this is what the publisher *wrote*, not a legal finding.
> Purser cannot tell whether the stated licence is correct, or whether the
> weights inherit stricter terms from the model they were derived from. Use it
> to keep out models whose stated terms you cannot accept, and keep your legal
> review for the ones that get through.

### 11. Where it was derived from — `lineage`

Fine-tunes, quantisations, adapters and merges usually name the model they
started from (`base_model:` in the card). This rule checks that name.

```yaml
lineage:
  mode: allowlist             # off | allowlist | blocklist
  base_models:                # repo-id patterns
    - "meta-llama/*"
    - "mistralai/*"
  undeclared: allow           # allow | warn | deny — the card names no base
```

- `allowlist` — a model that names a base must name one from your list. This
  is how you say "third-party quantisations are fine, but only of models from
  publishers we have vetted".
- `blocklist` — block anything derived from a matching base, e.g.
  `["*abliterated*", "*uncensored*"]`.
- `undeclared: allow` (the default) leaves original models alone. Set `deny`
  only if everything you use is meant to be a derivative.

Only the base the card names is checked, one level: Purser does not follow the
chain further back, and it cannot confirm the weights really came from there.

A ready-made example with both rules is
[`policies/permissive-licenses.yaml`](../policies/permissive-licenses.yaml).

---

## What the scan decides

Your policy produces one **verdict**, which also sets the command's exit code
(handy for CI):

| Verdict | Meaning | Exit code |
|---|---|:---:|
| PASS | No concerns. | 0 |
| WARN | Minor findings only. | 0 |
| FAIL | A finding at/above your `fail_on` severity. | 1 |
| BLOCKED | A rule rejected it — format / origin / publisher / name / signing / identity / denylist, or a `rules:` entry with `action: deny`. | 2 |
| ERROR | Couldn't scan (bad path, etc.). | 3 |

---

## Ready-made recipes

**A. Gentle default (good for getting started / CI warnings):**
```yaml
version: 1
name: gentle
fail_on:
  severity: HIGH
```

**B. Strict (block code-carrying formats, fail on medium+):**
```yaml
version: 1
name: strict
fail_on:
  severity: MEDIUM
formats:
  mode: allowlist
  list: [safetensors, gguf, onnx]
models:
  mode: blocklist
  patterns: ["*-backdoor"]
```

**C. Trusted only (US/EU, signed, safe formats):**
```yaml
version: 1
name: trusted-only
fail_on:
  severity: HIGH
formats:
  mode: allowlist
  list: [safetensors, gguf, onnx]
origin:
  mode: allowlist
  countries: [US, CA, GB, FR, DE, NL, SE, IE, IL, JP, KR, AU, NZ]
  unknown_origin: deny
  require_signed: true
```

---

## Common mistakes

- **Allowlist blocks something you wanted.** Remember allowlist blocks anything
  not listed. Add the missing format/country/name, or switch to blocklist.
- **Turning a rule "off".** Write `mode: off` — but note plain `off` in YAML can
  be read as a boolean; Purser handles that, so both work.
- **Empty allowlist/blocklist patterns.** If you set `models.mode` you must give
  at least one pattern, or the policy is rejected.
- **Expecting country rules to be proof.** They're advisory unless you set
  `require_signed: true`.
- **Not validating.** Always run `purser policy-check my-policy.yaml` before
  shipping — it catches typos and prints the effective settings.

---

## Full annotated reference

```yaml
version: 1
name: example                 # a label for this policy

fail_on:
  severity: HIGH              # INFO | LOW | MEDIUM | HIGH | CRITICAL

formats:
  mode: allowlist            # off | allowlist | blocklist
  list: [safetensors, gguf, onnx]

origin:
  mode: blocklist            # off | allowlist | blocklist
  countries: [CN, RU]        # ISO 3166-1 alpha-2 codes
  unknown_origin: warn       # allow | warn | deny
  require_signed: false      # true = must be validly signed

publishers:
  blocked: [some-org]
  allowed: []                # non-empty => only these allowed

identity:                    # verified Sigstore signer identity
  mode: off                  # off | allowlist | blocklist
  issuers: []                # OIDC issuers (globs ok)
  identities: []             # SAN globs

models:
  mode: blocklist            # off | allowlist | blocklist
  patterns: ["evilcorp/*"]   # glob, case-insensitive

denylist:                    # known-bad list — any match is BLOCKED
  hashes: []                 # exact file SHA-256s ("sha256:" prefix optional)
  publishers: []             # publisher globs
  models: []                 # model/repo name globs
  files: []                  # external hash-list files, re-read every scan
  feed: false                # true = also use Purser's known-bad model feed

licenses:                    # the licence the model card declares
  mode: off                  # off | allowlist | blocklist
  list: []                   # licence ids, globs ok (e.g. "bsd-*")
  unknown: warn              # allow | warn | deny — no licence declared

lineage:                     # the base model the card declares
  mode: off                  # off | allowlist | blocklist
  base_models: []            # repo-id globs (e.g. "meta-llama/*")
  undeclared: allow          # allow | warn | deny — no base declared

max_file_size_mb: 0          # 0 = unlimited

rules:                       # per-finding overrides
  - id: PICKLE_UNKNOWN_IMPORT
    action: warn             # deny | warn | ignore
```

---

## Where to go next

- Set this up in a pipeline: [DevSecOps + GitLab guide](devsecops-gitlab.md).
- Understand scan results: [Data scientist guide](data-scientists.md).
- Full option list: [main README](../README.md#policy-engine).
