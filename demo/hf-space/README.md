---
title: Purser — Model Supply-Chain Control Plane
emoji: ⚓
colorFrom: blue
colorTo: indigo
sdk: gradio
sdk_version: "6.15.0"
app_file: app.py
pinned: false
license: apache-2.0
short_description: Scan a model file or HF repo; policy renders the verdict
---

# Purser — live demo

[Purser](https://github.com/purser-io/purser) is the open-source **model
supply-chain control plane**: policy, provenance, and enforcement for ML model
artifacts. This Space runs the real scanner + policy engine on whatever you
give it:

- **Upload a model file** (pickle, PyTorch, Keras, ONNX, safetensors, GGUF, …)
  — nothing is ever deserialized or executed; analysis is byte/opcode-level.
- **Scan a Hub repo** by id. Purser first asks the Hub for the repo's
  metadata: which commit it is about to look at, the Hub's own scan verdicts,
  the declared licence and base model. If that already fails the policy
  (try `mcpotato/42-eicar-street`), it stops there and **downloads nothing**.
  Otherwise it downloads that exact commit and scans every file
  (try `prajjwal1/bert-tiny`).

The verdict (`PASS` / `WARN` / `FAIL` / `BLOCKED`) comes from the policy you
pick in the dropdown: a few small examples, including a licence allowlist and
a block on abliterated models and their derivatives. In real deployments the
policy is a YAML file you own (origin/publisher/format allowlists,
`require_signed`, licences, a known-bad hash feed, rule overrides) and the
same verdict gates CI and Kubernetes admission.

The Hub already scans uploads; what it does not do is decide, enforce or
remember. The gap-by-gap comparison is in
[Hugging Face already scans models. Why would we need Purser?](https://github.com/purser-io/purser/blob/main/docs/huggingface-already-scans.md)

> A clean scan means "clear of known malicious content," not "certified safe" —
> see the [security model](https://github.com/purser-io/purser#security-model).
