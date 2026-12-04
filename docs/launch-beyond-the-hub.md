# Hugging Face scans your models. It doesn't decide for you.

*Launch post for Purser 0.4 (published with the
[v0.4.1 release](https://github.com/purser-io/purser/releases/tag/v0.4.1)).
Every command below was run with `purser 0.4.1` from PyPI against the live
Hub on 2026-12-04. Hub state changes, so your output may differ.*

---

The Hugging Face Hub runs five scanners over every upload: a pickle-import
check, ClamAV, Protect AI Guardian, JFrog and VirusTotal. That is a lot of
free detection, and it is the first thing people say when they hear about a
model security tool: *the Hub already scans, why would I need anything else?*

It is a fair question. The answer is that a scan result is not a decision.

## What the Hub does with a verdict

It shows a badge on the web page. Then it serves the file.

```console
$ curl -sI https://huggingface.co/mcpotato/42-eicar-street/resolve/main/danger.dat | head -1
HTTP/2 307
```

`mcpotato/42-eicar-street` is the Hub's own demonstration repository of
files its scanners flag as unsafe. `from_pretrained`, `hf download`, `git
clone` and every CI job that pulls a model never see the badge. Nothing
blocks the download, nothing stops a pod from loading it, and nobody tells
you when a model you deployed last month gets flagged today.

That is not a criticism of the Hub. A public registry cannot know your
policy. But it means the verdict has to be picked up and enforced somewhere
on your side, and that is the part Purser 0.4 fills in.

## 1. Decide before downloading

Purser now asks the Hub for a repository's metadata first: the commit it is
about to fetch, the Hub's own verdicts, the declared licence and base model,
and the SHA-256 of every large file. If that already fails your policy, it
stops. No model byte is fetched.

```console
$ purser scan hf://mcpotato/42-eicar-street
Target: hf://mcpotato/42-eicar-street
Revision: 8fb61c4d511e9aaff0ea55396a124aa292830efc (moving ref `main` — pin with
--revision 8fb61c4d511e9aaff0ea55396a124aa292830efc)
Decided before download: 9 file(s) listed, none fetched
Files scanned: 0    Duration: 0.19s
  HIGH    HF_UPSTREAM_UNSAFE      ... flag `model_broken_X.pkl` as unsafe
  HIGH    HF_UPSTREAM_UNSAFE      ... flag `danger.dat` as unsafe
  HIGH    HF_UPSTREAM_UNSAFE      ... flag `eicar_test_file` as unsafe
  MEDIUM  HF_UPSTREAM_SUSPICIOUS  ... flag `build_pickles.py` as caution
Verdict: FAIL
```

(Output abridged: the findings are a table in the real thing.)

Metadata can only fail a model, never pass it. Anything that is not already
blocked is downloaded and scanned by Purser's own static scanner, which reads
bytes and opcodes and never loads the model.

## 2. Know which bytes you approved

`main` is a branch. A scan of `org/model` today says nothing about what
`org/model` returns tomorrow. Every Hub scan now resolves the revision to a
commit, downloads that exact commit, and records it in the report and in the
approval.

Names are not identities either. In September 2025 Unit 42 showed that a
deleted or transferred Hub namespace can be registered again and made to
serve a different model at the same `org/model` path. Purser records the
Hub's repository id the first time it sees a repo, and fails with
`HF_NAMESPACE_REUSED` if a different repository later shows up under that
name. This is trust on first use: it protects you from the day you start
using it, not retroactively.

## 3. Re-check what you already approved

An approval is a point-in-time decision. `purser recheck` walks the
approvals store and asks, for every approved digest, whether it would still
be approved today: against the current policy, the current hash denylist,
and the Hub's current verdicts for the commit that was approved. It needs no
download. `--revoke` removes what no longer passes, and the Kubernetes
admission webhook stops admitting pods that reference it.

The Helm chart ships this as a CronJob, with an alert when it fails.

## 4. Remember what was taken down

When the Hub removes a malicious repository, the files are gone from the
Hub and still on the disks of everyone who downloaded them. Purser now ships
a feed of SHA-256 digests of files the Hub's scanners flagged as unsafe,
kept only when a second scanner agrees. A policy opts in with
`denylist.feed: true`.

Today the feed is nearly empty, and that should be said plainly: it ships
with three inert test-fixture hashes, because the first sweep of 1,200
recently modified repositories found no other file that a second scanner
corroborated. The Hub has no query for "all flagged files", so the feed
grows from a weekly sweep. What ships in 0.4 is the mechanism; absence
from the list means nothing.

## 5. Policy on what the model says about itself

Two new policy blocks cover questions security scanners do not ask:

```yaml
licenses:
  mode: allowlist
  list: [apache-2.0, mit, bsd-*]
  unknown: deny
lineage:
  mode: blocklist
  base_models: ["*abliterated*", "*uncensored*"]
```

`facebook/musicgen-small` is blocked by the first on its declared
`cc-by-nc-4.0` licence, before download. The second blocks fine-tunes and
quantisations that declare a blocked model as their base.

Both read the model card, which the publisher writes. They catch honest
declarations and missing ones. They do not catch a publisher who lies.

## What this does not do

- It does not make an unsafe model safe, and it does not evaluate model
  behaviour. Purser reads files; it never runs them.
- Pre-download decisions rely on metadata the Hub serves. Files stored
  outside LFS have no published SHA-256, so the hash denylist cannot match
  them until they are downloaded.
- The Hub's scan status is often incomplete. Many long-standing repositories
  report `scansDone: false`; Purser reports that as a warning rather than
  treating silence as a pass.
- Namespace-reuse detection knows nothing about what happened before its
  first scan of a repo.

The longer, gap-by-gap version is in
[Hugging Face already scans models. Why would we need Purser?](huggingface-already-scans.md)

## Try it

```console
pip install 'purser[hf]'
purser scan hf://mcpotato/42-eicar-street

curl -sO https://raw.githubusercontent.com/purser-io/purser/v0.4.1/policies/permissive-licenses.yaml
purser scan hf://facebook/musicgen-small --policy permissive-licenses.yaml
```

Container images and the Helm chart are `0.4.1` (0.4.0 was published to PyPI
only). Purser is Apache-2.0:
<https://github.com/purser-io/purser>.
