# Deploying the Purser Space

The Space is push-ready: a Gradio app whose `README.md` frontmatter is the
Space config. One-time setup (needs a HuggingFace account + a write token):

```bash
pip install huggingface_hub
hf auth login                          # or set HF_TOKEN

# create the Space (once) — pick the org/name you want public
hf repo create purser-io/purser --repo-type space --space_sdk gradio

# push the app files to it (exclude local build junk)
cd demo/hf-space
hf upload purser-io/purser . . --repo-type space --exclude "__pycache__/*" --exclude "DEPLOY.md"
```

The Space builds from `requirements.txt` (Purser comes from PyPI — no source
copy to keep in sync) and serves `app.py`. Free CPU hardware is enough.

Maintenance notes:

- **Hosting needs a paid plan or an org.** As of 2026-12-04 there is no
  `purser-io` organisation on Hugging Face, and creating a Gradio Space under
  a personal free account is refused ("hosting Gradio and Docker Spaces on
  free cpu-basic requires a PRO subscription"). Create the org or upgrade the
  account first, then use that namespace in the commands above.
- **Publish after the release, not before.** `app.py` imports the Hub scan
  path added in purser 0.4.0, and `requirements.txt` requires `purser>=0.4.0`
  from PyPI. Pushed before 0.4.0 is on PyPI, the Space fails to build.
- **Version bumps:** the requirement floats above that floor, so a factory
  reboot of the Space picks up new releases; pin exactly if demo stability
  matters more than freshness.
- **Limits:** uploads capped at 200 MB and repos at 500 MB in `app.py` —
  Spaces run on small shared CPUs; the caps keep scans interactive. The repo
  size is read from Hub metadata, so an oversized repo is refused before
  anything is downloaded.
- **Identity record off.** The app sets `PURSER_HUB_LEDGER=off`: a
  trust-on-first-use record on an ephemeral, shared Space disk would mislead.
- **Smoke test after each push:** `mcpotato/42-eicar-street` must return
  FAIL with "decided before download"; `prajjwal1/bert-tiny` must download
  and scan.
- **No secrets needed.** Public repos only; private-repo scanning would need
  an `HF_TOKEN` Space secret and is deliberately not part of the public demo.
