"""What a model declares about itself: licence and lineage.

Two facts from the model card's YAML front matter drive policy:

    license       the licence id(s) the publisher declares ("apache-2.0", ...)
    base_model    the model(s) this one says it was derived from, with an
                  optional relation (finetune / quantized / adapter / merge)

Sources, most specific first:

  1. the Hub's parsed card for the scanned commit (`cardData`, plus the
     `license:` / `base_model:` tags) — available before any download;
  2. the `README.md` front matter in a scanned directory — so a local copy
     or a model from another registry is covered offline;
  3. an explicit licence passed by the caller (`--license`).

These are **claims by the publisher**. Purser reads them; it cannot verify
that the weights really derive from the named base model or that the licence
is the one that legally applies. A licence policy is a way to keep models
whose *stated* terms you cannot accept out of your environment — it catches
the honest majority and the careless, not someone who lies in a model card.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

# Front matter is a few hundred bytes of YAML. Cap what is read and parsed so
# a hostile README cannot be used to exhaust memory.
_MAX_FRONT_MATTER_BYTES = 64 * 1024

_RELATIONS = {"finetune", "quantized", "adapter", "merge"}


@dataclass
class CardFacts:
    licenses: list[str] = field(default_factory=list)
    base_models: list[str] = field(default_factory=list)
    relation: str | None = None
    source: str = "none"              # hub | readme | explicit | none

    def to_dict(self) -> dict[str, Any]:
        return {"licenses": self.licenses, "base_models": self.base_models,
                "base_model_relation": self.relation, "source": self.source}


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    return [str(v).strip() for v in value
            if isinstance(v, (str, int, float)) and str(v).strip()]


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def from_card_data(card: Any, tags: Any = None, source: str = "hub") -> CardFacts:
    """Facts from parsed front matter (and, for the Hub, its derived tags)."""
    card = card if isinstance(card, dict) else {}
    licenses = [x.lower() for x in _as_list(card.get("license"))]
    # `license: other` points at a custom licence named separately.
    custom = _as_list(card.get("license_name"))
    if custom and "other" in licenses:
        licenses += [x.lower() for x in custom]
    base_models = _as_list(card.get("base_model"))
    relation = card.get("base_model_relation")
    relation = str(relation).lower() if isinstance(relation, str) else None

    # Hub tags repeat the same facts: `license:mit`, `base_model:org/name`,
    # `base_model:quantized:org/name`. Use them only to fill gaps.
    for tag in _as_list(tags):
        key, _, rest = tag.partition(":")
        if key == "license" and rest and not licenses:
            licenses.append(rest.lower())
        elif key == "base_model" and rest:
            head, _, tail = rest.partition(":")
            if head in _RELATIONS and tail:
                relation = relation or head
                rest = tail
            if not _as_list(card.get("base_model")):
                base_models.append(rest)
    facts = CardFacts(_dedupe(licenses), _dedupe(base_models), relation, source)
    if not (facts.licenses or facts.base_models):
        facts.source = "none"
    return facts


def front_matter(text: str) -> dict[str, Any]:
    """The YAML front matter of a model card, or {} if there is none."""
    if not text.startswith("---"):
        return {}
    lines = text.splitlines()
    for i, line in enumerate(lines[1:], start=1):
        if line.strip() == "---":
            try:
                doc = yaml.safe_load("\n".join(lines[1:i]))
            except yaml.YAMLError:
                return {}
            return doc if isinstance(doc, dict) else {}
    return {}


def from_directory(target: Path) -> CardFacts:
    """Facts from `README.md` at the root of a scanned directory. Never raises."""
    # Resolve first, then require the card to sit inside the scanned
    # directory: a `README.md` symlink must not make the gate read (and
    # report facts from) a file somewhere else.
    root = os.path.realpath(str(target))
    readme = os.path.realpath(os.path.join(root, "README.md"))
    if not readme.startswith(root + os.sep) or not os.path.isfile(readme):
        return CardFacts()
    try:
        with open(readme, "rb") as fh:
            raw = fh.read(_MAX_FRONT_MATTER_BYTES)
    except OSError:
        return CardFacts()
    try:
        return from_card_data(front_matter(raw.decode("utf-8", "replace")),
                              source="readme")
    except Exception:
        return CardFacts()


def resolve(target: Path | None = None, hub_card: Any = None, hub_tags: Any = None,
            explicit_license: str | None = None) -> CardFacts:
    """Combine the sources. An explicit licence overrides a declared one."""
    facts = CardFacts()
    if hub_card is not None or hub_tags is not None:
        facts = from_card_data(hub_card, hub_tags, source="hub")
    if facts.source == "none" and target is not None:
        facts = from_directory(target)
    if explicit_license:
        facts.licenses = _dedupe(
            [x.strip().lower() for x in explicit_license.split(",") if x.strip()])
        facts.source = "explicit"
    return facts
