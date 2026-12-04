"""HuggingFace Hub repository metadata, fetched without downloading the model.

One call —

    GET {hub}/api/models/{repo}[/revision/{rev}]?securityStatus=true&blobs=true

— returns everything Purser needs to make decisions *before* a single model
byte is fetched (response shape verified against the live API, 2026-12-03):

    sha                 the commit the requested revision resolves to
    _id, createdAt      the repository's identity (a re-registered namespace
                        gets a new `_id` and a new `createdAt`)
    id                  the canonical repo id (differs from the requested id
                        when the Hub redirected a renamed/transferred repo)
    siblings[]          every file: path, size, and for LFS files the SHA-256
    cardData, tags      the declared licence and base model (core.card)
    securityRepoStatus  the Hub's own scan verdicts

Stdlib only (no `huggingface_hub` dependency), so the metadata path works in
the core image too. Honors ``HF_ENDPOINT`` and ``HF_TOKEN``. Network happens
only on the Hub scan path; local scans never reach this module.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from purser.core.env import env_get

DEFAULT_ENDPOINT = "https://huggingface.co"

_COMMIT_SHA = re.compile(r"^[0-9a-f]{40}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_REVISION = re.compile(r"^[A-Za-z0-9][\w.\-/]{0,254}$")
_REPO_ID = re.compile(r"^[A-Za-z0-9][\w.\-]*(?:/[A-Za-z0-9][\w.\-]*)?$")

# A repo listing is JSON metadata, never model bytes. Cap it anyway so a
# hostile or broken endpoint cannot make the gate buffer without bound.
_MAX_BODY_BYTES = 64 * 1024 * 1024


class HubError(RuntimeError):
    """The Hub metadata call failed. `status` is the HTTP code when known."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status

    @property
    def gone(self) -> bool:
        """The repo/revision is not there (the Hub answers 401 for a missing
        repo to an anonymous caller, 404 otherwise)."""
        return self.status in (401, 403, 404, 410)

    @property
    def reason(self) -> str:
        """A fixed, short description safe to put in a report or an API
        response (the full message can carry upstream error text)."""
        if self.status == 400:
            return "invalid repo id or revision"
        if self.status:
            return f"the Hub answered HTTP {int(self.status)}"
        return "the Hub could not be reached or sent an unusable response"

    @property
    def invalid(self) -> bool:
        """The request itself was malformed; nothing was sent."""
        return self.status == 400


def is_commit_sha(revision: str | None) -> bool:
    """True for a full 40-hex commit id — the only immutable Hub revision."""
    return bool(revision) and bool(_COMMIT_SHA.match(str(revision).lower()))


def valid_repo_id(repo_id: str) -> bool:
    """`name` or `org/name`, no empty, `.`/`..` or otherwise path-like
    segments — the id is placed in a URL that may carry a token."""
    return (bool(_REPO_ID.match(repo_id or ""))
            and ".." not in repo_id and len(repo_id) <= 200)


def valid_revision(revision: str | None) -> bool:
    """None, or a branch / tag / commit name made of ordinary ref characters."""
    return revision is None or (
        bool(_REVISION.match(revision)) and ".." not in revision)


def endpoint() -> str:
    return (os.environ.get("HF_ENDPOINT") or DEFAULT_ENDPOINT).rstrip("/")


def _timeout() -> float:
    return float(env_get("SIGNAL_TIMEOUT_SECONDS", "10") or "10")


@dataclass
class HubFile:
    path: str
    size: int = 0
    sha256: str | None = None  # known for LFS files only; git blobs carry none


@dataclass
class HubRepoInfo:
    requested_id: str
    repo_id: str                      # canonical id as the Hub reports it
    requested_revision: str | None = None
    sha: str | None = None            # commit the revision resolved to
    oid: str | None = None            # the Hub's stable repository object id
    author: str | None = None
    created_at: str | None = None
    last_modified: str | None = None
    gated: Any = None
    disabled: bool = False
    private: bool = False
    files: list[HubFile] = field(default_factory=list)
    security: dict[str, Any] | None = None
    card: dict[str, Any] = field(default_factory=dict)   # parsed model-card front matter
    tags: list[str] = field(default_factory=list)
    endpoint: str = DEFAULT_ENDPOINT

    @property
    def pinned(self) -> bool:
        """The caller asked for an immutable commit, not a moving ref."""
        return is_commit_sha(self.requested_revision)

    @property
    def redirected(self) -> bool:
        """The requested id is not the repo's canonical id (rename/transfer)."""
        return self.requested_id.lower() != self.repo_id.lower()

    def summary(self) -> dict[str, Any]:
        """What a scan report records about where the model came from."""
        return {
            "repo_id": self.repo_id,
            "requested_id": self.requested_id,
            "requested_revision": self.requested_revision or "main",
            "resolved_revision": self.sha,
            "pinned": self.pinned,
            "repo_oid": self.oid,
            "author": self.author,
            "created_at": self.created_at,
            "endpoint": self.endpoint,
        }


def _parse(body: dict[str, Any], repo_id: str, revision: str | None) -> HubRepoInfo:
    files: list[HubFile] = []
    for s in body.get("siblings") or []:
        if not isinstance(s, dict) or not s.get("rfilename"):
            continue
        lfs = s.get("lfs") if isinstance(s.get("lfs"), dict) else {}
        digest = str(lfs.get("sha256") or "").lower()
        size = s.get("size", lfs.get("size", 0))
        files.append(HubFile(
            path=str(s["rfilename"]),
            size=size if isinstance(size, int) and size >= 0 else 0,
            sha256=digest if _SHA256.match(digest) else None,
        ))
    sha = str(body.get("sha") or "").lower()
    security = body.get("securityRepoStatus")

    def text(key: str) -> str | None:
        value = body.get(key)
        return str(value) if value else None

    return HubRepoInfo(
        requested_id=repo_id,
        repo_id=str(body.get("id") or body.get("modelId") or repo_id),
        requested_revision=revision,
        sha=sha if _COMMIT_SHA.match(sha) else None,
        oid=text("_id"),
        author=text("author"),
        created_at=text("createdAt"),
        last_modified=text("lastModified"),
        gated=body.get("gated"),
        disabled=bool(body.get("disabled")),
        private=bool(body.get("private")),
        files=files,
        security=security if isinstance(security, dict) else None,
        card=body["cardData"] if isinstance(body.get("cardData"), dict) else {},
        tags=[str(t) for t in body.get("tags") or [] if isinstance(t, str)],
        endpoint=endpoint(),
    )


def fetch_repo_info(repo_id: str, revision: str | None = None,
                    token: str | None = None) -> HubRepoInfo:
    """Fetch repo metadata, file listing and upstream verdicts in one call.

    Raises `HubError` on any failure — callers decide whether that is fatal
    (it is not for a scan: the download path reports its own error).
    """
    if not valid_repo_id(repo_id) or not re.fullmatch(
            r"[A-Za-z0-9][\w.\-]*(/[A-Za-z0-9][\w.\-]*)?", repo_id):
        raise HubError(f"not a valid Hub repo id: {repo_id!r}", status=400)
    if not valid_revision(revision) or (
            revision is not None
            and not re.fullmatch(r"[A-Za-z0-9][\w.\-/]{0,254}", revision)):
        raise HubError(f"not a valid revision: {revision!r}", status=400)
    repo = urllib.parse.quote(repo_id, safe="/")
    url = f"{endpoint()}/api/models/{repo}"
    if revision:
        url += f"/revision/{urllib.parse.quote(revision, safe='')}"
    url += "?securityStatus=true&blobs=true"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    token = (token or os.environ.get("HF_TOKEN", "")).strip()
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=_timeout()) as resp:  # nosec B310
            raw = resp.read(_MAX_BODY_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise HubError(f"Hub answered HTTP {exc.code} for {repo_id}",
                       status=exc.code) from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise HubError(f"could not reach the Hub for {repo_id}: {exc}") from exc
    if len(raw) > _MAX_BODY_BYTES:
        raise HubError(f"Hub metadata for {repo_id} exceeds the size cap")
    try:
        body = json.loads(raw.decode())
    except (ValueError, UnicodeDecodeError) as exc:
        raise HubError(f"Hub returned non-JSON metadata for {repo_id}") from exc
    if not isinstance(body, dict):
        raise HubError(f"unexpected Hub response for {repo_id}")
    return _parse(body, repo_id, revision)
