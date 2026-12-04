"""One key of one ConfigMap, read and written through the Kubernetes API.

Purser keeps small pieces of shared state in ConfigMaps — the approved-digest
list the admission webhook enforces, the Hub repository-identity ledger — so
that every replica and every scheduled job sees the same thing and nothing is
lost when a pod restarts.

Stdlib HTTP with the pod's ServiceAccount credentials; no client dependency.
Needs RBAC ``get`` + ``patch`` on that one ConfigMap (the Helm chart ships
namespaced Roles scoped by resource name; never a ClusterRole).

Writes replace the whole key (merge patch), so concurrent writers are
last-write-wins. Callers store data for which that is acceptable.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from pathlib import Path

from purser.core.env import env_get

_SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")


def default_namespace() -> str:
    try:
        return (_SA_DIR / "namespace").read_text().strip() or "default"
    except OSError:
        return "default"


class ConfigMapKey:
    def __init__(self, name: str, key: str, namespace: str | None = None) -> None:
        self.name = name
        self.key = key
        self.namespace = namespace or default_namespace()
        self.api_base = (env_get("K8S_API_URL", "") or
                         "https://kubernetes.default.svc").rstrip("/")

    def describe(self) -> str:
        return f"configmap:{self.namespace}/{self.name}[{self.key}]"

    def _url(self) -> str:
        return (f"{self.api_base}/api/v1/namespaces/{self.namespace}"
                f"/configmaps/{self.name}")

    def _request(self, method: str, url: str, body: dict | None = None,
                 content_type: str = "application/json") -> dict:
        token = ""
        try:
            token = (_SA_DIR / "token").read_text().strip()
        except OSError:
            pass
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"Accept": "application/json"})
        if data is not None:
            req.add_header("Content-Type", content_type)
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        ca = _SA_DIR / "ca.crt"
        ctx = ssl.create_default_context(
            cafile=str(ca)) if ca.exists() else ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:  # nosec B310
            return json.loads(resp.read().decode() or "{}")

    def _get(self) -> dict | None:
        """The ConfigMap object, or None when it does not exist."""
        try:
            return self._request("GET", self._url())
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
            return None

    def read(self) -> str:
        """The key's text ('' when the ConfigMap or the key is absent)."""
        cm = self._get() or {}
        return ((cm.get("data") or {}).get(self.key)) or ""

    def write(self, text: str) -> None:
        """Replace the key, creating the ConfigMap if it does not exist."""
        patch = {"data": {self.key: text}}
        if self._get() is not None:
            self._request("PATCH", self._url(), patch,
                          content_type="application/merge-patch+json")
            return
        create = {"apiVersion": "v1", "kind": "ConfigMap",
                  "metadata": {"name": self.name, "namespace": self.namespace},
                  **patch}
        self._request(
            "POST",
            f"{self.api_base}/api/v1/namespaces/{self.namespace}/configmaps",
            create)
