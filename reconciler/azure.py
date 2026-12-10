"""A bearer token as the data plane's managed identity, for the control plane's audience.

Two ways to get one, and no secret in either:

- `imds`, on an Azure VM: the instance metadata service answers for the VM's identity.
- `workload`, on AKS: the pod's projected service account token is exchanged at Entra for a
  token as the user-assigned identity federated with that service account.

A token is asked for again once it has expired, never before: Azure caches on its side.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

from .config import Settings

IMDS_API_VERSION = "2018-02-01"
CLIENT_ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class TokenError(Exception):
    """No token: the identity endpoint did not answer, or refused."""


class TokenSource:
    def __init__(self, settings: Settings, *, clock: Callable[[], float] = time.time):
        self.settings, self.clock = settings, clock
        self._token, self._expires_at = "", 0.0
        # The metadata service is link-local: no proxy stands between a VM and it.
        self._direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def token(self) -> str:
        if not self._token or self.clock() >= self._expires_at:
            fetch = self._imds if self.settings.identity == "imds" else self._workload
            self._token, self._expires_at = fetch()
        return self._token

    def forget(self) -> None:
        """Drop the held token: the control plane refused it."""
        self._token, self._expires_at = "", 0.0

    def _answer(self, opener, request: urllib.request.Request, what: str) -> dict:
        try:
            with opener.open(request, timeout=self.settings.poll_seconds) as response:
                body = response.read()
        except urllib.error.HTTPError as exc:
            raise TokenError(f"{what} answered HTTP {exc.code}: {exc.read(2048).decode('utf-8', 'replace')}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise TokenError(f"cannot reach {what}: {exc}") from exc
        try:
            document = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise TokenError(f"{what} did not answer JSON: {exc}") from exc
        if not isinstance(document, dict) or not isinstance(document.get("access_token"), str) \
                or not document["access_token"]:
            raise TokenError(f"{what} answered no access_token")
        return document

    def _imds(self) -> tuple[str, float]:
        query = {"api-version": IMDS_API_VERSION, "resource": self.settings.control_audience}
        if self.settings.client_id:
            query["client_id"] = self.settings.client_id
        url = f"{self.settings.imds_endpoint}/metadata/identity/oauth2/token?{urllib.parse.urlencode(query)}"
        document = self._answer(self._direct, urllib.request.Request(url, headers={"Metadata": "true"}),
                                "the instance metadata service")
        try:
            expires_at = float(document["expires_on"])
        except (KeyError, TypeError, ValueError) as exc:
            raise TokenError("the instance metadata service answered no expires_on") from exc
        return document["access_token"], expires_at

    def _workload(self) -> tuple[str, float]:
        path = self.settings.federated_token_file
        try:
            assertion = path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise TokenError(f"cannot read the federated token at {path}: {exc}") from exc
        if not assertion:
            raise TokenError(f"the federated token at {path} is empty")
        form = urllib.parse.urlencode({
            "grant_type": "client_credentials", "client_id": self.settings.client_id,
            "scope": f"{self.settings.control_audience}/.default",
            "client_assertion_type": CLIENT_ASSERTION, "client_assertion": assertion}).encode()
        url = f"{self.settings.authority_host}/{self.settings.tenant_id}/oauth2/v2.0/token"
        asked = self.clock()
        request = urllib.request.Request(url, data=form, method="POST",
                                         headers={"Content-Type": "application/x-www-form-urlencoded"})
        document = self._answer(urllib.request.build_opener(), request, "Entra's token endpoint")
        lifetime = document.get("expires_in")
        if isinstance(lifetime, bool) or not isinstance(lifetime, int) or lifetime <= 0:
            raise TokenError("Entra's token endpoint answered no expires_in")
        return document["access_token"], asked + lifetime
