"""A bearer token as the data plane's identity, for the control plane's audience (IDENTITY_MODE).

Three ways to get one, and no secret in any:

- `imds`, on an Azure VM: the instance metadata service answers for the VM's identity.
- `workload`, on AKS: the pod's projected service account token is exchanged at Entra for a
  token as the user-assigned identity federated with that service account.
- `token_file`, in a cluster whose own OIDC issuer the control plane trusts (a K3s spoke): the
  pod's projected service account token is the bearer itself. The kubelet writes it to
  TOKEN_FILE and rotates it there; the projected volume names CONTROL_AUDIENCE as its audience.
  Nothing Azure is asked, so no client id or Entra token host is needed.

A token is asked for again once it has expired or the control plane refused it, never before:
Azure caches on its side, and the kubelet replaces the file before its token expires. A token
from TOKEN_FILE is first read for its `aud` and `exp` (its signature is the control plane's to
check): one that does not name CONTROL_AUDIENCE, or has expired, is never sent, so a file
mounted by mistake (the API server's own token, say) is not handed to another party.
"""
from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path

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
            fetch = {"imds": self._imds, "workload": self._workload,
                     "token_file": self._service_account}[self.settings.identity]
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

    def _service_account(self) -> tuple[str, float]:
        path = self.settings.token_file
        try:
            token = path.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as exc:
            raise TokenError(f"cannot read the service account token at {path}: {exc}") from exc
        if not token:
            raise TokenError(f"the service account token at {path} is empty")
        claims = _claims(token, path)
        audience, expires = claims.get("aud"), claims.get("exp")
        audiences = [audience] if isinstance(audience, str) else audience if isinstance(audience, list) else []
        if self.settings.control_audience not in audiences:
            raise TokenError(f"the service account token at {path} is for {audiences or 'no audience'}, not "
                             f"{self.settings.control_audience} (CONTROL_AUDIENCE): it is not sent. Project the "
                             "token with that audience")
        if isinstance(expires, bool) or not isinstance(expires, int):
            raise TokenError(f"the service account token at {path} carries no exp")
        if expires <= self.clock():
            raise TokenError(f"the service account token at {path} expired at {expires} and the kubelet has not "
                             "replaced it: it is not sent")
        return token, float(expires)


def _claims(token: str, path: Path) -> dict:
    """A JWT's claims, read and not verified: the reconciler holds this token, it does not judge it."""
    parts = token.split(".")
    try:
        if len(parts) != 3:
            raise ValueError(f"{len(parts)} dot-separated parts, not 3")
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except ValueError as exc:       # binascii.Error, json.JSONDecodeError, UnicodeDecodeError
        raise TokenError(f"the service account token at {path} is not a JWT: {exc}") from exc
    if not isinstance(claims, dict):
        raise TokenError(f"the service account token at {path} is not a JWT: its claims are no JSON object")
    return claims
