"""The two requests the data plane makes of the control plane, both outbound:

    GET  <CONTROL_URL>/api/v1/crosswire/relays/<RELAY_ID>/desired-state    the signed envelope
    POST <CONTROL_URL>/api/v1/crosswire/relays/<RELAY_ID>/receipts         one receipt

Each carries `Authorization: Bearer <token>`, a token as the data plane's identity for the control
plane's audience (azure.py: a managed identity, or a projected service account token). Nothing here trusts the answer: the envelope's signature is checked by the
caller (`contract.verify`) against the pinned keys.
"""
from __future__ import annotations

import urllib.error
import urllib.request

from . import contract
from .azure import TokenSource
from .config import Settings

JSON = "application/json"


class ControlError(Exception):
    """The control plane did not answer, or not with 2xx. Nothing changes: the relay keeps its
    current members until a later poll succeeds."""


class ControlPlane:
    def __init__(self, settings: Settings, tokens: TokenSource):
        self.settings, self.tokens = settings, tokens
        # An opener of its own, made now: it takes this process's proxy settings as they are
        # at start (an egress proxy is a common way out of a private network), and shares
        # nothing with whatever else in the process uses urllib.
        self._opener = urllib.request.build_opener()

    def _send(self, request: urllib.request.Request, what: str) -> bytes:
        request.add_header("Authorization", f"Bearer {self.tokens.token()}")
        try:
            with self._opener.open(request, timeout=self.settings.poll_seconds) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                self.tokens.forget()            # the next poll asks the identity endpoint again
            raise ControlError(f"{what} answered HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ControlError(f"cannot reach the control plane for {what}: {exc}") from exc

    def desired_state(self) -> bytes:
        """The envelope as the control plane sent it, unread."""
        request = urllib.request.Request(self.settings.desired_state_url, headers={"Accept": JSON})
        return self._send(request, "the desired state")

    def send_receipt(self, receipt: dict) -> None:
        request = urllib.request.Request(self.settings.receipts_url, data=contract.canonical(receipt), method="POST",
                                         headers={"Content-Type": JSON, "Accept": JSON})
        self._send(request, "a receipt")
