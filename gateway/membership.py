"""Whether the person behind a bearer is still a member of the company, as its Console says.

A provider access token proves who someone is, and the allowlists (gateway/admission.py) that their
address is the company's. Neither says they still belong to it, and an MCP client's refresh token
outlives a removal by months. With CONSOLE_MEMBERSHIP_URL set, a bearer at /mcp and /tools/* is held
to the Console's word as well. Unset, nothing here runs: a gateway of its own, with no Console beside
it, admits bearers as it always did.

The question, one per account and identity:

    POST <CONSOLE_MEMBERSHIP_URL>
    Authorization: Bearer <the contents of CONSOLE_MEMBERSHIP_TOKEN_FILE>
    {"container_id": "9", "issuer": "<OIDC_ISSUER>", "subject": "<the bearer's sub>", "account_id": "42"}

`container_id` is TENANT_CONTAINER_ID. `account_id` is the Console account the gateway's account is
(gateway/principal.py), or null for one no principal has named yet: the Console then finds the
account by its linked identity (`issuer`, `subject`). The one answer is `200 {"member": true}` or
`200 {"member": false}`. A redirect, any other status or any other body is no answer.

- `true` holds for REVOCATION_LIMIT_S from the moment it was asked for, and is kept in memory alone.
- `false` withdraws the account's admission (app.py): its sessions and streams end, the bearers it
  holds stay refused, and only a newer principal or sign-in admits it again. It is never kept here.
- No answer, once the last `true` has run out, refuses the request with 503 `membership_unavailable`.
  It withdraws nothing: the account carries on when the Console answers again.

The Console need not wait to be asked: it withdraws an account at once with a signed withdrawal
(gateway/principal.py).

The token file is the gateway's service identity at the Console, such as a projected service account
token. It is read for each question, so one the kubelet rotates is always the current one."""
from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .errors import ApiError

log = logging.getLogger("gateway.membership")

URL_ENV, TOKEN_FILE_ENV = "CONSOLE_MEMBERSHIP_URL", "CONSOLE_MEMBERSHIP_TOKEN_FILE"
# The longest a removal may take to reach a bearer, in seconds, whatever fails in between.
REVOCATION_LIMIT_S = 300


class MembershipUnavailable(ApiError):
    """The Console gave no answer, and the last one has run out."""

    def __init__(self):
        super().__init__("membership_unavailable", "The company's Console could not be asked whether this account is "
                         f"still a member, and its last answer is over {REVOCATION_LIMIT_S} s old. Try again in a "
                         "minute.", status=503)


@dataclass(frozen=True)
class MembershipPolicy:
    url: str
    token_file: Path
    container_id: str


def membership_policy(url: str | None, token_file: str | None, container_id: str | None) -> MembershipPolicy | None:
    """CONSOLE_MEMBERSHIP_URL and CONSOLE_MEMBERSHIP_TOKEN_FILE: both, or neither (no membership is
    checked). One alone, a blank one, a URL with a query or a fragment, or a file that cannot be read
    is ValueError. (config.py holds the URL's origin to https beyond loopback, as it does every other.)"""
    if url is None and token_file is None:
        return None
    missing = [name for name, value in ((URL_ENV, url), (TOKEN_FILE_ENV, token_file))
               if value is None or not value.strip()]
    if missing:
        raise ValueError(f"set {', '.join(missing)} too, or neither of {URL_ENV}, {TOKEN_FILE_ENV}: the Console is "
                         "asked with the gateway's own identity")
    if container_id is None:
        raise ValueError(f"{URL_ENV} asks whether a person is a member of the company TENANT_CONTAINER_ID names: set "
                         "TENANT_CONTAINER_ID, with the edge's keys and policy")
    url = url.strip()
    if urlsplit(url).query or urlsplit(url).fragment:
        raise ValueError(f"{URL_ENV} must be a URL with no query or fragment, got {url!r}")
    path = Path(token_file.strip())
    if not path.is_absolute():
        raise ValueError(f"{TOKEN_FILE_ENV} must be an absolute path, got {token_file!r}")
    try:
        held = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"{TOKEN_FILE_ENV}: cannot read {path}: {exc}") from exc
    if not held:
        raise ValueError(f"{TOKEN_FILE_ENV}: {path} is empty")
    return MembershipPolicy(url=url, token_file=path, container_id=container_id)


class Membership:
    """The Console's answers, each `true` kept for REVOCATION_LIMIT_S. Called from worker threads."""

    def __init__(self, policy: MembershipPolicy, *, clock: Callable[[], float] = time.monotonic):
        self.policy, self.clock = policy, clock
        self._client = httpx.Client()
        self._lock = threading.Lock()
        # The gateway's account -> (Console account, bearer subject) -> when the Console was asked.
        self._held: dict[str, dict[tuple[str | None, str], float]] = {}

    def holds(self, sub: str, *, issuer: str, subject: str, account_id: str | None) -> bool:
        """Whether the Console says the person is a member, asked now or less than REVOCATION_LIMIT_S
        ago. MembershipUnavailable when neither is known."""
        now, question = self.clock(), (account_id, subject)
        with self._lock:
            asked = self._held.get(sub, {}).get(question)
        if asked is not None and now - asked < REVOCATION_LIMIT_S:
            return True
        member = self._ask({"container_id": self.policy.container_id, "issuer": issuer, "subject": subject,
                            "account_id": account_id})
        if member:
            with self._lock:
                self._held.setdefault(sub, {})[question] = now      # when it was asked, not when it was answered
        else:
            self.forget(sub)
        return member

    def forget(self, sub: str) -> None:
        with self._lock:
            self._held.pop(sub, None)

    def _ask(self, question: dict) -> bool:
        try:
            token = self.policy.token_file.read_text(encoding="ascii").strip()
            response = self._client.post(self.policy.url, json=question, headers={"Authorization": f"Bearer {token}"})
            body = response.json() if response.status_code == 200 else None
        except (OSError, ValueError, httpx.HTTPError) as exc:      # ValueError: text that is not ASCII, or not JSON
            log.error("the Console's membership answer could not be read from %s: %s: %s", self.policy.url,
                      type(exc).__name__, exc, exc_info=exc)
            raise MembershipUnavailable() from exc
        member = body.get("member") if isinstance(body, dict) else None
        if not isinstance(member, bool):
            log.error("the Console at %s answered a membership question with HTTP %s and no {\"member\": true|false}",
                      self.policy.url, response.status_code)
            raise MembershipUnavailable()
        return member

    def close(self) -> None:
        self._client.close()
