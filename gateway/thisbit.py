"""Thisbit host identity: the gateway vouches for its signed-in person to a Thisbit review widget.

Thisbit's widget enrolls a page's visitor as a signed-in reviewer when the page's own login signs
for them: a short-lived JWT, HS256 under the site's identity secret (`is_…`), which the widget reads
from a same-origin URL (`data-identity-url`) as `{"identity": "<jwt>"}` and hands to Thisbit's
`POST /widget/join` (Thisbit's app/host_identity.py `verify` checks it). With THISBIT_IDENTITY_SECRET
and THISBIT_SITE_KEY set, GET /api/thisbit-identity answers that for the browser's verified account:
its cookie session, or on an origin with a base path its Console principal (gateway/principal.py).

What an assertion holds, held to what Thisbit's `verify` admits:
- `sub`: the account's public address (its `npub1…`): stable for the account whatever signs it in (a
  provider sign-in, or the Console principal that took the account over), at most SUBJECT_MAX
  characters, and never the provider's own subject, which stays inside the gateway;
- `name`: the account's display name, else its email, trimmed: DISPLAY_NAME_MIN to DISPLAY_NAME_MAX
  characters with none of NAME_REFUSED_CATEGORIES. An account with neither in that form gets no
  assertion (422), since Thisbit would refuse it;
- `email`: only where the gateway holds a verified address (a private gateway admits only those),
  and only one Thisbit's address check takes (no special-use domain): Thisbit matches it to a
  workspace member, so an address the provider did not verify is never signed;
- `aud`: THISBIT_SITE_ID, the site's id, when set. Thisbit compares `aud` with the site's id, never
  its key, and requires it on an `identity_only` site;
- `iat`, and `exp`: ASSERTION_LIFETIME_S from now, and never past the credential that vouched for it
  (the session cookie's or the principal's own expiry).
The site key (THISBIT_SITE_KEY, `pk_…`) names the site whose widget the page loads and whose secret
this is; it is what turns the route on beside the secret, and the startup log names it."""
from __future__ import annotations

import re
import unicodedata
import uuid
from dataclasses import dataclass

import jwt

SECRET_ENV, SITE_KEY_ENV, SITE_ID_ENV = "THISBIT_IDENTITY_SECRET", "THISBIT_SITE_KEY", "THISBIT_SITE_ID"
ALGORITHM = "HS256"
# Thisbit's limits on what it admits (its app/host_identity.py and thisbit_core/schemas.py).
SUBJECT_MAX = 200
MEMBER_SUBJECT_PREFIX = "thisbit-member:"
DISPLAY_NAME_MIN, DISPLAY_NAME_MAX = 2, 60
NAME_REFUSED_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})
EMAIL_MAX = 320
# The special-use domains (RFC 6761 and its kin) that Thisbit's address check (pydantic EmailStr,
# email-validator's SPECIAL_USE_DOMAIN_NAMES) refuses: an address under one is signed without `email`,
# so the person still joins as their `sub` instead of being refused whole.
SPECIAL_USE_DOMAINS = ("arpa", "invalid", "local", "localhost", "onion", "test")
# How long one assertion lives: the lifetime the company Console gives the review identities it signs
# for the same widget on its own pages, so one origin's pages renew on one rhythm. The widget asks
# data-identity-url again once it has passed, and a session that ended stops vouching then.
ASSERTION_LIFETIME_S = 15 * 60
# A publishable site key as the widget's loader takes one (`/w/<key>.js`): pk_ and URL-safe text.
_SITE_KEY = re.compile(r"pk_[A-Za-z0-9_-]{4,250}")
_ADDRESS = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")


class IdentityRefused(Exception):
    """An account the gateway cannot sign a Thisbit identity for; the message is safe to show."""


@dataclass(frozen=True)
class ThisbitIdentity:
    secret: str
    site_key: str
    site_id: str | None

    def __repr__(self) -> str:                  # never the secret
        return f"ThisbitIdentity(site_key={self.site_key!r}, site_id={self.site_id!r})"

    def sign(self, *, npub: str, name: str | None, email: str | None, verified_email: bool, now: int,
             expires_at: int) -> tuple[str, int]:
        """(assertion, its exp) for the account `npub`, whose credential holds until `expires_at`."""
        if not npub or len(npub) > SUBJECT_MAX or npub.lower().startswith(MEMBER_SUBJECT_PREFIX):
            raise IdentityRefused("This account has no public address Thisbit can name it by.")
        shown = display_name(name) or display_name(email)
        if shown is None:
            raise IdentityRefused(f"Thisbit shows a reviewer by a name of {DISPLAY_NAME_MIN} to {DISPLAY_NAME_MAX} "
                                  "characters, and this account has no such name or email.")
        exp = min(now + ASSERTION_LIFETIME_S, expires_at)
        if exp <= now:
            raise IdentityRefused("This sign-in has expired. Sign in again.")
        claims: dict = {"sub": npub, "name": shown, "iat": now, "exp": exp}
        address = review_email(email) if verified_email else None
        if address is not None:
            claims["email"] = address
        if self.site_id is not None:
            claims["aud"] = self.site_id
        return jwt.encode(claims, self.secret, algorithm=ALGORITHM), exp


def display_name(value: str | None) -> str | None:
    """`value` trimmed, when Thisbit takes it as a display name; None otherwise."""
    if not isinstance(value, str):
        return None
    name = value.strip()
    if not DISPLAY_NAME_MIN <= len(name) <= DISPLAY_NAME_MAX:
        return None
    if any(unicodedata.category(char) in NAME_REFUSED_CATEGORIES for char in name):
        return None
    return name


def review_email(value: str | None) -> str | None:
    """`value` lower-cased, when it is one address Thisbit's check takes; None otherwise."""
    if not isinstance(value, str):
        return None
    address = value.strip()
    if not address or len(address) > EMAIL_MAX or not address.isascii() or not _ADDRESS.fullmatch(address):
        return None
    domain = address.rsplit("@", 1)[1].lower().rstrip(".")
    if any(domain == special or domain.endswith(f".{special}") for special in SPECIAL_USE_DOMAINS):
        return None
    return address.lower()


def thisbit_identity(secret_raw: str | None, site_key_raw: str | None, site_id_raw: str | None) -> ThisbitIdentity | None:
    """THISBIT_IDENTITY_SECRET and THISBIT_SITE_KEY: both, or neither (the route is off), with
    THISBIT_SITE_ID optional beside them. Anything else is ValueError naming the variable."""
    given = {SECRET_ENV: secret_raw, SITE_KEY_ENV: site_key_raw}
    if all(value is None for value in given.values()):
        if site_id_raw is not None:
            raise ValueError(f"{SITE_ID_ENV} is set, but {SECRET_ENV} and {SITE_KEY_ENV} are not: the site id is the "
                             "`aud` of the identities they sign")
        return None
    missing = [name for name, value in given.items() if value is None or not value.strip()]
    if missing:
        raise ValueError(f"set {', '.join(missing)} too, or neither of {', '.join(given)}: a Thisbit identity is "
                         "signed with the site's secret for the site its key names")
    secret = secret_raw.strip()
    if not secret.isascii() or not secret.isprintable():
        raise ValueError(f"{SECRET_ENV} must be the site's identity secret as Thisbit shows it (printable ASCII)")
    site_key = site_key_raw.strip()
    if not _SITE_KEY.fullmatch(site_key):
        raise ValueError(f"{SITE_KEY_ENV} must be the site's publishable key, pk_ and letters, digits, '-' or '_', "
                         f"got {site_key_raw!r}")
    site_id = None
    if site_id_raw is not None:
        try:
            site_id = str(uuid.UUID(site_id_raw.strip()))
        except ValueError as exc:
            raise ValueError(f"{SITE_ID_ENV} must be the site's id, a UUID, got {site_id_raw!r}") from exc
    return ThisbitIdentity(secret=secret, site_key=site_key, site_id=site_id)
