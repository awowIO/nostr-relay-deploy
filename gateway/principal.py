"""The Console's principal: how a browser on a company origin signs in to the gateway.

On an origin with a base path (PUBLIC_PATH, e.g. `https://<company>.app.example.com/wire`), the
root belongs to the Console, which holds the one browser session of that origin (its `__Host-`
cookies). The gateway sets no cookie there and runs no sign-in of its own: the page asks the
Console for a principal, a short-lived JWT it keeps in memory and never in storage, and sends it as
`Authorization: Bearer <principal>` on every `<base>/api/*` call. The edge strips the cookie jar
toward the gateway, so the principal is the only browser credential the gateway ever sees there.

What a principal must be (CONSOLE_PRINCIPAL_KEYS and/or CONSOLE_PRINCIPAL_KEYS_FILE, and
CONSOLE_PRINCIPAL_ISSUER):
- a JWT signed with Ed25519 (`alg: EdDSA`) by one of the Console's keys (more than one while the
  Console rotates): 64-hex public keys in CONSOLE_PRINCIPAL_KEYS, 64-hex or PEM public keys in the file
  CONSOLE_PRINCIPAL_KEYS_FILE names (perimeter.key_file), or both;
- `iss` equal to CONSOLE_PRINCIPAL_ISSUER, byte for byte;
- `aud` the gateway's base URL on the origin it is presented at, one string (`<origin><path>`): a
  principal for another product of the same origin (`/studio`, `/kb`) or another company is refused;
- `exp` and `iat`, checked with one second of leeway. The Console sets the lifetime; the gateway
  adds no cap of its own, and a stream it carries ends when it expires;
- `account_id`, the Console account: a non-empty string or an integer, compared as text
  (perimeter.id_text), the key gateway accounts are found by;
- `email` and `email_verified` (the JSON value true), the address the Console vouches for, which the
  gateway's allowlists (ALLOWED_EMAIL_DOMAINS, ALLOWED_EMAILS) admit or refuse as they do a sign-in;
- `tenant_id` and `container_id`, ids as text; `container_id` equal to TENANT_CONTAINER_ID when the
  gateway sits behind a tenant edge;
- `name`, optional display text;
- `identities`, optional: the provider identities linked to that account, each `{"issuer", "subject"}`,
  complete for the gateway's own OIDC_ISSUER (others are ignored, and need not be sent). It is the
  one thing that links a provider bearer to an account a principal made (store.Store.link_identities).
  Without the claim no link is made, and none is taken away.

Anything else is refused with 401 `principal_invalid`, and the page asks the Console again.

The same keys sign a **withdrawal**: the Console telling the gateway that an account is no longer a
member (POST <base>/api/membership/withdraw, app.py). It is a JWT with the same `iss`, `iat`, `exp`,
`account_id`, `tenant_id`, `container_id` and optional `identities`, whose `aud` is that route's own
URL, so a page's principal withdraws nobody and a withdrawal signs nobody in. It lives at most
REVOCATION_LIMIT_S: it only ever takes away, and past that the membership check says the same."""
from __future__ import annotations

from dataclasses import dataclass

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .membership import REVOCATION_LIMIT_S
from .perimeter import eddsa_claims, id_text, listed_keys, present

KEYS_ENV, ISSUER_ENV = "CONSOLE_PRINCIPAL_KEYS", "CONSOLE_PRINCIPAL_ISSUER"
KEYS_FILE_ENV = "CONSOLE_PRINCIPAL_KEYS_FILE"
# The internal subject of an account a principal made: never a provider's `sub`, which is refused
# if it takes this form (app.py), so a token from the provider cannot name a Console account.
ACCOUNT_PREFIX = "console:"


class PrincipalRefused(Exception):
    """A principal that does not hold; the message is safe to show the caller."""


@dataclass(frozen=True)
class Principal:
    account_id: str
    email: str | None
    email_verified: bool
    name: str | None
    issued_at: int
    expires_at: int
    tenant_id: str
    container_id: str
    identities: tuple[tuple[str, str], ...] | None = None     # (issuer, subject) pairs; None: not said

    @property
    def sub(self) -> str:
        """The gateway's own subject for an account this principal makes."""
        return ACCOUNT_PREFIX + self.account_id


@dataclass(frozen=True)
class Withdrawal:
    """The Console's word that an account is no longer a member."""
    account_id: str
    identities: tuple[tuple[str, str], ...]


def _identities(claims: dict) -> tuple[tuple[str, str], ...] | None:
    if "identities" not in claims:
        return None
    pairs = []
    listed = claims["identities"]
    for one in listed if isinstance(listed, list) else [None]:
        pair = (one.get("issuer"), one.get("subject")) if isinstance(one, dict) else (None, None)
        if not all(isinstance(part, str) and id_text(part) is not None for part in pair):
            raise PrincipalRefused("the Console principal's `identities` is not a list of {issuer, subject} strings")
        pairs.append(pair)
    return tuple(pairs)


@dataclass(frozen=True)
class PrincipalPolicy:
    keys: tuple[Ed25519PublicKey, ...]
    issuer: str

    def __repr__(self) -> str:
        return f"PrincipalPolicy(keys={len(self.keys)}, issuer={self.issuer!r})"

    def _claims(self, token: str, *, audience: str, container_id: str | None, leeway: float) -> tuple[dict, dict]:
        """The claims and ids of a JWT the Console signed for `audience` alone, or PrincipalRefused."""
        try:
            claims = eddsa_claims(token, self.keys, leeway=leeway, keys_env=KEYS_ENV, audience=audience,
                                  issuer=self.issuer, options={"require": ["iss", "aud", "exp", "iat"]})
        except jwt.InvalidTokenError as exc:
            raise PrincipalRefused(f"the Console principal was refused: {exc}") from exc
        if claims["aud"] != audience:
            raise PrincipalRefused(f"a Console principal for this gateway names {audience} alone in `aud`")
        ids = {name: id_text(claims.get(name)) for name in ("account_id", "tenant_id", "container_id")}
        missing = [name for name, value in ids.items() if value is None]
        if missing:
            raise PrincipalRefused(f"the Console principal carries no {', '.join(missing)} as a string or an integer")
        if container_id is not None and ids["container_id"] != container_id:
            raise PrincipalRefused("the Console principal is for another company container than this gateway's")
        if not all(isinstance(claims[t], int) and not isinstance(claims[t], bool) for t in ("iat", "exp")):
            raise PrincipalRefused("the Console principal's iat and exp are not whole seconds")
        return claims, ids

    def withdrawal(self, token: str, *, audience: str, container_id: str | None, leeway: float) -> Withdrawal:
        claims, ids = self._claims(token, audience=audience, container_id=container_id, leeway=leeway)
        if claims["exp"] - claims["iat"] > REVOCATION_LIMIT_S:
            raise PrincipalRefused(f"a withdrawal lives at most {REVOCATION_LIMIT_S} s")
        return Withdrawal(account_id=ids["account_id"], identities=_identities(claims) or ())

    def verify(self, token: str, *, audience: str, container_id: str | None, leeway: float) -> Principal:
        claims, ids = self._claims(token, audience=audience, container_id=container_id, leeway=leeway)
        email, name = claims.get("email"), claims.get("name")
        return Principal(account_id=ids["account_id"], email=email if isinstance(email, str) and email else None,
                         email_verified=claims.get("email_verified") is True,
                         name=name if isinstance(name, str) and name else None, issued_at=claims["iat"],
                         expires_at=claims["exp"], tenant_id=ids["tenant_id"], container_id=ids["container_id"],
                         identities=_identities(claims))


def principal_policy(keys_raw: str | None, issuer_raw: str | None,
                     keys_file: str | None = None) -> PrincipalPolicy | None:
    """The Console's keys (CONSOLE_PRINCIPAL_KEYS, CONSOLE_PRINCIPAL_KEYS_FILE or both) and
    CONSOLE_PRINCIPAL_ISSUER: both, or neither (no principal is taken). One of them alone, or either
    blank, is ValueError."""
    if all(value is None for value in (keys_raw, keys_file, issuer_raw)):
        return None
    missing = [name for name, there in ((KEYS_ENV, present(keys_raw) or present(keys_file)),
                                        (ISSUER_ENV, present(issuer_raw))) if not there]
    if missing:
        raise ValueError(f"set {', '.join(missing)} too, or neither of {KEYS_ENV}, {ISSUER_ENV}: a Console principal "
                         f"is checked against both (its keys from {KEYS_ENV}, the file {KEYS_FILE_ENV} names, or both)")
    issuer = issuer_raw.strip()
    if not issuer.isascii() or not issuer.isprintable():
        raise ValueError(f"{ISSUER_ENV} must be printable ASCII, got {issuer_raw!r}")
    return PrincipalPolicy(keys=listed_keys(keys_raw, keys_file, keys_env=KEYS_ENV, file_env=KEYS_FILE_ENV,
                                            what="the Console's Ed25519 principal keys"), issuer=issuer)
