"""Sign-in with the operator's OpenID Connect provider (Ory Hydra or any OIDC server).

Browser: `authorize_url` sends the person to `<OIDC_AUTH_ORIGIN>/oauth2/auth` with PKCE S256,
a single-use `state`, a `nonce` and one audience, `<base>/mcp`, where `<base>` is the served
origin the sign-in started at (PUBLIC_ORIGIN, or a legacy one: gateway/perimeter.py; never one
under a base path, where browsers sign in with the Console's principal, gateway/principal.py), and
its redirect URI `<base>/auth/callback`; `exchange_code` trades the code at
`<OIDC_ISSUER>/oauth2/token` (client_secret_basic) with that same redirect URI;
`Verifier.id_token` checks the ID token against the provider's JWKS. MCP and OpenAPI clients:
`Verifier.access_token` checks a JWT bearer the same way, for the audience of the origin it was
presented under (`<origin><PUBLIC_PATH>` on PUBLIC_ORIGIN). The gateway then keeps its own signed
session cookie (`SessionCodec`); it never sees a password.

What is checked on every JWT: the signature by a key of `<OIDC_ISSUER>/.well-known/jwks.json`
(found by `kid`), `iss` equal to OIDC_ISSUER byte for byte, `exp` (and `nbf`/`iat` when
present, within one NumericDate tick: CLOCK_LEEWAY_S), `sub` present, and `aud`: the client id
for an ID token; for an access token `<base>` or `<base>/mcp` of the base it was presented
under, and nothing else, and on a private gateway `<base>/mcp` alone, with `iat`
required (its revocation cutoff reads it). A JWKS that cannot be fetched is an outage, not a
bad token: it propagates as `PyJWKClientConnectionError` and is never answered with a 401.

What a client may do here is what its access token was granted: TOOL_SCOPES, read from `scope` (RFC
9068, space-separated) and `scp` (Hydra's list). The gateway advertises them and holds each tool to
one (gateway/mcp_bridge.py); the provider must know them, let its MCP clients register for them, and
put the granted ones in the token. A token that carries none of them runs no tool, unless its
`client_id` is one LEGACY_UNSCOPED_CLIENTS lists: a client from before the scopes, which keeps every
tool until it is granted some.

`email` and `email_verified` are read as a pair, from the same set of claims: the top level, or
for an access token that names no email at the top level, Hydra's `ext`. A verified flag in one
set never vouches for an address in the other. Only the JSON value true counts as verified."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from urllib.parse import quote, urlencode

import httpx
import jwt
from jwt import PyJWKClient, PyJWKClientConnectionError, PyJWKClientError

from .config import Settings

# The signature algorithms a provider's JWKS may sign with here: Hydra signs RS256 by
# default; ES256 is the other common choice. Never `none` and never an HMAC algorithm,
# whose key would be public.
ALGORITHMS = ["RS256", "ES256"]
BROWSER_SCOPE = "openid email profile"
SCOPE_READ, SCOPE_POST, SCOPE_INVITE = "crosswire.read", "crosswire.post", "crosswire.invite"
# What each lets a client do, as the provider's consent page and the OpenAPI document may say it.
TOOL_SCOPES = {
    SCOPE_READ: "Read your rooms, their messages and their boards",
    SCOPE_POST: "Post messages, acknowledgements and board entries as you",
    SCOPE_INVITE: "Invite people into your rooms, and join rooms as you",
}
# Who the person is, and a refresh token: what every client needs to be admitted at all.
IDENTITY_SCOPES = ["openid", "email", "profile", "offline_access"]
SCOPES_SUPPORTED = [*IDENTITY_SCOPES, *TOOL_SCOPES]
# JWT times (`iat`, `nbf`, `exp`) are whole seconds (RFC 7519 NumericDate, as Hydra writes
# them), and PyJWT compares them with a fractional `now`. With no leeway, an issuer whose clock
# runs a few milliseconds ahead of this one stamps a token it mints early in a second with an
# `iat` (and an access token's `nbf`) still ahead of this clock when the token arrives, and the
# fresh token is refused as "not yet valid": now and then, at random. One tick of the issuer's
# own resolution absorbs that. An issuer clock more than a whole second ahead is a clock fault,
# and it is still refused, so it is seen.
CLOCK_LEEWAY_S = 1


class SignInError(Exception):
    """A sign-in that cannot complete; the message is safe to show the person."""


@dataclass(frozen=True)
class Claims:
    sub: str
    email: str | None
    name: str | None
    expires_at: int
    email_verified: bool = False
    issued_at: int | None = None
    scopes: frozenset[str] = frozenset()        # of TOOL_SCOPES, for an access token


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def pkce_pair() -> tuple[str, str]:
    """(verifier, S256 challenge), RFC 7636: 32 random bytes give a 43-character verifier."""
    verifier = _b64url(secrets.token_bytes(32))
    return verifier, _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def authorize_url(settings: Settings, *, base: str, state: str, nonce: str, challenge: str) -> str:
    """The provider's authorization endpoint at its branded origin, for a sign-in started under
    `base`. It asks for exactly one audience, `<base>/mcp`: Hydra's `audience` and RFC
    8707's `resource` name the same resource, the one that origin's RFC 9728 metadata
    advertises. An issuer that grants one audience per authorization refuses a request naming
    two at its consent step (400 `invalid_target`), and the person never comes back. The gateway
    reads only the ID token of this sign-in; the access token beside it carries no tool scope, so it
    runs no tool at /mcp."""
    query = urlencode({
        "response_type": "code", "client_id": settings.oidc_client_id,
        "redirect_uri": settings.redirect_uri_at(base), "scope": BROWSER_SCOPE, "state": state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256",
        "audience": settings.mcp_url_at(base), "resource": settings.mcp_url_at(base)})
    return f"{settings.oidc_auth_origin.rstrip('/')}/oauth2/auth?{query}"


async def exchange_code(settings: Settings, client: httpx.AsyncClient, *, base: str, code: str,
                        verifier: str) -> dict:
    """The provider's token response for `code`, from a sign-in whose callback came back to
    `base` (its redirect URI, RFC 6749 §4.1.3). The client authenticates with HTTP Basic,
    each part form-encoded first (RFC 6749 §2.3.1)."""
    response = await client.post(
        f"{settings.oidc_base}/oauth2/token",
        auth=(quote(settings.oidc_client_id, safe=""), quote(settings.oidc_client_secret, safe="")),
        data={"grant_type": "authorization_code", "code": code, "redirect_uri": settings.redirect_uri_at(base),
              "code_verifier": verifier},
        headers={"Accept": "application/json"})
    try:
        body = response.json()
    except json.JSONDecodeError as exc:
        raise SignInError(f"The sign-in provider answered the code exchange with HTTP {response.status_code} "
                          "and a body that is not JSON.") from exc
    if response.status_code != 200 or not isinstance(body, dict):
        why = body.get("error_description") or body.get("error") if isinstance(body, dict) else None
        raise SignInError(f"The sign-in provider refused the code exchange (HTTP {response.status_code})"
                          + (f": {why}" if why else "."))
    if not isinstance(body.get("id_token"), str):
        raise SignInError("The sign-in provider returned no ID token; the client must be granted `openid`.")
    return body


def same_text(a: str, b: str) -> bool:
    """`a == b` in constant time, for any text: `hmac.compare_digest` raises TypeError on a str
    with a character beyond ASCII, which a query string or a cookie can carry."""
    return hmac.compare_digest(a.encode("utf-8", "surrogatepass"), b.encode("utf-8", "surrogatepass"))


def _text(value) -> str | None:
    return value if isinstance(value, str) and value else None


def _email(claims: dict) -> tuple[str | None, bool]:
    """(email, email_verified) from one set of claims: verified only if it is JSON true."""
    return _text(claims.get("email")), claims.get("email_verified") is True


def _access_email(claims: dict, ext: dict) -> tuple[str | None, bool]:
    fields = ("email", "email_verified")
    if not any(key in claims for key in fields):
        return _email(ext)
    email, verified = _email(claims)
    # A display address may come from either location. Verification requires a complete
    # pair in one location, and every mirrored field must agree (JSON true differs from 1).
    if email is None:
        return _text(ext.get("email")), False
    for key in fields:
        if key in ext and (type(ext[key]) is not type(claims.get(key)) or ext[key] != claims.get(key)):
            return email, False
    return email, verified


def _scopes(claims: dict) -> frozenset[str]:
    """Every scope an access token says it was granted, in `scope` and `scp` alike; a claim of
    another shape is InvalidTokenError, never read as none or as all."""
    said: set[str] = set()
    for name in ("scope", "scp"):
        value = claims.get(name)
        listed = value.split() if isinstance(value, str) else [] if value is None else value
        if not isinstance(listed, list) or not all(isinstance(one, str) for one in listed):
            raise jwt.InvalidTokenError(f"the token's `{name}` is neither a string nor a list of strings")
        said.update(listed)
    return frozenset(said)


class Verifier:
    """JWTs from OIDC_ISSUER. The JWKS is fetched by PyJWT's client and cached by `kid`."""

    def __init__(self, settings: Settings):
        self.settings = settings
        # The JWKS cache expires. A separate per-kid cache would trust retired keys indefinitely.
        self._jwks = PyJWKClient(f"{settings.oidc_base}/.well-known/jwks.json")

    def _decode(self, token: str, *, audience, required: list[str]) -> dict:
        try:
            key = self._jwks.get_signing_key_from_jwt(token).key
        except PyJWKClientConnectionError:
            raise
        except PyJWKClientError as exc:
            raise jwt.InvalidTokenError(f"no signing key of the issuer matches this token: {exc}") from exc
        return jwt.decode(token, key, algorithms=ALGORITHMS, audience=audience,
                          issuer=self.settings.oidc_issuer, leeway=CLOCK_LEEWAY_S,
                          options={"require": ["exp", "iss", "sub", "aud", *required]})

    def id_token(self, token: str, *, nonce: str) -> Claims:
        claims = self._decode(token, audience=self.settings.oidc_client_id, required=["iat"])
        if not same_text(str(claims.get("nonce", "")), nonce):
            raise jwt.InvalidTokenError("the ID token's nonce is not the one this sign-in sent")
        audience = claims["aud"]
        needs_azp = "azp" in claims or isinstance(audience, list) and len(audience) > 1
        if needs_azp and claims.get("azp") != self.settings.oidc_client_id:
            raise jwt.InvalidTokenError("the ID token does not name this client as its authorized party")
        email, verified = _email(claims)
        return Claims(sub=claims["sub"], email=email, name=_text(claims.get("name")),
                      expires_at=int(claims["exp"]), email_verified=verified)

    def access_token(self, token: str, *, base: str) -> Claims:
        """A bearer for /mcp or /tools presented under the served `base`: its `aud` names that
        base (the base, its /mcp, or both; a private gateway: its /mcp alone) and nothing
        else, so a token for another of this gateway's origins is refused too. A token that
        also names another resource was granted for that one too, and is refused here:
        admitting it would let a grant made to any of the issuer's resources be replayed
        against this one. Hydra puts the consent session's
        claims under `ext` unless they are mirrored to the top level."""
        audiences = self.settings.audiences_at(base)
        claims = self._decode(token, audience=audiences,
                              required=["iat"] if self.settings.admission.restricted else [])
        named = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
        foreign = [aud for aud in named if aud not in audiences]
        if foreign:
            raise jwt.InvalidAudienceError(f"the token is also for {', '.join(map(str, foreign))}: a token for "
                                           "this gateway names it alone")
        ext = claims.get("ext") if isinstance(claims.get("ext"), dict) else {}
        email, verified = _access_email(claims, ext)
        issued = claims.get("iat")
        scopes = _scopes(claims).intersection(TOOL_SCOPES)
        if not scopes and claims.get("client_id") in self.settings.legacy_unscoped_clients:
            scopes = frozenset(TOOL_SCOPES)
        return Claims(sub=claims["sub"], email=email, name=_text(claims.get("name")) or _text(ext.get("name")),
                      expires_at=int(claims["exp"]), email_verified=verified,
                      issued_at=int(issued) if isinstance(issued, (int, float)) and not isinstance(issued, bool)
                      else None, scopes=scopes)


class SessionCodec:
    """The `cw_session` cookie: `<base64url JSON>.<base64url HMAC-SHA256>` of {sub, exp}."""

    def __init__(self, secret: bytes):
        self._secret = secret

    def __repr__(self) -> str:
        return "SessionCodec()"

    def _mac(self, body: str) -> str:
        return _b64url(hmac.new(self._secret, body.encode("ascii"), hashlib.sha256).digest())

    def encode(self, payload: dict) -> str:
        body = _b64url(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        return f"{body}.{self._mac(body)}"

    def decode(self, value: str | None, *, now: float) -> dict | None:
        """The payload, or None for no cookie, a forged or altered one, or an expired one:
        each of them means the browser is not signed in. So does a value beyond ASCII,
        which this codec never writes."""
        if not value or not value.isascii() or value.count(".") != 1:
            return None
        body, mac = value.split(".")
        if not hmac.compare_digest(mac, self._mac(body)):
            return None
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        if not isinstance(payload, dict) or not isinstance(payload.get("exp"), int) or payload["exp"] <= now:
            return None
        return payload
