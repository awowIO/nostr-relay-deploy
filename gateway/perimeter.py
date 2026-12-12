"""Which origin and base path a request is for, and, behind a tenant edge, how it reached the gateway.

One gateway fronts one relay, and so one company's Crosswire: the relay takes NIP-42 proofs for
exactly one URL (ncli's NCLI_NIP11_URL, compared literally), and RELAY_PUBLIC_URL must be that URL
in its canonical form (nostr-mailbox's `canonical_relay_url`). The gateway signs its own hosted
homes' proofs for it, and every invite and token it hands out names it. It never checks a NIP-42
proof itself: the relay does.

Served origins. PUBLIC_ORIGIN is the gateway's canonical origin, and PUBLIC_PATH (optional) the base
path its whole surface lives under there, such as `/wire` on a company origin whose root belongs to
the Console. LEGACY_PUBLIC_ORIGINS lists the origins it also answers on, at their root, while clients
move off them, such as a shared host that predates per-company origins. Every request except GET
/healthz (the kubelet's probe, which names the pod's address) must carry exactly one Host header
naming a served origin's host and port. Under HTTP/2 that is the `:authority`, which ASGI servers
pass as `host`. Any other request gets 421 Misdirected Request before a route runs. That covers a
connection a client reuses for another host under one wildcard certificate (HTTP/2 coalescing) and a
proxy that routes a foreign host here by mistake. On an origin with a base path, a request must also
name a path under it (`<path>` or `<path>/...`, matched by whole segments, so `/wirex` is not under
`/wire`) or the RFC 9728 metadata of its MCP resource (`/.well-known/oauth-protected-resource<path>/mcp`);
anything else is 404 before a route runs. The base path is then the request's ASGI `root_path`, so
the routes are the same on every origin and a URL built from the request (a trailing-slash redirect)
stays under the base. A request that passes acts for its own origin and base alone: the Origin its
browser routes must send, its RFC 9728 metadata, the audience its bearer must name, and how its
browser signs in (gateway/principal.py on an origin with a base path, the provider's sign-in and a
host-only cookie on one without).

Company origins. With TENANT_DOMAIN set to the parent of the per-company origins (for example
app.example.com), PUBLIC_ORIGIN must be exactly `https://<company>.<TENANT_DOMAIN>` (one lowercase DNS
label, no port), PUBLIC_PATH must be set, and RELAY_PUBLIC_URL must be exactly
`wss://<company>.<TENANT_DOMAIN><PUBLIC_PATH>`. No legacy origin may sit under TENANT_DOMAIN, where
every name is some company's. TENANT_WIRE_DOMAIN, which put Crosswire on a `<company>-wire` host of
its own, is retired: a gateway that still sets it stops, naming its replacement.

Ingress attestation (optional, fail-closed once configured). Behind a tenant edge that enforces a
company's TenantAccessPolicy, set INGRESS_ATTESTATION_KEYS, TENANT_ACCESS_POLICY and
TENANT_CONTAINER_ID together. The edge's keys may instead, or as well, be listed in a file that
INGRESS_ATTESTATION_KEYS_FILE names (`listed_keys`: 64-hex or PEM public keys), such as a mounted
Secret or ConfigMap. Every request except GET /healthz must then carry exactly one
`X-Ingress-Attestation` header: a JWT the edge signed with Ed25519 (`alg: EdDSA`) whose claims are
- `aud`: the origin the edge routed the request to, one string, equal to the request's own origin;
- `exp` and `iat`, whole seconds checked with one second of leeway, and at most ATTESTATION_MAX_S
  apart: an attestation is for one request, and one that lives longer is refused;
- `host`, the request's own host, always present;
- `tenant_id` and `container_id`: ids, each a non-empty string or an integer, compared as text
  (`id_text`: the integer 12 and the string "12" are one id), because the edge signs one attestation
  for the Console, which reads integers, and for this gateway;
- `container_id` equal to TENANT_CONTAINER_ID: the company container this gateway serves;
- `policy_version`, a whole number of 0 or more (or its decimal digits), never below the highest one
  this process has seen for the company: an edge still enforcing the policy from before a change
  classified this request under that one. The highest is kept in memory alone, so a policy store
  restored to an older version needs a restart of the gateway, and no repair of its database;
- `transport`, how the request reached the edge, one of `public` (public :443), `network`
  (public :443 from an allowlisted source network or with a managed client certificate), or a
  private transport bound to the company: `private` (the Console's name for any of them),
  `privatelink` or `tailscale`.
TENANT_ACCESS_POLICY is the company's policy as this gateway enforces it: `sso` permits every
transport, `sso+network` all but `public`, and `private` only the private ones. A request that fails
any of these checks gets 403 before a route runs: `ingress_unattested`, `wrong_container` or
`transport_not_permitted`. The edge must strip any `X-Ingress-Attestation` a client sends. A policy
being tightened in report-only mode stays report-only at the edge. TENANT_ACCESS_POLICY changes here
when enforcement starts, because this check never reports without refusing. With none of the three
set, the gateway checks no attestation and ignores the header."""
from __future__ import annotations

import json
import logging
import re
import threading
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .admission import dns_name

log = logging.getLogger("gateway.perimeter")

LEGACY_ENV = "LEGACY_PUBLIC_ORIGINS"
PATH_ENV = "PUBLIC_PATH"
TENANT_DOMAIN_ENV = "TENANT_DOMAIN"
# Crosswire's own `<company>-wire.<domain>` host, never served: its gateway setting stops the process.
RETIRED_TENANT_ENV = "TENANT_WIRE_DOMAIN"
KEYS_ENV, POLICY_ENV, CONTAINER_ENV = "INGRESS_ATTESTATION_KEYS", "TENANT_ACCESS_POLICY", "TENANT_CONTAINER_ID"
KEYS_FILE_ENV = "INGRESS_ATTESTATION_KEYS_FILE"
ATTESTATION_HEADER = "X-Ingress-Attestation"
# The one route answered whatever the Host and path: the kubelet probes the pod at its own address.
UNBOUND_PATHS = frozenset({"/healthz"})
# RFC 9728 §3.1: the metadata of the resource https://h/p/mcp is at https://h/.well-known/oauth-protected-resource/p/mcp.
METADATA_PREFIX = "/.well-known/oauth-protected-resource"
# RFC 1035 §2.3.4 as RFC 1123 §2.1 relaxed it: a label is at most 63 characters.
LABEL_MAX = 63
COMPANY = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")
# A base path's segments: RFC 3986 unreserved characters, the same rule nostr-mailbox's
# canonical relay URL holds a path to, so `wss://<host><PUBLIC_PATH>` is canonical as written.
SEGMENT = re.compile(r"[A-Za-z0-9._~-]+")
DEFAULT_PORTS = {"https": 443, "http": 80, "wss": 443, "ws": 80}
# What each TenantAccessPolicy mode lets reach the company's origins. `private` is the Console's
# name for a private transport bound to the company; `privatelink` and `tailscale` name which one.
PRIVATE_TRANSPORTS = frozenset({"private", "privatelink", "tailscale"})
POLICIES = {
    "sso": frozenset({"public", "network"}) | PRIVATE_TRANSPORTS,
    "sso+network": frozenset({"network"}) | PRIVATE_TRANSPORTS,
    "private": PRIVATE_TRANSPORTS,
}
TRANSPORTS = frozenset().union(*POLICIES.values())
ID_CLAIMS = ("tenant_id", "container_id", "policy_version")
# The longest an attestation may live (`exp - iat`), in seconds: the cap the Console holds the same
# attestation to. The edge signs one per request, so a longer-lived one is not the edge's.
ATTESTATION_MAX_S = 5
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
# A PEM block (RFC 7468): its label, and everything to the END line that closes it.
_PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", re.DOTALL)
NO_STORE = [(b"cache-control", b"no-store"), (b"content-type", b"application/json")]


def id_text(value) -> str | None:
    """An id claim as text: a string as it is, an integer as its decimal digits (12 and "12" are
    one id), or None for anything else: absent, empty, a boolean, a float, a list or an object, or a
    string with control characters or surrounding blanks. One rule for every signed id this gateway
    reads, the edge's attestation and the Console's principal alike."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str) and value and value.isascii() and value.isprintable() and value == value.strip():
        return value
    return None


def base_path(raw: str) -> str:
    """PUBLIC_PATH: `/seg[/seg…]`, each segment RFC 3986 unreserved characters and neither `.` nor
    `..`, with no trailing slash; or ValueError saying what is wrong. "" and "/" mean the root."""
    if raw in ("", "/"):
        return ""
    segments = raw.split("/")
    if (raw[0] != "/" or raw.endswith("/")
            or not all(SEGMENT.fullmatch(s) and s not in (".", "..") for s in segments[1:])):
        raise ValueError(f"{PATH_ENV} must be a path such as /wire: segments of letters, digits and -._~, "
                         f"no '.' or '..' segment and no trailing slash, got {raw!r}")
    return raw


@dataclass(frozen=True)
class ServedOrigin:
    """An origin the gateway answers on: `url` as configured (`scheme://host[:port]`), the
    lowercased host and effective port a Host header must name, and the base `path` the gateway's
    surface lives under there ("" for the root)."""
    url: str
    host: str
    port: int
    path: str = ""

    @classmethod
    def of(cls, url: str, path: str = "") -> ServedOrigin:
        parts = urlsplit(url)
        return cls(url=url, host=parts.hostname or "", port=parts.port or DEFAULT_PORTS[parts.scheme], path=path)

    @property
    def base(self) -> str:
        """Where the gateway's routes are on this origin: `<origin><path>`."""
        return self.url + self.path

    @property
    def metadata_path(self) -> str:
        """The RFC 9728 metadata path of this origin's MCP resource, `<base>/mcp`."""
        return f"{METADATA_PREFIX}{self.path}/mcp"

    def named_by(self, host: str, port: int | None) -> bool:
        return host == self.host and (port is None or port == self.port)

    def route(self, path: str) -> str | None:
        """The gateway's own route for a request path on this origin: the path with the base taken
        off, whole segments only; the MCP resource's metadata path as the route that serves it; or
        None for a path outside the base, which this gateway does not answer here."""
        if not self.path:
            return path
        if path == self.path:
            return "/"
        if path.startswith(self.path + "/"):
            return path[len(self.path):]
        if path == self.metadata_path:
            return f"{METADATA_PREFIX}/mcp"
        return None


def parse_host(value: str) -> tuple[str, int | None] | None:
    """A Host header as (lowercased host, port or None), or None for anything that is not
    `uri-host [":" port]` (RFC 9110 §7.2): text beyond ASCII, whitespace, userinfo, a path, a
    query or a port that is not a number."""
    if not value or not value.isascii() or any(c in value for c in " \t@/\\?#"):
        return None
    try:
        parts = urlsplit(f"//{value}")
        port = parts.port
    except ValueError:
        return None
    if not parts.hostname:
        return None
    return parts.hostname, port


def resolve(origins: Iterable[ServedOrigin], value: str) -> ServedOrigin | None:
    named = parse_host(value)
    if named is None:
        return None
    return next((origin for origin in origins if origin.named_by(*named)), None)


def company_of(host: str, domain: str) -> str | None:
    """The company whose origin `host` is under the tenant domain `domain` (`<company>.<domain>`,
    one label of lowercase letters, digits and hyphens), or None when it is no such host."""
    label, dot, parent = host.partition(".")
    if not dot or parent != domain or len(label) > LABEL_MAX or not COMPANY.fullmatch(label):
        return None
    return label


def tenant_domain(raw: str) -> str:
    """TENANT_DOMAIN as a lowercased DNS name, or ValueError."""
    try:
        return dns_name(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{TENANT_DOMAIN_ENV}: {raw!r} {exc}. Name the parent of the company origins, such "
                         "as app.example.com") from exc


def ed25519_keys(raw: str, name: str, what: str) -> tuple[Ed25519PublicKey, ...]:
    """Ed25519 public keys as 64 hex characters, separated by commas or whitespace (more than one
    while their signer rotates), or ValueError naming the variable `name`."""
    items = [item for item in re.split(r"[\s,]+", raw) if item]
    if not items:
        raise ValueError(f"{name} is set but lists nothing. List {what}")
    keys = []
    for item in items:
        if not _HEX64.fullmatch(item):
            raise ValueError(f"{name}: {item!r} is not an Ed25519 public key as 64 hex characters")
        keys.append(Ed25519PublicKey.from_public_bytes(bytes.fromhex(item)))
    return tuple(keys)


def key_file(raw: str, name: str, what: str) -> tuple[Ed25519PublicKey, ...]:
    """The Ed25519 public keys in the file whose absolute path `raw` is: PEM public keys
    (`-----BEGIN PUBLIC KEY-----`, SubjectPublicKeyInfo, as `openssl pkey -pubout` writes them) and
    64-hex keys separated by commas or whitespace, in any mix, at least one. Anything else in it (a
    private key, a key of another kind, a stray word) is ValueError naming the variable `name`."""
    path = Path(raw.strip())
    if not path.is_absolute():
        raise ValueError(f"{name} must be the absolute path of a file of {what}, got {raw!r}")
    try:
        text = path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"{name}: cannot read {path}: {exc}") from exc
    keys = []
    for block in _PEM.finditer(text):
        label = block.group(1)
        if label != "PUBLIC KEY":
            raise ValueError(f"{name}: {path} holds a PEM {label}, not a public key"
                             + (": list the public key alone (openssl pkey -pubout)" if "PRIVATE" in label else ""))
        try:
            key = serialization.load_pem_public_key(block.group(0).encode("ascii"))
        except ValueError as exc:
            raise ValueError(f"{name}: {path} holds a PEM public key that does not load: {exc}") from exc
        if isinstance(key, Ed25519PublicKey):
            keys.append(key)
            continue
        raise ValueError(f"{name}: {path} holds a public key that is not Ed25519 ({type(key).__name__})")
    for item in re.split(r"[\s,]+", _PEM.sub(" ", text)):
        if not item:
            continue
        if not _HEX64.fullmatch(item):
            raise ValueError(f"{name}: {path} holds {item[:20]!r}, which is neither an Ed25519 public key as 64 hex "
                             "characters nor a PEM public key")
        keys.append(Ed25519PublicKey.from_public_bytes(bytes.fromhex(item)))
    if not keys:
        raise ValueError(f"{name}: {path} lists no key. List {what} in it")
    return tuple(keys)


def present(raw: str | None) -> bool:
    """A setting that is there and not blank. A blank one counts as unset, as it always has here."""
    return raw is not None and bool(raw.strip())


def listed_keys(inline: str | None, file: str | None, *, keys_env: str, file_env: str,
                what: str) -> tuple[Ed25519PublicKey, ...]:
    """The Ed25519 public keys `keys_env` lists (64 hex each), the keys in the file `file_env` names
    (key_file), or both, as one list without repeats. The caller has checked that one is present."""
    keys = [*(ed25519_keys(inline, keys_env, what) if present(inline) else ()),
            *(key_file(file, file_env, what) if present(file) else ())]
    return tuple({key.public_bytes_raw(): key for key in keys}.values())


def attestation_keys(raw: str | None, file: str | None = None) -> tuple[Ed25519PublicKey, ...]:
    """INGRESS_ATTESTATION_KEYS and INGRESS_ATTESTATION_KEYS_FILE, or ValueError."""
    return listed_keys(raw, file, keys_env=KEYS_ENV, file_env=KEYS_FILE_ENV,
                       what="the tenant edge's Ed25519 public keys")


def eddsa_claims(token: str, keys: tuple[Ed25519PublicKey, ...], *, leeway: float, keys_env: str, **checks) -> dict:
    """The claims of an EdDSA JWT signed by one of `keys`, decoded by PyJWT with `checks`
    (audience, issuer, options), or jwt.InvalidTokenError: one that no listed key signed says so."""
    for key in keys:
        try:
            return jwt.decode(token, key, algorithms=["EdDSA"], leeway=leeway, **checks)
        except jwt.InvalidSignatureError:
            continue
    raise jwt.InvalidSignatureError(f"it is not signed by a key this gateway trusts ({keys_env})")


class Refused(Exception):
    """A request the perimeter turns away: `code` is stable, `message` is for the caller."""

    def __init__(self, code: str, message: str, *, status: int):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


class _Highest:
    """The highest policy version attested so far. `admits` is one step: two requests at once cannot
    both pass on either side of a newer one."""

    def __init__(self):
        self._lock, self.value = threading.Lock(), 0

    def admits(self, version: int) -> bool:
        with self._lock:
            if version < self.value:
                return False
            self.value = version
            return True


@dataclass(frozen=True)
class IngressPolicy:
    """What a tenant edge's attestation must say for a request to reach this gateway."""
    keys: tuple[Ed25519PublicKey, ...]
    policy: str
    container_id: str
    highest: _Highest = field(default_factory=_Highest, compare=False)

    def __repr__(self) -> str:
        return f"IngressPolicy(keys={len(self.keys)}, policy={self.policy!r}, container_id={self.container_id!r})"

    def verify(self, token: str, *, origin: str, leeway: float, host: str) -> dict:
        """The attestation's claims, ids as text, when it admits a request for `origin`, else Refused."""
        try:
            claims = eddsa_claims(token, self.keys, leeway=leeway, keys_env=KEYS_ENV, audience=origin,
                                  options={"require": ["aud", "exp", "iat"]})
        except jwt.InvalidTokenError as exc:
            raise Refused("ingress_unattested", f"The ingress attestation was refused: {exc}", status=403) from exc
        if claims["aud"] != origin:
            raise Refused("ingress_unattested", "The ingress attestation must name this request's origin alone "
                          "in `aud`.", status=403)
        issued, expires = claims["iat"], claims["exp"]
        if not all(isinstance(at, int) and not isinstance(at, bool) for at in (issued, expires)):
            raise Refused("ingress_unattested", "The ingress attestation's iat and exp are not whole seconds.",
                          status=403)
        if expires - issued > ATTESTATION_MAX_S:
            raise Refused("ingress_unattested", f"The ingress attestation lives {expires - issued} s, over the "
                          f"{ATTESTATION_MAX_S} s one request's may.", status=403)
        for name in ID_CLAIMS:
            said = id_text(claims.get(name))
            if said is None:
                raise Refused("ingress_unattested", f"The ingress attestation carries no `{name}` as a string or an "
                              "integer.", status=403)
            claims[name] = said
        if not isinstance(claims.get("transport"), str) or not claims["transport"]:
            raise Refused("ingress_unattested", "The ingress attestation carries no `transport`.", status=403)
        if claims.get("host") != host:
            raise Refused("ingress_unattested", "The ingress attestation does not name this request's host in "
                          "`host`.", status=403)
        if claims["container_id"] != self.container_id:
            raise Refused("wrong_container", "The ingress attestation is for another company container than "
                          "the one this gateway serves.", status=403)
        if not claims["policy_version"].isdigit():
            raise Refused("ingress_unattested", "The ingress attestation's `policy_version` is not a whole number of "
                          "0 or more.", status=403)
        # Signed, live and for this company, so its version counts, whatever the transport it attests.
        if not self.highest.admits(int(claims["policy_version"])):
            raise Refused("ingress_unattested", f"The ingress attestation is under policy version "
                          f"{claims['policy_version']}, older than {self.highest.value}, which this gateway has "
                          "already seen.", status=403)
        if claims["transport"] not in POLICIES[self.policy]:
            raise Refused("transport_not_permitted", f"This company's access policy ({self.policy}) does not "
                          f"admit requests that arrive over {claims['transport']!r}.", status=403)
        return claims


def ingress_policy(keys_raw: str | None, policy_raw: str | None, container_raw: str | None,
                   keys_file: str | None = None) -> IngressPolicy | None:
    """INGRESS_ATTESTATION_KEYS (or INGRESS_ATTESTATION_KEYS_FILE, or both), TENANT_ACCESS_POLICY and
    TENANT_CONTAINER_ID: all three, or none (no attestation is checked). One or two of them is
    ValueError: half a policy is no policy."""
    given = {KEYS_ENV: keys_raw, POLICY_ENV: policy_raw, CONTAINER_ENV: container_raw}
    if keys_file is None and all(value is None for value in given.values()):
        return None
    missing = [name for name, value in given.items()
               if not present(value) and not (name == KEYS_ENV and present(keys_file))]
    if missing:
        raise ValueError(f"set {', '.join(missing)} too, or none of {', '.join(given)}: an ingress attestation "
                         f"is checked against all three (the keys from {KEYS_ENV}, the file {KEYS_FILE_ENV} names, "
                         "or both)")
    policy = policy_raw.strip()
    if policy not in POLICIES:
        raise ValueError(f"{POLICY_ENV} must be one of {', '.join(POLICIES)}, got {policy_raw!r}")
    container = id_text(container_raw.strip())
    if container is None:
        raise ValueError(f"{CONTAINER_ENV} must be printable ASCII, got {container_raw!r}")
    return IngressPolicy(keys=attestation_keys(keys_raw, keys_file), policy=policy, container_id=container)


class Perimeter:
    """ASGI middleware: binds each request to the served origin its Host names (421 otherwise),
    when an ingress policy is configured checks its attestation (403 otherwise), and on an origin
    with a base path makes the base its ASGI root_path (404 for a path outside it). The request's origin
    is `request.state.origin`, its base URL `request.state.base` and the ServedOrigin
    `request.state.served`."""

    def __init__(self, app, *, origins: tuple[ServedOrigin, ...], policy: IngressPolicy | None, leeway: float):
        self.app, self.origins, self.policy, self.leeway = app, origins, policy, leeway

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"] in UNBOUND_PATHS:
            await self.app(scope, receive, send)
            return
        try:
            origin = self._admit(scope)
            route = origin.route(scope["path"])
            if route is None:
                raise Refused("not_found", f"This gateway answers only under {origin.path}/ on {origin.url}.",
                              status=404)
        except Refused as exc:
            await _refuse(send, exc)
            return
        path = scope["path"]
        if origin.path and (path == origin.path or path.startswith(origin.path + "/")):
            # Under the base: the base is the app's ASGI root_path, so routing sees `route` while the
            # path stays whole, and a URL built from the request keeps the base. Starlette's
            # trailing-slash redirect (`<base>/api/me/` to `<base>/api/me`) is one: built from a path
            # with the base taken off, it would send the browser to the Console's `/api/me`.
            scope = {**scope, "root_path": origin.path}
        elif route != path:
            scope = {**scope, "path": route, "raw_path": route.encode("ascii", "surrogateescape")}
        state = scope.setdefault("state", {})
        state.update(origin=origin.url, base=origin.base, served=origin)
        await self.app(scope, receive, send)

    def _admit(self, scope) -> ServedOrigin:
        hosts = [value.decode("latin-1") for name, value in scope["headers"] if name == b"host"]
        origin = resolve(self.origins, hosts[0]) if len(hosts) == 1 else None
        if origin is None:
            log.warning("421 %s %s: Host %r names no origin this gateway serves (%s)", scope["method"],
                        scope["path"], hosts, ", ".join(o.url for o in self.origins))
            raise Refused("misdirected_request", "This gateway does not serve the host this request names.",
                          status=421)
        if self.policy is None:
            return origin
        stamps = [value.decode("latin-1").strip() for name, value in scope["headers"]
                  if name == ATTESTATION_HEADER.lower().encode()]
        try:
            if len(stamps) != 1:
                raise Refused("ingress_unattested", f"This gateway takes requests only through its tenant edge, "
                              f"which sends one {ATTESTATION_HEADER} header ({len(stamps)} arrived).", status=403)
            claims = self.policy.verify(stamps[0], origin=origin.url, leeway=self.leeway, host=origin.host)
        except Refused as exc:
            log.warning("403 %s %s for %s: %s (%s)", scope["method"], scope["path"], origin.url, exc.code, exc.message)
            raise
        log.debug("attested %s %s: tenant %s, container %s, transport %s, policy version %s", scope["method"],
                  scope["path"], claims["tenant_id"], claims["container_id"], claims["transport"],
                  claims["policy_version"])
        return origin


async def _refuse(send, exc: Refused) -> None:
    body = json.dumps({"error": exc.code, "message": exc.message}).encode()
    await send({"type": "http.response.start", "status": exc.status,
                "headers": [*NO_STORE, (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})
