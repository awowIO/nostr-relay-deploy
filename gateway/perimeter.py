"""Which origin a request is for, and, behind a tenant edge, how it reached the gateway.

One gateway fronts one relay, and so one company's Crosswire: the relay takes NIP-42 proofs for
exactly one URL (ncli's NCLI_NIP11_URL), and RELAY_PUBLIC_URL must be that URL. The gateway
signs its own hosted homes' proofs for it, and every invite and token it hands out names it. It
never checks a NIP-42 proof itself: the relay does.

Served origins. PUBLIC_ORIGIN is the gateway's canonical origin. LEGACY_PUBLIC_ORIGINS lists the
origins it also answers on while clients move off them, such as a shared host that predates
per-company hosts. Every request except GET /healthz (the kubelet's probe, which names the pod's
address) must carry exactly one Host header naming a served origin's host and port. Under HTTP/2
that is the `:authority`, which ASGI servers pass as `host`. Any other request gets 421 Misdirected
Request before a route runs. That covers a connection a client reuses for another host under one
wildcard certificate (HTTP/2 coalescing) and a proxy that routes a foreign host here by mistake.
A request that passes acts for its own origin alone: the Origin its browser routes must send,
its RFC 9728 metadata, the audience its bearer must name, the redirect URI of a sign-in it starts
and the origin its browser session is bound to.

Tenant wire origins. With TENANT_WIRE_DOMAIN set to the parent of the per-company hosts (for
example app.example.com), PUBLIC_ORIGIN must be exactly `https://<company>-wire.<TENANT_WIRE_DOMAIN>`.
That host is one DNS label, the company's slug plus `-wire`, so the same single-label wildcard
certificate for `*.<TENANT_WIRE_DOMAIN>` covers it and the company's workspace host
`<company>.<TENANT_WIRE_DOMAIN>`. RELAY_PUBLIC_URL must be `wss://` on that same host with no port,
path or trailing slash, which is the canonical NIP-42 URL. A slug that itself ends in `-wire` is
refused: its workspace host would be another company's Crosswire host. No legacy origin may sit
under TENANT_WIRE_DOMAIN, where every name is some company's.

Ingress attestation (optional, fail-closed once configured). Behind a tenant edge that enforces a
company's TenantAccessPolicy, set INGRESS_ATTESTATION_KEYS, TENANT_ACCESS_POLICY and
TENANT_CONTAINER_ID together. Every request except GET /healthz must then carry exactly one
`X-Ingress-Attestation` header: a JWT the edge signed with Ed25519 (`alg: EdDSA`) whose claims are
- `aud`: the origin the edge routed the request to, one string, equal to the request's own origin;
- `exp` and `iat`, checked with one second of leeway (the edge sets the lifetime; one request is
  enough);
- `tenant_id` and `policy_version`, present and logged with any refusal;
- `container_id`, equal to TENANT_CONTAINER_ID: the company container this gateway serves;
- `transport`, how the request reached the edge, one of `public` (public :443), `network`
  (public :443 from an allowlisted source network or with a managed client certificate),
  `privatelink` or `tailscale` (a private transport bound to the company's container).
TENANT_ACCESS_POLICY is the company's policy as this gateway enforces it: `sso` permits every
transport, `sso+network` all but `public`, and `private` only `privatelink` and `tailscale`. A
request that fails any of these checks gets 403 before a route runs: `ingress_unattested`,
`wrong_container` or `transport_not_permitted`. The edge must strip any `X-Ingress-Attestation`
a client sends. A policy being tightened in report-only mode stays report-only at the edge.
TENANT_ACCESS_POLICY changes here when enforcement starts, because this check never reports
without refusing. With none of the three set, the gateway checks no attestation and ignores the
header."""
from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .admission import dns_name

log = logging.getLogger("gateway.perimeter")

LEGACY_ENV = "LEGACY_PUBLIC_ORIGINS"
TENANT_DOMAIN_ENV = "TENANT_WIRE_DOMAIN"
KEYS_ENV, POLICY_ENV, CONTAINER_ENV = "INGRESS_ATTESTATION_KEYS", "TENANT_ACCESS_POLICY", "TENANT_CONTAINER_ID"
ATTESTATION_HEADER = "X-Ingress-Attestation"
# The one route answered whatever the Host: the kubelet probes the pod at its own address.
UNBOUND_PATHS = frozenset({"/healthz"})
# The label that marks a company's Crosswire host beside its workspace host.
WIRE_SUFFIX = "-wire"
# RFC 1035 §2.3.4 as RFC 1123 §2.1 relaxed it: a label is at most 63 characters.
LABEL_MAX = 63
COMPANY = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")
DEFAULT_PORTS = {"https": 443, "http": 80, "wss": 443, "ws": 80}
# What each TenantAccessPolicy mode lets reach the company's origins.
PRIVATE_TRANSPORTS = frozenset({"privatelink", "tailscale"})
POLICIES = {
    "sso": frozenset({"public", "network"}) | PRIVATE_TRANSPORTS,
    "sso+network": frozenset({"network"}) | PRIVATE_TRANSPORTS,
    "private": PRIVATE_TRANSPORTS,
}
TRANSPORTS = frozenset().union(*POLICIES.values())
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
NO_STORE = [(b"cache-control", b"no-store"), (b"content-type", b"application/json")]


@dataclass(frozen=True)
class ServedOrigin:
    """An origin the gateway answers on: `url` as configured (`scheme://host[:port]`), and the
    lowercased host and effective port a Host header must name."""
    url: str
    host: str
    port: int

    @classmethod
    def of(cls, url: str) -> ServedOrigin:
        parts = urlsplit(url)
        return cls(url=url, host=parts.hostname or "", port=parts.port or DEFAULT_PORTS[parts.scheme])

    def named_by(self, host: str, port: int | None) -> bool:
        return host == self.host and (port is None or port == self.port)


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


def wire_company(host: str, domain: str) -> str | None:
    """The company whose Crosswire host `host` is under the tenant domain `domain`
    (`<company>-wire.<domain>`, one label), or None when it is no such host."""
    label, dot, parent = host.partition(".")
    if not dot or parent != domain or not label.endswith(WIRE_SUFFIX):
        return None
    return label[:-len(WIRE_SUFFIX)] or None


def check_company(company: str) -> str:
    """`company` as a slug that names one Crosswire host, or ValueError naming what is wrong."""
    if len(company) + len(WIRE_SUFFIX) > LABEL_MAX or not COMPANY.fullmatch(company):
        raise ValueError(f"the company slug {company!r} is not a DNS label of lowercase letters, digits and "
                         f"hyphens that leaves room for {WIRE_SUFFIX!r} within {LABEL_MAX} characters")
    if company.endswith(WIRE_SUFFIX):
        raise ValueError(f"the company slug {company!r} ends in {WIRE_SUFFIX!r}: its workspace host would be "
                         f"the Crosswire host of the company {company[:-len(WIRE_SUFFIX)]!r}")
    return company


def tenant_domain(raw: str) -> str:
    """TENANT_WIRE_DOMAIN as a lowercased DNS name, or ValueError."""
    try:
        return dns_name(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{TENANT_DOMAIN_ENV}: {raw!r} {exc}. Name the parent of the company hosts, such "
                         "as app.example.com") from exc


def attestation_keys(raw: str) -> tuple[Ed25519PublicKey, ...]:
    """INGRESS_ATTESTATION_KEYS: Ed25519 public keys as 64 hex characters, separated by commas
    or whitespace (more than one while the edge rotates its key), or ValueError."""
    items = [item for item in re.split(r"[\s,]+", raw) if item]
    if not items:
        raise ValueError(f"{KEYS_ENV} is set but lists nothing. List the tenant edge's Ed25519 public keys")
    keys = []
    for item in items:
        if not _HEX64.fullmatch(item):
            raise ValueError(f"{KEYS_ENV}: {item!r} is not an Ed25519 public key as 64 hex characters")
        keys.append(Ed25519PublicKey.from_public_bytes(bytes.fromhex(item)))
    return tuple(keys)


class Refused(Exception):
    """A request the perimeter turns away: `code` is stable, `message` is for the caller."""

    def __init__(self, code: str, message: str, *, status: int):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


@dataclass(frozen=True)
class IngressPolicy:
    """What a tenant edge's attestation must say for a request to reach this gateway."""
    keys: tuple[Ed25519PublicKey, ...]
    policy: str
    container_id: str

    def __repr__(self) -> str:
        return f"IngressPolicy(keys={len(self.keys)}, policy={self.policy!r}, container_id={self.container_id!r})"

    def verify(self, token: str, *, origin: str, leeway: float) -> dict:
        """The attestation's claims when it admits a request for `origin`, else Refused."""
        claims = None
        for key in self.keys:
            try:
                claims = jwt.decode(token, key, algorithms=["EdDSA"], audience=origin, leeway=leeway,
                                    options={"require": ["aud", "exp", "iat"]})
                break
            except jwt.InvalidSignatureError:
                continue
            except jwt.InvalidTokenError as exc:
                raise Refused("ingress_unattested", f"The ingress attestation was refused: {exc}", status=403) from exc
        if claims is None:
            raise Refused("ingress_unattested", "The ingress attestation is not signed by a key this gateway "
                          f"trusts ({KEYS_ENV}).", status=403)
        if claims["aud"] != origin:
            raise Refused("ingress_unattested", "The ingress attestation must name this request's origin alone "
                          "in `aud`.", status=403)
        for name in ("tenant_id", "container_id", "transport", "policy_version"):
            if claims.get(name) in (None, "") or isinstance(claims.get(name), (dict, list, bool)):
                raise Refused("ingress_unattested", f"The ingress attestation carries no `{name}`.", status=403)
        if claims["container_id"] != self.container_id:
            raise Refused("wrong_container", "The ingress attestation is for another company container than "
                          "the one this gateway serves.", status=403)
        if claims["transport"] not in POLICIES[self.policy]:
            raise Refused("transport_not_permitted", f"This company's access policy ({self.policy}) does not "
                          f"admit requests that arrive over {claims['transport']!r}.", status=403)
        return claims


def ingress_policy(keys_raw: str | None, policy_raw: str | None, container_raw: str | None) -> IngressPolicy | None:
    """INGRESS_ATTESTATION_KEYS, TENANT_ACCESS_POLICY and TENANT_CONTAINER_ID: all three, or none
    (no attestation is checked). One or two of them is ValueError: half a policy is no policy."""
    given = {KEYS_ENV: keys_raw, POLICY_ENV: policy_raw, CONTAINER_ENV: container_raw}
    if all(value is None for value in given.values()):
        return None
    missing = [name for name, value in given.items() if value is None or not value.strip()]
    if missing:
        raise ValueError(f"set {', '.join(missing)} too, or none of {', '.join(given)}: an ingress attestation "
                         "is checked against all three")
    policy = policy_raw.strip()
    if policy not in POLICIES:
        raise ValueError(f"{POLICY_ENV} must be one of {', '.join(POLICIES)}, got {policy_raw!r}")
    container = container_raw.strip()
    if not container.isascii() or not container.isprintable():
        raise ValueError(f"{CONTAINER_ENV} must be printable ASCII, got {container_raw!r}")
    return IngressPolicy(keys=attestation_keys(keys_raw), policy=policy, container_id=container)


class Perimeter:
    """ASGI middleware: binds each request to the served origin its Host names (421 otherwise)
    and, when an ingress policy is configured, checks its attestation (403 otherwise). The
    origin a request is for is `request.state.origin`."""

    def __init__(self, app, *, origins: tuple[ServedOrigin, ...], policy: IngressPolicy | None, leeway: float):
        self.app, self.origins, self.policy, self.leeway = app, origins, policy, leeway

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"] in UNBOUND_PATHS:
            await self.app(scope, receive, send)
            return
        try:
            origin = self._admit(scope)
        except Refused as exc:
            await _refuse(send, exc)
            return
        scope.setdefault("state", {})["origin"] = origin.url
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
        stamps = [value.decode("latin-1") for name, value in scope["headers"]
                  if name == ATTESTATION_HEADER.lower().encode()]
        try:
            if len(stamps) != 1:
                raise Refused("ingress_unattested", f"This gateway takes requests only through its tenant edge, "
                              f"which sends one {ATTESTATION_HEADER} header ({len(stamps)} arrived).", status=403)
            claims = self.policy.verify(stamps[0], origin=origin.url, leeway=self.leeway)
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
