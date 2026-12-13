"""The gateway's configuration: environment variables only, checked once at startup.

Required: PUBLIC_ORIGIN, RELAY_PUBLIC_URL, OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET,
SESSION_SECRET, KEY_ENCRYPTION_KEY, GATEWAY_NSEC. Optional: RELAY_INTERNAL_URL,
OIDC_AUTH_ORIGIN, DATA_DIR, HOMES_DIR, SIGNUPS, MAX_DAILY_SIGNUPS, MAX_SIGNUPS_PER_IP_DAY,
MAX_ROOMS_PER_USER, MAX_INVITES_PER_USER_DAY, HOSTED_KEY_ROSTER (gateway/roster.py),
MAX_ROOM_STREAMS_PER_USER, MAX_MCP_SESSIONS_PER_USER, CAMPAIGN,
RELAY_TIMEOUT_SECONDS, OIDC_STATE_TTL_SECONDS, MCP_SSE_KEEPALIVE_SECONDS,
ROOM_STREAM_POLL_SECONDS, ROOM_STREAM_KEEPALIVE_SECONDS, ALLOWED_EMAIL_DOMAINS, ALLOWED_EMAILS,
TRUSTED_ROOM_AUTHORITIES, CROSSWIRE_META_KEYS (nostr-mailbox's own: which `meta` keys hosted
posts carry; never machine), LEGACY_PUBLIC_ORIGINS, PUBLIC_PATH, TENANT_DOMAIN, together
INGRESS_ATTESTATION_KEYS, TENANT_ACCESS_POLICY and TENANT_CONTAINER_ID (gateway/perimeter.py),
together CONSOLE_PRINCIPAL_KEYS and CONSOLE_PRINCIPAL_ISSUER (gateway/principal.py), each list of
keys from a file instead or as well (INGRESS_ATTESTATION_KEYS_FILE, CONSOLE_PRINCIPAL_KEYS_FILE: 64-hex
or PEM public keys), SERVE_HOSTED_CONSOLE (gateway/hosted_console.py: true serves the hosted page
under PUBLIC_PATH), together CONSOLE_MEMBERSHIP_URL and CONSOLE_MEMBERSHIP_TOKEN_FILE
(gateway/membership.py), LEGACY_UNSCOPED_CLIENTS (gateway/oidc.py), and together
THISBIT_IDENTITY_SECRET and THISBIT_SITE_KEY, with THISBIT_SITE_ID beside them (gateway/thisbit.py).
gateway/README.md says what each one does. A value that is missing or malformed stops the
process with a message naming it; nothing is guessed. ALLOWED_EMAIL_DOMAINS and ALLOWED_EMAILS
make the gateway private (gateway/admission.py). Either one set but empty also stops the process:
an allowlist that renders blank must not leave a private relay open to everyone. So does a
TENANT_DOMAIN or LEGACY_PUBLIC_ORIGINS set but empty, a gateway under a base path that is not
private or takes no Console principal (its origin's root, and its one browser session, are the
Console's), and the retired TENANT_WIRE_DOMAIN. RELAY_PUBLIC_URL must be written in the canonical
form nostr-mailbox's `canonical_relay_url` gives (lowercase, no default port, no trailing slash):
the relay compares NIP-42 proofs with it literally."""
from __future__ import annotations

import ipaddress
import math
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from nostr_mailbox import bech32, cli, identity, origin, spool
from nostr_mailbox.errors import NostrError
from nostr_mailbox.event import DEFAULT_WAIT_S
from nostr_mailbox.profile import ProfileError, canonical_relay_url, slug

from . import hosted_console, membership, perimeter, principal, thisbit
from .admission import DOMAINS_ENV, EMAILS_ENV, PUBLIC, Admission, parse_addresses, parse_domains
from .membership import MembershipPolicy
from .perimeter import (
    LEGACY_ENV,
    PATH_ENV,
    RETIRED_TENANT_ENV,
    TENANT_DOMAIN_ENV,
    IngressPolicy,
    ServedOrigin,
)
from .principal import PrincipalPolicy
from .thisbit import ThisbitIdentity

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
# The provider's clients that may run tools with a token that carries no tool scope (gateway/oidc.py).
UNSCOPED_ENV = "LEGACY_UNSCOPED_CLIENTS"
# RFC 2104 §3: an HMAC key shorter than the hash's output (32 bytes for SHA-256) weakens it.
SESSION_SECRET_MIN_BYTES = 32
# Hydra's own default `ttl.login_consent_request` (30m): an authorization flow older than
# that cannot complete at the provider anyway, so its `state` is kept no longer.
DEFAULT_STATE_TTL_S = 30 * 60
# The console's room stream (GET /api/rooms/<slug>/stream). A post made through this gateway
# wakes the stream at once, and so does a post from anywhere else (a CLI seat, another relay
# client): the room's watch (gateway/room_watch.py) holds one REQ open on the relay for it. Only
# while that socket is down does a stream re-read the room on a timer, one relay read per
# interval per (account, room) streamed. The default is nostr-mailbox's own longest redial
# wait (spool.RECONNECT_MAX_SECONDS, 30 s): a stream without its watch reads the room no more
# often than the watch tries to come back at its slowest.
# A stream that has sent nothing for the keepalive interval checks its session and sends an SSE
# comment, so a reverse proxy that closes idle connections keeps it open; 15 s is the
# dashboard's choice, well under the common proxy idle timeouts (nginx's proxy_read_timeout,
# 60 s by default). The room's watch pings its relay socket at the same interval.
DEFAULT_ROOM_STREAM_POLL_S = spool.RECONNECT_MAX_SECONDS
DEFAULT_ROOM_STREAM_KEEPALIVE_S = 15.0
# The `meta` keys a hosted post carries: every one nostr-mailbox sends but `machine`. A hosted
# client is elsewhere, so nostr-mailbox's fallback for it, this process's host name, would name
# the gateway's pod (socket.gethostname()) on every post of every account. The app sets
# CROSSWIRE_META_KEYS to these while it serves.
HOSTED_META_KEYS = tuple(key for key in origin.META_KEYS if key != "machine")
# Process-wide nostr-mailbox settings. Each user's call names its own home and persona; a
# declaration, persona, seat, home or session id set for the whole process would act for
# every user at once. So would a harness (CROSSWIRE_HARNESS labels every client of every
# account as one) or a harness's own session variable (CLAUDE_CODE_SESSION_ID and its kin,
# origin.HARNESS_SESSION_ENVS): nostr-mailbox prefers it to each connection's own session,
# so every account's browser and MCP sessions would be one session, and none would read
# what another posts as a peer's.
FORBIDDEN_ENV = (cli.TRUST_ENV, cli.IDENTITY_ENV, cli.SEAT_ENV, identity.HOME_ENV, origin.SESSION_ENV,
                 origin.HARNESS_ENV, *origin.HARNESS_SESSION_ENVS)


class ConfigError(Exception):
    """The environment does not describe a usable gateway; the message says which variable."""


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _origin(name: str, value: str) -> str:
    """`scheme://host[:port]`, https unless the host is loopback (local development)."""
    parts = urlsplit(value)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ConfigError(f"{name} must be an http(s) origin such as https://relay.example.com, got {value!r}")
    if parts.path not in ("", "/") or parts.query or parts.fragment or parts.username or parts.password:
        raise ConfigError(f"{name} must be an origin alone (scheme, host and port), got {value!r}")
    if parts.scheme == "http" and not _loopback(parts.hostname):
        raise ConfigError(f"{name} must be https:// beyond loopback, got {value!r}")
    return f"{parts.scheme}://{parts.netloc}"


def _relay_url(name: str, value: str, *, public: bool) -> str:
    """A relay URL in nostr-mailbox's canonical form. The public one (the NIP-42 URL) must already
    be written so: the relay compares proofs with it literally, and a gateway that normalised it
    silently would sign a URL its relay's NCLI_NIP11_URL does not say."""
    try:
        canonical = canonical_relay_url(value, name)
    except ProfileError as exc:
        raise ConfigError(str(exc)) from exc
    if public and urlsplit(canonical).scheme == "ws" and not _loopback(urlsplit(canonical).hostname or ""):
        raise ConfigError(f"{name} is the address members dial and the NIP-42 relay URL: it must be "
                          f"wss:// beyond loopback, got {value!r}")
    if public and canonical != value:
        raise ConfigError(f"{name} must be written in its canonical form, {canonical!r}, got {value!r}: the relay "
                          "compares NIP-42 proofs with its NCLI_NIP11_URL literally, so both name that one form")
    return canonical


def _count(env: Mapping[str, str], name: str, default: int | None) -> int | None:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    if not raw.strip().isdigit():
        raise ConfigError(f"{name} must be a whole number of 0 or more, got {raw!r}")
    return int(raw)


def _positive_count(env: Mapping[str, str], name: str, default: int | None) -> int | None:
    """A cap that must admit at least one: 0 would refuse every stream or session outright."""
    value = _count(env, name, default)
    if value is not None and value < 1:
        raise ConfigError(f"{name} must be 1 or more, got {env.get(name)!r}")
    return value


def _switch(env: Mapping[str, str], name: str, on: str, off: str, *, default: bool) -> bool:
    """A two-word switch: `on` or `off` (any case), and nothing else. Unset or blank: `default`."""
    raw = (env.get(name) or "").strip().lower()
    if raw not in ("", on, off):
        raise ConfigError(f"{name} must be {on} or {off}, got {env.get(name)!r}")
    return default if not raw else raw == on


def _roster(env: Mapping[str, str], admission: Admission) -> bool:
    """HOSTED_KEY_ROSTER: `true` publishes the keys of this gateway's accounts in good standing for
    the relay's reconciler (gateway/roster.py). Only a private gateway may: the roster keeps its
    keys on a relay a directory governs, and a public gateway would vouch for anyone its provider
    signs in."""
    publish = _switch(env, "HOSTED_KEY_ROSTER", "true", "false", default=False)
    if publish and not admission.restricted:
        raise ConfigError(f"HOSTED_KEY_ROSTER=true vouches to the relay's reconciler for every account of this "
                          f"gateway, and this gateway is public: set {DOMAINS_ENV} or {EMAILS_ENV} to the "
                          "company's own domains or people, or unset it")
    return publish


def _homes_dir(env: Mapping[str, str], data_dir: Path) -> Path:
    """HOMES_DIR, or DATA_DIR/homes. Set it to keep the materialized homes (each account's key
    and room keyrings in nostr-mailbox's own files) off the persistent volume, e.g. on a
    memory-backed tmpfs: the database keeps everything sealed, and a home that is gone is
    written again from it."""
    raw = env.get("HOMES_DIR", "").strip()
    if not raw:
        return data_dir / "homes"
    path = Path(raw)
    if not path.is_absolute():
        raise ConfigError(f"HOMES_DIR must be an absolute path, got {raw!r}")
    return path


def _seconds(env: Mapping[str, str], name: str, default: float | None) -> float | None:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number of seconds, got {raw!r}") from exc
    if not math.isfinite(value) or value <= 0:
        raise ConfigError(f"{name} must be a finite number of seconds greater than zero, got {raw!r}")
    return value


def _admission(env: Mapping[str, str]) -> Admission:
    """ALLOWED_EMAIL_DOMAINS and ALLOWED_EMAILS. A variable that is absent leaves that list
    empty. A variable that is present must list something."""
    lists = {}
    for name, parse in ((DOMAINS_ENV, parse_domains), (EMAILS_ENV, parse_addresses)):
        raw = env.get(name)
        try:
            lists[name] = parse(raw) if raw is not None else frozenset()
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
    return Admission(domains=lists[DOMAINS_ENV], addresses=lists[EMAILS_ENV])


def _meta_keys(env: Mapping[str, str]) -> tuple[str, ...]:
    """The `meta` keys hosted posts carry: CROSSWIRE_META_KEYS when the operator narrows them,
    else every one, and never `machine` (HOSTED_META_KEYS)."""
    try:
        named = origin.sent_keys(env) if (env.get(origin.META_KEYS_ENV) or "").strip() else HOSTED_META_KEYS
    except NostrError as exc:
        raise ConfigError(str(exc)) from exc
    if "machine" in named:
        raise ConfigError(f"{origin.META_KEYS_ENV} names machine: a hosted post's machine would be this "
                          "gateway's own host name (its pod's), the same on every account's posts. Leave "
                          f"machine out, or unset {origin.META_KEYS_ENV}")
    return tuple(named)


def _secret_key(name: str, raw: str) -> bytes:
    text = raw.strip()
    try:
        secret = bech32.decode(bech32.NSEC, text) if text.startswith("nsec1") else (
            bytes.fromhex(text) if _HEX64.fullmatch(text) else None)
    except bech32.Bech32Error as exc:
        raise ConfigError(f"{name} is not a usable nsec: {exc}") from exc
    if secret is None or len(secret) != 32:
        raise ConfigError(f"{name} must be an nsec1… key or 64 hex characters")
    return secret


def _pubkey_list(env: Mapping[str, str], name: str) -> frozenset[str]:
    """Optional comma/whitespace-separated npub1… or 64-hex public keys. Absent: empty. Present
    but blank or malformed: ConfigError (fail closed at startup)."""
    raw = env.get(name)
    if raw is None:
        return frozenset()
    if not raw.isascii():
        raise ConfigError(f"{name} is not ASCII")
    items = [item for item in re.split(r"[\s,]+", raw) if item]
    if not items:
        raise ConfigError(f"{name} is set but lists nothing. Unset it, or list npub1… / 64-hex keys")
    keys: set[str] = set()
    for item in items:
        try:
            pub = bech32.decode(bech32.NPUB, item) if item.startswith("npub1") else (
                bytes.fromhex(item) if _HEX64.fullmatch(item) else None)
        except bech32.Bech32Error as exc:
            raise ConfigError(f"{name}: {item!r} is not a usable npub: {exc}") from exc
        if pub is None or len(pub) != 32:
            raise ConfigError(f"{name}: {item!r} must be an npub1… key or 64 hex characters")
        keys.add(pub.hex())
    return frozenset(keys)


def _legacy_origins(env: Mapping[str, str], public_origin: str) -> tuple[str, ...]:
    """LEGACY_PUBLIC_ORIGINS: the origins the gateway also answers on while clients move off
    them. Absent: none. Present: at least one, none naming the host and port of PUBLIC_ORIGIN
    or of another listed origin, since a Host header could not tell the two apart."""
    raw = env.get(LEGACY_ENV)
    if raw is None:
        return ()
    items = [item for item in re.split(r"[\s,]+", raw) if item]
    if not items:
        raise ConfigError(f"{LEGACY_ENV} is set but lists nothing. Unset it, or list the origins this gateway "
                          "still answers on, such as https://relay.example.org")
    served = [ServedOrigin.of(public_origin)]
    for item in items:
        listed = ServedOrigin.of(_origin(LEGACY_ENV, item))
        clash = next((known.url for known in served if (known.host, known.port) == (listed.host, listed.port)), None)
        if clash is not None:
            raise ConfigError(f"{LEGACY_ENV}: {item!r} names the host and port of {clash}, which this gateway "
                              "already serves")
        served.append(listed)
    return tuple(known.url for known in served[1:])


def _public_path(env: Mapping[str, str]) -> str:
    raw = env.get(PATH_ENV)
    if raw is None:
        return ""
    try:
        return perimeter.base_path(raw.strip())
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc


def _principal(env: Mapping[str, str]) -> PrincipalPolicy | None:
    try:
        return principal.principal_policy(env.get(principal.KEYS_ENV), env.get(principal.ISSUER_ENV),
                                          env.get(principal.KEYS_FILE_ENV))
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc


def _thisbit(env: Mapping[str, str]) -> ThisbitIdentity | None:
    try:
        return thisbit.thisbit_identity(env.get(thisbit.SECRET_ENV), env.get(thisbit.SITE_KEY_ENV),
                                        env.get(thisbit.SITE_ID_ENV))
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc


def _embedded(path: str, policy: PrincipalPolicy | None, admission: Admission) -> None:
    """A gateway under a base path lives on an origin whose root, and whose one browser session, are
    another application's (the Console's): it takes that application's principal and sets no cookie
    of its own, and it is private. A principal without a base path has no origin to sign in on."""
    if path and policy is None:
        raise ConfigError(f"{PATH_ENV} ({path}) puts this gateway under another application's origin, whose "
                          f"browser session is that application's: set {principal.KEYS_ENV} and "
                          f"{principal.ISSUER_ENV}, so browsers sign in with its principal (gateway/principal.py)")
    if policy is not None and not path:
        raise ConfigError(f"{principal.KEYS_ENV} and {principal.ISSUER_ENV} sign browsers in on an origin whose root "
                          f"is the Console's: set {PATH_ENV} (e.g. /wire), or unset both")
    if path and not admission.restricted:
        raise ConfigError(f"a gateway under {PATH_ENV} must be private: set {DOMAINS_ENV} or {EMAILS_ENV} to the "
                          "company's own domains or people")


def _serve_hosted_console(env: Mapping[str, str], path: str) -> bool:
    """SERVE_HOSTED_CONSOLE: `true` serves the hosted page at the base path, `false` (or unset) does
    not. The hosted page signs in with the Console's principal, so it lives only under a base path."""
    name = hosted_console.SERVE_ENV
    raw = (env.get(name) or "").strip().lower()
    if raw not in ("", "true", "false"):
        raise ConfigError(f"{name} must be true or false, got {env.get(name)!r}")
    if raw == "true" and not path:
        raise ConfigError(f"{name}=true serves the hosted page, which lives under a path of an origin whose root is "
                          f"the Console's and signs in with its principal: set {PATH_ENV} (e.g. /wire), or unset {name}")
    return raw == "true"


def _company(env: Mapping[str, str], public_origin: str, path: str, relay_public: str, legacy: tuple[str, ...],
             admission: Admission) -> str | None:
    """With TENANT_DOMAIN set, the company whose origin PUBLIC_ORIGIN is (gateway/perimeter.py), after
    checking that the gateway sits under a base path there, that RELAY_PUBLIC_URL is that origin's
    canonical NIP-42 URL under the same path, that no legacy origin is another company's, and that the
    gateway is private."""
    if env.get(RETIRED_TENANT_ENV) is not None:
        raise ConfigError(f"{RETIRED_TENANT_ENV} is retired: Crosswire lives under a path of the company's own origin. "
                          f"Set {TENANT_DOMAIN_ENV}, PUBLIC_ORIGIN=https://<company>.<{TENANT_DOMAIN_ENV}>, "
                          f"{PATH_ENV}=/wire and RELAY_PUBLIC_URL=wss://<company>.<{TENANT_DOMAIN_ENV}>/wire")
    raw = env.get(TENANT_DOMAIN_ENV)
    if raw is None:
        return None
    if not raw.strip():
        raise ConfigError(f"{TENANT_DOMAIN_ENV} is set but empty. Unset it, or name the parent of the company "
                          "origins, such as app.example.com")
    try:
        domain = perimeter.tenant_domain(raw)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    host = urlsplit(public_origin).hostname or ""
    company = perimeter.company_of(host, domain) if public_origin == f"https://{host}" else None
    if company is None:
        raise ConfigError(f"PUBLIC_ORIGIN must be https://<company>.{domain} on a company gateway "
                          f"({TENANT_DOMAIN_ENV}): lowercase, one label before {domain}, and no port. "
                          f"Got {public_origin!r}")
    if not path:
        raise ConfigError(f"a company gateway ({TENANT_DOMAIN_ENV}) lives under a path of the company's origin, "
                          f"whose root is the Console's: set {PATH_ENV}, such as /wire")
    canonical = f"wss://{host}{path}"
    if relay_public != canonical:
        raise ConfigError(f"RELAY_PUBLIC_URL must be {canonical} on this company gateway, got {relay_public!r}. "
                          f"The relay takes NIP-42 proofs for one URL, the company's origin under {path}, and its "
                          "NCLI_NIP11_URL must be that same URL, with no port or trailing slash")
    for listed in legacy:
        legacy_host = urlsplit(listed).hostname or ""
        if legacy_host == domain or legacy_host.endswith(f".{domain}"):
            raise ConfigError(f"{LEGACY_ENV}: {listed!r} is under {domain}, where every host is some company's "
                              "own. List only the shared host this company is moving off")
    if not admission.restricted:
        raise ConfigError(f"a company gateway ({TENANT_DOMAIN_ENV}) must be private: set {DOMAINS_ENV} or "
                          f"{EMAILS_ENV} to the company's own domains or people. Every company signs in with the "
                          "same provider, and a public company gateway gives any of them an account on this "
                          "company's relay")
    return company


def _ingress(env: Mapping[str, str]) -> IngressPolicy | None:
    try:
        return perimeter.ingress_policy(env.get(perimeter.KEYS_ENV), env.get(perimeter.POLICY_ENV),
                                        env.get(perimeter.CONTAINER_ENV), env.get(perimeter.KEYS_FILE_ENV))
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc


def _membership(env: Mapping[str, str], admission: Admission, ingress: IngressPolicy | None) -> MembershipPolicy | None:
    try:
        policy = membership.membership_policy(env.get(membership.URL_ENV), env.get(membership.TOKEN_FILE_ENV),
                                              ingress.container_id if ingress is not None else None)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    if policy is None:
        return None
    parts = urlsplit(policy.url)
    _origin(membership.URL_ENV, f"{parts.scheme}://{parts.netloc}")
    if not admission.restricted:
        raise ConfigError(f"{membership.URL_ENV} holds bearers to a company's membership, and this gateway is public: "
                          f"set {DOMAINS_ENV} or {EMAILS_ENV}, or unset it")
    return policy


def _unscoped_clients(env: Mapping[str, str]) -> frozenset[str]:
    """LEGACY_UNSCOPED_CLIENTS: provider client ids, separated by commas or whitespace. Absent: none."""
    raw = env.get(UNSCOPED_ENV)
    if raw is None:
        return frozenset()
    clients = frozenset(item for item in re.split(r"[\s,]+", raw) if item)
    if not clients:
        raise ConfigError(f"{UNSCOPED_ENV} is set but lists nothing. Unset it, or list the provider's client ids that "
                          "may still run tools without a tool scope")
    return clients


@dataclass(frozen=True)
class Settings:
    public_origin: str
    relay_public_url: str
    relay_internal_url: str | None
    oidc_issuer: str
    oidc_auth_origin: str
    oidc_client_id: str
    oidc_client_secret: str
    session_secret: bytes
    key_encryption_key: bytes
    gateway_secret: bytes
    data_dir: Path
    max_daily_signups: int
    max_rooms_per_user: int
    max_invites_per_user_day: int
    campaign: str
    relay_timeout_s: float
    oauth_state_ttl_s: float
    mcp_sse_keepalive_s: float | None
    room_stream_poll_s: float = DEFAULT_ROOM_STREAM_POLL_S
    room_stream_keepalive_s: float = DEFAULT_ROOM_STREAM_KEEPALIVE_S
    admission: Admission = PUBLIC
    # Where the accounts' nostr-mailbox homes are written: DATA_DIR/homes unless HOMES_DIR says.
    homes_dir_override: Path | None = None
    # Live room streams (GET /api/rooms/<slug>/stream) one account may hold at once. None: as
    # many as the rooms it may keep (MAX_ROOMS_PER_USER, at least 1), so it can watch every room
    # it keeps at the same time. A stream past the cap ends the account's oldest one.
    max_room_streams_per_user: int | None = None
    # Open MCP sessions (and GET /mcp streams) one account may hold at once. None: the size of
    # the gateway's MCP thread pool, the most MCP calls it can run at the same moment. A session
    # past the cap closes the account's least recently used one.
    max_mcp_sessions_per_user: int | None = None
    # External room keepers whose signed grants a private gateway accepts for rooms not created
    # on this gateway (TRUSTED_ROOM_AUTHORITIES). Empty by default (fail closed).
    trusted_room_authorities: frozenset[str] = frozenset()
    # The `meta` keys hosted posts carry (CROSSWIRE_META_KEYS while the app serves): never machine.
    meta_keys: tuple[str, ...] = HOSTED_META_KEYS
    # Origins answered beside PUBLIC_ORIGIN while clients move off them (LEGACY_PUBLIC_ORIGINS).
    legacy_origins: tuple[str, ...] = ()
    # The company whose origin PUBLIC_ORIGIN is, when TENANT_DOMAIN is set.
    company: str | None = None
    # The base path the gateway's surface lives under on PUBLIC_ORIGIN (PUBLIC_PATH): "" for the root.
    public_path: str = ""
    # The Console principal browsers sign in with on PUBLIC_ORIGIN when it has a base path.
    principal: PrincipalPolicy | None = None
    # What a tenant edge's attestation must say (INGRESS_ATTESTATION_KEYS, TENANT_ACCESS_POLICY,
    # TENANT_CONTAINER_ID). None: no attestation is checked.
    ingress: IngressPolicy | None = None
    # Who is asked whether a bearer's person is still a member (CONSOLE_MEMBERSHIP_URL,
    # CONSOLE_MEMBERSHIP_TOKEN_FILE, gateway/membership.py). None: nobody is, as on a gateway of its own.
    membership: MembershipPolicy | None = None
    # Clients whose tokens, when they carry no tool scope, still run every tool (LEGACY_UNSCOPED_CLIENTS).
    legacy_unscoped_clients: frozenset[str] = frozenset()
    # Thisbit host identity (THISBIT_IDENTITY_SECRET, THISBIT_SITE_KEY, THISBIT_SITE_ID): GET
    # /api/thisbit-identity signs the browser's account for a Thisbit review widget. None: the route is off.
    thisbit: ThisbitIdentity | None = None
    # SERVE_HOSTED_CONSOLE: the gateway serves the hosted page at PUBLIC_PATH (gateway/hosted_console.py).
    serve_hosted_console: bool = False
    # SIGNUPS=closed: no new account is made, whoever signs in; accounts that exist carry on.
    signups_open: bool = True
    # MAX_SIGNUPS_PER_IP_DAY: the accounts one network address (an IPv4 address, an IPv6 /64) may
    # make in a UTC day. None: no address is counted or kept.
    max_signups_per_ip_day: int | None = None
    # HOSTED_KEY_ROSTER=true: the keys of the accounts in good standing are published, signed by
    # GATEWAY_NSEC, for the relay's reconciler to keep (gateway/roster.py).
    publish_hosted_roster: bool = False

    def __repr__(self) -> str:                  # never the secrets
        return f"Settings(public_origin={self.public_origin!r}, relay={self.relay_public_url!r})"

    # ------------------------------------------------------------------ derived
    @property
    def origins(self) -> tuple[str, ...]:
        """Every origin the gateway answers on: PUBLIC_ORIGIN first, then the legacy ones."""
        return (self.public_origin, *self.legacy_origins)

    @property
    def served_origins(self) -> tuple[ServedOrigin, ...]:
        """PUBLIC_ORIGIN under PUBLIC_PATH, then each legacy origin at its root."""
        return (ServedOrigin.of(self.public_origin, self.public_path),
                *(ServedOrigin.of(url) for url in self.legacy_origins))

    @property
    def public_base(self) -> str:
        """Where the gateway's routes are on PUBLIC_ORIGIN: `<PUBLIC_ORIGIN><PUBLIC_PATH>`."""
        return self.public_origin + self.public_path

    @property
    def mcp_url(self) -> str:
        """The canonical MCP endpoint, the one the console and every new client are told."""
        return self.mcp_url_at(self.public_base)

    @staticmethod
    def mcp_url_at(base: str) -> str:
        return f"{base}/mcp"

    @staticmethod
    def resource_metadata_url_at(served: ServedOrigin) -> str:
        """RFC 9728 §3.1: the metadata URL of the resource `<base>/mcp`, the well-known prefix
        inserted between the origin and the resource's path."""
        return served.url + served.metadata_path

    @staticmethod
    def redirect_uri_at(base: str) -> str:
        return f"{base}/auth/callback"

    def audiences_at(self, base: str) -> list[str]:
        """What an access token presented under `base` may name in `aud`. A private gateway takes
        exactly the resource it advertises there (RFC 9728 metadata, the browser's own request):
        `<base>/mcp`. A public gateway also takes the bare base, as it always did. A token for
        another served origin is refused: each origin is its own resource (RFC 8707)."""
        if self.admission.restricted:
            return [self.mcp_url_at(base)]
        return [base, self.mcp_url_at(base)]

    @property
    def homes_dir(self) -> Path:
        return self.homes_dir_override or self.data_dir / "homes"

    @property
    def room_streams_per_user(self) -> int:
        return self.max_room_streams_per_user or max(1, self.max_rooms_per_user)

    @property
    def secure_cookies(self) -> bool:
        return self.public_origin.startswith("https://")

    @property
    def oidc_base(self) -> str:
        """The issuer as a URL to append paths to. `oidc_issuer` itself is kept exactly as
        configured: it is compared byte for byte with a token's `iss`."""
        return self.oidc_issuer.rstrip("/")

    @property
    def dial_url(self) -> str:
        """Where the gateway's own relay sockets connect: inside the cluster when it can."""
        return self.relay_internal_url or self.relay_public_url

    @property
    def dial_declaration(self) -> dict:
        """The transport keys of a hosted home's declarations (nostr.toml, topics/*.toml):
        dial the internal Service, prove NIP-42 to the relay's public URL."""
        if self.relay_internal_url is None:
            return {"relay": self.relay_public_url}
        return {"relay": self.relay_internal_url, "relay_auth_url": self.relay_public_url,
                "allow_cleartext": True}

    # ------------------------------------------------------------------ loading
    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> Settings:
        set_here = [name for name in FORBIDDEN_ENV if env.get(name)]
        if set_here:
            raise ConfigError(f"unset {', '.join(set_here)}: each hosted user's call names its own "
                              "nostr-mailbox home, persona and session, and a process-wide value would "
                              "act for every user")

        def required(name: str) -> str:
            value = env.get(name, "").strip()
            if not value:
                raise ConfigError(f"{name} is required")
            return value

        public_origin = _origin("PUBLIC_ORIGIN", required("PUBLIC_ORIGIN"))
        relay_public = _relay_url("RELAY_PUBLIC_URL", required("RELAY_PUBLIC_URL"), public=True)
        internal_raw = env.get("RELAY_INTERNAL_URL", "").strip()
        relay_internal = _relay_url("RELAY_INTERNAL_URL", internal_raw, public=False) if internal_raw else None
        issuer = required("OIDC_ISSUER")
        _origin("OIDC_ISSUER", f"{urlsplit(issuer).scheme}://{urlsplit(issuer).netloc}")
        if urlsplit(issuer).query or urlsplit(issuer).fragment:
            raise ConfigError(f"OIDC_ISSUER must be the provider's issuer URL, got {issuer!r}")
        auth_raw = env.get("OIDC_AUTH_ORIGIN", "").strip()
        auth_origin = _origin("OIDC_AUTH_ORIGIN", auth_raw) if auth_raw else issuer.rstrip("/")
        session_secret = required("SESSION_SECRET").encode("utf-8")
        if len(session_secret) < SESSION_SECRET_MIN_BYTES:
            raise ConfigError(f"SESSION_SECRET must be at least {SESSION_SECRET_MIN_BYTES} bytes "
                              f"(it is {len(session_secret)}): an HMAC-SHA256 key shorter than the hash "
                              "weakens it (RFC 2104 §3)")
        kek = required("KEY_ENCRYPTION_KEY")
        if not _HEX64.fullmatch(kek):
            raise ConfigError("KEY_ENCRYPTION_KEY must be 64 hex characters (a 256-bit AES-GCM key)")
        campaign = env.get("CAMPAIGN", "").strip() or cli.DEFAULT_PUBLIC_CAMPAIGN
        try:
            slug(campaign, "CAMPAIGN")
        except ProfileError as exc:
            raise ConfigError(str(exc)) from exc
        data_dir = Path(env.get("DATA_DIR", "").strip() or "/data")
        homes_dir = _homes_dir(env, data_dir)
        admission = _admission(env)
        legacy = _legacy_origins(env, public_origin)
        path = _public_path(env)
        policy = _principal(env)
        company = _company(env, public_origin, path, relay_public, legacy, admission)
        _embedded(path, policy, admission)
        ingress = _ingress(env)
        return cls(
            serve_hosted_console=_serve_hosted_console(env, path),
            signups_open=_switch(env, "SIGNUPS", "open", "closed", default=True),
            max_signups_per_ip_day=_positive_count(env, "MAX_SIGNUPS_PER_IP_DAY", None),
            publish_hosted_roster=_roster(env, admission),
            legacy_origins=legacy,
            company=company,
            public_path=path,
            principal=policy,
            ingress=ingress,
            membership=_membership(env, admission, ingress),
            legacy_unscoped_clients=_unscoped_clients(env),
            thisbit=_thisbit(env),
            meta_keys=_meta_keys(env),
            public_origin=public_origin,
            relay_public_url=relay_public,
            relay_internal_url=relay_internal,
            oidc_issuer=issuer,
            oidc_auth_origin=auth_origin,
            oidc_client_id=required("OIDC_CLIENT_ID"),
            oidc_client_secret=required("OIDC_CLIENT_SECRET"),
            session_secret=session_secret,
            key_encryption_key=bytes.fromhex(kek),
            gateway_secret=_secret_key("GATEWAY_NSEC", required("GATEWAY_NSEC")),
            data_dir=data_dir,
            homes_dir_override=homes_dir if homes_dir != data_dir / "homes" else None,
            max_daily_signups=_count(env, "MAX_DAILY_SIGNUPS", 200),
            max_rooms_per_user=_count(env, "MAX_ROOMS_PER_USER", 5),
            max_invites_per_user_day=_count(env, "MAX_INVITES_PER_USER_DAY", 20),
            campaign=campaign,
            relay_timeout_s=_seconds(env, "RELAY_TIMEOUT_SECONDS", DEFAULT_WAIT_S),
            oauth_state_ttl_s=_seconds(env, "OIDC_STATE_TTL_SECONDS", DEFAULT_STATE_TTL_S),
            mcp_sse_keepalive_s=_seconds(env, "MCP_SSE_KEEPALIVE_SECONDS", None),
            room_stream_poll_s=_seconds(env, "ROOM_STREAM_POLL_SECONDS", DEFAULT_ROOM_STREAM_POLL_S),
            room_stream_keepalive_s=_seconds(env, "ROOM_STREAM_KEEPALIVE_SECONDS", DEFAULT_ROOM_STREAM_KEEPALIVE_S),
            admission=admission,
            max_room_streams_per_user=_positive_count(env, "MAX_ROOM_STREAMS_PER_USER", None),
            max_mcp_sessions_per_user=_positive_count(env, "MAX_MCP_SESSIONS_PER_USER", None),
            trusted_room_authorities=_pubkey_list(env, "TRUSTED_ROOM_AUTHORITIES"),
        )
