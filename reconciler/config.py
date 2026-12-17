"""The reconciler's settings, all from the environment. A value that is missing or malformed
stops the process with a message naming it. README.md lists every variable."""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from nostr_mailbox import bech32

# How the reconciler proves who it is to the control plane (IDENTITY_MODE): AKS Workload Identity, an
# Azure VM's metadata service, or a projected service account token presented as it is, which the
# control plane verifies against the cluster's own OIDC issuer (a K3s spoke). AZURE_IDENTITY, the older
# name, takes the two Azure ones.
IDENTITIES = ("workload", "imds", "token_file")
AZURE_IDENTITIES = ("workload", "imds")
# Azure's instance metadata service: a fixed link-local address on every Azure VM.
IMDS_ENDPOINT = "http://169.254.169.254"
_HEX64 = re.compile(r"[0-9a-f]{64}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_RELAY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_CAMPAIGN = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_IMAGE = re.compile(r"[a-z0-9][a-z0-9./_:-]*@(sha256:[0-9a-f]{64})")
_AUDIENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9:/._-]*")
# A role id of relay.yaml `membership.roles`, passed to ncli as one argument: never one it could read as a flag.
_ROLE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*")


class ConfigError(Exception):
    """The environment does not describe a reconciler; the message says what to fix."""


def image_digest(reference: str, name: str) -> str:
    """The digest of an image reference, which must carry one: nothing here runs by tag."""
    found = _IMAGE.fullmatch(reference)
    if found is None:
        raise ConfigError(f"{name} must be an image pinned by digest (…@sha256:<64 hex>), got {reference!r}")
    return found.group(1)


def _loopback(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def _origin(value: str, name: str) -> str:
    """An https origin with no path, query or credentials. http is for a loopback address only."""
    parts = urlsplit(value)
    try:
        _ = parts.port                          # urlsplit checks a port only when it is read
    except ValueError as exc:
        raise ConfigError(f"{name} names a port that is not one: {value!r}") from exc
    plain = parts.scheme in ("https", "http") and parts.hostname and not (
        parts.path.strip("/") or parts.query or parts.fragment or parts.username or parts.password)
    if not plain or (parts.scheme == "http" and not _loopback(parts.hostname)):
        raise ConfigError(f"{name} must be an https:// origin with no path (http:// only on loopback), got {value!r}")
    return f"{parts.scheme}://{parts.netloc}"


def _pubkeys(value: str, name: str) -> frozenset[str]:
    """Relay member keys, npub1… or 64 hex, separated by commas or whitespace, as hex."""
    keys = set()
    for item in value.replace(",", " ").split():
        try:
            keys.add(bech32.pubkey_hex(item))
        except bech32.Bech32Error as exc:
            raise ConfigError(f"{name} must list public keys, npub1… or 64 hex characters each: {exc}") from exc
    return frozenset(keys)


@dataclass(frozen=True)
class Settings:
    control_url: str                    # the control plane's origin
    control_keys: frozenset[str]        # pinned Ed25519 public keys, 64 hex each
    control_audience: str               # the audience of the managed identity's token
    tenant_id: str
    relay_id: str
    identity: str                       # one of IDENTITIES
    client_id: str                      # the managed identity's client id ("" on a VM with one identity)
    federated_token_file: Path | None   # workload identity: the projected service account token
    authority_host: str                 # workload identity: Entra's token host
    imds_endpoint: str
    relay_public_url: str               # the URL NIP-42 proofs name (ncli's NCLI_NIP11_URL)
    relay_dial_url: str                 # where this process reaches the relay
    ncli_config: str                    # relay.yaml as the ncli admin CLI reads it
    keeper_key: str                     # the directory keeper's secret key: nsec1… or 64 hex
    campaign: str
    state_dir: Path
    keeper_home: Path
    poll_seconds: int
    limit_window_s: int                 # the window of the relay's per-key budgets (relay.yaml `limits`)
    relay_timeout_s: float | None       # None: nostr-mailbox's own wait
    running_images: dict[str, str]      # component -> the digest this data plane was deployed with
    token_file: Path | None = None      # token_file: the projected service account token, for CONTROL_AUDIENCE
    # The keys that stay on the relay beside the directory's and the keeper's; every other is evicted.
    gateway_pubkey: str | None = None   # the gateway's own member key, where one runs: enrolled, and kept
    gateway_role: str | None = None     # the relay role that key is enrolled in and held to (relay.yaml `membership.roles`)
    relay_allowlist: frozenset[str] = frozenset()       # whoever else this data plane's operator names

    @property
    def desired_state_url(self) -> str:
        return f"{self.control_url}/api/v1/crosswire/relays/{self.relay_id}/desired-state"

    @property
    def receipts_url(self) -> str:
        return f"{self.control_url}/api/v1/crosswire/relays/{self.relay_id}/receipts"


def load(env: Mapping[str, str]) -> Settings:
    problems: list[str] = []

    def need(name: str) -> str:
        value = env.get(name, "").strip()
        if not value:
            problems.append(f"{name} is not set")
        return value

    def checked(name: str, pattern: re.Pattern[str], what: str, *, optional: bool = False) -> str:
        value = env.get(name, "").strip() if optional else need(name)
        if value and not pattern.fullmatch(value):
            problems.append(f"{name} must be {what}, got {value!r}")
        return value

    control_url = need("CONTROL_URL")
    if control_url:
        try:
            control_url = _origin(control_url, "CONTROL_URL")
        except ConfigError as exc:
            problems.append(str(exc))
    keys = need("CONTROL_KEYS").replace(",", " ").split()
    if keys and not all(_HEX64.fullmatch(key) for key in keys):
        problems.append("CONTROL_KEYS must be Ed25519 public keys of 64 lowercase hex characters each, separated by "
                        "commas or spaces")
    mode, azure = env.get("IDENTITY_MODE", "").strip(), env.get("AZURE_IDENTITY", "").strip()
    identity = mode or azure
    if not identity:
        problems.append(f"IDENTITY_MODE is not set: one of {', '.join(IDENTITIES)} (AZURE_IDENTITY, its older "
                        f"name, takes {' or '.join(AZURE_IDENTITIES)})")
    elif mode and azure and mode != azure:
        problems.append(f"IDENTITY_MODE ({mode!r}) and AZURE_IDENTITY ({azure!r}) disagree: set IDENTITY_MODE alone")
    elif mode and mode not in IDENTITIES:
        problems.append(f"IDENTITY_MODE must be one of {', '.join(IDENTITIES)}, got {mode!r}")
    elif not mode and azure not in AZURE_IDENTITIES:
        problems.append(f"AZURE_IDENTITY must be one of {', '.join(AZURE_IDENTITIES)}, got {azure!r}"
                        + (": token_file is no Azure identity, set IDENTITY_MODE=token_file" if azure == "token_file"
                           else ""))
    client_id = checked("AZURE_CLIENT_ID", _UUID, "the managed identity's client id (a lowercase UUID)",
                        optional=identity != "workload")
    token_file, authority = None, ""
    if identity == "workload":
        token_file = Path(need("AZURE_FEDERATED_TOKEN_FILE") or "/")
        authority = need("AZURE_AUTHORITY_HOST")
        if authority:
            try:
                authority = _origin(authority, "AZURE_AUTHORITY_HOST")
            except ConfigError as exc:
                problems.append(str(exc))
    service_token = None
    if identity == "token_file":
        # Where the kubelet keeps the token: read when a token is wanted (azure.py), not here.
        named = need("TOKEN_FILE")
        if named and not Path(named).is_absolute():
            problems.append(f"TOKEN_FILE must be an absolute path, got {named!r}")
        service_token = Path(named or "/")
    imds = env.get("IMDS_ENDPOINT", "").strip() or IMDS_ENDPOINT
    if urlsplit(imds).scheme != "http" or not urlsplit(imds).hostname or urlsplit(imds).path.strip("/"):
        problems.append(f"IMDS_ENDPOINT must be an http:// origin, got {imds!r}")

    public, dial = need("RELAY_PUBLIC_URL"), env.get("RELAY_DIAL_URL", "").strip() or "ws://127.0.0.1:5500"
    for name, value in (("RELAY_PUBLIC_URL", public), ("RELAY_DIAL_URL", dial)):
        if value and (urlsplit(value).scheme not in ("ws", "wss") or not urlsplit(value).hostname):
            problems.append(f"{name} must be a ws:// or wss:// URL, got {value!r}")
    if dial and urlsplit(dial).scheme == "ws" and not _loopback(urlsplit(dial).hostname):
        problems.append(f"RELAY_DIAL_URL is cleartext to {urlsplit(dial).hostname!r}, which is not loopback: the "
                        "reconciler runs in the relay's own network namespace and dials it there")

    keeper_key = need("KEEPER_KEY")
    if keeper_key and not (_HEX64.fullmatch(keeper_key) or keeper_key.startswith("nsec1")):
        problems.append("KEEPER_KEY must be the directory keeper's secret key: nsec1… or 64 lowercase hex characters")
    # ncli signs each admin request with the relay's own key, which it reads from this variable.
    need("NCLI_NIP11_PRIVKEY")

    poll = need("POLL_SECONDS")
    if poll and not (poll.isascii() and poll.isdigit() and int(poll) > 0):
        problems.append(f"POLL_SECONDS must be a positive whole number of seconds, got {poll!r}")
    window = need("RELAY_LIMIT_WINDOW_SECONDS")
    if window and not (window.isascii() and window.isdigit() and int(window) > 0):
        problems.append("RELAY_LIMIT_WINDOW_SECONDS must be the window of the relay's per-key budgets in whole "
                        f"seconds (relay.yaml `limits`: `per: 1m` is 60), got {window!r}")
    timeout = env.get("RELAY_TIMEOUT_SECONDS", "").strip()
    try:
        relay_timeout = float(timeout) if timeout else None
        if relay_timeout is not None and not relay_timeout > 0:
            raise ValueError(timeout)
    except ValueError:
        relay_timeout = None
        problems.append(f"RELAY_TIMEOUT_SECONDS must be a positive number of seconds, got {timeout!r}")

    running: dict[str, str] = {}
    for component, name, required in (("ncli", "RELEASE_NCLI_IMAGE", True),
                                      ("reconciler", "RELEASE_RECONCILER_IMAGE", True),
                                      ("gateway", "RELEASE_GATEWAY_IMAGE", False)):
        value = need(name) if required else env.get(name, "").strip()
        if value:
            try:
                running[component] = image_digest(value, name)
            except ConfigError as exc:
                problems.append(str(exc))

    kept: dict[str, frozenset[str]] = {}
    for name in ("GATEWAY_PUBKEY", "RELAY_ALLOWLIST"):
        kept[name] = frozenset()
        try:
            kept[name] = _pubkeys(env.get(name, ""), name)
        except ConfigError as exc:
            problems.append(str(exc))
    if len(kept["GATEWAY_PUBKEY"]) > 1:
        problems.append("GATEWAY_PUBKEY must be one key, the gateway's own. Others belong in RELAY_ALLOWLIST")
    elif "gateway" in running and not env.get("GATEWAY_PUBKEY", "").strip():
        problems.append("GATEWAY_PUBKEY is not set, and RELEASE_GATEWAY_IMAGE says a gateway runs here: name the public "
                        "key of its GATEWAY_NSEC, or the reconciler would evict it from the relay")
    gateway_role = checked("GATEWAY_ROLE", _ROLE, "one role id of relay.yaml `membership.roles`, such as minter",
                           optional=True)
    if gateway_role and not env.get("GATEWAY_PUBKEY", "").strip():
        problems.append("GATEWAY_ROLE is set and GATEWAY_PUBKEY is not: it names the relay role of the gateway's key")

    state_dir = Path(env.get("STATE_DIR", "").strip() or "/var/lib/crosswire-reconciler")
    keeper_home = Path(env.get("KEEPER_HOME", "").strip() or state_dir / "keeper-home")
    for name, path in (("STATE_DIR", state_dir), ("KEEPER_HOME", keeper_home)):
        if not path.is_absolute():
            problems.append(f"{name} must be an absolute path, got {str(path)!r}")
    settings = Settings(
        control_url=control_url, control_keys=frozenset(keys),
        control_audience=checked("CONTROL_AUDIENCE", _AUDIENCE, "the control plane's token audience, such as "
                                 "api://<application id>"),
        tenant_id=checked("TENANT_ID", _UUID, "the Entra tenant id (a lowercase UUID)"),
        relay_id=checked("RELAY_ID", _RELAY_ID, "the relay's id at the control plane"),
        identity=identity, client_id=client_id, federated_token_file=token_file, authority_host=authority,
        imds_endpoint=imds.rstrip("/"), relay_public_url=public, relay_dial_url=dial,
        ncli_config=env.get("NCLI_CONFIG", "").strip() or "/app/ncli/relay.yaml", keeper_key=keeper_key,
        campaign=checked("CAMPAIGN", _CAMPAIGN, "a campaign slug", optional=True) or "crosswire",
        state_dir=state_dir, keeper_home=keeper_home, poll_seconds=int(poll) if poll.isdigit() and poll.isascii() else 0,
        limit_window_s=int(window) if window.isdigit() and window.isascii() else 0,
        relay_timeout_s=relay_timeout, running_images=running, token_file=service_token,
        gateway_pubkey=next(iter(kept["GATEWAY_PUBKEY"]), None), gateway_role=gateway_role or None,
        relay_allowlist=kept["RELAY_ALLOWLIST"])
    if problems:
        raise ConfigError("the reconciler's environment is not complete:\n  - " + "\n  - ".join(problems))
    return settings
