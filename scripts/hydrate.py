#!/usr/bin/env python3
"""Hydrate the relay templates with one operator's settings, and keep those settings out of Git.

    python3 scripts/hydrate.py init --target compose --host relay.example.com
                                                              a relay.local.toml for that target only
    python3 scripts/hydrate.py --target all                   relay.local.toml -> .build/<target>/
    python3 scripts/hydrate.py --example --target all         relay.toml.example -> .build/<target>/
    python3 scripts/hydrate.py --config relay.external.local.toml --profile external --target compose
    python3 scripts/hydrate.py --check-clean                  nothing private in what Git would publish
    python3 scripts/hydrate.py --target kubernetes --apply    namespace, signing Secret, apply -k
    python3 scripts/hydrate.py --target kubernetes --verify   rollout state + NIP-11 at https://<relay_host>/
                                                              (https://<relay_host><relay_path> with a path,
                                                              or http://<external IP>:5500/ without ingress,
                                                              and the Web Console, with web_console = true)

Targets: kubernetes, compose, wireguard (or all). A configuration needs the top-level relay settings,
[hygiene] and the section of each target it renders, and [console] with
kubernetes.web_console = true; --target all needs every section but [reconciler], which is
always optional. Output goes to
.build/<target>/ or .build/<profile>/<target>/. Both .build/ and *.local.toml are gitignored.
Standard library only, Python 3.12+.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import errno
import hashlib
import html
import ipaddress
import json
import os
import re
import secrets
import shlex
import stat
import subprocess
import sys
import tomllib
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Self

REPO_ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = REPO_ROOT / "templates"
EXAMPLE_CONFIG = REPO_ROOT / "relay.toml.example"
LOCAL_CONFIG = REPO_ROOT / "relay.local.toml"
BUILD_DIR = REPO_ROOT / ".build"
TARGETS = ("kubernetes", "compose", "wireguard")
MANIFEST = ".hydrated"          # what the last hydration wrote, so stale outputs can go

# The relay release nostr-mailbox is tested against, pinned by digest.
NCLI_IMAGE = ("ghcr.io/ohstr/ncli:0.8.0-rc.54"
              "@sha256:fc131ffc2de36b54e2e7598f2ee0cddec1e64a113d85491632c51e3dc988516a")
# WireGuard container for `--target wireguard`, pinned by multi-arch digest (linux/amd64 + arm64).
WIREGUARD_IMAGE = ("docker.io/linuxserver/wireguard:1.0.20250521"
                   "@sha256:f33891344345b1f78705e723b633e3a3f94d08ae75ca1a5f48c5a449c35bf460")
WG_CGNAT = ipaddress.IPv4Network("100.64.0.0/10")
# Names nostr-mailbox's `--kubectl` reaches by default (namespace aside, which is
# configurable): pod nostr-relay-0, container relay. They are also the names of the live
# objects a zero-downtime apply must update in place, so they are not settings.
STATEFULSET_NAME = "nostr-relay"
APP_LABEL = "nostr-relay"
SIGNING_SECRET = "nostr-relay-signing"
CONFIGMAP_NAME = "nostr-relay-config"
RELAY_PORT = 5500               # the relay's own port: Service, external IPs, NetworkPolicy

# The Web Console on Kubernetes (`kubernetes.web_console = true`): one page, assembled from
# templates/console/ at hydration and served by a static web server of its own beside the
# relay. Pinned by digest: the unprivileged stable nginx build, UID 101.
CONSOLE_IMAGE = ("docker.io/nginxinc/nginx-unprivileged:1.30.6-alpine-slim"
                 "@sha256:5d8bb9437d74a600ec5dbf90c035451c724dc33eac8d3a71078f6f8612c345f6")
CONSOLE_NAME = "nostr-relay-console"       # Deployment, Service, label and ConfigMap
CONSOLE_PORT = 8080
CONSOLE_DIR = TEMPLATES / "console"
# The page's parts: its markup, its style, and its script, which is these files joined in this
# order inside one strict-mode function (they share its scope, as one script).
CONSOLE_BODY = "body.html"
CONSOLE_STYLE = "style.css"
CONSOLE_SCRIPTS = ("core.js", "ui.js", "nm1.js", "secp256k1.js", "org-engine.js", "member.js", "workspace.js",
                   "viewer.js", "switchboard.js", "boot.js")
# The hosted page, which a relay under a path of a company origin (`relay_path`) serves instead:
# the signed-in workspace and nothing that takes, reads or keeps a secret key or a room key. Its
# body is body.html without the regions between RAW_KEYS lines, and its script these files only.
HOSTED_CONSOLE_SCRIPTS = ("core.js", "ui.js", "workspace.js", "hosted.js")
# What the hosted page is called where [console] names no title: the product, on a company's origin
# whose root is that company's workspace. The relay's NIP-11 name (relay_name) is no page title there.
HOSTED_TITLE = "Crosswire"
RAW_KEYS = ("<!-- raw-keys -->", "<!-- /raw-keys -->")
# The relays the Org viewer may dial: any relay over wss:, so one relay's console reads another,
# and ws: on this machine for a relay under development. HTTP stays shut beyond the page's own
# origin and the origins of [console] extra_script. The hosted page has no Org viewer and dials
# no relay: it connects to its own origin only.
VIEWER_RELAYS = "wss: ws://localhost:* ws://127.0.0.1:*"

# The Crosswire BYOC reconciler (reconciler/README.md), with `[reconciler] enabled = true`: one
# more container beside the relay. ncli's admin CLI signs with the relay's key and dials
# `localhost:5500` and nothing else, so it shares the relay's network namespace: a second
# container of the StatefulSet's pod, or a Compose service with network_mode "service:relay".
RECONCILER_NAME = "nostr-relay-reconciler"     # its ServiceAccount, and the Secret of its keeper key
RECONCILER_DATA = "/app/ncli/data"             # the relay's data mount, as the relay sees it
RECONCILER_STATE = f"{RECONCILER_DATA}/reconciler"
KEEPER_HOME = "/run/crosswire-keeper"          # memory-backed: the keeper's key never reaches the volume
FEDERATED_TOKEN_DIR = "/var/run/secrets/azure/tokens"
FEDERATED_TOKEN = "azure-identity-token"
FEDERATED_AUDIENCE = "api://AzureADTokenExchange"   # the audience Entra takes a federated token for
# The window of the relay's per-key budgets: `per: 1m` in templates/shared/relay.yaml. After the
# relay rate-limits its key, the keeper stays quiet this long, so the budget is full again.
LIMIT_WINDOW_SECONDS = 60

# The Traefik Middlewares of the IngressRoute (ingressroute.yaml), in the relay's namespace.
# Under a `relay_path`, the relay's root is `<relay_path>` and ncli answers only at `/`: ROOT
# sets the path of a request for `<relay_path>` itself to `/`, and STRIP takes `<relay_path>`
# off the front of one below it. Every blob download, with or without a path, leaves through
# NO_STORE (BLOB_CACHE_CONTROL in place of the relay's own Cache-Control).
ROOT_MIDDLEWARE = "nostr-relay-path-root"
STRIP_MIDDLEWARE = "nostr-relay-path-strip"
NO_STORE_MIDDLEWARE = "nostr-relay-blob-no-store"
BLOB_CACHE_CONTROL = "private, no-store"
HSTS_MIDDLEWARE = "nostr-relay-hsts"
HSTS = "max-age=31536000"

# The single container (render/): the relay and its edge in one image, behind a platform that
# terminates TLS and forwards plain HTTP to one port. Its Caddyfile is the compose target's, with
# another listener and upstream (`single_container_files`); its relay.yaml is the shared one, with
# member claims off and one role, the owner's, that may mint invite codes.
OWNER_ROLE = "owner"
SINGLE_UPSTREAM = f"127.0.0.1:{RELAY_PORT}"
SINGLE_LISTENER = ":{$PORT}"
SINGLE_HEALTH_PATH = "/healthz"         # render.yaml's healthCheckPath
NIP11_TYPE = "application/nostr+json"


class HydrateError(Exception):
    """Something the operator has to fix; the message says what."""


class ConfigError(HydrateError):
    """relay.local.toml (or the file given) is not a valid configuration."""


class ApplyError(HydrateError):
    """A kubectl step of --apply or --verify failed."""


class VerifyError(HydrateError):
    """The deployed relay does not answer as configured."""


# ============================================================================ validation
_DNS_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_QUANTITY = re.compile(r"(?P<num>\d+(\.\d*)?|\.\d+)(?P<suffix>[eE][+-]?\d+|Ki|Mi|Gi|Ti|Pi|Ei|n|u|m|k|M|G|T|P|E)?")
_QUANTITY_SCALE = {
    "": Decimal(1), "n": Decimal("1e-9"), "u": Decimal("1e-6"), "m": Decimal("1e-3"),
    "k": Decimal("1e3"), "M": Decimal("1e6"), "G": Decimal("1e9"), "T": Decimal("1e12"),
    "P": Decimal("1e15"), "E": Decimal("1e18"),
    "Ki": Decimal(2**10), "Mi": Decimal(2**20), "Gi": Decimal(2**30), "Ti": Decimal(2**40),
    "Pi": Decimal(2**50), "Ei": Decimal(2**60),
}
_LABEL_NAME = re.compile(r"[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?")
_LABEL_VALUE = re.compile(r"([A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?)?")


def _require(kind: type, value: Any, where: str, what: str) -> Any:
    # bool is an int in Python; a TOML `true` is never a count.
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise ConfigError(f"{where} must be {what}, got {value!r}")
    return value


def hostname(value: Any, where: str) -> str:
    _require(str, value, where, "a DNS hostname string")
    if len(value) > 253 or "." not in value:
        raise ConfigError(f"{where} must be a fully qualified hostname such as relay.example.com, "
                          f"got {value!r}")
    for label in value.split("."):
        if not _DNS_LABEL.fullmatch(label):
            raise ConfigError(
                f"{where} must be a lowercase hostname (labels of a-z, 0-9 and inner '-', 1-63 "
                f"characters; no scheme, port or path), got {value!r}")
    return value


def text_line(value: Any, where: str) -> str:
    _require(str, value, where, "a string")
    if not value.strip() or any(ch in value for ch in "\r\n\t") or not value.isprintable():
        raise ConfigError(f"{where} must be one non-empty line of printable text, got {value!r}")
    return value


def positive_int(value: Any, where: str) -> int:
    _require(int, value, where, "a positive integer")
    if value <= 0:
        raise ConfigError(f"{where} must be a positive integer, got {value!r}")
    return value


def boolean(value: Any, where: str) -> bool:
    return _require(bool, value, where, "true or false")


def quantity_value(text: str) -> Decimal:
    """A Kubernetes resource quantity as a number of base units ("4Gi" -> 4294967296)."""
    m = _QUANTITY.fullmatch(text)
    if m is None:
        raise ValueError(text)
    suffix = m.group("suffix") or ""
    number = Decimal(m.group("num"))
    if suffix[:1] in ("e", "E"):
        return number * (Decimal(10) ** int(suffix[1:]))
    return number * _QUANTITY_SCALE[suffix]


def k8s_quantity(value: Any, where: str) -> str:
    _require(str, value, where, 'a Kubernetes quantity string such as "4Gi" or "500m"')
    try:
        amount = quantity_value(value)
    except (ValueError, InvalidOperation) as exc:
        raise ConfigError(f'{where} must be a Kubernetes quantity such as "4Gi", "128Gi", "2" or '
                          f'"500m", got {value!r}') from exc
    if amount <= 0:
        raise ConfigError(f"{where} must be a positive quantity, got {value!r}")
    return value


def dns_label(value: Any, where: str) -> str:
    _require(str, value, where, "a DNS-1123 label")
    if not _DNS_LABEL.fullmatch(value):
        raise ConfigError(f"{where} must be a DNS-1123 label (a-z, 0-9, inner '-', at most 63 "
                          f"characters), got {value!r}")
    return value


def dns_subdomain(value: Any, where: str) -> str:
    _require(str, value, where, "a DNS-1123 subdomain")
    if len(value) > 253 or not all(_DNS_LABEL.fullmatch(part) for part in value.split(".")):
        raise ConfigError(f"{where} must be a DNS-1123 subdomain (lowercase labels joined by '.'), "
                          f"got {value!r}")
    return value


def plain_name(value: Any, where: str) -> str:
    """A name rendered unquoted into YAML: letters, digits, '-', '_' and '.' only."""
    _require(str, value, where, "a name")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", value):
        raise ConfigError(f"{where} must be letters, digits, '.', '_' or '-', got {value!r}")
    return value


def path_text(value: Any, where: str) -> str:
    _require(str, value, where, "a file path")
    if "\n" in value or "\x00" in value:
        raise ConfigError(f"{where} must be a single-line path, got {value!r}")
    return value


def label_selector(value: Any, where: str) -> str:
    """`key=value[,key=value...]`, the equality form `kubectl -l` takes."""
    _require(str, value, where, 'a label selector such as "app.kubernetes.io/name=traefik"')
    for pair in value.split(","):
        key, sep, val = pair.partition("=")
        prefix, slash, name = key.rpartition("/")
        ok = (sep == "=" and _LABEL_NAME.fullmatch(name) and _LABEL_VALUE.fullmatch(val)
              and (not slash or dns_subdomain_ok(prefix)))
        if not ok:
            raise ConfigError(f"{where} must be key=value pairs joined by ',' with valid Kubernetes "
                              f"label keys and values, got {value!r}")
    return value


def dns_subdomain_ok(text: str) -> bool:
    return 0 < len(text) <= 253 and all(_DNS_LABEL.fullmatch(p) for p in text.split("."))


def compose_cpus(value: Any, where: str) -> str:
    _require(str, value, where, 'a CPU count string such as "2" or "0.5"')
    if not re.fullmatch(r"\d+(\.\d+)?", value) or Decimal(value) <= 0:
        raise ConfigError(f'{where} must be a positive decimal CPU count such as "2" or "0.5", '
                          f"got {value!r}")
    return value


def compose_bytes(value: Any, where: str) -> str:
    _require(str, value, where, 'a Compose byte value such as "4G" or "512M"')
    m = re.fullmatch(r"(\d+(\.\d+)?)([bkmgBKMG][bB]?)?", value)
    if m is None or Decimal(m.group(1)) <= 0:
        raise ConfigError(f'{where} must be a positive Compose byte value such as "4G", "512M" or '
                          f'"1g", got {value!r}')
    return value


def token_list(value: Any, where: str) -> list[str]:
    _require(list, value, where, "a list of strings")
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ConfigError(f"{where} must hold non-empty strings, got {item!r}")
    return list(value)


def ingress_middlewares(value: Any, where: str) -> list[str]:
    """Existing Traefik Middlewares in the relay namespace, in request order."""
    names = token_list(value, where)
    for name in names:
        dns_subdomain(name, where)
        if name in (HSTS_MIDDLEWARE, NO_STORE_MIDDLEWARE, ROOT_MIDDLEWARE, STRIP_MIDDLEWARE):
            raise ConfigError(f"{where}: {name!r} is reserved for the relay")
    if len(set(names)) != len(names):
        raise ConfigError(f"{where} must not repeat a Middleware")
    return names


def ip_networks(value: Any, where: str) -> list[str]:
    """Source networks, each an address or a CIDR with its host bits zero. Every one must
    narrow who is admitted: a /0 admits every address, the internet included."""
    _require(list, value, where, 'a list of networks such as ["10.0.0.0/16"], or [] for none')
    seen: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
    for item in value:
        if not isinstance(item, str):
            raise ConfigError(f"{where} must hold network strings such as \"10.0.0.0/16\", got {item!r}")
        try:
            network = ipaddress.ip_network(item, strict=True)
        except ValueError as exc:
            raise ConfigError(f"{where}: {item!r} is not an address or a CIDR network with its host bits "
                              f"zero, such as \"10.0.0.0/16\" ({exc})") from exc
        if network.prefixlen == 0:
            raise ConfigError(f"{where}: {item!r} admits every address, the internet included; name the "
                              "private networks the relay serves")
        if network in seen:
            raise ConfigError(f"{where} lists {item!r} twice")
        seen.add(network)
    return list(value)


def ip_addresses(value: Any, where: str) -> list[str]:
    """Addresses a node owns, each one written as Kubernetes keeps it. The API server refuses
    the unspecified, loopback, link-local and multicast ones as a Service's external IPs."""
    _require(list, value, where, 'a list of addresses such as ["10.0.0.5"], or [] for none')
    seen: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for item in value:
        if not isinstance(item, str):
            raise ConfigError(f"{where} must hold address strings such as \"10.0.0.5\", got {item!r}")
        try:
            address = ipaddress.ip_address(item)
        except ValueError as exc:
            raise ConfigError(f"{where}: {item!r} is not an IP address such as \"10.0.0.5\" ({exc})") from exc
        if str(address) != item:
            raise ConfigError(f"{where}: write {item!r} as {str(address)!r}, the form Kubernetes keeps")
        if address.is_unspecified or address.is_loopback or address.is_link_local or address.is_multicast:
            raise ConfigError(f"{where}: {item!r} is an unspecified, loopback, link-local or multicast "
                              "address, which Kubernetes refuses as an external IP")
        if address in seen:
            raise ConfigError(f"{where} lists {item!r} twice")
        seen.add(address)
    return list(value)


def optional(check: Callable[[Any, str], Any]) -> Callable[[Any, str], Any]:
    """`check`, except that the empty string means "not set"."""
    def checked(value: Any, where: str) -> Any:
        return value if value == "" else check(value, where)
    checked.__name__ = f"optional_{check.__name__}"
    return checked


# An https origin: a lowercase DNS name and an optional port, nothing else. Origins are written
# into the console's Content-Security-Policy, so a space, a quote, a ';' or a path could add a
# directive; none can pass this.
_HTTPS_ORIGIN = r"https://(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z](?:[a-z0-9-]*[a-z0-9])?(?::[0-9]{1,5})?"
_SCRIPT_URL = re.compile(rf"(?P<origin>{_HTTPS_ORIGIN})/[A-Za-z0-9._~%/+-]*")
_LINK_URL = re.compile(rf"{_HTTPS_ORIGIN}(?:/[A-Za-z0-9._~%/+-]*)?(?:\?[A-Za-z0-9._~%/+=&-]*)?"
                       r"|mailto:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+")
LANDINGS = ("switchboard", "relay", "viewer")
_EXTRA_SCRIPT_KEYS = ("src", "origins", "frame_origins")
# What an extra script may also be told, each key optional: `identity_url`, a path on the page's own
# origin that answers the signed-in person as a signed identity (`data-identity-url`, which a review
# widget such as Thisbit's reads to enroll that person as a signed-in reviewer).
_EXTRA_SCRIPT_OPTIONAL = ("identity_url",)


def link_url(value: Any, where: str) -> str:
    _require(str, value, where, "a URL")
    if not _LINK_URL.fullmatch(value):
        raise ConfigError(f"{where} must be an https:// URL (a lowercase host, a path and query of plain URL "
                          f"characters) or a mailto: address, got {value!r}")
    return value


def landing_tab(value: Any, where: str) -> str:
    _require(str, value, where, f"one of {', '.join(LANDINGS)}")
    if value not in LANDINGS:
        raise ConfigError(f"{where} must be one of {', '.join(repr(v) for v in LANDINGS)}, got {value!r}")
    return value


def _origins(value: Any, where: str) -> list[str]:
    _require(list, value, where, 'a list of origins such as ["https://cdn.example.com"]')
    for item in value:
        if not (isinstance(item, str) and re.fullmatch(_HTTPS_ORIGIN, item)):
            raise ConfigError(f"{where} must hold https:// origins (a lowercase host and an optional port, no "
                              f"path or trailing '/'), got {item!r}")
    if len(set(value)) != len(value):
        raise ConfigError(f"{where} lists an origin twice")
    return list(value)


def extra_script(value: Any, where: str) -> dict[str, Any]:
    """One more script the console loads, and the origins its Content-Security-Policy admits for
    it: `{}` for none, or `{ src, origins, frame_origins }`, optionally with `identity_url`.
    `origins` (which must include the origin of `src`) are added to script, style, font, image and
    connect sources, and `frame_origins` (which may be empty) are the frames the page may show.
    `identity_url`, a path on the page's own origin (same_origin_path), is written on the script's
    tag as `data-identity-url`: where the script asks for the signed-in person's signed identity
    (the gateway's /api/thisbit-identity on the full console; on a company origin, the Console's own
    identity route, since the gateway there sees no cookie). "" or absent writes none. Nothing else
    is admitted."""
    _require(dict, value, where, "an inline table: {} or { src = ..., origins = [...], frame_origins = [...] }")
    if not value:
        return {}
    unknown = sorted(value.keys() - set(_EXTRA_SCRIPT_KEYS) - set(_EXTRA_SCRIPT_OPTIONAL))
    missing = [key for key in _EXTRA_SCRIPT_KEYS if key not in value]
    if unknown or missing:
        raise ConfigError(f"{where} must have exactly the keys {', '.join(_EXTRA_SCRIPT_KEYS)}, and optionally "
                          f"{', '.join(_EXTRA_SCRIPT_OPTIONAL)}"
                          + (f"; unknown: {', '.join(unknown)}" if unknown else "")
                          + (f"; missing: {', '.join(missing)}" if missing else ""))
    src = value["src"]
    found = _SCRIPT_URL.fullmatch(src) if isinstance(src, str) else None
    if found is None:
        raise ConfigError(f"{where}.src must be an https:// URL with a path of plain URL characters and no "
                          f"query, got {src!r}")
    origins = _origins(value["origins"], f"{where}.origins")
    if found.group("origin") not in origins:
        raise ConfigError(f"{where}.origins must include {found.group('origin')}, the origin of {where}.src")
    identity_url = optional(same_origin_path)(value.get("identity_url", ""), f"{where}.identity_url")
    return {"src": src, "origins": origins, "frame_origins": _origins(value["frame_origins"], f"{where}.frame_origins"),
            **({"identity_url": identity_url} if identity_url else {})}


# A segment of `relay_path`: RFC 3986 unreserved characters only, so the path is the same
# written into a URL, a Traefik rule, a Caddy matcher or a regular expression ('.' aside, which
# the expressions write as [.]).
_PATH_SEGMENT = re.compile(r"[A-Za-z0-9._~-]+")


def base_path(value: Any, where: str) -> str:
    """Where the relay lives on its host: "" for the root, or `/seg[/seg...]`."""
    _require(str, value, where, 'a path such as "/wire", or "" for the root of relay_host')
    if value == "":
        return value
    segments = value[1:].split("/")
    if not value.startswith("/") or value.endswith("/") or any(
            not _PATH_SEGMENT.fullmatch(segment) or segment in (".", "..") for segment in segments):
        raise ConfigError(f'{where} must be "" (the root of relay_host) or a path such as "/wire": a "/" before '
                          "each segment, segments of letters, digits, '-', '.', '_' and '~' (no '.' or '..' "
                          f"segment), and no trailing '/', got {value!r}")
    return value


# An absolute path on the page's own origin, with an optional query: RFC 3986 path characters
# (pchar: unreserved, %XX, sub-delims, ':' and '@'), no empty segment (so never `//host`, which a
# browser reads as another origin), and no scheme, host or fragment.
_PCHAR = r"(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})"
_SAME_ORIGIN_PATH = re.compile(rf"(?:/{_PCHAR}+)+/?(?:\?(?:{_PCHAR}|[/?])*)?|/(?:\?(?:{_PCHAR}|[/?])*)?")


def same_origin_path(value: Any, where: str) -> str:
    _require(str, value, where, 'a path on the page\'s own origin such as "/api/v1/principal"')
    if not _SAME_ORIGIN_PATH.fullmatch(value):
        raise ConfigError(f'{where} must be a path on the page\'s own origin such as "/api/v1/principal": it '
                          "starts with one '/', has no empty segment ('//'), no scheme, host or fragment, and only "
                          f"RFC 3986 path characters and an optional ?query, got {value!r}")
    return value


_IMAGE_BY_DIGEST = re.compile(r"[a-z0-9][a-z0-9./_:-]*@sha256:[0-9a-f]{64}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def pinned_image(value: Any, where: str) -> str:
    """An image reference that carries its digest: nothing is pulled by tag."""
    _require(str, value, where, "an image reference pinned by digest")
    if not _IMAGE_BY_DIGEST.fullmatch(value):
        raise ConfigError(f"{where} must be an image pinned by digest, such as "
                          f"registry.example.com/crosswire-reconciler@sha256:<64 hex>, got {value!r}")
    return value


def https_origin(value: Any, where: str) -> str:
    _require(str, value, where, "an https:// origin")
    if not re.fullmatch(_HTTPS_ORIGIN, value):
        raise ConfigError(f"{where} must be an https:// origin (a lowercase host and an optional port, no path or "
                          f"trailing '/'), got {value!r}")
    return value


def public_keys(value: Any, where: str) -> list[str]:
    _require(list, value, where, "a list of Ed25519 public keys, 64 lowercase hex characters each")
    if not value or not all(isinstance(item, str) and re.fullmatch(r"[0-9a-f]{64}", item) for item in value):
        raise ConfigError(f"{where} must hold at least one Ed25519 public key of 64 lowercase hex characters, "
                          f"got {value!r}")
    if len(set(value)) != len(value):
        raise ConfigError(f"{where} lists a key twice")
    return list(value)


def uuid_text(value: Any, where: str) -> str:
    _require(str, value, where, "a lowercase UUID")
    if not _UUID.fullmatch(value):
        raise ConfigError(f"{where} must be a lowercase UUID such as 00000000-0000-0000-0000-000000000000, "
                          f"got {value!r}")
    return value


def relay_id(value: Any, where: str) -> str:
    _require(str, value, where, "a relay id")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value):
        raise ConfigError(f"{where} must be letters, digits, '.', '_' or '-' (at most 128), got {value!r}")
    return value


def token_audience(value: Any, where: str) -> str:
    _require(str, value, where, "a token audience")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9:/._-]*", value):
        raise ConfigError(f"{where} must be a token audience such as api://crosswire-control (letters, digits, "
                          f"':', '/', '.', '_' and '-'), got {value!r}")
    return value


_MEMBER_KEY = re.compile(r"npub1[02-9ac-hj-np-z]{58}|[0-9a-f]{64}")


def member_key(value: Any, where: str) -> str:
    """A relay member's public key. What was given is never repeated: it may be a secret key."""
    _require(str, value, where, "a public key")
    if not _MEMBER_KEY.fullmatch(value):
        raise ConfigError(f"{where} must be a public key: npub1… or 64 lowercase hex characters")
    return value


def member_keys(value: Any, where: str) -> list[str]:
    _require(list, value, where, "a list of public keys, or [] for none")
    return [member_key(item, where) for item in value]


def campaign_slug(value: Any, where: str) -> str:
    _require(str, value, where, "a campaign slug")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", value):
        raise ConfigError(f"{where} must be a campaign slug (a-z, 0-9, '.', '_' and '-', at most 64), got {value!r}")
    return value


def port_number(value: Any, where: str) -> int:
    num = positive_int(value, where)
    if num > 65535:
        raise ConfigError(f"{where} must be a UDP/TCP port (1..65535), got {value!r}")
    return num


def wg_endpoint(value: Any, where: str) -> str:
    """`host:port`, `ipv4:port` or `[ipv6]:port` peers dial for WireGuard UDP."""
    text = _require(str, value, where, "a host:port string")
    if not text or any(c.isspace() for c in text):
        raise ConfigError(f"{where} must be host:port (or [ipv6]:port), got {value!r}")
    if text.startswith("["):
        host_part, sep, port_part = text[1:].partition("]:")
        if not sep:
            raise ConfigError(f"{where} must be [ipv6]:port, got {value!r}")
        try:
            ip = ipaddress.ip_address(host_part)
        except ValueError as exc:
            raise ConfigError(f"{where} has an invalid IPv6 address: {value!r}") from exc
        if ip.version != 6:
            raise ConfigError(f"{where} bracketed host must be IPv6, got {value!r}")
        norm_host = f"[{ip}]"
    else:
        host_part, sep, port_part = text.rpartition(":")
        if not sep or ":" in host_part:
            raise ConfigError(f"{where} must be host:port (bracket IPv6 as [ipv6]:port), got {value!r}")
        try:
            ip = ipaddress.ip_address(host_part)
        except ValueError:
            norm_host = hostname(host_part, f"{where} host")
        else:
            if ip.version != 4:
                raise ConfigError(f"{where} must bracket IPv6 as [ipv6]:port, got {value!r}")
            norm_host = str(ip)
    if not port_part.isdigit():
        raise ConfigError(f"{where} port must be 1..65535, got {value!r}")
    port = int(port_part)
    if not 1 <= port <= 65535:
        raise ConfigError(f"{where} port must be 1..65535, got {value!r}")
    return f"{norm_host}:{port}"


def wg_subnet(value: Any, where: str) -> str:
    """IPv4 CIDR strictly inside 100.64.0.0/10 (RFC 6598 CGNAT) so Crosswire's vpn_only
    policy accepts every address in the tunnel natively, with prefix <= /30."""
    text = _require(str, value, where, "an IPv4 CIDR string")
    try:
        net = ipaddress.IPv4Network(text, strict=True)
    except ValueError as exc:
        raise ConfigError(f"{where} must be a strict IPv4 CIDR (such as 100.127.42.0/24), got {value!r}") from exc
    if not net.subnet_of(WG_CGNAT):
        raise ConfigError(f"{where} ({net}) must lie inside {WG_CGNAT} so Crosswire's vpn_only policy admits it")
    if net.prefixlen > 30:
        raise ConfigError(f"{where} ({net}) must be /30 or wider (at least a relay IP and one peer IP)")
    return str(net)


def wg_ipv4(value: Any, where: str) -> str:
    text = _require(str, value, where, "an IPv4 address string")
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError as exc:
        raise ConfigError(f"{where} must be a valid IPv4 address, got {value!r}") from exc
    return str(ip)


def wg_public_key(value: Any, where: str) -> str:
    """A standard 44-character base64 Curve25519 WireGuard public key (32 raw bytes)."""
    text = _require(str, value, where, "a 44-character base64 WireGuard public key")
    if len(text) != 44 or not text.endswith("="):
        raise ConfigError(f"{where} must be a 44-character base64 WireGuard public key, got {value!r}")
    try:
        raw = base64.b64decode(text, validate=True)
    except binascii.Error as exc:
        raise ConfigError(f"{where} is not valid base64: {value!r}") from exc
    if len(raw) != 32:
        raise ConfigError(f"{where} must decode to 32 bytes (Curve25519 key), got {len(raw)}")
    return text


_WG_PEER_KEYS = frozenset({"name", "ip", "public_key"})


def wg_peers(value: Any, where: str) -> list[dict[str, str]]:
    items = _require(list, value, where, "a list of peer tables")
    if not items:
        raise ConfigError(f"{where} must name at least one WireGuard peer")
    peers: list[dict[str, str]] = []
    seen_names: set[str] = set()
    seen_ips: set[str] = set()
    for index, item in enumerate(items):
        slot = f"{where}[{index}]"
        if not isinstance(item, dict):
            raise ConfigError(f"{slot} must be a table with name, ip and public_key")
        unknown = sorted(set(item) - _WG_PEER_KEYS)
        if unknown:
            raise ConfigError(f"{slot} has unknown key(s) {', '.join(unknown)} (allowed: name, ip, public_key)")
        for req in ("name", "ip", "public_key"):
            if req not in item:
                raise ConfigError(f"{slot} is missing key {req!r}")
        name = dns_label(item["name"], f"{slot}.name")
        ip = wg_ipv4(item["ip"], f"{slot}.ip")
        pub = wg_public_key(item["public_key"], f"{slot}.public_key")
        if name in seen_names:
            raise ConfigError(f"{slot}.name duplicates peer {name!r}")
        if ip in seen_ips:
            raise ConfigError(f"{slot}.ip duplicates peer address {ip!r}")
        seen_names.add(name)
        seen_ips.add(ip)
        peers.append({"name": name, "ip": ip, "public_key": pub})
    return peers


# ============================================================================== schema
@dataclass(frozen=True)
class Field:
    check: Callable[[Any, str], Any]
    # An identifying value names the operator's own environment (a host, a cluster
    # object, a path). When relay.local.toml changes one from the example, --check-clean
    # forbids it in everything Git would publish. Sizes, counts and switches identify
    # nothing and are not checked.
    identifying: bool = False


SCHEMA: dict[str, dict[str, Field]] = {
    "relay": {
        "relay_host": Field(hostname, identifying=True),
        "relay_path": Field(base_path),
        "relay_name": Field(text_line, identifying=True),
        "events_per_minute": Field(positive_int),
        "max_blob_bytes": Field(positive_int),
        "max_uploads_per_signer": Field(positive_int),
        "member_claims": Field(boolean),
    },
    "kubernetes": {
        "namespace": Field(dns_label, identifying=True),
        "storage_size": Field(k8s_quantity),
        "storage_class": Field(optional(dns_subdomain), identifying=True),
        "priority_class": Field(optional(dns_subdomain), identifying=True),
        "cpu_request": Field(k8s_quantity),
        "memory_request": Field(k8s_quantity),
        "memory_limit": Field(k8s_quantity),
        "cert_resolver": Field(optional(plain_name), identifying=True),
        "ingress_middlewares": Field(ingress_middlewares, identifying=True),
        "ingress_priority": Field(positive_int),
        "avoid_control_plane": Field(boolean),
        "relay_node_selector": Field(optional(label_selector), identifying=True),
        "console_node_selector": Field(optional(label_selector), identifying=True),
        "traefik_namespace": Field(dns_label, identifying=True),
        "traefik_pod_selector": Field(optional(label_selector), identifying=True),
        "traefik_egress_network_policy": Field(boolean),
        "web_console": Field(boolean),
        "ingress_enabled": Field(boolean),
        "external_ips": Field(ip_addresses, identifying=True),
        "direct_sources": Field(ip_networks, identifying=True),
        "kubeconfig": Field(optional(path_text), identifying=True),
        "context": Field(optional(path_text), identifying=True),
    },
    "console": {
        "title": Field(optional(text_line), identifying=True),
        "landing": Field(landing_tab),
        "request_access_url": Field(optional(link_url), identifying=True),
        "extra_script": Field(extra_script, identifying=True),
        "principal_url": Field(optional(same_origin_path)),
    },
    "compose": {
        "cpus": Field(compose_cpus),
        "memory_limit": Field(compose_bytes),
    },
    "wireguard": {
        "endpoint": Field(wg_endpoint, identifying=True),
        "listen_port": Field(port_number),
        "subnet": Field(wg_subnet),
        "relay_ip": Field(wg_ipv4),
        "cpus": Field(compose_cpus),
        "memory_limit": Field(compose_bytes),
        "peers": Field(wg_peers, identifying=True),
    },
    "reconciler": {
        "enabled": Field(boolean),
        "image": Field(pinned_image, identifying=True),
        "gateway_image": Field(optional(pinned_image), identifying=True),
        "gateway_pubkey": Field(optional(member_key), identifying=True),
        "relay_allowlist": Field(member_keys, identifying=True),
        "control_url": Field(https_origin, identifying=True),
        "control_keys": Field(public_keys, identifying=True),
        "control_audience": Field(token_audience, identifying=True),
        "authority_host": Field(https_origin),
        "tenant_id": Field(uuid_text, identifying=True),
        "relay_id": Field(relay_id, identifying=True),
        "identity_client_id": Field(uuid_text, identifying=True),
        "campaign": Field(campaign_slug),
        "poll_seconds": Field(positive_int),
    },
    "hygiene": {
        "forbidden_tokens": Field(token_list),
    },
}


# Every configuration has the top-level relay settings and [hygiene]; each target renders
# from one section more, and a Kubernetes relay with its Web Console from [console] too. A file
# may leave out the section of a target it never renders, and [reconciler] always: without it
# no reconciler is rendered, exactly as with `enabled = false`.
BASE_SECTIONS = ("relay", "hygiene")
TARGET_SECTIONS = {"kubernetes": "kubernetes", "compose": "compose", "wireguard": "wireguard"}
OPTIONAL_SECTIONS = ("reconciler",)


@dataclass
class Config:
    path: Path
    values: dict[str, dict[str, Any]] = field(default_factory=dict)

    def __getitem__(self, section: str) -> dict[str, Any]:
        return self.values[section]

    def __contains__(self, section: str) -> bool:
        return section in self.values


def load_config(path: Path, targets: Iterable[str] | None = None) -> Config:
    """Parse and validate one configuration file for the given targets (None: every one).
    The top level, [hygiene] and each target's section are required. Any other section may
    be left out and is checked in full when present. Only ingress_middlewares (default [])
    and member_claims (default true) can be omitted. An unknown key is always an error."""
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"{path} not found. Write one for a target: python3 scripts/hydrate.py init "
                          "--target <target> --host <relay_host>; or for every target: cp relay.toml.example "
                          "relay.local.toml (both gitignored); or pass --example") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path} is not valid TOML: {exc}") from exc
    return parse_config(raw, path, targets)


def _section_needed_by(section: str, targets: Iterable[str] | None) -> str | None:
    """Why `section` is required for `targets`, or None when it may be left out."""
    if section in BASE_SECTIONS:
        return "every configuration has it"
    if section in OPTIONAL_SECTIONS:
        return None
    if targets is None:
        return "--target all renders every section"
    named = [target for target in targets if TARGET_SECTIONS[target] == section]
    return f"--target {named[0]} renders from it" if named else None


def parse_config(raw: dict[str, Any], path: Path, targets: Iterable[str] | None = None) -> Config:
    """load_config() for an already parsed TOML document; `path` names it in messages."""
    targets = None if targets is None else list(targets)
    unknown = [t for t in targets or () if t not in TARGET_SECTIONS]
    if unknown:
        raise HydrateError(f"unknown target(s) {', '.join(unknown)} (known: {', '.join(TARGETS)})")
    # A configuration from before member_claims was a setting keeps what the relay then did.
    sections = {"relay": {"member_claims": True, **{k: v for k, v in raw.items() if not isinstance(v, dict)}}}
    for name, value in raw.items():
        if isinstance(value, dict):
            if name not in SCHEMA or name == "relay":
                raise ConfigError(f"{path}: unknown section [{name}] (known: "
                                  f"{', '.join('[' + s + ']' for s in SCHEMA if s != 'relay')})")
            # Profiles predating operator-supplied Middlewares have no extra chain.
            sections[name] = {"ingress_middlewares": [], **value} if name == "kubernetes" else value
    cfg = Config(path=path)
    problems: list[str] = []
    for section, fields in SCHEMA.items():
        given = sections.get(section)
        label = "top level" if section == "relay" else f"[{section}]"
        if given is None:
            why = _section_needed_by(section, targets)
            if why:
                problems.append(f"missing section [{section}]: {why} (copy it from relay.toml.example)")
            continue
        for key in given.keys() - fields.keys():
            problems.append(f"unknown key {key!r} at the {label}")
        cfg.values[section] = {}
        for key, spec in fields.items():
            where = key if section == "relay" else f"{section}.{key}"
            if key not in given:
                problems.append(f"missing key {where} (see relay.toml.example)")
                continue
            try:
                cfg.values[section][key] = spec.check(given[key], where)
            except ConfigError as exc:
                problems.append(str(exc))
    if not problems and "console" in cfg and cfg["console"]["principal_url"] and not cfg["relay"]["relay_path"]:
        problems.append("console.principal_url is set but relay_path is empty: only the hosted console of a relay "
                        "under a path asks its origin for a principal. Set relay_path, or principal_url = \"\"")
    if not problems and "reconciler" in cfg and cfg["reconciler"]["enabled"] and cfg["reconciler"]["gateway_image"] \
            and not cfg["reconciler"]["gateway_pubkey"]:
        problems.append("reconciler.gateway_image is set but reconciler.gateway_pubkey is empty: the reconciler evicts "
                        "every key that nothing vouches for, the gateway's own among them. Name the public key of its "
                        "GATEWAY_NSEC")
    if not problems and "kubernetes" in cfg:
        k8s = cfg["kubernetes"]
        if quantity_value(k8s["memory_request"]) > quantity_value(k8s["memory_limit"]):
            problems.append(f"kubernetes.memory_request ({k8s['memory_request']}) is larger than "
                            f"kubernetes.memory_limit ({k8s['memory_limit']}); Kubernetes refuses that")
        if k8s["web_console"] and "console" not in cfg:
            problems.append("missing section [console]: kubernetes.web_console = true renders the console from it "
                            "(copy it from relay.toml.example)")
        elif k8s["web_console"] and cfg["relay"]["relay_path"] and not cfg["console"]["principal_url"]:
            problems.append(f"console.principal_url is empty, but kubernetes.web_console = true with relay_path "
                            f"{cfg['relay']['relay_path']!r} renders the hosted console, which signs in with a "
                            "principal it asks its own origin for at console.principal_url: name that path (such as "
                            "\"/api/v1/principal\")")
        if k8s["console_node_selector"] and not k8s["web_console"]:
            problems.append("kubernetes.console_node_selector is set but kubernetes.web_console is false: "
                            "there is no console pod for it to place")
        if not k8s["ingress_enabled"]:
            if k8s["ingress_middlewares"]:
                problems.append("kubernetes.ingress_middlewares requires kubernetes.ingress_enabled = true")
            if k8s["web_console"]:
                problems.append("kubernetes.web_console is true but kubernetes.ingress_enabled is false: "
                                "browsers reach the console only through the IngressRoute")
            if k8s["traefik_egress_network_policy"]:
                problems.append("kubernetes.traefik_egress_network_policy is true but kubernetes.ingress_enabled "
                                "is false: without an IngressRoute Traefik never reaches the relay, so there "
                                "is no door to open for it")
        if k8s["external_ips"] and not k8s["direct_sources"]:
            problems.append("kubernetes.external_ips is set but kubernetes.direct_sources is empty: the relay's "
                            "NetworkPolicy would admit no client at those addresses")
    if not problems and "wireguard" in cfg:
        wg = cfg["wireguard"]
        net = ipaddress.IPv4Network(wg["subnet"], strict=True)
        relay_addr = ipaddress.IPv4Address(wg["relay_ip"])
        if relay_addr not in net or relay_addr in (net.network_address, net.broadcast_address):
            problems.append(f"wireguard.relay_ip ({relay_addr}) must be a usable host address inside "
                            f"wireguard.subnet ({net})")
        for index, peer in enumerate(wg["peers"]):
            peer_addr = ipaddress.IPv4Address(peer["ip"])
            if peer_addr not in net or peer_addr in (net.network_address, net.broadcast_address):
                problems.append(f"wireguard.peers[{index}].ip ({peer_addr}) must be a usable host address "
                                f"inside wireguard.subnet ({net})")
            elif peer_addr == relay_addr:
                problems.append(f"wireguard.peers[{index}].ip ({peer_addr}) collides with wireguard.relay_ip")
    if problems:
        raise ConfigError(f"{path} is not a valid relay configuration:\n  - " + "\n  - ".join(problems))
    return cfg


# =========================================================================== rendering
_PLACEHOLDER = re.compile(r"\{\{\s*([a-z0-9_]+)\s*\}\}")


def render(text: str, values: dict[str, str], *, source: str) -> str:
    """Fill `{{ name }}` placeholders. A placeholder ending in `_block` must stand alone on
    its line: it expands to any number of lines at that indentation, or to none."""
    def lookup(name: str) -> str:
        if name not in values:
            raise HydrateError(f"template {source} uses {{{{ {name} }}}}, which hydrate.py does not set")
        return values[name]

    out: list[str] = []
    for line in text.splitlines(keepends=True):
        whole = _PLACEHOLDER.fullmatch(line.strip())
        if whole and whole.group(1).endswith("_block"):
            indent = line[: len(line) - len(line.lstrip())]
            out.extend(f"{indent}{block_line}\n" if block_line else "\n"
                       for block_line in lookup(whole.group(1)).splitlines())
            continue
        for name in _PLACEHOLDER.findall(line):
            if name.endswith("_block"):
                raise HydrateError(f"template {source}: {{{{ {name} }}}} must stand alone on its line")
        out.append(_PLACEHOLDER.sub(lambda m: lookup(m.group(1)), line))
    return "".join(out)


def _flow_labels(selector: str) -> str:
    pairs = (pair.partition("=") for pair in selector.split(","))
    return ", ".join(f"{json.dumps(k)}: {json.dumps(v)}" for k, _, v in pairs)


# A key's REQ budget on the ncli relay (relay.yaml `limits.reads`), as a multiple of its event
# budget (`events_per_minute`): READS_PER_EVENT times as many reads a minute as events, with a
# burst of half a minute's reads. Reads outnumber writes: every post wakes each live stream of
# its room for one read of the journal (several REQs: the key sync, the history page, its
# acknowledgements), and a seat reads before it writes. Chosen by the operator on 2026-12-07,
# after hosted accounts were refused reads at the 1:1 budget (60 a minute).
READS_PER_EVENT = 5


def read_budget(events_per_minute: int) -> tuple[int, int]:
    """(reads a minute, burst) of one key on the ncli relay: READS_PER_EVENT times its events a
    minute, with half of that as its burst (at least one)."""
    reads = READS_PER_EVENT * events_per_minute
    return reads, max(1, reads // 2)


def common_values(cfg: Config) -> dict[str, str]:
    relay = cfg["relay"]
    reads_per_minute, reads_burst = read_budget(relay["events_per_minute"])
    path = relay["relay_path"]
    return {
        "ncli_image": NCLI_IMAGE,
        "relay_host": relay["relay_host"],
        "relay_path": path,
        "relay_root": relay_root(relay),
        "relay_path_regexp": _path_regexp(path),
        # Under a path, ncli's own page at `/` is off (the edges route no browser to it anyway),
        # and blob descriptors name the path: ncli would derive them from NCLI_NIP11_URL's scheme
        # and host and drop its path. "" lets it derive them, as it does at the root.
        "relay_homepage": "false" if path else "true",
        "blossom_public_url_yaml": json.dumps(f"https://{relay['relay_host']}{path}" if path else ""),
        "relay_name_yaml": json.dumps(relay["relay_name"]),
        "events_per_minute": str(relay["events_per_minute"]),
        "reads_per_minute": str(reads_per_minute),
        "reads_burst": str(reads_burst),
        "max_blob_bytes": str(relay["max_blob_bytes"]),
        "max_uploads_per_signer": str(relay["max_uploads_per_signer"]),
        "member_claims": "true" if relay["member_claims"] else "false",
        # No role of the relay's own on a Kubernetes or Compose relay: `single_container_files` names one.
        "membership_roles_block": "",
    }


def reconciler_of(cfg: Config) -> dict[str, Any] | None:
    """The [reconciler] settings when one is rendered, else None."""
    return cfg["reconciler"] if "reconciler" in cfg and cfg["reconciler"]["enabled"] else None


def reconciler_environment(cfg: Config, identity: str) -> dict[str, str]:
    """The reconciler's own settings (reconciler/README.md), the secrets aside: the same on
    both targets but for how it proves the managed identity (`identity`)."""
    rec, relay = cfg["reconciler"], cfg["relay"]
    env = {
        "CONTROL_URL": rec["control_url"], "CONTROL_KEYS": " ".join(rec["control_keys"]),
        "CONTROL_AUDIENCE": rec["control_audience"], "TENANT_ID": rec["tenant_id"], "RELAY_ID": rec["relay_id"],
        "AZURE_IDENTITY": identity, "AZURE_CLIENT_ID": rec["identity_client_id"],
        # The relay as NIP-42 names it, and where this container reaches it: its own loopback.
        "RELAY_PUBLIC_URL": relay_url(relay), "RELAY_DIAL_URL": f"ws://127.0.0.1:{RELAY_PORT}",
        # ncli's admin CLI reads relay.yaml as the relay does, with the relay's own name for itself.
        "NCLI_CONFIG": "/app/ncli/relay.yaml", "NCLI_NIP11_URL": relay_url(relay), "CAMPAIGN": rec["campaign"],
        "POLL_SECONDS": str(rec["poll_seconds"]), "RELAY_LIMIT_WINDOW_SECONDS": str(LIMIT_WINDOW_SECONDS),
        "STATE_DIR": RECONCILER_STATE, "KEEPER_HOME": KEEPER_HOME,
        "HOME": "/tmp",                             # where ncli's admin CLI keeps its own logs
        # What this data plane runs, for the receipt's comparison with the release.
        "RELEASE_NCLI_IMAGE": NCLI_IMAGE, "RELEASE_RECONCILER_IMAGE": rec["image"],
    }
    if rec["gateway_image"]:
        env["RELEASE_GATEWAY_IMAGE"] = rec["gateway_image"]
    # Who stays on the relay beside the directory's keys and the keeper's.
    if rec["gateway_pubkey"]:
        env["GATEWAY_PUBKEY"] = rec["gateway_pubkey"]
    if rec["relay_allowlist"]:
        env["RELAY_ALLOWLIST"] = " ".join(rec["relay_allowlist"])
    if identity == "workload":
        env["AZURE_AUTHORITY_HOST"] = rec["authority_host"]
        env["AZURE_FEDERATED_TOKEN_FILE"] = f"{FEDERATED_TOKEN_DIR}/{FEDERATED_TOKEN}"
    return env


_RECONCILER_CONTAINER = """\
- name: reconciler
  # The Crosswire BYOC reconciler ([reconciler] in the configuration), pinned by digest. It
  # opens no port. It reaches the relay at this pod's localhost:5500 and nowhere else, which is
  # the one place ncli's admin CLI dials; it signs those requests with the relay's own key.
  # It sets no resource requests or limits of its own: it takes what the node has spare.
  image: {image}
  env:
{env}
    - name: NCLI_NIP11_PRIVKEY
      valueFrom:
        secretKeyRef: {{ name: {signing_secret}, key: RELAY_SIGNING_KEY }}
    # The directory keeper's key: 64 hex or nsec1. `--apply` makes one if the Secret is missing.
    - name: KEEPER_KEY
      valueFrom:
        secretKeyRef: {{ name: {name}, key: KEEPER_KEY }}
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities: {{ drop: [ALL] }}
  volumeMounts:
    - {{ name: config, mountPath: /app/ncli/relay.yaml, subPath: relay.yaml, readOnly: true }}
    # Its state file (the last generation applied, each sealed room's owners) lives in
    # {state} on the relay's volume, so it outlives the pod.
    - {{ name: data, mountPath: {data} }}
    - {{ name: keeper-home, mountPath: {keeper_home} }}
    - {{ name: reconciler-tmp, mountPath: /tmp }}
    - {{ name: {token}, mountPath: {token_dir}, readOnly: true }}"""
_RECONCILER_VOLUMES = """\
# The keeper's nostr-mailbox home, in memory: its key file never reaches the volume or a
# snapshot of it. Each room's keyring comes back from the keeper's own backup on the relay.
- name: keeper-home
  emptyDir: {{ medium: Memory }}
- name: reconciler-tmp
  emptyDir: {{}}
# Workload Identity: a service account token for Entra alone, which the reconciler exchanges
# for a token as the managed identity. It grants nothing in this cluster.
- name: {token}
  projected:
    sources:
      - serviceAccountToken: {{ audience: {audience}, path: {token} }}"""
# With a reconciler the pod opens connections: DNS, and HTTPS to the control plane and to
# Entra's token endpoint. A NetworkPolicy names no host, so 443 is open to any address; an
# FQDN-aware policy (Cilium, Azure Firewall) can narrow it to those two.
_RECONCILER_EGRESS = """\
egress:
  - to:
      - namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: kube-system } }
        podSelector: { matchLabels: { k8s-app: kube-dns } }
    ports: [{ protocol: UDP, port: 53 }, { protocol: TCP, port: 53 }]
  - ports: [{ protocol: TCP, port: 443 }]"""


def _yaml_env(env: dict[str, str], indent: str) -> str:
    return "\n".join(f"{indent}- {{ name: {name}, value: {json.dumps(value)} }}" for name, value in env.items())


AVOID_CONTROL_PLANE = """\
affinity:
  nodeAffinity:
    preferredDuringSchedulingIgnoredDuringExecution:
      - weight: 100
        preference:
          matchExpressions:
            - key: node-role.kubernetes.io/control-plane
              operator: DoesNotExist
"""


def _node_selector(selector: str) -> str:
    """A required placement: the pod schedules only on a node carrying every label, and stays
    Pending when none does. Unlike affinity_block it never falls back to another node."""
    return f"nodeSelector: {{ {_flow_labels(selector)} }}" if selector else ""


def without_raw_keys(body: str, *, source: str = f"console/{CONSOLE_BODY}") -> str:
    """`body` without the regions between a RAW_KEYS opening line and its closing line, the
    marker lines included. Each marker stands alone on its line; regions neither nest nor
    overlap, and every one that opens closes."""
    opening, closing = RAW_KEYS
    out: list[str] = []
    opened_at = None
    for number, line in enumerate(body.splitlines(keepends=True), start=1):
        marker = line.strip()
        if marker not in RAW_KEYS:
            if opening in line or closing in line:
                raise HydrateError(f"template {source} line {number}: a raw-keys marker must stand alone on its line")
            if opened_at is None:
                out.append(line)
            continue
        if (marker == opening) == (opened_at is not None):
            raise HydrateError(f"template {source} line {number}: {marker} "
                               + (f"inside the raw-keys region opened at line {opened_at}: regions do not nest"
                                  if opened_at is not None else "closes no raw-keys region"))
        opened_at = number if marker == opening else None
    if opened_at is not None:
        raise HydrateError(f"template {source} line {opened_at}: {opening} is never closed")
    return "".join(out)


def console_parts(hosted: bool = False) -> dict[str, str]:
    """The console's markup, style and script, from templates/console/. The script is the
    CONSOLE_SCRIPTS joined in order inside one strict-mode function, so they share one scope.
    The hosted page (`hosted`) joins HOSTED_CONSOLE_SCRIPTS instead, and its markup is body.html
    without its raw-keys regions."""
    def read(name: str) -> str:
        path = CONSOLE_DIR / name
        try:
            return path.read_text(encoding="utf-8")
        except FileNotFoundError as exc:
            page = "hosted page" if hosted else "Web Console"
            raise HydrateError(f"{_shown(path)} is missing: the {page} is assembled from it") from exc

    style = read(CONSOLE_STYLE)
    scripts = {name: read(name) for name in (HOSTED_CONSOLE_SCRIPTS if hosted else CONSOLE_SCRIPTS)}
    for name, text in [(CONSOLE_STYLE, style), *scripts.items()]:
        # Inline in the page, a closing tag would end the <style> or <script> element early.
        if re.search(r"</(?:style|script)", text, re.IGNORECASE):
            raise HydrateError(f"{_shown(CONSOLE_DIR / name)} holds a closing </style or </script tag, which would "
                               "end the page's inline element")
    script = "(function () {\n'use strict';\n" + "".join(scripts.values()) + "})();\n"
    body = read(CONSOLE_BODY)
    stripped = without_raw_keys(body)                   # the markers are checked on both pages
    return {"body": stripped if hosted else body, "style": style, "script": script}


def _request_access(url: str) -> str:
    """The Relay tab's link for someone without an invite, where [console] names one."""
    if not url:
        return ""
    return ('<div class="invite-slot" id="request-card">\n'
            '  <h3 id="request-title">Need an invite?</h3>\n'
            f'  <p><a class="see" id="request-access" href="{html.escape(url)}" rel="noopener noreferrer">'
            'Ask for one →</a></p>\n'
            '</div>')


def _workspace_crumb(base: str) -> str:
    """The hosted page's way back to its origin's root, the company workspace whose Console signs it
    in: a crumb before the Crosswire mark. The full console, which is its origin's root, has none."""
    if not base:
        return ""
    return ('<a class="crumb" id="workspace-home" href="/" title="Back to your workspace">Workspace</a>'
            '<span class="crumb-sep" aria-hidden="true">/</span>')


def console_html(parts: dict[str, str], console: dict[str, Any], relay_name: str, *, base: str = "",
                 relay: str = "") -> str:
    """The Web Console's page: the body with this configuration's [console] settings written in,
    the style and script inline (the policy admits them by hash), and [console] extra_script, if
    any, after them (with `data-identity-url` where it names an identity_url). The hosted page also
    names its `base` (relay_path), its `relay` (the NIP-42 URL) and where its origin hands out the
    principal ([console] principal_url); the full page leaves the first two empty, and its
    principal_url is empty by load_config's checks. The hosted page is Crosswire on a company's
    origin: without a [console] title it is called Crosswire (never relay_name, the relay's NIP-11
    name), its mark leads to its own root (`<base>/`) and a crumb before it back to the origin's."""
    title = console["title"] or (HOSTED_TITLE if base else relay_name)
    body = render(parts["body"], {
        "console_title_html": html.escape(title),
        "console_home_href": html.escape(f"{base}/" if base else "#"),
        "console_crumb_block": _workspace_crumb(base),
        "console_landing": console["landing"],
        "console_base": html.escape(base),
        "console_relay_url": html.escape(relay),
        "console_principal_url": html.escape(console["principal_url"]),
        "request_access_block": _request_access(console["request_access_url"]),
    }, source="console/body.html")
    extra = console["extra_script"]
    identity = (f' data-identity-url="{html.escape(extra["identity_url"])}"'
                if extra and extra.get("identity_url") else "")
    loaded = f'<script src="{html.escape(extra["src"])}" defer{identity}></script>' if extra else ""
    return ('<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            '<meta name="color-scheme" content="light">\n'
            f'<meta name="referrer" content="no-referrer">\n<title>{html.escape(title)}</title>\n'
            f'<style>{parts["style"]}</style>\n</head>\n<body>{body}'
            f'<script>{parts["script"]}</script>{loaded}\n</body>\n</html>\n')


def _sha256_source(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def console_policy(parts: dict[str, str], console: dict[str, Any], *, hosted: bool = False) -> str:
    """The Content-Security-Policy nginx sends with the page: its own script and style by hash,
    images from itself, the relays the Org viewer dials (none on the hosted page, which connects
    to its own origin only), and the origins [console] extra_script names (script, style, font,
    image and connect sources; its frame origins as frames). With an extra script, images may
    also be blob: URLs, the in-memory images such a script draws (a review widget's screenshot)
    and shows on this page; they come from no origin."""
    extra = console["extra_script"]
    origins = "".join(f" {o}" for o in extra["origins"]) if extra else ""
    blobs = " blob:" if extra else ""
    relays = "" if hosted else f" {VIEWER_RELAYS}"
    directives = [
        "default-src 'none'",
        f"script-src {_sha256_source(parts['script'])}{origins}",
        f"style-src {_sha256_source(parts['style'])}{origins}",
        f"img-src 'self' data:{blobs}{origins}",
        f"connect-src 'self'{relays}{origins}",
    ]
    if extra:
        directives.append(f"font-src{origins}")
        if extra["frame_origins"]:
            directives.append(f"frame-src {' '.join(extra['frame_origins'])}")
    directives.extend([
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    ])
    return "; ".join(directives)


# `GET`/`HEAD /` on the IngressRoute. With the relay alone behind it, one route: ncli tells a
# WebSocket, a NIP-11 client and a browser apart. With the Web Console beside it, two: a
# WebSocket upgrade and any Accept naming NIP-11's type (ncli answers a list of types 400)
# reach the relay; a browser at `/`, a join path or one of the console's own pages (/docs,
# /managed, /about) reaches the console. The two rules exclude each other.
_UPGRADE = "HeaderRegexp(`Upgrade`, `(?i)^websocket$`)"
_NIP11 = "HeaderRegexp(`Accept`, `(?i)application/nostr\\+json`)"
_ROOT_ROUTE = """\
- match: 'Host(`{host}`) && Path(`/`) && (Method(`GET`) || Method(`HEAD`))'
  kind: Rule
  priority: {priority}
  services: [{{ name: {relay}, port: 5500 }}]
  {root_middlewares}"""
_ROOT_ROUTES_WITH_CONSOLE = f"""\
- match: 'Host(`{{host}}`) && Path(`/`) && ((Method(`GET`) && {_UPGRADE}) || ((Method(`GET`) || Method(`HEAD`)) && {_NIP11}))'
  kind: Rule
  priority: {{priority}}
  services: [{{{{ name: {{relay}}, port: 5500 }}}}]
  {{root_middlewares}}
- match: 'Host(`{{host}}`) && (Method(`GET`) || Method(`HEAD`)) && ((Path(`/`) && !(Method(`GET`) && {_UPGRADE}) && !{_NIP11}) || Path(`/join`) || Path(`/join/`) || Path(`/docs`) || Path(`/docs/`) || Path(`/managed`) || Path(`/managed/`) || Path(`/about`) || Path(`/about/`))'
  kind: Rule
  priority: {{priority}}
  services: [{{{{ name: {{console}}, port: {{port}} }}}}]
  {{root_middlewares}}"""
# Under a `relay_path`, `<relay_path>` itself (exactly: not `<relay_path>/`, not `<relay_path>x`)
# is the relay's root, which ncli answers at `/` only (ROOT_MIDDLEWARE). Only a WebSocket upgrade
# and a NIP-11 request reach it there: ncli shows a browser a page of its own at `/` even with
# `homepage: false`, and the rest of the host is someone else's. With the Web Console, a browser
# at `<relay_path>` gets the console's `/`, and `<relay_path>/` and the join paths below it reach
# the console with `<relay_path>` taken off (STRIP_MIDDLEWARE), so it serves the paths it always has.
_PATH_ROOT_ROUTE = f"""\
- match: 'Host(`{{host}}`) && Path(`{{path}}`) && ((Method(`GET`) && {_UPGRADE}) || ((Method(`GET`) || Method(`HEAD`)) && {_NIP11}))'
  kind: Rule
  priority: {{priority}}
  services: [{{{{ name: {{relay}}, port: 5500 }}}}]
  {{root_middlewares}}"""
_PATH_CONSOLE_ROUTES = f"""\
- match: 'Host(`{{host}}`) && (Method(`GET`) || Method(`HEAD`)) && Path(`{{path}}`) && !(Method(`GET`) && {_UPGRADE}) && !{_NIP11}'
  kind: Rule
  priority: {{priority}}
  services: [{{{{ name: {{console}}, port: {{port}} }}}}]
  {{root_middlewares}}
- match: 'Host(`{{host}}`) && (Method(`GET`) || Method(`HEAD`)) && (Path(`{{path}}/`) || Path(`{{path}}/join`) || Path(`{{path}}/join/`))'
  kind: Rule
  priority: {{priority}}
  services: [{{{{ name: {{console}}, port: {{port}} }}}}]
  {{strip_middlewares}}"""
_HSTS_MIDDLEWARE = f"""\
---
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata: {{{{ name: {HSTS_MIDDLEWARE}, namespace: {{namespace}} }}}}
spec:
  headers:
    customResponseHeaders: {{{{ Strict-Transport-Security: "{HSTS}" }}}}"""
_PATH_MIDDLEWARES = f"""\
---
# relay_path: ncli answers its WebSocket and NIP-11 at `/` only. A request for `{{path}}` itself
# reaches the relay (or the console) as `/` ...
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata: {{{{ name: {ROOT_MIDDLEWARE}, namespace: {{namespace}} }}}}
spec:
  replacePath: {{{{ path: "/" }}}}
---
# ... and one below it with `{{path}}` taken off: `{{path}}/upload` reaches the relay as
# `/upload`, `{{path}}/<sha256>` as `/<sha256>`, and `{{path}}/join/` the console as `/join/`.
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata: {{{{ name: {STRIP_MIDDLEWARE}, namespace: {{namespace}} }}}}
spec:
  stripPrefix: {{{{ prefixes: [{{path_json}}] }}}}"""


def _middlewares(*names: str) -> str:
    # A valid Kubernetes name such as "on" or "123" can be a YAML boolean or number.
    return f"middlewares: [{', '.join(f'{{ name: {json.dumps(name)} }}' for name in names)}]"


def relay_url(relay: dict[str, Any]) -> str:
    """The relay's public URL, exactly as every client signs it in NIP-42 (NCLI_NIP11_URL)."""
    return f"wss://{relay['relay_host']}{relay['relay_path']}"


def relay_root(relay: dict[str, Any]) -> str:
    """The public path of the relay's root: `/`, or `relay_path`."""
    return relay["relay_path"] or "/"


def _path_regexp(path: str) -> str:
    """`path` inside a regular expression (Go RE2, for Traefik and Caddy): its only special
    character, after base_path's checks, is '.'."""
    return path.replace(".", "[.]")


def _relay_ingress(k8s: dict[str, Any]) -> str:
    """The relay NetworkPolicy's `ingress`: one rule for port 5500 whose peers are Traefik,
    with an IngressRoute, and each network of `direct_sources`. With neither, none: the
    relay is reached only by `kubectl port-forward`, which no NetworkPolicy sees."""
    peers = []
    if k8s["ingress_enabled"]:
        selector = k8s["traefik_pod_selector"]
        peers.append(f"- namespaceSelector: {{ matchLabels: {{ kubernetes.io/metadata.name: "
                     f"{k8s['traefik_namespace']} }} }}")
        if selector:
            peers.append(f"  podSelector: {{ matchLabels: {{ {_flow_labels(selector)} }} }}")
    peers.extend(f"- ipBlock: {{ cidr: {ipaddress.ip_network(source)} }}" for source in k8s["direct_sources"])
    if not peers:
        return "ingress: []"
    return "\n".join(["ingress:", "  - from:", *(f"      {peer}" for peer in peers),
                      f"    ports: [{{ protocol: TCP, port: {RELAY_PORT} }}]"])


def _external_ips(addresses: list[str]) -> str:
    """kube-proxy answers on each address at the relay's port. Local: only the node that runs
    the relay answers there, and the relay's NetworkPolicy sees each client's own address."""
    if not addresses:
        return ""
    return f"externalIPs: {json.dumps(addresses)}\nexternalTrafficPolicy: Local"


# The Traefik egress policy's second door, to the console, when there is one.
_TRAEFIK_TO_CONSOLE = """\
- to:
    - namespaceSelector: {{ matchLabels: {{ kubernetes.io/metadata.name: {namespace} }} }}
      podSelector: {{ matchLabels: {{ app: {console} }} }}
  ports: [{{ protocol: TCP, port: {port} }}]"""

_CONSOLE_GENERATOR = """\
- name: {console}
  namespace: {namespace}
  files:
    - index.html=console/index.html
    - nginx.conf=console/nginx.conf"""


def kubernetes_files(cfg: Config) -> dict[str, str]:
    k8s = cfg["kubernetes"]
    selector = k8s["traefik_pod_selector"]
    console = k8s["web_console"]
    # Without ingress there is no IngressRoute, and load_config refuses the console and the
    # Traefik egress policy, which only Traefik would use.
    resources = ["namespace.yaml", "statefulset.yaml", "service.yaml",
                 *(["ingressroute.yaml"] if k8s["ingress_enabled"] else []), "networkpolicy.yaml"]
    if console:
        resources.append("console.yaml")
    reconciler = reconciler_of(cfg)
    if reconciler:
        resources.append("reconciler.yaml")
    if k8s["traefik_egress_network_policy"]:
        resources.append("traefik-networkpolicy.yaml")
    path = cfg["relay"]["relay_path"]
    if path:
        routes = _PATH_ROOT_ROUTE + ("\n" + _PATH_CONSOLE_ROUTES if console else "")
    else:
        routes = _ROOT_ROUTES_WITH_CONSOLE if console else _ROOT_ROUTE
    # HSTS covers the entire hostname. A shared host owns its own policy. Run the
    # operator's chain before any rewrite so a gate always sees the public path.
    chain = ([HSTS_MIDDLEWARE] if not path else []) + k8s["ingress_middlewares"]
    root_chain = [*chain, ROOT_MIDDLEWARE] if path else chain
    upload_chain = [*chain, STRIP_MIDDLEWARE] if path else chain
    resolver = k8s["cert_resolver"]
    names = {"namespace": k8s["namespace"], "console": CONSOLE_NAME, "port": CONSOLE_PORT}
    values = {
        **common_values(cfg),
        "namespace": k8s["namespace"],
        "statefulset_name": STATEFULSET_NAME,
        "app_label": APP_LABEL,
        "signing_secret": SIGNING_SECRET,
        "configmap_name": CONFIGMAP_NAME,
        "storage_size": k8s["storage_size"],
        "cpu_request": k8s["cpu_request"],
        "memory_request": k8s["memory_request"],
        "memory_limit": k8s["memory_limit"],
        "ingress_tls": f"{{ certResolver: {resolver} }}" if resolver else "{}",
        "ingress_priority": str(k8s["ingress_priority"]),
        "traefik_namespace": k8s["traefik_namespace"],
        "priority_class_block": f"priorityClassName: {k8s['priority_class']}" if k8s["priority_class"] else "",
        "storage_class_block": f"storageClassName: {k8s['storage_class']}" if k8s["storage_class"] else "",
        "affinity_block": AVOID_CONTROL_PLANE if k8s["avoid_control_plane"] else "",
        "relay_node_selector_block": _node_selector(k8s["relay_node_selector"]),
        "console_node_selector_block": _node_selector(k8s["console_node_selector"]),
        "traefik_from_pod_selector_block":
            f"podSelector: {{ matchLabels: {{ {_flow_labels(selector)} }} }}" if selector else "",
        "traefik_pod_selector_flow": f"{{ matchLabels: {{ {_flow_labels(selector)} }} }}" if selector else "{}",
        "resources_block": "\n".join(f"- {name}" for name in resources),
        "root_routes_block": routes.format(host=cfg["relay"]["relay_host"], priority=k8s["ingress_priority"],
                                           relay=STATEFULSET_NAME, console=CONSOLE_NAME, port=CONSOLE_PORT,
                                           path=path, root_middlewares=_middlewares(*root_chain),
                                           strip_middlewares=_middlewares(*upload_chain)),
        "upload_middlewares_block": _middlewares(*upload_chain),
        "blob_middlewares_block": _middlewares(*upload_chain, NO_STORE_MIDDLEWARE),
        "hsts_middleware_block": "" if path else _HSTS_MIDDLEWARE.format(namespace=k8s["namespace"]),
        "no_store_middleware": NO_STORE_MIDDLEWARE,
        "blob_cache_control_yaml": json.dumps(BLOB_CACHE_CONTROL),
        "path_middlewares_block": _PATH_MIDDLEWARES.format(path=path, path_json=json.dumps(path),
                                                           namespace=k8s["namespace"]) if path else "",
        "relay_ingress_block": _relay_ingress(k8s),
        "external_ips_block": _external_ips(k8s["external_ips"]),
        "traefik_to_console_block": _TRAEFIK_TO_CONSOLE.format(**names) if console else "",
        "console_generator_block": _CONSOLE_GENERATOR.format(**names) if console else "",
        "console_name": CONSOLE_NAME,
        "console_image": CONSOLE_IMAGE,
        "console_port": str(CONSOLE_PORT),
        # Without a reconciler these four are empty and the relay's egress is `[]`: the pod
        # template and the policy are byte for byte what they were before there was one.
        "reconciler_name": RECONCILER_NAME,
        "reconciler_client_id": reconciler["identity_client_id"] if reconciler else "",
        "reconciler_pod_block": f"serviceAccountName: {RECONCILER_NAME}" if reconciler else "",
        "reconciler_container_block": _RECONCILER_CONTAINER.format(
            image=reconciler["image"], env=_yaml_env(reconciler_environment(cfg, "workload"), "    "),
            signing_secret=SIGNING_SECRET, name=RECONCILER_NAME, state=RECONCILER_STATE, data=RECONCILER_DATA,
            keeper_home=KEEPER_HOME, token=FEDERATED_TOKEN, token_dir=FEDERATED_TOKEN_DIR) if reconciler else "",
        "reconciler_volumes_block": _RECONCILER_VOLUMES.format(
            token=FEDERATED_TOKEN, audience=FEDERATED_AUDIENCE) if reconciler else "",
        "relay_egress_block": _RECONCILER_EGRESS if reconciler else "egress: []",
    }
    files = {name: render(_template("kubernetes", name), values, source=f"kubernetes/{name}")
             for name in [*resources, "kustomization.yaml"]}
    files["relay.yaml"] = render(_template("shared", "relay.yaml"), values, source="shared/relay.yaml")
    if console:
        # Under a path, on a company's origin, the hosted page: no raw key or room key in the browser.
        hosted = bool(path)
        parts = console_parts(hosted)
        files["console/index.html"] = console_html(parts, cfg["console"], cfg["relay"]["relay_name"], base=path,
                                                   relay=relay_url(cfg["relay"]) if hosted else "")
        files["console/nginx.conf"] = render(
            _template("kubernetes", "console-nginx.conf"),
            {"console_policy": console_policy(parts, cfg["console"], hosted=hosted), "console_port": str(CONSOLE_PORT)},
            source="kubernetes/console-nginx.conf")
    return files


# The Caddyfile's root. At the root of the host, one route: ncli tells a WebSocket, a NIP-11
# client and a browser apart. Under a `relay_path`, `<relay_path>` exactly, rewritten to `/`, and
# only for a WebSocket upgrade or a NIP-11 request, as on the IngressRoute (_PATH_ROOT_ROUTE).
# path_regexp, not path: Caddy's path matcher ignores case, Traefik's Path does not.
_CADDY_ROOT = """\
@root {{
	path /
	method GET HEAD
}}
handle @root {{
	reverse_proxy {upstream}
}}"""
_CADDY_PATH_ROOT = """\
@wire {{
	path_regexp ^{regexp}$
	method GET
	header_regexp Upgrade (?i)^websocket$
}}
handle @wire {{
	rewrite /
	reverse_proxy {upstream}
}}

@nip11 {{
	path_regexp ^{regexp}$
	method GET HEAD
	header_regexp Accept (?i)application/nostr[+]json
}}
handle @nip11 {{
	rewrite /
	reverse_proxy {upstream}
}}"""
_CADDY_COMPOSE_INTRO = """\
# TLS edge for the relay. Caddy obtains and renews the certificate for RELAY_HOST by
# itself, which is why ports 80 and 443 must reach this host."""
_CADDY_SINGLE_INTRO = """\
# The relay's edge inside the single container (render/): plain HTTP on PORT, behind a platform
# that terminates TLS, to the relay on loopback. It obtains no certificate and has no admin API."""
_CADDY_SINGLE_GLOBAL = """\
{
	admin off
	auto_https off
}"""
# The platform's health check: the relay's NIP-11 document, asked for as a NIP-11 client asks.
_CADDY_SINGLE_HEALTH = f"""\
@health {{{{
	path {SINGLE_HEALTH_PATH}
	method GET HEAD
}}}}
handle @health {{{{
	rewrite /
	request_header Accept {NIP11_TYPE}
	reverse_proxy {{upstream}}
}}}}
"""
_OWNER_ROLE = f"""\
# The one role of this relay: its owner's (OWNER_NPUB, enrolled with it at first start). With
# member claims off, a key holding it is the only one that mints invite codes over the
# WebSocket, so whoever is let in was let in by the owner.
roles:
  {OWNER_ROLE}: {{can: [createclaim]}}"""


_RECONCILER_SERVICE = """\

reconciler:
  # The Crosswire BYOC reconciler ([reconciler] in the configuration), pinned by digest. It
  # shares the relay's network namespace: ncli's admin CLI dials localhost:5500 and nothing
  # else, and signs with the relay's own key. It publishes no port. On an Azure VM it asks the
  # instance metadata service for a token as the VM's managed identity.
  image: {image}
  restart: unless-stopped
  network_mode: "service:relay"
  depends_on: [relay]
  user: "65532:65532"
  read_only: true
  # The keeper's nostr-mailbox home is in memory: its key file never reaches the disk.
  tmpfs: [/tmp, "{keeper_home}:uid=65532,gid=65532,mode=0700"]
  cap_drop: [ALL]
  security_opt: ["no-new-privileges:true"]
  environment:
{env}
    NCLI_NIP11_PRIVKEY: ${{RELAY_SIGNING_KEY:?Set RELAY_SIGNING_KEY}}
    KEEPER_KEY: ${{KEEPER_KEY:?Set KEEPER_KEY}}       # the directory keeper's key, in .env
  volumes:
    - ./relay.yaml:/app/ncli/relay.yaml:ro
    # Its state file (the last generation applied, each sealed room's owners) lives in
    # ./data/reconciler, beside the relay's store.
    - ./data:{data}"""
_RECONCILER_ENV = """\
# The directory keeper's key (`openssl rand -hex 32`, or from your Key Vault). The rooms the
# directory manages belong to this key: keep it with the signing key's backup.
KEEPER_KEY="""


def compose_files(cfg: Config) -> dict[str, str]:
    path = cfg["relay"]["relay_path"]
    reconciler = reconciler_of(cfg)
    service = ""
    if reconciler:
        env = "\n".join(f"    {name}: {json.dumps(value)}" for name, value in reconciler_environment(cfg, "imds").items())
        service = _RECONCILER_SERVICE.format(image=reconciler["image"], env=env, data=RECONCILER_DATA,
                                             keeper_home=KEEPER_HOME)
    values = {**common_values(cfg), **_caddy_values(path, site="{$RELAY_HOST}", upstream=f"relay:{RELAY_PORT}"),
              "compose_cpus": cfg["compose"]["cpus"],
              "reconciler_service_block": service, "reconciler_env_block": _RECONCILER_ENV if reconciler else "",
              "compose_memory_limit": cfg["compose"]["memory_limit"],
              "caddy_intro_block": _CADDY_COMPOSE_INTRO, "caddy_global_block": "", "caddy_health_block": ""}
    return {
        "compose.yaml": render(_template("compose", "compose.yaml"), values, source="compose/compose.yaml"),
        "Caddyfile": render(_template("compose", "Caddyfile"), values, source="compose/Caddyfile"),
        ".env.example": render(_template("compose", "env.example"), values, source="compose/env.example"),
        "relay.yaml": render(_template("shared", "relay.yaml"), values, source="shared/relay.yaml"),
    }


def _caddy_values(path: str, *, site: str, upstream: str) -> dict[str, str]:
    """What the Caddyfile's route table is filled with: the site it answers as, the relay it
    proxies to, and the routes under `path` (the relay's root, or `relay_path`)."""
    regexp = _path_regexp(path)
    return {"caddy_site": site, "caddy_upstream": upstream,
            "caddy_hsts_block": "" if path else f'header >Strict-Transport-Security "{HSTS}"',
            "caddy_root_block": (_CADDY_PATH_ROOT if path else _CADDY_ROOT).format(regexp=regexp, upstream=upstream),
            "caddy_upload_match": f"path_regexp ^{regexp}/(media/)?upload$" if path else "path /upload /media/upload",
            "caddy_strip_block": f"uri strip_prefix {path}" if path else "",
            "blob_cache_control_caddy": json.dumps(BLOB_CACHE_CONTROL)}


def single_container_files(cfg: Config) -> dict[str, str]:
    """The two files the single container (render/) runs on, from the top-level relay settings
    alone: relay.yaml, with member claims off and the owner's role, and the Caddyfile, the
    compose target's route table on the container's own port. No target of `--target`: the
    container renders them at start from its environment (render/entrypoint.py), since its host
    name is not known before then. It owns its host, so `relay_path` must be empty."""
    relay = cfg["relay"]
    if relay["relay_path"]:
        raise ConfigError(f"relay_path is {relay['relay_path']!r}: the single container is its host's root, so "
                          "relay_path must be empty")
    if relay["member_claims"]:
        raise ConfigError("member_claims is true: the single container's invites are its owner's alone (the "
                          f"{OWNER_ROLE} role), so member_claims must be false")
    values = {**common_values(cfg), **_caddy_values("", site=SINGLE_LISTENER, upstream=SINGLE_UPSTREAM),
              "membership_roles_block": _OWNER_ROLE, "caddy_intro_block": _CADDY_SINGLE_INTRO,
              "caddy_global_block": _CADDY_SINGLE_GLOBAL,
              "caddy_health_block": _CADDY_SINGLE_HEALTH.format(upstream=SINGLE_UPSTREAM)}
    return {
        "relay.yaml": render(_template("shared", "relay.yaml"), values, source="shared/relay.yaml"),
        "Caddyfile": render(_template("compose", "Caddyfile"), values, source="compose/Caddyfile"),
    }


def wireguard_files(cfg: Config) -> dict[str, str]:
    """A WireGuard-native Compose deployment: zero public DNS, zero TLS cert, zero public
    TCP ports. ncli shares the WireGuard container's network namespace and answers strictly
    at `ws://<relay_ip>:5500` inside `subnet` (100.64.0.0/10), so Crosswire clients with
    `vpn_only = true` connect directly."""
    wg = cfg["wireguard"]
    net = ipaddress.IPv4Network(wg["subnet"], strict=True)
    peer_blocks = []
    for peer in wg["peers"]:
        peer_blocks.append(
            f"\n[Peer]\n# {peer['name']}\nPublicKey = {peer['public_key']}\n"
            f"# PresharedKey = <OPTIONAL_PRESHARED_KEY>\nAllowedIPs = {peer['ip']}/32"
        )
    common = {
        **common_values(cfg),
        "relay_homepage": "false",
        "blossom_public_url_yaml": '""',
        "membership_roles_block": "",
    }
    values = {
        **common,
        "wireguard_image": WIREGUARD_IMAGE,
        "relay_port": str(RELAY_PORT),
        "wg_endpoint": wg["endpoint"],
        "wg_listen_port": str(wg["listen_port"]),
        "wg_relay_ip": wg["relay_ip"],
        "wg_prefix_len": str(net.prefixlen),
        "wg_cpus": wg["cpus"],
        "wg_memory_limit": wg["memory_limit"],
        "wg_peers_block": "\n".join(peer_blocks),
    }
    files: dict[str, str] = {
        "compose.yaml": render(_template("wireguard", "compose.yaml"), values, source="wireguard/compose.yaml"),
        ".env.example": render(_template("wireguard", "env.example"), values, source="wireguard/env.example"),
        "relay.yaml": render(_template("shared", "relay.yaml"), values, source="shared/relay.yaml"),
        "wg0.conf.example": render(_template("wireguard", "wg0.conf.example"), values,
                                   source="wireguard/wg0.conf.example"),
        "nostr.toml.example": render(_template("wireguard", "nostr.toml.example"), values,
                                     source="wireguard/nostr.toml.example"),
    }
    peer_template = _template("wireguard", "peer.conf.example")
    for peer in wg["peers"]:
        peer_values = {**values, "peer_name": peer["name"], "peer_ip": peer["ip"]}
        files[f"peers/{peer['name']}.conf.example"] = render(
            peer_template, peer_values, source="wireguard/peer.conf.example"
        )
    return files


RENDERERS: dict[str, Callable[[Config], dict[str, str]]] = {
    "kubernetes": kubernetes_files,
    "compose": compose_files,
    "wireguard": wireguard_files,
}


def _template(target: str, name: str) -> str:
    return (TEMPLATES / target / name).read_text(encoding="utf-8")


def _not_a_link(path: Path, out: Path) -> None:
    if path.is_symlink():
        raise HydrateError(f"{_shown(path)} is a symbolic link. hydrate.py writes and removes files inside "
                           f"{_shown(out)} only, and follows no link out of it; nothing was written or removed. "
                           "Remove the link and hydrate again")


def _output_path(out: Path, name: str, named_by: str) -> Path:
    """`out/name` for a name an output may have: a relative POSIX path with no empty, `.` or
    `..` part, and no symbolic link on the way from `out` to it, so the path stays inside
    `out` however the directory was left."""
    parts = name.split("/")
    if not name or "\\" in name or "\0" in name or any(part in ("", ".", "..") for part in parts):
        raise HydrateError(f"{named_by} names {name!r}, which is not a path inside {_shown(out)}; nothing was "
                           "written or removed")
    path = out
    for part in parts:
        path = path / part
        _not_a_link(path, out)
    return path


# A folder of the output tree, opened by name inside its parent's descriptor: never through a
# link (O_NOFOLLOW), and only a folder (O_DIRECTORY).
_FOLDER = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


class _OutputTree:
    """An output directory held open, for writing and removing inside it. Each folder is
    opened by name inside its parent's descriptor (`_FOLDER`), from the first directory of the
    chain down, and every write, read and removal acts on a name inside an open folder. So a
    folder swapped for a link after it was checked redirects nothing: the descriptor is the
    folder that was opened. A file is written as a new file beside its name and renamed over
    it (`replace`), never opened and truncated in place, so a hard link at that name (which
    shares the file with a name outside) keeps what it held; the replaced file's permissions
    carry over."""

    def __init__(self, chain: tuple[Path, ...], out: Path):
        self.out = out
        self._folders: dict[tuple[str, ...], int] = {}
        chain[0].parent.mkdir(parents=True, exist_ok=True)
        fd = self._open(None, str(chain[0]), chain[0], create=True)
        try:
            for directory in chain[1:]:
                inner = self._open(fd, directory.name, directory, create=True)
                os.close(fd)
                fd = inner
        except BaseException:
            os.close(fd)
            raise
        self._folders[()] = fd

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info) -> None:
        for fd in self._folders.values():
            os.close(fd)

    def _refused(self, path: Path, *, link: bool, expected: str) -> HydrateError:
        what = "is a symbolic link" if link else f"is not a {expected}"
        return HydrateError(f"{_shown(path)} {what}. hydrate.py writes and removes files inside {_shown(self.out)} "
                            "only, and follows no link out of it; nothing more was written or removed. Remove "
                            f"{'the link' if link else 'it'} and hydrate again")

    def _open(self, at: int | None, name: str, shown: Path, *, create: bool) -> int | None:
        """The folder `name` inside the folder open as `at` (a path when `at` is None), never
        through a link: created first when `create`; None when it is missing and not."""
        if create:
            with contextlib.suppress(FileExistsError):          # it is there: opened below
                os.mkdir(name, 0o777, dir_fd=at)
        try:
            return os.open(name, _FOLDER, dir_fd=at)
        except FileNotFoundError:
            if create:
                raise
            return None
        except OSError as exc:
            if exc.errno not in (errno.ELOOP, errno.ENOTDIR):
                raise
            link = stat.S_ISLNK(os.stat(name, dir_fd=at, follow_symlinks=False).st_mode)
            raise self._refused(shown, link=link, expected="folder") from exc

    def _folder(self, parts: tuple[str, ...], *, create: bool) -> int | None:
        if parts in self._folders:
            return self._folders[parts]
        parent = self._folder(parts[:-1], create=create)
        if parent is None:
            return None
        fd = self._open(parent, parts[-1], self.out.joinpath(*parts), create=create)
        if fd is not None:
            self._folders[parts] = fd
        return fd

    def _leaf(self, name: str, *, create: bool) -> tuple[int | None, str, os.stat_result | None]:
        """(the open folder `name` is in, its last part, what is there now without following
        a link), refusing a link or anything but a file at `name`."""
        *folders, leaf = name.split("/")
        fd = self._folder(tuple(folders), create=create)
        if fd is None:
            return None, leaf, None
        try:
            held = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return fd, leaf, None
        if not stat.S_ISREG(held.st_mode):
            raise self._refused(self.out / name, link=stat.S_ISLNK(held.st_mode), expected="regular file")
        return fd, leaf, held

    def read(self, name: str) -> str | None:
        fd, leaf, held = self._leaf(name, create=False)
        if held is None:
            return None
        with os.fdopen(os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd), encoding="utf-8") as fh:
            return fh.read()

    def replace(self, name: str, content: str) -> None:
        fd, leaf, held = self._leaf(name, create=True)
        temporary = f".{leaf}.{secrets.token_hex(8)}.hydrating"
        made = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o666, dir_fd=fd)
        try:
            with os.fdopen(made, "w", encoding="utf-8") as fh:
                if held is not None:
                    os.fchmod(fh.fileno(), stat.S_IMODE(held.st_mode))
                fh.write(content)
            os.replace(temporary, leaf, src_dir_fd=fd, dst_dir_fd=fd)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):        # the error that brought us here is raised
                os.unlink(temporary, dir_fd=fd)
            raise

    def remove(self, name: str) -> None:
        fd, leaf, held = self._leaf(name, create=False)
        if held is not None:
            os.unlink(leaf, dir_fd=fd)


def write_target(target: str, files: dict[str, str], build_dir: Path = BUILD_DIR) -> Path:
    """Write one target's files. Only files an earlier hydration wrote (listed in its
    manifest) are ever removed, so an operator's own .env or data/ next to
    them survives a re-hydration.

    Every write and every removal stays inside the output directory: each path is checked,
    the manifest's included, before anything is written or removed, and a symbolic link in
    the output tree (the directory itself, a folder on the way, a file, the manifest) is
    refused, never followed. The writes and removals then go through folders held open
    (`_OutputTree`): a folder swapped for a link after the check redirects none of them, and a
    file is replaced by rename, so a hard link to a file elsewhere is never written through. A
    build directory someone else could change cannot make a render overwrite or delete a file
    elsewhere."""
    out = build_dir / target
    chain = ((BUILD_DIR,) if build_dir.parent == BUILD_DIR else ()) + (build_dir, out)
    for directory in chain:
        _not_a_link(directory, out)
    _output_path(out, MANIFEST, "the manifest's own name")
    for name in files:
        _output_path(out, name, f"the {target} renderer")
    with _OutputTree(chain, out) as tree:
        listed = tree.read(MANIFEST)
        previous = set(listed.split("\n")) - {""} if listed is not None else set()
        stale = sorted(previous - files.keys())
        for name in stale:
            _output_path(out, name, f"{_shown(out / MANIFEST)} (from an earlier hydration)")
        for name, content in files.items():
            tree.replace(name, content)
        for name in stale:
            tree.remove(name)
        tree.replace(MANIFEST, "".join(f"{name}\n" for name in sorted(files)))
    return out


NEXT_STEPS = {
    "kubernetes": "python3 scripts/hydrate.py --config {config}{profile_arg} --target kubernetes --apply",
    "compose": "copy {out}/ to the host and follow the steps at the top of compose.yaml",
    "wireguard": "copy {out}/ to the host, open inbound UDP only, and follow compose.yaml (see docs/wireguard-relay.md)",
}


def hydrate(cfg: Config, targets: list[str], profile: str | None = None) -> list[Path]:
    build_dir = BUILD_DIR / profile if profile else BUILD_DIR
    written = []
    for target in targets:
        files = RENDERERS[target](cfg)
        out = write_target(target, files, build_dir)
        written.append(out)
        print(f"hydrated {out.relative_to(REPO_ROOT)}/ ({len(files)} files) from {_shown(cfg.path)}")
        next_step = NEXT_STEPS[target].format(out=_shown(out), config=shlex.quote(_shown(cfg.path)),
                                              profile_arg=f" --profile {profile}" if profile else "")
        print(f"  next: {next_step}")
    return written


def _shown(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


# ======================================================================== check-clean
@dataclass
class Finding:
    what: str              # the forbidden token, or the name of a secret pattern
    origin: str            # where the token comes from
    locations: list[str] = field(default_factory=list)


_SECRET_PATTERNS: dict[str, re.Pattern[bytes]] = {
    "a bech32 nsec secret key": re.compile(rb"nsec1[02-9ac-hj-np-z]{58}"),
    "a PEM private key block": re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "a relay signing key value": re.compile(rb"RELAY_SIGNING_KEY\s*[=:]\s*[\"']?[0-9a-fA-F]{64}"),
    "an ADMIN_TOKEN value": re.compile(rb"ADMIN_TOKEN\s*[=:]\s*[\"']?[0-9a-fA-F]{64}"),
    "a WireGuard PrivateKey": re.compile(rb"(?im)^\s*PrivateKey\s*=\s*[A-Za-z0-9+/]{43}="),
    "a WireGuard PresharedKey": re.compile(rb"(?im)^\s*PresharedKey\s*=\s*[A-Za-z0-9+/]{43}="),
}
SECRET_KINDS = [*_SECRET_PATTERNS, "a kubeconfig client key", "an nm1_ invite token"]
_KUBE_CLIENT_KEY = re.compile(rb"client-key-data:\s*([A-Za-z0-9+/=]+)")
_INVITE_TOKEN = re.compile(rb"nm1_([A-Za-z0-9_-]+)")


def _secret_hits(data: bytes) -> list[tuple[str, int]]:
    """(pattern name, byte offset) of each secret-shaped value in `data`."""
    hits = [(name, m.start()) for name, pattern in _SECRET_PATTERNS.items() for m in pattern.finditer(data)]
    for m in _KUBE_CLIENT_KEY.finditer(data):
        try:
            decoded = base64.b64decode(m.group(1), validate=True)
        except binascii.Error:
            continue                        # not base64, so not key material
        if decoded.startswith(b"-----BEGIN"):
            hits.append(("a kubeconfig client key", m.start()))
    for m in _INVITE_TOKEN.finditer(data):
        body = m.group(1)
        try:
            decoded = json.loads(base64.urlsafe_b64decode(body + b"=" * (-len(body) % 4)))
        except (binascii.Error, ValueError):
            continue                        # prose such as nm1_<token>, not a token
        if isinstance(decoded, dict) and "code" in decoded:
            hits.append(("an nm1_ invite token (it carries a bearer code)", m.start()))
    return hits


def private_tokens(local: Config, example: Config) -> tuple[dict[str, str], list[str]]:
    """Tokens that must not be published, each with where it came from, and notes on
    values deliberately not checked."""
    tokens: dict[str, str] = {}
    notes: list[str] = []
    example_text = example.path.read_text(encoding="utf-8").casefold()

    def strings(value: Any) -> set[str]:
        if isinstance(value, str):
            return {value} if value else set()
        if isinstance(value, dict):                 # its keys are the schema's, its values the operator's
            return {s for v in value.values() for s in strings(v)}
        if isinstance(value, list):
            return {s for v in value for s in strings(v)}
        return set()

    for section, fields in SCHEMA.items():
        if section not in local:
            continue                        # a target this configuration does not render
        for key, spec in fields.items():
            if not spec.identifying:
                continue
            origin = key if section == "relay" else f"{section}.{key}"
            derived = set(strings(local[section][key])) - strings(example[section][key])
            if key == "relay_host":
                host = local[section][key]
                parent = host.split(".", 1)[1]
                if "." in parent and parent not in strings(example[section][key]):
                    derived.add(parent)
            for value in sorted(derived):
                folded = value.casefold()
                if folded in example_text:
                    notes.append(f"{origin} value {value!r} is not checked: relay.toml.example "
                                 "already contains it, so it is public vocabulary")
                    continue
                tokens.setdefault(folded, f"{origin} in {_shown(local.path)}")
    for token in local["hygiene"]["forbidden_tokens"]:
        tokens.setdefault(token.casefold(), f"hygiene.forbidden_tokens in {_shown(local.path)}")
    return tokens, notes


def _git(*args: str, data: bytes | None = None) -> bytes:
    argv = ["git", "-C", str(REPO_ROOT), *args]
    try:
        done = subprocess.run(argv, input=data, capture_output=True, check=False)
    except FileNotFoundError as exc:
        raise HydrateError("git is not installed or not on PATH; --check-clean needs it") from exc
    if done.returncode != 0:
        raise HydrateError(f"`{shlex.join(argv)}` exited {done.returncode}: "
                           f"{done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def _ignored(rel: str) -> bool:
    argv = ["git", "-C", str(REPO_ROOT), "check-ignore", "-q", "--no-index", "--", rel]
    code = subprocess.run(argv, capture_output=True, check=False).returncode
    if code not in (0, 1):                  # 0: ignored, 1: not ignored, anything else: broken
        raise HydrateError(f"`{shlex.join(argv)}` exited {code}: is {REPO_ROOT} a Git repository?")
    return code == 0


def _cat_blobs(shas: list[str]) -> dict[str, bytes]:
    """Contents of the given blob ids, read in one `git cat-file --batch`."""
    if not shas:
        return {}
    raw = _git("cat-file", "--batch", data="".join(f"{s}\n" for s in shas).encode())
    blobs, at = {}, 0
    for sha in shas:
        end = raw.index(b"\n", at)
        header = raw[at:end].split()
        if len(header) < 3 or header[1] != b"blob":
            raise HydrateError(f"git cat-file did not return blob {sha}: {raw[at:end]!r}")
        size = int(header[2])
        blobs[sha] = raw[end + 1:end + 1 + size]
        at = end + 1 + size + 1
    return blobs


def _publishable() -> Iterator[tuple[str, bytes]]:
    """(location, bytes) of everything Git would publish: the working tree (tracked files
    and files not ignored), the index, every reachable commit message and blob, and the
    paths themselves."""
    paths = sorted(set(_git("ls-files", "-z", "--cached", "--others", "--exclude-standard")
                       .decode().split("\0")) - {""})
    worktree: dict[str, bytes] = {}
    for rel in paths:
        yield f"path name {rel}", rel.encode()
        path = REPO_ROOT / rel
        if path.is_symlink():
            worktree[rel] = str(path.readlink()).encode()
        elif path.is_file():
            worktree[rel] = path.read_bytes()
        else:
            continue                        # deleted in the working tree: the index has it
        yield rel, worktree[rel]
    staged: dict[str, str] = {}
    for entry in _git("ls-files", "-z", "--stage").decode().split("\0"):
        if entry:
            meta, rel = entry.split("\t", 1)
            if meta.split()[0] != "160000":                   # not a submodule commit
                staged[meta.split()[1]] = rel
    for sha, data in _cat_blobs(list(staged)).items():
        if worktree.get(staged[sha]) != data:   # a staged version the working tree no longer shows
            yield f"index (staged) {staged[sha]}", data
    if not _git("rev-parse", "--all").strip():
        return                                                # no commits yet
    log = _git("log", "--all", "--format=%H%x00%B%x00").decode(errors="replace").split("\0")
    for sha, message in zip(log[0::2], log[1::2]):
        yield f"commit message {sha.strip()[:12]}", message.encode()
    history: dict[str, str] = {}
    for line in _git("rev-list", "--all", "--objects").decode(errors="replace").splitlines():
        sha, _, rel = line.partition(" ")
        if rel:
            history.setdefault(sha, rel)
    kinds = _git("cat-file", "--batch-check", data="".join(f"{s}\n" for s in history).encode())
    blob_shas = [line.split()[0] for line in kinds.decode().splitlines() if line.split()[1] == "blob"]
    for rel in sorted(set(history.values())):
        yield f"history path name {rel}", rel.encode()
    for sha, data in _cat_blobs(blob_shas).items():
        yield f"history {history[sha]} (blob {sha[:12]})", data


def _line_of(data: bytes, offset: int) -> int:
    return data.count(b"\n", 0, offset) + 1


def check_clean(cfg_path: Path | None, extra_tokens: list[str]) -> int:
    """0 when nothing private would be published, 1 when something would."""
    problems: list[str] = []
    # Include ignored operator files. Avoid walking relay data volumes and installed
    # dependencies, which can be much larger than the configuration tree.
    config_names = _git("ls-files", "-z", "--cached", "--others", "--exclude=.build/",
                        "--exclude=.venv/", "--exclude=node_modules/", "--", "*.local.toml")
    local_names = set(config_names.decode().split("\0")) - {""}
    local_paths = {REPO_ROOT / rel for rel in local_names if (REPO_ROOT / rel).is_file()}
    probes = {"relay.local.toml", "relay.profile.local.toml", ".build/kubernetes/statefulset.yaml",
              ".build/profile/kubernetes/statefulset.yaml", ".env", ".kube/cache/discovery"}
    probes.update(local_names)
    for probe in sorted(probes):
        if not _ignored(probe):
            problems.append(f"{probe} is not gitignored: restore the rules in .gitignore")
    tracked_private = _git("ls-files", "-z", "--", "*.local.toml", ".build", ".env").decode().split("\0")[:-1]
    problems.extend(f"{rel} is tracked by Git: `git rm --cached {rel}`" for rel in tracked_private)

    example = load_config(EXAMPLE_CONFIG)
    if cfg_path is not None:
        local_paths.add(cfg_path.absolute())
    if not local_paths:
        print("check-clean: no relay.local.toml or other *.local.toml; checking secret patterns and --forbid")
    tokens = {token.casefold(): "--forbid" for token in extra_tokens}
    for path in sorted(local_paths):
        # Whatever targets it renders: every section it has is checked, none more is required.
        derived, notes = private_tokens(load_config(path, targets=()), example)
        tokens.update(derived)
        for note in notes:
            print(f"check-clean: note: {note}")

    findings: dict[str, Finding] = {}
    for location, data in _publishable():
        text = data.decode("utf-8", errors="replace").casefold()
        for token, origin in tokens.items():
            at = text.find(token)
            if at >= 0:
                line = text.count("\n", 0, at) + 1
                findings.setdefault(token, Finding(token, origin)).locations.append(f"{location}:{line}")
        for name, offset in _secret_hits(data):
            findings.setdefault(name, Finding(name, "secret pattern")).locations.append(
                f"{location}:{_line_of(data, offset)}")

    scanned = f"{len(tokens)} private token(s) and {len(SECRET_KINDS)} kinds of secret"
    if not problems and not findings:
        print(f"check-clean: OK: {scanned}, none found in the working tree, the index or history")
        return 0
    print("check-clean: FAIL", file=sys.stderr)
    for problem in problems:
        print(f"  {problem}", file=sys.stderr)
    for finding in findings.values():
        print(f"  {finding.what!r} ({finding.origin}) found in:", file=sys.stderr)
        for location in finding.locations:
            print(f"      {location}", file=sys.stderr)
        if any(loc.startswith(("history", "commit message")) for loc in finding.locations):
            print("      It is in committed history: only rewriting that history removes it.",
                  file=sys.stderr)
    return 1


# ========================================================================== kubernetes
def kubectl_base(cfg: Config) -> list[str]:
    k8s = cfg["kubernetes"]
    argv = ["kubectl"]
    if k8s["kubeconfig"]:
        path = Path(k8s["kubeconfig"]).expanduser()
        if not path.is_file():
            raise ConfigError(f"kubernetes.kubeconfig points at {path}, which is not a file")
        argv += ["--kubeconfig", str(path)]
    if k8s["context"]:
        argv += ["--context", k8s["context"]]
    return argv


def run_kubectl(argv: list[str], *, stdin: str | None = None) -> str:
    print(f"+ {shlex.join(argv)}", file=sys.stderr)
    try:
        done = subprocess.run(argv, input=stdin, capture_output=True, text=True, check=False)
    except FileNotFoundError as exc:
        raise ApplyError(f"{argv[0]} is not installed or not on PATH") from exc
    if done.returncode != 0:
        raise ApplyError(f"`{shlex.join(argv)}` exited {done.returncode}:\n{done.stderr.strip()}")
    return done.stdout


_IMMUTABLE_HINT = (
    "\nThe live StatefulSet differs in a field Kubernetes never updates in place "
    "(serviceName, selector, podManagementPolicy or volumeClaimTemplates). For a "
    "zero-downtime apply, set kubernetes.storage_size and kubernetes.storage_class in "
    "{config} to the live values: kubectl -n {ns} get statefulset {name} "
    "-o jsonpath='{{.spec.volumeClaimTemplates}}'")


def apply_kubernetes(cfg: Config, build: Path) -> None:
    k = kubectl_base(cfg)
    ns = cfg["kubernetes"]["namespace"]
    run_kubectl([*k, "apply", "-f", str(build / "namespace.yaml")])
    existing = run_kubectl([*k, "-n", ns, "get", "secret", SIGNING_SECRET, "--ignore-not-found", "-o", "name"])
    if existing.strip():
        print(f"secret/{SIGNING_SECRET} already exists in {ns}: left untouched")
    else:
        # 32 random bytes as hex, handed to kubectl on stdin: never in argv, a file or output.
        run_kubectl([*k, "-n", ns, "create", "secret", "generic", SIGNING_SECRET,
                     "--from-file=RELAY_SIGNING_KEY=/dev/stdin"], stdin=secrets.token_hex(32))
        print(f"secret/{SIGNING_SECRET} created in {ns} with a fresh signing key")
    if reconciler_of(cfg):
        # The reconciler's container reads it, and a pod whose container cannot start serves no
        # relay either. The keeper's rooms belong to this key: back it up with the signing key.
        held = run_kubectl([*k, "-n", ns, "get", "secret", RECONCILER_NAME, "--ignore-not-found", "-o", "name"])
        if held.strip():
            print(f"secret/{RECONCILER_NAME} already exists in {ns}: left untouched")
        else:
            run_kubectl([*k, "-n", ns, "create", "secret", "generic", RECONCILER_NAME,
                         "--from-file=KEEPER_KEY=/dev/stdin"], stdin=secrets.token_hex(32))
            print(f"secret/{RECONCILER_NAME} created in {ns} with a fresh keeper key")
    try:
        run_kubectl([*k, "apply", "-k", str(build), "--dry-run=server"])
    except ApplyError as exc:
        if "updates to statefulset spec" in str(exc):
            raise ApplyError(str(exc) + _IMMUTABLE_HINT.format(config=_shown(cfg.path), ns=ns,
                                                               name=STATEFULSET_NAME)) from exc
        raise
    print(run_kubectl([*k, "apply", "-k", str(build)]).rstrip())
    print(f"applied. updateStrategy is OnDelete: a changed template reaches the pod only when "
          f"{STATEFULSET_NAME}-0 is deleted. `--verify` shows whether a rollout is pending.")
    if not cfg["kubernetes"]["ingress_enabled"]:
        print(f"ingress_enabled is false, and an apply never deletes: an IngressRoute this relay had before "
              f"still routes it until `kubectl -n {ns} delete ingressroute {STATEFULSET_NAME}`. "
              f"`--verify` refuses while one is there.")


def verify_rollout(cfg: Config) -> None:
    k = kubectl_base(cfg)
    ns = cfg["kubernetes"]["namespace"]
    sts = json.loads(run_kubectl([*k, "-n", ns, "get", "statefulset", STATEFULSET_NAME, "-o", "json"]))
    status = sts.get("status", {})
    if status.get("readyReplicas", 0) < 1:
        raise VerifyError(f"statefulset/{STATEFULSET_NAME} in {ns} has no ready replica: "
                          f"kubectl -n {ns} describe pod {STATEFULSET_NAME}-0")
    pod = json.loads(run_kubectl([*k, "-n", ns, "get", "pod", f"{STATEFULSET_NAME}-0", "-o", "json"]))
    running = pod.get("metadata", {}).get("labels", {}).get("controller-revision-hash")
    wanted = status.get("updateRevision")
    if running == wanted:
        print(f"rollout: {STATEFULSET_NAME}-0 runs the applied revision {wanted}")
    else:
        print(f"rollout PENDING: {STATEFULSET_NAME}-0 runs revision {running}, the applied one is "
              f"{wanted}. When a restart suits the members (it drops every socket once): "
              f"kubectl -n {ns} delete pod {STATEFULSET_NAME}-0")
    if cfg["kubernetes"]["web_console"]:
        verify_console_rollout(k, ns)
    if not cfg["kubernetes"]["ingress_enabled"]:
        verify_no_ingress(cfg, k, ns)


_NO_SUCH_TYPE = "the server doesn't have a resource type"


def verify_no_ingress(cfg: Config, k: list[str], ns: str) -> None:
    """With ingress off, no IngressRoute of this relay may be left. An apply never deletes,
    so one that an earlier apply made keeps the relay on Traefik's public entry point."""
    try:
        left = run_kubectl([*k, "-n", ns, "get", "ingressroute.traefik.io", STATEFULSET_NAME,
                            "--ignore-not-found", "-o", "name"]).strip()
    except ApplyError as exc:
        if _NO_SUCH_TYPE not in str(exc):
            raise
        print(f"ingress: none. The cluster has no Traefik IngressRoute type ({exc})")
        return
    if left:
        raise VerifyError(f"kubernetes.ingress_enabled is false, but {left} in {ns} still routes "
                          f"https://{cfg['relay']['relay_host']}{relay_root(cfg['relay'])} to the relay, and an "
                          f"apply never deletes it: kubectl -n {ns} delete ingressroute {STATEFULSET_NAME}")
    print(f"ingress: none. No IngressRoute in {ns} routes the relay")


def nip11_url(cfg: Config) -> str:
    """Where --verify asks for NIP-11 by default: the relay's root (its hostname, and its
    relay_path if one is set) through its ingress, on WireGuard its tunnel IP on port 5500,
    or on Kubernetes without ingress its first external IP on the relay's own port, where
    ncli answers at `/`."""
    if "wireguard" in cfg and "kubernetes" not in cfg and "compose" not in cfg:
        return f"http://{cfg['wireguard']['relay_ip']}:{RELAY_PORT}/"
    public = f"https://{cfg['relay']['relay_host']}{relay_root(cfg['relay'])}"
    if "kubernetes" not in cfg:
        return public
    k8s = cfg["kubernetes"]
    if k8s["ingress_enabled"]:
        return public
    if k8s["external_ips"]:
        address = ipaddress.ip_address(k8s["external_ips"][0])
        return f"http://{f'[{address}]' if address.version == 6 else address}:{RELAY_PORT}/"
    raise HydrateError("kubernetes.ingress_enabled is false and kubernetes.external_ips is empty, so only "
                       "`kubectl port-forward` reaches this relay. Verify it through one: "
                       f"kubectl -n {k8s['namespace']} port-forward svc/{STATEFULSET_NAME} :{RELAY_PORT}, "
                       "then --verify --verify-url http://127.0.0.1:<port>/")


def verify_console_rollout(k: list[str], ns: str) -> None:
    """The console's Deployment: an available replica, and whether the applied revision has
    reached all of them. A RollingUpdate replaces its pods by itself; nothing to delete."""
    dep = json.loads(run_kubectl([*k, "-n", ns, "get", "deployment", CONSOLE_NAME, "-o", "json"]))
    status, wanted = dep.get("status", {}), dep.get("spec", {}).get("replicas", 1)
    available, updated = status.get("availableReplicas", 0), status.get("updatedReplicas", 0)
    if available < 1:
        raise VerifyError(f"deployment/{CONSOLE_NAME} in {ns} has no available replica: "
                          f"kubectl -n {ns} describe deployment {CONSOLE_NAME}")
    if status.get("observedGeneration") == dep.get("metadata", {}).get("generation") and updated >= wanted:
        print(f"console: deployment/{CONSOLE_NAME} serves the applied revision ({available}/{wanted} available)")
    else:
        print(f"console rollout IN PROGRESS: deployment/{CONSOLE_NAME} has {updated}/{wanted} replicas on the "
              f"applied revision and {available} available: kubectl -n {ns} rollout status deployment/{CONSOLE_NAME}")


def verify_nip11(cfg: Config, url: str | None = None) -> dict[str, Any]:
    """Fetch the relay's NIP-11 document, bypassing any HTTP(S)_PROXY in the environment,
    and require the two gates and the configured name."""
    url = url or nip11_url(cfg)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(url, headers={"Accept": "application/nostr+json"})
    try:
        with opener.open(request) as response:
            body = response.read()
            cors = response.headers.get("Access-Control-Allow-Origin")
    except urllib.error.HTTPError as exc:
        raise VerifyError(f"{url} answered the NIP-11 request with HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise VerifyError(f"cannot reach {url}: {exc.reason}") from exc
    try:
        document = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise VerifyError(f"the NIP-11 answer of {url} is not JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise VerifyError(f"the NIP-11 answer of {url} is not a JSON object")
    limits = document.get("limitation") if isinstance(document.get("limitation"), dict) else {}
    failures = []
    for gate in ("auth_required", "membership_required"):
        if limits.get(gate) is not True:
            failures.append(f"limitation.{gate} is {limits.get(gate)!r}, not true")
    if document.get("name") != cfg["relay"]["relay_name"]:
        failures.append(f"name is {document.get('name')!r}, relay_name is {cfg['relay']['relay_name']!r}")
    if failures:
        raise VerifyError(f"{url} does not answer as configured:\n  - " + "\n  - ".join(failures))
    summary = {"url": url, "name": document["name"], "auth_required": True, "membership_required": True,
               "supported_nips": document.get("supported_nips"), "software": document.get("software"),
               "version": document.get("version"), "access_control_allow_origin": cors}
    print(f"verify: OK {json.dumps(summary)}")
    return summary


_CONSOLE_MARK = b'<span id="relay-name">Relay console</span>'


def verify_console(cfg: Config, origin: str | None = None) -> None:
    """A browser at the relay's root and join paths (under its relay_path, if one is set) gets
    the Web Console under a policy that admits its own script and style: the page a ConfigMap
    carries and the hashes nginx sends agree."""
    origin = origin or f"https://{cfg['relay']['relay_host']}"
    root, base = relay_root(cfg["relay"]), cfg["relay"]["relay_path"]
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    failures, pages = [], {}
    for path in (root, f"{base}/join/"):
        url = origin + path
        request = urllib.request.Request(url, headers={"Accept": "text/html"})
        try:
            with opener.open(request) as response:
                body, headers = response.read(), response.headers
        except urllib.error.HTTPError as exc:
            raise VerifyError(f"{url} answered a browser with HTTP {exc.code}, not the Web Console") from exc
        except urllib.error.URLError as exc:
            raise VerifyError(f"cannot reach {url}: {exc.reason}") from exc
        pages[path] = body
        if not (headers.get("Content-Type") or "").startswith("text/html") or _CONSOLE_MARK not in body:
            failures.append(f"{url} is not the Web Console (Content-Type {headers.get('Content-Type')!r})")
            continue
        page = body.decode("utf-8")
        policy = headers.get("Content-Security-Policy") or ""
        for tag, directive in (("script", "script-src"), ("style", "style-src")):
            inline = re.search(rf"<{tag}>(.*?)</{tag}>", page, re.DOTALL)
            wanted = f"{directive} {_sha256_source(inline.group(1))}" if inline else None
            if wanted is None or wanted not in policy:
                failures.append(f"{url}: its Content-Security-Policy does not admit the page's own {tag} "
                                f"(the browser would block it): {policy!r}")
    for path, body in pages.items():
        if body != pages[root]:
            failures.append(f"{origin}{path} is not the same page as {origin}{root}")
    if failures:
        raise VerifyError("the Web Console does not answer as configured:\n  - " + "\n  - ".join(failures))
    print(f"verify: OK the Web Console at {origin}{root} and {base}/join/")


# ================================================================================ init
_SECTION_HEAD = re.compile(r"^\[([a-z_]+)\][ \t]*$", re.MULTILINE)
_RELAY_HOST_LINE = re.compile(r'^(relay_host = "[^"\n]*"[ \t]*)(#.*)?$', re.MULTILINE)


def example_blocks() -> tuple[str, dict[str, str]]:
    """relay.toml.example cut at its section headers: the top-level settings (from the first
    one, without the file's opening comment) and each section's text, its comments kept."""
    text = EXAMPLE_CONFIG.read_text(encoding="utf-8")
    heads = list(_SECTION_HEAD.finditer(text))
    if not heads:
        raise HydrateError(f"{_shown(EXAMPLE_CONFIG)} has no [section] headers to copy from")
    top = text[:heads[0].start()].splitlines(keepends=True)
    first = next((i for i, line in enumerate(top) if line.strip() and not line.lstrip().startswith("#")), None)
    if first is None:
        raise HydrateError(f"{_shown(EXAMPLE_CONFIG)} has no top-level settings to copy")
    ends = [m.start() for m in heads[1:]] + [len(text)]
    blocks = {m.group(1): text[m.start():end].rstrip("\n") + "\n" for m, end in zip(heads, ends, strict=True)}
    return "".join(top[first:]).rstrip("\n") + "\n", blocks


def _with_relay_host(top: str, host: str) -> str:
    """The top-level settings with relay_host set to `host`, its comment kept in its column."""
    def swap(m: re.Match[str]) -> str:
        assignment = f'relay_host = "{host}"'
        comment = m.group(2) or ""
        pad = max(1, len(m.group(1)) - len(assignment)) if comment else 0
        return assignment + " " * pad + comment

    new, count = _RELAY_HOST_LINE.subn(swap, top)
    if count != 1:
        raise HydrateError(f"{_shown(EXAMPLE_CONFIG)} has {count} relay_host lines at the top level, not one")
    return new


def init_config(target: str, host: str, out: Path) -> str:
    """The text of a configuration for `target` alone: the top-level settings with
    relay_host = `host`, the target's section and [hygiene], with relay.toml.example's
    values and comments. It is validated for `target` before it is returned."""
    hostname(host, "--host")
    top, blocks = example_blocks()
    sections = [TARGET_SECTIONS[target], "hygiene"]
    absent = [s for s in sections if s not in blocks]
    if absent:
        raise HydrateError(f"{_shown(EXAMPLE_CONFIG)} has no {', '.join('[' + s + ']' for s in absent)} to copy")
    config_arg = "" if out.absolute() == LOCAL_CONFIG else f" --config {shlex.quote(_shown(out))}"
    header = (f"# Settings for one relay, written by `hydrate.py init --target {target}`. Git ignores\n"
              "# *.local.toml. Every key of a section is required. To render another target, copy its\n"
              "# section from relay.toml.example, which explains each setting.\n"
              "#\n"
              f"#   python3 scripts/hydrate.py{config_arg} --target {target}\n"
              f"#   python3 scripts/hydrate.py{config_arg} --check-clean          # before every commit\n\n")
    text = header + _with_relay_host(top, host) + "".join("\n" + blocks[s] for s in sections)
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise HydrateError(f"the configuration init built from {_shown(EXAMPLE_CONFIG)} is not valid TOML: "
                           f"{exc}") from exc
    parse_config(raw, out, [target])
    return text


def write_init(target: str, host: str, out: Path, *, force: bool = False) -> Path:
    """Write init_config() to `out`, which must be a *.local.toml (gitignored) file. An
    existing file is replaced only with `force`."""
    if not out.name.endswith(".local.toml"):
        raise HydrateError(f"--out must name a *.local.toml file, which .gitignore keeps out of Git, "
                           f"got {_shown(out)}")
    if out.is_dir():
        raise HydrateError(f"--out {_shown(out)} is a directory")
    text = init_config(target, host, out)
    try:
        with out.open("w" if force else "x", encoding="utf-8") as handle:
            handle.write(text)
    except FileExistsError as exc:
        raise HydrateError(f"{_shown(out)} already exists and was left as it is: pass --force to replace "
                           "it, or --out to write another *.local.toml") from exc
    except FileNotFoundError as exc:
        raise HydrateError(f"cannot write {_shown(out)}: its directory does not exist") from exc
    config_arg = "" if out.absolute() == LOCAL_CONFIG else f" --config {shlex.quote(_shown(out))}"
    print(f"wrote {_shown(out)} for --target {target} with relay_host = {json.dumps(host)} and the "
          f"example's other settings")
    print(f"  next: python3 scripts/hydrate.py{config_arg} --target {target}")
    return out


def build_init_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hydrate.py init",
        description="Write a configuration for one target: the top-level relay settings with your "
                    "relay_host, the target's section and [hygiene], with relay.toml.example's values "
                    "and comments. Nothing else to fill in before the first hydration.")
    p.add_argument("--target", required=True, choices=TARGETS, help="the deployment target to configure")
    p.add_argument("--host", required=True, metavar="RELAY_HOST",
                   help="the relay's public DNS name, such as relay.example.com")
    p.add_argument("--out", type=Path, metavar="PATH",
                   help="file to write, ending in .local.toml (default: relay.local.toml)")
    p.add_argument("--force", action="store_true", help="replace the file if it exists")
    return p


def init_main(argv: list[str]) -> int:
    args = build_init_parser().parse_args(argv)
    try:
        write_init(args.target, args.host, args.out if args.out is not None else LOCAL_CONFIG, force=args.force)
    except HydrateError as exc:
        print(f"hydrate.py init: {exc}", file=sys.stderr)
        return 2
    return 0


# ================================================================================ main
def profile_name(value: str) -> str:
    if not _DNS_LABEL.fullmatch(value) or value in TARGETS:
        raise argparse.ArgumentTypeError("use a lowercase DNS label distinct from the target names")
    return value


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hydrate.py", description=__doc__.split("\n\n")[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="To start a configuration for one target: hydrate.py init --target "
                                       "compose --host relay.example.com (see hydrate.py init --help)")
    source = p.add_mutually_exclusive_group()
    source.add_argument("--config", type=Path, help="configuration file (default: relay.local.toml)")
    source.add_argument("--example", action="store_true", help="use relay.toml.example")
    p.add_argument("--profile", type=profile_name, help="write targets under .build/<profile>/")
    p.add_argument("--target", choices=[*TARGETS, "all"], help="render the selected deployment target(s)")
    p.add_argument("--check-clean", action="store_true",
                   help="fail if anything Git would publish holds a private value or a secret")
    p.add_argument("--forbid", action="append", default=[], metavar="TOKEN",
                   help="one more forbidden token for --check-clean (repeatable)")
    p.add_argument("--apply", action="store_true", help="apply the rendered manifests (needs --target kubernetes)")
    p.add_argument("--verify", action="store_true",
                   help="check the NIP-11 document at https://<relay_host>/ (https://<relay_host><relay_path> "
                        "with a path), or http://<external IP>:5500/ with ingress_enabled = false (and, with "
                        "--target kubernetes, the StatefulSet rollout)")
    p.add_argument("--verify-url", metavar="URL",
                   help="NIP-11 URL to check instead of the default one (e.g. a port-forward)")
    return p


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ["init"]:
        return init_main(argv[1:])
    parser = build_parser()
    args = parser.parse_args(argv)
    if not (args.target or args.check_clean or args.verify):
        parser.error("nothing to do: give --target, --check-clean or --verify (or run `hydrate.py init`)")
    if args.apply and args.target != "kubernetes":
        parser.error("--apply needs --target kubernetes")
    if args.verify_url and not args.verify:
        parser.error("--verify-url needs --verify")
    config_path = EXAMPLE_CONFIG if args.example else args.config
    try:
        status = 0
        if args.target or args.verify:
            targets = list(TARGETS) if args.target == "all" else [args.target] if args.target else []
            # --target all needs every section (None), a single target only its own.
            cfg = load_config(config_path or LOCAL_CONFIG, None if args.target == "all" else targets)
            if args.target:
                written = hydrate(cfg, targets, args.profile)
                if args.apply:
                    apply_kubernetes(cfg, written[0])
            if args.verify:
                if args.target == "kubernetes" and not args.verify_url:
                    verify_rollout(cfg)
                verify_nip11(cfg, args.verify_url)
                # A --verify-url is the relay itself (a port-forward, say), where no console is.
                if "kubernetes" in cfg and cfg["kubernetes"]["web_console"] and not args.verify_url:
                    verify_console(cfg)
        if args.check_clean:
            status = check_clean(config_path, args.forbid)
        return status
    except VerifyError as exc:                  # the relay answered, and not as configured
        print(f"hydrate.py: verify FAILED: {exc}", file=sys.stderr)
        return 1
    except HydrateError as exc:                 # configuration, usage or tooling
        print(f"hydrate.py: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
