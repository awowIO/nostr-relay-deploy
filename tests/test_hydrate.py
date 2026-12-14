"""Witnesses for nostr-relay-deploy.

What is exercised for real, and how:
  - hydrate.py runs as the operator runs it: a subprocess on a copy of this repository,
    with real git for --check-clean (working tree, index, history) and a real HTTP server
    on loopback for --verify, behind a recording proxy that must see no traffic.
  - The two edge filters (Caddyfile, Traefik IngressRoute) are held to one route table by
    evaluating their hydrated rules and middlewares: where each request goes, the path it
    arrives at, and the response headers set over the backend's (a blob's Cache-Control), at the
    host's root and under a `relay_path`. A Kubernetes relay with `ingress_enabled = false`
    renders no IngressRoute at all, so no Traefik router reaches it.
  - `kubectl kustomize` (offline) builds the hydrated Kubernetes trees, with and without
    the Web Console, when kubectl is installed.
  - When a Docker daemon answers, the pinned console image serves the hydrated console as
    console.yaml runs it (UID 101, read-only root, no capabilities), under its policy.
  - The Web Console's whole script (templates/console/, as hydrate.py assembles it) runs
    under Node against a stand-in DOM and fetch (a test double, named as one): what it sends
    at boot, on a pasted invite, against a gateway's /api answers, and against a relay.
  - When a Docker daemon answers, the pinned ncli release itself: `ncli relay --check` on
    the hydrated relay.yaml, and a live ncli relay booted on it. The self-service scenarios
    (member-minted invites, NIP-29 groups, group codes, recipient-only kinds, what `/`
    answers) run against that relay, word for word. So do NIP-42 and Blossom under a
    `relay_path`, and, with the image compose.yaml names, the compose edge itself: Caddy on
    the hydrated Caddyfile in front of the relay, over plain HTTP.
  - With NOSTR_MAILBOX_SRC, nostr-mailbox's in-process LoopbackRelay stands beside ncli for
    the console's own sign-in, topic redemption and Org viewer, and for nostr-mailbox's CLI
    (`setup`, `invite`, `join '<join_url>'`, `relay check`, `post`, `watch`): each of those
    runs against both relays.

Not covered here, said plainly: `--apply` against a cluster (its real-contact path is an
operator's first apply, which runs a server-side dry run before it mutates anything); a
Traefik binary (the IngressRoute and its Middlewares are held by the evaluator only);
Caddy's TLS; `docker compose config`; and the console in a browser (its script is
syntax-checked by Node and its blocks run under Node, and its tokens are redeemed by
nostr-mailbox's CLI, but no browser runs it, so the NIP-07 signer, localStorage and a
browser's CSP enforcement are not exercised). Without Docker the ncli witnesses are SKIPPED,
and nothing else here proves agreement with ncli. Set
NOSTR_MAILBOX_SRC=<nostr-mailbox checkout>/src to run the LoopbackRelay and
nostr-mailbox CLI witnesses.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import html.parser
import json
import math
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import NamedTuple

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hydrate
from nostr_testkit import (
    Closed,
    Key,
    WsClient,
    event_is_signed,
    pubkey_gen,
    schnorr_sign,
    schnorr_verify,
)
from org_viewer_capture import custody

RELAY_HOST = "relay.example.com"
NCLI_CONFIG = "/app/ncli/relay.yaml"          # what nostr-mailbox appends after `--config`
NIP19_NPUB = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg"
NIP19_HEX = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e"
# A fictional operator environment. None of it may reach anything Git would publish.
PRIVATE = {
    "relay_host": "relay.intranet-zeta.test",
    "storage_class": "zeta-retain-ssd",
    "priority_class": "zeta-platform-critical",
    "forbidden": "zeta-corp",
}


# ============================================================================ helpers
def example_dict() -> dict:
    return tomllib.loads((REPO / "relay.toml.example").read_text())


def dump_toml(data: dict) -> str:
    def value(v) -> str:
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, (int, float)):
            return repr(v)
        if isinstance(v, str):
            return json.dumps(v)
        if isinstance(v, list):
            return "[" + ", ".join(value(x) for x in v) + "]"
        if isinstance(v, dict):
            return "{ " + ", ".join(f"{json.dumps(k)} = {value(x)}" for k, x in v.items()) + " }"
        raise TypeError(v)

    lines = [f"{k} = {value(v)}" for k, v in data.items() if not isinstance(v, dict)]
    for section, table in data.items():
        if isinstance(table, dict):
            lines += ["", f"[{section}]", *(f"{k} = {value(v)}" for k, v in table.items())]
    return "\n".join(lines) + "\n"


def private_config(**sections) -> dict:
    data = example_dict()
    data["relay_host"] = PRIVATE["relay_host"]
    data["kubernetes"].update(storage_class=PRIVATE["storage_class"], priority_class=PRIVATE["priority_class"],
                              traefik_egress_network_policy=True)
    data["hygiene"]["forbidden_tokens"] = [PRIVATE["forbidden"]]
    for name, values in sections.items():
        if name in data and isinstance(data[name], dict):
            data[name].update(values)
        else:
            data[name] = values
    return data


def copy_repo(dest: Path) -> Path:
    """The publishable parts of this repository, copied to a scratch directory."""
    ignore = shutil.ignore_patterns("__pycache__", ".build", "*.local.toml")
    for name in ("scripts", "templates"):
        shutil.copytree(REPO / name, dest / name, ignore=ignore)
    for name in ("relay.toml.example", ".gitignore", "pyproject.toml", "LICENSE", "README.md"):
        if (REPO / name).exists():
            shutil.copy2(REPO / name, dest / name)
    return dest


def run_cli(ws: Path, *args: str, env: dict | None = None, expect: int | None = 0) -> subprocess.CompletedProcess:
    done = subprocess.run([sys.executable, str(ws / "scripts" / "hydrate.py"), *args], cwd=ws,
                          capture_output=True, text=True, env=env, check=False)
    if expect is not None and done.returncode != expect:
        pytest.fail(f"hydrate.py {' '.join(args)} exited {done.returncode}, wanted {expect}\n"
                    f"stdout:\n{done.stdout}\nstderr:\n{done.stderr}")
    return done


GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
           "GIT_AUTHOR_NAME": "test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
           "GIT_COMMITTER_NAME": "test", "GIT_COMMITTER_EMAIL": "test@example.invalid"}


def git(ws: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=ws, env=GIT_ENV, capture_output=True, text=True,
                          check=True).stdout


def git_workspace(dest: Path) -> Path:
    ws = copy_repo(dest)
    git(ws, "init", "-q", "-b", "main")
    git(ws, "add", "-A")
    git(ws, "commit", "-q", "-m", "initial")
    (ws / "relay.local.toml").write_text(dump_toml(private_config()))
    return ws


def assert_ncli_invite(invite: dict) -> None:
    """The checks nostr-mailbox's RelayAdmin.create_invite applies before handing an invite out."""
    assert isinstance(invite.get("code"), str) and invite["code"]
    assert invite.get("max_uses") == 1 and invite.get("uses", 0) == 0
    assert type(invite.get("created_at")) is int and type(invite.get("expires_at")) is int
    assert invite["expires_at"] > invite["created_at"]


def _flow_value(text: str):
    if text.startswith("[") and text.endswith("]"):
        return [_flow_value(item.strip()) for item in text[1:-1].split(",") if item.strip()]
    if text in ("true", "false"):
        return text == "true"
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if text.startswith('"'):
        return json.loads(text)
    return text


def duration_seconds(text: str) -> int:
    """A Go duration of hours, minutes and seconds, as relay.yaml writes one ("168h", "1h30m")."""
    m = re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?", text)
    assert text and m, f"{text!r} is not a duration such as 168h or 1h30m"
    hours, minutes, seconds = (int(g) if g else 0 for g in m.groups())
    return hours * 3600 + minutes * 60 + seconds


def relay_settings(text: str) -> dict:
    """The settings of a hydrated relay.yaml by dotted path ("groups.roles.admin"): enough
    YAML for this file's block mappings, scalars and flow lists, with comments dropped."""
    settings: dict = {}
    parents: list[tuple[int, str]] = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        line = re.sub(r"\s+#.*$", "", raw)
        indent = len(line) - len(line.lstrip())
        key, _, value = line.strip().partition(":")
        while parents and parents[-1][0] >= indent:
            parents.pop()
        path = ".".join([*(name for _, name in parents), key])
        if value.strip():
            settings[path] = _flow_value(value.strip())
        else:
            parents.append((indent, key))
    return settings


_key_counter = iter(range(1000, 10**6))


def fresh_key() -> Key:
    return Key.numbered(next(_key_counter))


def single_entrypoint():
    """render/entrypoint.py, the single container's start, as a module."""
    if str(REPO / "render") not in sys.path:
        sys.path.insert(0, str(REPO / "render"))
    import entrypoint
    return entrypoint


# =========================================================================== fixtures
@pytest.fixture(scope="session")
def example_ws(tmp_path_factory) -> Path:
    ws = copy_repo(tmp_path_factory.mktemp("example"))
    run_cli(ws, "--example", "--target", "all")
    return ws


@pytest.fixture(scope="session")
def build(example_ws) -> Path:
    return example_ws / ".build"


@pytest.fixture(scope="session")
def private_ws(tmp_path_factory) -> Path:
    ws = copy_repo(tmp_path_factory.mktemp("private"))
    (ws / "relay.local.toml").write_text(dump_toml(private_config()))
    run_cli(ws, "--target", "all")
    return ws


# ===================================================================== configuration
def test_the_example_is_a_complete_valid_configuration():
    cfg = hydrate.load_config(REPO / "relay.toml.example")
    assert set(cfg.values) == set(hydrate.SCHEMA)
    for section, fields in hydrate.SCHEMA.items():
        assert set(cfg[section]) == set(fields)
    assert cfg["relay"]["relay_host"] == RELAY_HOST


BAD_VALUES = [
    ("relay", "relay_host", "https://relay.example.com"),
    ("relay", "relay_host", "Relay.Example.com"),
    ("relay", "relay_host", "relay.example.com:443"),
    ("relay", "relay_host", "localhost"),
    ("relay", "relay_host", "-relay.example.com"),
    ("relay", "relay_host", "a" * 64 + ".example.com"),
    ("relay", "relay_host", "relay_1.example.com"),
    ("relay", "relay_path", "wire"),
    ("relay", "relay_path", "/"),
    ("relay", "relay_path", "/wire/"),
    ("relay", "relay_path", "//wire"),
    ("relay", "relay_path", "/wire//x"),
    ("relay", "relay_path", "/./wire"),
    ("relay", "relay_path", "/wire/.."),
    ("relay", "relay_path", "/wire?x=1"),
    ("relay", "relay_path", "/wire#x"),
    ("relay", "relay_path", "/wi re"),
    ("relay", "relay_path", "/w%69re"),
    ("relay", "relay_path", "/wire`) || PathPrefix(`/"),
    ("relay", "relay_path", "https://app.example.com/wire"),
    ("relay", "relay_path", 1),
    ("relay", "relay_name", "two\nlines"),
    ("relay", "events_per_minute", 0),
    ("relay", "events_per_minute", -5),
    ("relay", "events_per_minute", True),
    ("relay", "events_per_minute", "60"),
    ("relay", "max_blob_bytes", 1.5),
    ("relay", "max_uploads_per_signer", 0),
    ("kubernetes", "namespace", "Nostr_Relay"),
    ("kubernetes", "storage_size", "128GB"),
    ("kubernetes", "storage_size", "0"),
    ("kubernetes", "storage_size", 128),
    ("kubernetes", "cpu_request", "-1"),
    ("kubernetes", "memory_limit", "4 Gi"),
    ("kubernetes", "storage_class", "Fast_SSD"),
    ("kubernetes", "priority_class", "high priority"),
    ("kubernetes", "cert_resolver", "le: injected"),
    ("kubernetes", "cert_resolver", " "),
    ("kubernetes", "ingress_middlewares", "gate"),
    ("kubernetes", "ingress_middlewares", ["gate", "gate"]),
    ("kubernetes", "ingress_middlewares", ["gate@file"]),
    ("kubernetes", "ingress_middlewares", ["gate, namespace: other"]),
    ("kubernetes", "ingress_middlewares", ["nostr-relay-path-strip"]),
    ("kubernetes", "ingress_priority", 0),
    ("kubernetes", "avoid_control_plane", "yes"),
    ("kubernetes", "relay_node_selector", "kubernetes.io/hostname"),
    ("kubernetes", "relay_node_selector", {"kubernetes.io/hostname": "node-a"}),
    ("kubernetes", "console_node_selector", "pool=Not A Value"),
    ("kubernetes", "traefik_pod_selector", "=traefik"),
    ("kubernetes", "traefik_pod_selector", "app.kubernetes.io/name"),
    ("kubernetes", "traefik_namespace", "traefik system"),
    ("kubernetes", "ingress_enabled", "no"),
    ("kubernetes", "external_ips", "192.0.2.10"),
    ("kubernetes", "external_ips", ["192.0.2.10", 7]),
    ("kubernetes", "external_ips", ["node-a"]),
    ("kubernetes", "external_ips", ["192.0.2.0/24"]),
    ("kubernetes", "external_ips", ["2001:DB8::5"]),
    ("kubernetes", "external_ips", ["0.0.0.0"]),
    ("kubernetes", "external_ips", ["127.0.0.1"]),
    ("kubernetes", "external_ips", ["169.254.1.1"]),
    ("kubernetes", "external_ips", ["fe80::1"]),
    ("kubernetes", "external_ips", ["224.0.0.1"]),
    ("kubernetes", "external_ips", ["192.0.2.10", "192.0.2.10"]),
    ("kubernetes", "direct_sources", "192.0.2.0/24"),
    ("kubernetes", "direct_sources", ["192.0.2.0/24", 7]),
    ("kubernetes", "direct_sources", ["vpn"]),
    ("kubernetes", "direct_sources", ["192.0.2.1/24"]),
    ("kubernetes", "direct_sources", ["192.0.2.0/33"]),
    ("kubernetes", "direct_sources", ["0.0.0.0/0"]),
    ("kubernetes", "direct_sources", ["::/0"]),
    ("kubernetes", "direct_sources", ["192.0.2.0/24", "192.0.2.0/24"]),
    ("compose", "cpus", "two"),
    ("compose", "cpus", "0"),
    ("compose", "memory_limit", "4 GB"),
    ("console", "title", "two\nlines"),
    ("console", "landing", "docs"),
    ("console", "landing", ""),
    ("console", "request_access_url", "http://invites.example.com/"),
    ("console", "request_access_url", "https://invites.example.com/\" onclick=\"x"),
    ("console", "request_access_url", "javascript:alert(1)"),
    ("console", "extra_script", "https://cdn.example.com/x.js"),
    ("console", "extra_script", {"src": "https://cdn.example.com/x.js"}),
    ("console", "extra_script", {"src": "https://cdn.example.com/x.js", "origins": ["https://cdn.example.com"],
                                 "frame_origins": [], "defer": False}),
    ("console", "extra_script", {"src": "http://cdn.example.com/x.js", "origins": ["https://cdn.example.com"],
                                 "frame_origins": []}),
    ("console", "extra_script", {"src": "https://cdn.example.com/x.js?v=1", "origins": ["https://cdn.example.com"],
                                 "frame_origins": []}),
    ("console", "extra_script", {"src": "https://cdn.example.com/x.js", "origins": ["https://other.example.com"],
                                 "frame_origins": []}),
    ("console", "extra_script", {"src": "https://cdn.example.com/x.js", "origins": ["https://cdn.example.com/"],
                                 "frame_origins": []}),
    ("console", "extra_script", {"src": "https://cdn.example.com/x.js", "origins": ["https://cdn.example.com"],
                                 "frame_origins": ["https://app.example.com; script-src *"]}),
    ("console", "principal_url", "https://app.example.com/api/v1/principal"),
    ("console", "principal_url", "//evil.example.org/api/v1/principal"),
    ("console", "principal_url", "/\\evil.example.org/p"),
    ("console", "principal_url", "api/v1/principal"),
    ("console", "principal_url", "/api//principal"),
    ("console", "principal_url", "/api/v1/principal#me"),
    ("console", "principal_url", "/api/v1/prin cipal"),
    ("console", "principal_url", "/api/%zz"),
    ("console", "principal_url", '/p"><script>alert(1)</script>'),
    ("console", "principal_url", ["/api/v1/principal"]),
    ("hygiene", "forbidden_tokens", [""]),
    ("hygiene", "forbidden_tokens", "zeta"),
]


@pytest.mark.parametrize("section, key, bad", BAD_VALUES, ids=[f"{s}.{k}={b!r}" for s, k, b in BAD_VALUES])
def test_an_invalid_value_is_refused_by_name(tmp_path, section, key, bad):
    data = example_dict()
    (data if section == "relay" else data[section])[key] = bad
    path = tmp_path / "relay.local.toml"
    path.write_text(dump_toml(data))
    # A whole configuration validates the same whichever target is rendered: every section
    # it has is checked, not only the target's own.
    for targets in (None, ["compose"], ["kubernetes"], []):
        with pytest.raises(hydrate.ConfigError) as caught:
            hydrate.load_config(path, targets)
        assert (key if section == "relay" else f"{section}.{key}") in str(caught.value), targets


def test_unknown_missing_and_inconsistent_keys_are_refused(tmp_path):
    data = example_dict()
    data["relay_hots"] = RELAY_HOST
    del data["kubernetes"]["namespace"]
    data["kubernetes"]["memory_request"] = "8Gi"
    path = tmp_path / "relay.local.toml"
    path.write_text(dump_toml(data))
    with pytest.raises(hydrate.ConfigError) as caught:
        hydrate.load_config(path)
    message = str(caught.value)
    assert "unknown key 'relay_hots'" in message
    assert "missing key kubernetes.namespace" in message
    data = example_dict()
    data["kubernetes"]["memory_request"] = "8Gi"
    data["kubernets"] = {"namespace": "x"}
    path.write_text(dump_toml(data))
    with pytest.raises(hydrate.ConfigError, match=r"unknown section \[kubernets\]"):
        hydrate.load_config(path)
    del data["kubernets"]
    path.write_text(dump_toml(data))
    with pytest.raises(hydrate.ConfigError, match="memory_request .* larger than"):
        hydrate.load_config(path)
    data = example_dict()
    data["kubernetes"].update(web_console=False, console_node_selector="example.com/pool=static")
    path.write_text(dump_toml(data))
    with pytest.raises(hydrate.ConfigError, match="console_node_selector is set but kubernetes.web_console is false"):
        hydrate.load_config(path)
    # Without an IngressRoute, nothing Traefik would use; an external IP needs a source to admit.
    data = example_dict()
    data["kubernetes"].update(ingress_enabled=False, web_console=True, traefik_egress_network_policy=True,
                              ingress_middlewares=["gate"],
                              external_ips=["192.0.2.10"])
    path.write_text(dump_toml(data))
    with pytest.raises(hydrate.ConfigError) as caught:
        hydrate.load_config(path)
    message = str(caught.value)
    assert "kubernetes.web_console is true but kubernetes.ingress_enabled is false" in message
    assert "kubernetes.ingress_middlewares requires kubernetes.ingress_enabled = true" in message
    assert "kubernetes.traefik_egress_network_policy is true but kubernetes.ingress_enabled is false" in message
    assert "kubernetes.external_ips is set but kubernetes.direct_sources is empty" in message


@pytest.mark.parametrize("path", ["/wire", "/v1/wire", "/a.b/c-d_e~f", "/..x", "/WIRE"])
def test_a_relay_path_of_unreserved_segments_is_accepted(tmp_path, path):
    data = example_dict()
    data["relay_path"] = path
    (tmp_path / "relay.local.toml").write_text(dump_toml(data))
    assert hydrate.load_config(tmp_path / "relay.local.toml")["relay"]["relay_path"] == path


@pytest.mark.parametrize("url", ["/api/v1/principal", "/", "/p/", "/p?for=console&v=1", "/~me/p%20q:@!$'()*+,;=",
                                 "/p?next=/a?b"])
def test_a_principal_url_on_the_same_origin_is_accepted(tmp_path, url):
    data = example_dict()
    data["relay_path"] = "/wire"
    data["console"]["principal_url"] = url
    (tmp_path / "relay.local.toml").write_text(dump_toml(data))
    assert hydrate.load_config(tmp_path / "relay.local.toml")["console"]["principal_url"] == url


def test_the_hosted_console_needs_a_principal_url_and_a_principal_url_needs_a_path(tmp_path):
    """The hosted page (a relay under a path, with its console) signs in with the principal its
    origin hands out at [console] principal_url, so it needs one; and only it asks for one."""
    path = tmp_path / "relay.local.toml"
    data = example_dict()
    data["console"]["principal_url"] = "/api/v1/principal"
    path.write_text(dump_toml(data))
    for targets in (None, ["kubernetes"], []):
        with pytest.raises(hydrate.ConfigError, match="console.principal_url is set but relay_path is empty"):
            hydrate.load_config(path, targets)
    data = example_dict()
    data["relay_path"] = "/wire"
    data["kubernetes"]["web_console"] = True
    path.write_text(dump_toml(data))
    for targets in (None, ["kubernetes"], ["compose"]):   # a section kept is checked in full
        with pytest.raises(hydrate.ConfigError, match="console.principal_url is empty, but kubernetes.web_console = "
                                                      "true with relay_path '/wire' renders the hosted console"):
            hydrate.load_config(path, targets)
    data["kubernetes"]["web_console"] = False
    path.write_text(dump_toml(data))
    hydrate.load_config(path)                              # without the console there is no hosted page
    path.write_text(dump_toml(only_for("compose", {**example_dict(), "relay_path": "/wire"})))
    hydrate.load_config(path, ["compose"])                 # nor on the compose target


def test_quantities_compare_by_value():
    assert hydrate.quantity_value("4Gi") == 4 * 2**30
    assert hydrate.quantity_value("500m") * 4 == 2
    assert hydrate.quantity_value("1e3") == hydrate.quantity_value("1k")


def test_the_cli_writes_nothing_from_an_invalid_configuration(tmp_path):
    ws = copy_repo(tmp_path)
    data = example_dict()
    data["relay_host"] = "not a host"
    (ws / "relay.local.toml").write_text(dump_toml(data))
    done = run_cli(ws, "--target", "all", expect=2)
    assert "relay_host" in done.stderr
    assert not (ws / ".build").exists()
    done = run_cli(ws, "--config", str(ws / "missing.toml"), "--target", "all", expect=2)
    assert "cp relay.toml.example relay.local.toml" in done.stderr
    assert "hydrate.py init --target <target> --host <relay_host>" in done.stderr


# ======================================================= one target, one configuration
TARGET_SECTION_NAMES = ("kubernetes", "compose", "wireguard")
INIT_HOST = "relay.init-test.example"


def only_for(target: str, data: dict | None = None) -> dict:
    """A configuration without the sections of the targets other than `target`, without
    [console], which only a Kubernetes relay with its Web Console renders from, and without
    [reconciler], which is always optional."""
    data = example_dict() if data is None else data
    for section in (*TARGET_SECTION_NAMES, "console", "reconciler"):
        if section != hydrate.TARGET_SECTIONS[target]:
            del data[section]
    return data


def tree(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


@pytest.mark.parametrize("target", hydrate.TARGETS)
def test_a_configuration_needs_only_the_sections_of_the_targets_it_renders(tmp_path, target):
    path = tmp_path / "relay.local.toml"
    path.write_text(dump_toml(only_for(target)))
    cfg = hydrate.load_config(path, [target])
    assert set(cfg.values) == {"relay", "hygiene", hydrate.TARGET_SECTIONS[target]}
    for other in hydrate.TARGETS:
        if other != target:
            with pytest.raises(hydrate.ConfigError) as caught:
                hydrate.load_config(path, [target, other])
            assert (f"missing section [{hydrate.TARGET_SECTIONS[other]}]: --target {other} renders from it"
                    in str(caught.value))
    with pytest.raises(hydrate.ConfigError) as caught:
        hydrate.load_config(path)                          # every target, as --check-clean once did
    message = str(caught.value)
    assert [s for s in (*TARGET_SECTION_NAMES, "console")
            if f"missing section [{s}]: --target all renders every section" in message] \
        == [s for s in (*TARGET_SECTION_NAMES, "console") if s != hydrate.TARGET_SECTIONS[target]]
    assert "[reconciler]" not in message, "no target needs a reconciler"


def test_a_section_kept_for_another_target_is_still_checked_in_full(tmp_path):
    """Leaving a section out is fine; keeping half of one, or one with a typo or a bad
    value, is not, whichever target is rendered. The top level and [hygiene] are always
    required."""
    path = tmp_path / "relay.local.toml"
    data = only_for("compose")
    data["kubernetes"] = {"namespace": "nostr-relay"}
    path.write_text(dump_toml(data))
    with pytest.raises(hydrate.ConfigError, match="missing key kubernetes.storage_size"):
        hydrate.load_config(path, ["compose"])
    data = only_for("compose")
    data["kubernetes"] = {**example_dict()["kubernetes"], "memory_request": "8Gi"}
    path.write_text(dump_toml(data))
    with pytest.raises(hydrate.ConfigError, match="memory_request .* larger than"):
        hydrate.load_config(path, ["compose"])
    data = only_for("compose")
    data["compose"]["cpu"] = "2"
    path.write_text(dump_toml(data))
    with pytest.raises(hydrate.ConfigError, match=r"unknown key 'cpu' at the \[compose\]"):
        hydrate.load_config(path, ["compose"])
    data = only_for("compose")
    del data["hygiene"]
    path.write_text(dump_toml(data))
    for targets in ([], ["compose"]):
        with pytest.raises(hydrate.ConfigError, match=r"missing section \[hygiene\]: every configuration has it"):
            hydrate.load_config(path, targets)


def test_the_cli_renders_and_verifies_one_target_from_its_own_sections(tmp_path, ncli_relay):
    ws = copy_repo(tmp_path)
    (ws / "relay.local.toml").write_text(dump_toml(only_for("compose")))
    run_cli(ws, "--target", "compose")
    assert {p.name for p in (ws / ".build" / "compose").iterdir()} == {
        "compose.yaml", "Caddyfile", ".env.example", "relay.yaml", ".hydrated"}
    for target, why in (("kubernetes", "--target kubernetes renders from it"),
                        ("all", "--target all renders every section")):
        done = run_cli(ws, "--target", target, expect=2)
        assert f"missing section [kubernetes]: {why}" in done.stderr
    assert {p.name for p in (ws / ".build").iterdir()} == {"compose"}, "nothing written from a refused run"
    # Without [kubernetes], --verify asks https://<relay_host>/; here the pinned ncli relay, booted
    # on the example's relay.yaml, stands in for it.
    cfg = hydrate.load_config(ws / "relay.local.toml", ["compose"])
    assert hydrate.nip11_url(cfg) == f"https://{RELAY_HOST}/"
    done = run_cli(ws, "--target", "compose", "--verify", "--verify-url", f"http://127.0.0.1:{ncli_relay.port}/")
    assert "verify: OK" in done.stdout and "Web Console" not in done.stdout


@pytest.mark.parametrize("target", hydrate.TARGETS)
def test_init_writes_a_configuration_that_renders_its_target_as_the_whole_example_does(tmp_path, target):
    """`init` writes the top level, the target's section and [hygiene] from relay.toml.example,
    comments and all, with the host given. What it renders is byte for byte what the whole
    example renders with that host."""
    ws = copy_repo(tmp_path / "init")
    done = run_cli(ws, "init", "--target", target, "--host", INIT_HOST)
    assert f"next: python3 scripts/hydrate.py --target {target}" in done.stdout
    text = (ws / "relay.local.toml").read_text()
    written = tomllib.loads(text)
    section = hydrate.TARGET_SECTIONS[target]
    assert {k for k, v in written.items() if isinstance(v, dict)} == {section, "hygiene"}
    assert written["relay_host"] == INIT_HOST
    example = (REPO / "relay.toml.example").read_text()
    block = re.search(rf"^\[{section}\]\n.*?(?=^\[|\Z)", example, re.DOTALL | re.MULTILINE)[0].strip("\n")
    assert block in text, "the section is copied with its comments"
    assert re.search(r'^relay_host = "relay\.init-test\.example" +# public DNS name', text, re.MULTILINE)
    run_cli(ws, "--target", target)

    whole = copy_repo(tmp_path / "whole")
    data = example_dict()
    data["relay_host"] = INIT_HOST
    (whole / "relay.local.toml").write_text(dump_toml(data))
    run_cli(whole, "--target", target)
    assert tree(ws / ".build" / target) == tree(whole / ".build" / target)


def test_init_never_overwrites_and_writes_only_a_gitignored_local_toml(tmp_path):
    ws = copy_repo(tmp_path)
    run_cli(ws, "init", "--target", "compose", "--host", INIT_HOST)
    before = (ws / "relay.local.toml").read_text()
    done = run_cli(ws, "init", "--target", "kubernetes", "--host", "relay.other-test.example", expect=2)
    assert "relay.local.toml already exists and was left as it is" in done.stderr and "--force" in done.stderr
    assert (ws / "relay.local.toml").read_text() == before
    run_cli(ws, "init", "--target", "kubernetes", "--host", "relay.other-test.example", "--force")
    replaced = tomllib.loads((ws / "relay.local.toml").read_text())
    assert "kubernetes" in replaced and "compose" not in replaced
    for host in ("https://relay.example.com", "Relay.Example.com", "localhost", "relay.example.com:443"):
        done = run_cli(ws, "init", "--target", "compose", "--host", host, "--out", "bad.local.toml", expect=2)
        assert "--host must be" in done.stderr and not (ws / "bad.local.toml").exists(), host
    done = run_cli(ws, "init", "--target", "compose", "--host", INIT_HOST, "--out", "relay.toml", expect=2)
    assert "--out must name a *.local.toml file" in done.stderr and not (ws / "relay.toml").exists()
    done = run_cli(ws, "init", "--target", "compose", "--host", INIT_HOST, "--out", "edge.local.toml")
    assert "next: python3 scripts/hydrate.py --config edge.local.toml --target compose" in done.stdout
    assert "#   python3 scripts/hydrate.py --config edge.local.toml --target compose\n" in \
        (ws / "edge.local.toml").read_text()
    run_cli(ws, "--config", "edge.local.toml", "--target", "compose")
    for args, message in ((["--host", INIT_HOST], "--target"), (["--target", "compose"], "--host"),
                          (["--target", "all", "--host", INIT_HOST], "invalid choice")):
        done = run_cli(ws, "init", *args, expect=2)
        assert message in done.stderr, args


def test_init_s_configuration_keeps_its_host_out_of_git(tmp_path):
    ws = git_workspace(tmp_path)
    (ws / "relay.local.toml").unlink()
    run_cli(ws, "init", "--target", "compose", "--host", PRIVATE["relay_host"])
    run_cli(ws, "--target", "compose")
    assert git(ws, "status", "--porcelain") == "", "the configuration and its output are gitignored"
    run_cli(ws, "--check-clean")
    (ws / "README.md").write_text(f"Deployed at {PRIVATE['relay_host']}\n")
    done = run_cli(ws, "--check-clean", expect=1)
    assert f"'{PRIVATE['relay_host']}' (relay_host in relay.local.toml)" in done.stderr


# ======================================================================= kubernetes
def test_kubernetes_hydrates_the_hardened_statefulset(build):
    k8s = build / "kubernetes"
    expected = {"namespace.yaml", "statefulset.yaml", "service.yaml", "ingressroute.yaml",
                "networkpolicy.yaml", "kustomization.yaml", "relay.yaml", ".hydrated"}
    assert {p.name for p in k8s.iterdir()} == expected
    sts = (k8s / "statefulset.yaml").read_text()
    assert f"image: {hydrate.NCLI_IMAGE}" in sts
    assert "@sha256:fc131ffc2de36b54e2e7598f2ee0cddec1e64a113d85491632c51e3dc988516a" in hydrate.NCLI_IMAGE
    for line in ("runAsNonRoot: true", "runAsUser: 65532", "runAsGroup: 65532", "fsGroup: 65532",
                 "readOnlyRootFilesystem: true", "allowPrivilegeEscalation: false", "capabilities: { drop: [ALL] }",
                 "seccompProfile: { type: RuntimeDefault }", "updateStrategy: { type: OnDelete }", "replicas: 1",
                 "automountServiceAccountToken: false", f'value: "wss://{RELAY_HOST}"',
                 "secretKeyRef: { name: nostr-relay-signing, key: RELAY_SIGNING_KEY }",
                 'requests: { cpu: "2", memory: 4Gi }', "limits: { memory: 4Gi }", "storage: 128Gi",
                 "- key: node-role.kubernetes.io/control-plane"):
        assert line in sts, line
    assert "storageClassName" not in sts and "priorityClassName" not in sts
    assert "nodeSelector" not in sts, "no selector configured: the relay may schedule on any node"
    route = (k8s / "ingressroute.yaml").read_text()
    assert route.count(f"Host(`{RELAY_HOST}`)") == 3
    assert route.count("priority: 1500") == 3
    assert "tls: { certResolver: le }" in route
    kustomization = (k8s / "kustomization.yaml").read_text()
    resources = re.findall(r"^  - (\S+\.yaml)$", kustomization, re.MULTILINE)
    assert resources == ["namespace.yaml", "statefulset.yaml", "service.yaml", "ingressroute.yaml", "networkpolicy.yaml"]
    assert "      - relay.yaml" in kustomization
    for path in k8s.iterdir():
        assert "{{" not in path.read_text(), path


def test_kubernetes_private_settings_and_the_traefik_egress_policy(private_ws):
    k8s = private_ws / ".build" / "kubernetes"
    sts = (k8s / "statefulset.yaml").read_text()
    assert f"      priorityClassName: {PRIVATE['priority_class']}\n" in sts
    assert f"        accessModes: [ReadWriteOnce]\n        storageClassName: {PRIVATE['storage_class']}\n" in sts
    backend = (k8s / "traefik-networkpolicy.yaml").read_text()
    assert "metadata: { name: nostr-relay-backend, namespace: traefik }" in backend
    assert 'podSelector: { matchLabels: { "app.kubernetes.io/name": "traefik" } }' in backend
    assert "kubernetes.io/metadata.name: nostr-relay" in backend
    assert "  - traefik-networkpolicy.yaml" in (k8s / "kustomization.yaml").read_text()


def test_rehydrating_removes_only_what_hydration_wrote(tmp_path):
    ws = copy_repo(tmp_path)
    (ws / "relay.local.toml").write_text(dump_toml(private_config()))
    run_cli(ws, "--target", "all")
    operator_files = [ws / ".build" / "compose" / ".env", ws / ".build" / "compose" / "data" / "db" / "relay.db",
                      ws / ".build" / "kubernetes" / "notes.txt"]
    for path in operator_files:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("the operator's own")
    data = private_config()
    data["kubernetes"]["traefik_egress_network_policy"] = False
    data["kubernetes"]["traefik_pod_selector"] = ""
    data["kubernetes"]["traefik_namespace"] = "edge"
    (ws / "relay.local.toml").write_text(dump_toml(data))
    run_cli(ws, "--target", "all")
    k8s = ws / ".build" / "kubernetes"
    assert not (k8s / "traefik-networkpolicy.yaml").exists()
    assert "traefik-networkpolicy" not in (k8s / "kustomization.yaml").read_text()
    policy = (k8s / "networkpolicy.yaml").read_text()
    assert "kubernetes.io/metadata.name: edge" in policy and "podSelector: { matchLabels: { \"app" not in policy
    for path in operator_files:
        assert path.read_text() == "the operator's own", path


def test_profiles_render_separate_configs_and_preserve_other_builds(tmp_path):
    ws = copy_repo(tmp_path)
    run_cli(ws, "--example", "--target", "all")
    build = ws / ".build"

    def snapshot(directory):
        return {p.relative_to(directory): p.read_bytes() for p in directory.rglob("*") if p.is_file()}

    default = {target: snapshot(build / target) for target in hydrate.TARGETS}
    for profile in ("internal", "external"):
        host = f"{profile}.example.test"
        config = f"relay.{profile}.local.toml"
        (ws / config).write_text(dump_toml(private_config(relay_host=host)))
        done = run_cli(ws, "--config", config, "--target", "all", "--profile", profile)
        assert f"--config {config} --profile {profile}" in done.stdout
        for target, output in (("compose", ".env.example"), ("kubernetes", "ingressroute.yaml")):
            assert host in (build / profile / target / output).read_text()
            assert f".build/{profile}/{target}" in done.stdout

    external = snapshot(build / "external")
    run_cli(ws, "--example", "--target", "all", "--profile", "internal")
    assert not (build / "internal/kubernetes/traefik-networkpolicy.yaml").exists()
    assert snapshot(build / "external") == external
    assert {target: snapshot(build / target) for target in hydrate.TARGETS} == default


@pytest.mark.parametrize("profile", ["", ".", "..", "../external", "/tmp", "two/levels", "compose", "KUBERNETES"])
def test_invalid_profiles_are_refused_before_writing(tmp_path, profile):
    ws = copy_repo(tmp_path)
    done = run_cli(ws, "--example", "--target", "all", "--profile", profile, expect=2)
    assert "--profile" in done.stderr
    assert not (ws / ".build").exists()


def test_apply_uses_the_selected_profiles_kustomization_and_context(tmp_path, monkeypatch):
    config = tmp_path / "relay.internal.local.toml"
    config.write_text(dump_toml(private_config(kubernetes={"namespace": "fleet-test", "context": "fleet-test"})))
    monkeypatch.setattr(hydrate, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(hydrate, "BUILD_DIR", tmp_path / ".build")
    calls = []

    def kubectl(argv):
        calls.append(argv)
        return "secret/nostr-relay-signing" if "get" in argv else ""

    monkeypatch.setattr(hydrate, "run_kubectl", kubectl)
    assert hydrate.main(["--config", str(config), "--profile", "internal", "--target", "kubernetes", "--apply"]) == 0
    rendered = tmp_path / ".build/internal/kubernetes"
    assert "namespace: fleet-test" in (rendered / "statefulset.yaml").read_text()
    k = ["kubectl", "--context", "fleet-test"]
    assert calls == [
        [*k, "apply", "-f", str(rendered / "namespace.yaml")],
        [*k, "-n", "fleet-test", "get", "secret", hydrate.SIGNING_SECRET, "--ignore-not-found", "-o", "name"],
        [*k, "apply", "-k", str(rendered), "--dry-run=server"],
        [*k, "apply", "-k", str(rendered)],
    ]


@pytest.mark.skipif(shutil.which("kubectl") is None, reason="kubectl is not installed")
def test_kustomize_builds_the_hydrated_tree(private_ws):
    out = subprocess.run(["kubectl", "kustomize", str(private_ws / ".build" / "kubernetes")],
                         capture_output=True, text=True, check=True).stdout
    names = set(re.findall(r"name: (nostr-relay-config-[a-z0-9]+)", out))
    assert len(names) == 1, "the StatefulSet must mount the ConfigMap kustomize generated"
    assert out.count(names.pop()) == 2
    docs = out.split("\n---\n")
    kinds = [re.search(r"^kind: (\S+)", d, re.MULTILINE).group(1) for d in docs]
    assert sorted(kinds) == sorted(["ConfigMap", "Namespace", "Service", "StatefulSet", "IngressRoute",
                                    "Middleware", "Middleware",
                                    "NetworkPolicy", "NetworkPolicy", "NetworkPolicy"])
    deny = next(d for d in docs if "name: nostr-relay-default-deny" in d)
    assert "podSelector: {}" in deny and "- Ingress" in deny and "- Egress" in deny
    assert "ingress:" not in deny and "egress:" not in deny, "denies all, allows nothing"
    backend = next(d for d in docs if "name: nostr-relay-backend" in d)
    assert "namespace: traefik" in backend
    assert "auth_required: true" in next(d for d in docs if d.startswith("apiVersion: v1\ndata:"))


# The Web Console on Kubernetes: one fictional operator's relay rendered twice, once with
# the console beside it and once without, from configurations that differ in nothing else.
CONSOLE_NAMESPACE = "relay-two"


@pytest.fixture(scope="session")
def console_ws(tmp_path_factory) -> Path:
    ws = copy_repo(tmp_path_factory.mktemp("console"))
    for profile, console in (("with-console", True), ("without-console", False)):
        config = f"relay.{profile}.local.toml"
        data = private_config(kubernetes={"namespace": CONSOLE_NAMESPACE, "web_console": console})
        (ws / config).write_text(dump_toml(data))
        run_cli(ws, "--config", config, "--profile", profile, "--target", "all")
    return ws


def console_build(console_ws: Path) -> Path:
    return console_ws / ".build" / "with-console" / "kubernetes"


def test_kubernetes_serves_the_web_console_beside_an_untouched_relay(console_ws):
    k8s, bare = console_build(console_ws), console_ws / ".build" / "without-console" / "kubernetes"
    files = {str(p.relative_to(k8s)) for p in k8s.rglob("*") if p.is_file()}
    assert files == {str(p.relative_to(bare)) for p in bare.rglob("*") if p.is_file()} | {
        "console.yaml", "console/index.html", "console/nginx.conf"}
    # The relay's own objects are byte for byte those of the same relay without a console:
    # turning the console on rolls nothing of the relay and drops no member's socket.
    for name in ("statefulset.yaml", "service.yaml", "networkpolicy.yaml", "namespace.yaml", "relay.yaml"):
        assert (k8s / name).read_text() == (bare / name).read_text(), name
    kustomization = (k8s / "kustomization.yaml").read_text()
    assert re.findall(r"^  - (\S+\.yaml)$", kustomization, re.MULTILINE) == [
        "namespace.yaml", "statefulset.yaml", "service.yaml", "ingressroute.yaml", "networkpolicy.yaml",
        "console.yaml", "traefik-networkpolicy.yaml"]
    assert (f"  - name: {hydrate.CONSOLE_NAME}\n    namespace: {CONSOLE_NAMESPACE}\n    files:\n"
            "      - index.html=console/index.html\n      - nginx.conf=console/nginx.conf\n") in kustomization

    console = (k8s / "console.yaml").read_text()
    deployment, service, policy = console.split("\n---\n")
    assert f"image: {hydrate.CONSOLE_IMAGE}" in deployment and "@sha256:" in hydrate.CONSOLE_IMAGE
    for line in ("kind: Deployment", "replicas: 1", "maxUnavailable: 0", "automountServiceAccountToken: false",
                 "enableServiceLinks: false", "runAsNonRoot: true", "runAsUser: 101", "runAsGroup: 101",
                 "seccompProfile: { type: RuntimeDefault }", "allowPrivilegeEscalation: false",
                 "readOnlyRootFilesystem: true", "capabilities: { drop: [ALL] }",
                 'command: ["nginx", "-c", "/etc/console/nginx.conf", "-g", "daemon off;"]',
                 "requests: { cpu: 1m, memory: 5Mi }", f"      priorityClassName: {PRIVATE['priority_class']}\n",
                 "- key: node-role.kubernetes.io/control-plane"):
        assert line in deployment, line
    manifest = "\n".join(line.split("#", 1)[0] for line in deployment.splitlines())
    for absent in ("secretKeyRef", "persistentVolumeClaim", "volumeClaimTemplates", "limits:", "hostNetwork"):
        assert absent not in manifest, f"the console holds no key, no relay volume and no cap: {absent}"
    assert f"ports: [{{ name: http, port: {hydrate.CONSOLE_PORT}, targetPort: http }}]" in service
    assert f"podSelector: {{ matchLabels: {{ app: {hydrate.CONSOLE_NAME} }} }}" in policy
    assert f"ports: [{{ protocol: TCP, port: {hydrate.CONSOLE_PORT} }}]" in policy and "egress: []" in policy
    assert 'podSelector: { matchLabels: { "app.kubernetes.io/name": "traefik" } }' in policy

    # Traefik's own egress door, named after the relay's namespace, opens to both pods.
    backend = (k8s / "traefik-networkpolicy.yaml").read_text()
    assert f"metadata: {{ name: {CONSOLE_NAMESPACE}-backend, namespace: traefik }}" in backend
    peers = re.findall(r"- namespaceSelector: \{ matchLabels: \{ kubernetes\.io/metadata\.name: (\S+) \} \}\n"
                       r"\s+podSelector: \{ matchLabels: \{ app: (\S+) \} \}\n\s+ports: \[\{ protocol: TCP, port: (\d+) \}\]",
                       backend)
    assert peers == [(CONSOLE_NAMESPACE, "nostr-relay", "5500"), (CONSOLE_NAMESPACE, hydrate.CONSOLE_NAME, "8080")]
    assert f"name: {CONSOLE_NAMESPACE}-backend" in (k8s / "traefik-networkpolicy.yaml").read_text()

    # The page is templates/console/ assembled: its markup with the [console] settings written in,
    # and its style and script inline, which the policy admits by hash and nothing else besides.
    cfg = hydrate.load_config(console_ws / "relay.with-console.local.toml")
    parts = hydrate.console_parts()
    page = (k8s / "console" / "index.html").read_text()
    assert page == hydrate.console_html(parts, cfg["console"], cfg["relay"]["relay_name"])
    assert parts["script"] == "(function () {\n'use strict';\n" + "".join(
        (REPO / "templates" / "console" / name).read_text() for name in hydrate.CONSOLE_SCRIPTS) + "})();\n"
    assert f"<style>{parts['style']}</style>" in page and f"<script>{parts['script']}</script>" in page
    assert page.count("<script") == 1, "no script but the console's own"
    nginx = (k8s / "console" / "nginx.conf").read_text()
    assert csp_of(nginx) == {
        "default-src": "'none'",
        "script-src": sha256_source(parts["script"]),
        "style-src": sha256_source(parts["style"]),
        "img-src": "'self' data:",
        "connect-src": VIEWER_CONNECT,
        "base-uri": "'none'", "form-action": "'none'", "frame-ancestors": "'none'"}
    for path in ("/", *CONSOLE_PATHS):
        assert f"location = {path} {{ try_files /index.html =404; }}" in nginx
    assert nginx.count("try_files /index.html") == 1 + len(CONSOLE_PATHS) and "location / { return 404; }" in nginx
    assert not re.search(r"^\s*include\b", nginx, re.MULTILINE), "nothing the image ships decides what is served"
    for path in k8s.rglob("*"):
        assert path.is_dir() or "{{" not in path.read_text(), path


def _parsed(page: str) -> _Collect:
    parsed = _Collect()
    parsed.feed(page)
    return parsed


def test_each_relay_keeps_its_own_traefik_door(tmp_path):
    """Two relays on one cluster live in two namespaces; each one's Traefik egress policy is
    named after its namespace, so applying one never rewrites the other's. The default
    namespace keeps the name a live relay already has."""
    ws = copy_repo(tmp_path)
    for namespace in ("nostr-relay", "relay-two"):
        config = f"relay.{namespace}.local.toml"
        (ws / config).write_text(dump_toml(private_config(kubernetes={"namespace": namespace})))
        run_cli(ws, "--config", config, "--profile", namespace, "--target", "kubernetes")
        backend = (ws / ".build" / namespace / "kubernetes" / "traefik-networkpolicy.yaml").read_text()
        assert f"metadata: {{ name: {namespace}-backend, namespace: traefik }}" in backend
        assert f"kubernetes.io/metadata.name: {namespace} }}" in backend
        assert backend.count("- to:") == 1, "without a console, one door: the relay's"


@pytest.mark.skipif(shutil.which("kubectl") is None, reason="kubectl is not installed")
def test_kustomize_builds_the_console_tree(console_ws):
    out = subprocess.run(["kubectl", "kustomize", str(console_build(console_ws))],
                         capture_output=True, text=True, check=True).stdout
    docs = out.split("\n---\n")
    kinds = sorted(re.search(r"^kind: (\S+)", d, re.MULTILINE).group(1) for d in docs)
    assert kinds == sorted(["ConfigMap", "ConfigMap", "Namespace", "Service", "Service", "StatefulSet", "Deployment",
                            "IngressRoute", "Middleware", "Middleware", "NetworkPolicy", "NetworkPolicy", "NetworkPolicy",
                            "NetworkPolicy"])
    page_map = next(d for d in docs if d.startswith("apiVersion: v1\ndata:") and "index.html: " in d)
    generated = re.search(r"^  name: (\S+)$", page_map, re.MULTILINE).group(1)
    assert generated.startswith(f"{hydrate.CONSOLE_NAME}-") and "nginx.conf: " in page_map
    deployment = next(d for d in docs if d.startswith("apiVersion: apps/v1\nkind: Deployment"))
    assert deployment.count(f"name: {generated}") == 2, "both of the console's volumes mount the generated ConfigMap"
    assert f"namespace: {CONSOLE_NAMESPACE}" in deployment


# A relay under a path of a host it shares (`relay_path`), as on a company's origin: the example
# relay at /wire of relay.example.com, rendered for both targets without its console (path_ws)
# and for Kubernetes with it, which is then the hosted page (hosted_ws).
WIRE = "/wire"
WIRE_URL = f"wss://{RELAY_HOST}{WIRE}"
PRINCIPAL = "/api/v1/principal"


@pytest.fixture(scope="session")
def path_ws(tmp_path_factory) -> Path:
    ws = copy_repo(tmp_path_factory.mktemp("path"))
    data = example_dict()
    data["relay_path"] = WIRE
    (ws / "relay.local.toml").write_text(dump_toml(data))
    run_cli(ws, "--target", "all")
    return ws


@pytest.fixture(scope="session")
def hosted_ws(tmp_path_factory) -> Path:
    ws = copy_repo(tmp_path_factory.mktemp("hosted"))
    data = example_dict()
    data["relay_path"] = WIRE
    data["kubernetes"]["web_console"] = True
    data["console"]["principal_url"] = PRINCIPAL
    (ws / "relay.local.toml").write_text(dump_toml(data))
    run_cli(ws, "--target", "kubernetes")
    return ws


def test_a_relay_under_a_path_signs_and_names_its_blobs_under_it(path_ws, build):
    """NIP-42 and the blob descriptors carry the path; the rest of the relay is the relay at the
    root: its relay.yaml differs in its homepage (off) and its blob address, and in nothing else."""
    k8s, compose = path_ws / ".build" / "kubernetes", path_ws / ".build" / "compose"
    assert f'- {{ name: NCLI_NIP11_URL, value: "{WIRE_URL}" }}' in (k8s / "statefulset.yaml").read_text()
    stack = (compose / "compose.yaml").read_text()
    assert "NCLI_NIP11_URL: wss://${RELAY_HOST:?Set RELAY_HOST}/wire\n" in stack
    assert f"""curl -fsS -H 'Accept: application/nostr+json' "https://{RELAY_HOST}{WIRE}"\n""" in stack
    assert f"nostr-mailbox setup --relay {WIRE_URL} --campaign" in stack
    assert (compose / ".env.example").read_text() == (build / "compose" / ".env.example").read_text()
    relay_yaml = (compose / "relay.yaml").read_text()
    assert relay_yaml == (k8s / "relay.yaml").read_text()
    under, root = relay_settings(relay_yaml), relay_settings((build / "compose" / "relay.yaml").read_text())
    assert (root["homepage"], root["blossom.publicURL"]) == (True, "")
    assert (under["homepage"], under["blossom.publicURL"]) == (False, f"https://{RELAY_HOST}{WIRE}")
    assert {k: v for k, v in under.items() if root[k] != v} == {"homepage": False,
                                                                 "blossom.publicURL": f"https://{RELAY_HOST}{WIRE}"}
    assert under.keys() == root.keys()
    for path in [*k8s.rglob("*"), *compose.rglob("*")]:
        assert path.is_dir() or "{{" not in path.read_text(), path


# Exact route table of a relay on a dedicated host.
ROOT_RULES = [
    "Host(`relay.example.com`) && Path(`/`) && (Method(`GET`) || Method(`HEAD`))",
    "Host(`relay.example.com`) && Method(`PUT`) && (Path(`/upload`) || Path(`/media/upload`))",
    ("Host(`relay.example.com`) && (Method(`GET`) || Method(`HEAD`)) && "
     "PathRegexp(`^/(media/)?[0-9a-f]{64}([.][a-z0-9]{1,8})?$`)"),
]
ROOT_SITE = """{$RELAY_HOST} {
	header >Strict-Transport-Security "max-age=31536000"
	@root {
		path /
		method GET HEAD
	}
	handle @root {
		reverse_proxy relay:5500
	}

	@upload {
		method PUT
		path /upload /media/upload
	}
	handle @upload {
		reverse_proxy relay:5500
	}

	@blob {
		method GET HEAD
		path_regexp ^/(media/)?[0-9a-f]{64}([.][a-z0-9]{1,8})?$
	}
	handle @blob {
		header >Cache-Control "private, no-store"
		reverse_proxy relay:5500
	}

	handle {
		respond 404
	}
}
"""


def test_dedicated_host_keeps_the_root_routes_and_sets_hsts(build):
    route = (build / "kubernetes" / "ingressroute.yaml").read_text()
    assert re.findall(r"- match: '(.*)'", route) == ROOT_RULES
    hsts = '{ name: "nostr-relay-hsts" }'
    assert re.findall(r"middlewares: \[(.*)\]", route) == [
        hsts, hsts, hsts + ', { name: "nostr-relay-blob-no-store" }']
    caddyfile = (build / "compose" / "Caddyfile").read_text()
    assert caddyfile[caddyfile.index("{$RELAY_HOST} {"):] == ROOT_SITE


def test_without_raw_keys_takes_out_each_marked_region_and_refuses_a_broken_marking():
    body = ("<a>\n  <!-- raw-keys -->\n  <input id=\"nsec\">\n  <!-- /raw-keys -->\n<b>\n"
            "<!-- raw-keys -->\n<c>\n<!-- /raw-keys -->\n")
    assert hydrate.without_raw_keys(body) == "<a>\n<b>\n"
    assert hydrate.without_raw_keys("<a>\n") == "<a>\n"
    for broken, says in (("<!-- raw-keys -->\n<!-- raw-keys -->\n<!-- /raw-keys -->\n", "line 2: .* do not nest"),
                         ("<!-- raw-keys -->\n<a>\n", "line 1: .* is never closed"),
                         ("<a>\n<!-- /raw-keys -->\n", "line 2: .* closes no raw-keys region"),
                         ("<a><!-- raw-keys -->\n<!-- /raw-keys -->\n", "line 1: .* stand alone on its line")):
        with pytest.raises(hydrate.HydrateError, match=says):
            hydrate.without_raw_keys(broken)


def _raw_key_ids(body: str) -> set[str]:
    """The ids of the elements inside body.html's raw-keys regions."""
    regions = re.findall(r"^\s*<!-- raw-keys -->\n(.*?)^\s*<!-- /raw-keys -->\n", body, re.DOTALL | re.MULTILINE)
    return {i for region in regions for i in re.findall(r'\bid="([^"]+)"', region)}


def _main_data(page: str) -> dict[str, str]:
    main = next(attrs for tag, attrs in _parsed(page).tags if tag == "main" and attrs.get("id") == "page")
    return {k[len("data-"):]: v for k, v in main.items() if k.startswith("data-")}


# What the hosted page never holds: a browser key or a secret key (nsec, NIP-07's window.nostr, a
# signer), a room key (an invite packer), or tab-lived secrets (sessionStorage).
HOSTED_NEVER = ("sessionStorage", "window.nostr", "nsec", "schnorrSign", "packInvite", "localStorage.setItem(")


def test_under_a_path_the_console_is_the_hosted_page_without_raw_keys(hosted_ws, tmp_path):
    k8s = hosted_ws / ".build" / "kubernetes"
    cfg = hydrate.load_config(hosted_ws / "relay.local.toml")
    assert hydrate.HOSTED_CONSOLE_SCRIPTS == ("core.js", "ui.js", "workspace.js", "hosted.js")
    parts = hydrate.console_parts(hosted=True)
    page = (k8s / "console" / "index.html").read_text()
    assert page == hydrate.console_html(parts, cfg["console"], cfg["relay"]["relay_name"], base=WIRE, relay=WIRE_URL)
    assert parts["script"] == "(function () {\n'use strict';\n" + "".join(
        (REPO / "templates" / "console" / name).read_text() for name in hydrate.HOSTED_CONSOLE_SCRIPTS) + "})();\n"
    assert _main_data(page) == {"landing": "viewer", "base": WIRE, "relay": WIRE_URL, "principal": PRINCIPAL}
    for never in HOSTED_NEVER:
        assert never not in page, never
    # Browser storage keeps nothing: the page is always chalk paper, so not even a theme is written.
    assert re.findall(r"\.setItem\(([^,)]*)", parts["script"]) == []
    # No element of a raw-keys region of body.html is on the page, nor any marker.
    body = (REPO / "templates" / "console" / "body.html").read_text()
    raw = _raw_key_ids(body)
    assert raw, "body.html marks its raw-key regions"
    assert raw.isdisjoint(re.findall(r'\bid="([^"]+)"', page)), raw & set(re.findall(r'\bid="([^"]+)"', page))
    assert "raw-keys" not in page
    assert "data-tab=" not in page, "the hosted page has no tabs: no Switchboard, Org viewer or reading tab"
    # It connects to its own origin only (the [console] extra_script origins aside, as on the full page).
    assert csp_of((k8s / "console" / "nginx.conf").read_text()) == {
        "default-src": "'none'",
        "script-src": sha256_source(parts["script"]),
        "style-src": sha256_source(parts["style"]),
        "img-src": "'self' data:",
        "connect-src": "'self'",
        "base-uri": "'none'", "form-action": "'none'", "frame-ancestors": "'none'"}
    (tmp_path / "hosted.js").write_text(parts["script"])
    checked = subprocess.run(["node", "--check", str(tmp_path / "hosted.js")], capture_output=True, text=True,
                             check=False)
    assert checked.returncode == 0, checked.stderr


def test_the_full_page_is_the_console_as_before_with_ui_js(console_ws):
    """The full console (a relay at its host's root) keeps every script it had, with ui.js, the
    storage and copy helpers it shares with the hosted page, after core.js; its raw-keys regions
    are all there, and its page names no base, relay or principal (core.js reads its own origin)."""
    assert hydrate.CONSOLE_SCRIPTS == ("core.js", "ui.js", "nm1.js", "secp256k1.js", "org-engine.js", "member.js",
                                       "workspace.js", "viewer.js", "switchboard.js", "boot.js")
    page = (console_build(console_ws) / "console" / "index.html").read_text()
    assert _main_data(page) == {"landing": "viewer", "base": "", "relay": "", "principal": ""}
    raw = _raw_key_ids((REPO / "templates" / "console" / "body.html").read_text())
    assert raw <= set(re.findall(r'\bid="([^"]+)"', page))


@pytest.mark.skipif(shutil.which("kubectl") is None, reason="kubectl is not installed")
def test_kustomize_builds_the_tree_under_a_path(hosted_ws):
    out = subprocess.run(["kubectl", "kustomize", str(hosted_ws / ".build" / "kubernetes")],
                         capture_output=True, text=True, check=True).stdout
    docs = out.split("\n---\n")
    middlewares = {re.search(r"^  name: (\S+)$", d, re.MULTILINE).group(1): d.rstrip("\n") + "\n"
                   for d in docs if "\nkind: Middleware\n" in d}
    assert set(middlewares) == {hydrate.ROOT_MIDDLEWARE, hydrate.STRIP_MIDDLEWARE, hydrate.NO_STORE_MIDDLEWARE}
    assert all("  namespace: nostr-relay\n" in d for d in middlewares.values())
    assert "replacePath:\n    path: /\n" in middlewares[hydrate.ROOT_MIDDLEWARE]
    assert "stripPrefix:\n    prefixes:\n    - /wire\n" in middlewares[hydrate.STRIP_MIDDLEWARE]
    assert "customResponseHeaders:\n      Cache-Control: private, no-store\n" in middlewares[hydrate.NO_STORE_MIDDLEWARE]
    route = next(d for d in docs if "\nkind: IngressRoute\n" in d)
    assert set(re.findall(r"- name: (nostr-relay-[a-z-]+)\n", route)) - {"nostr-relay-console"} == set(middlewares), \
        "every route names Middlewares of its own namespace, and every Middleware is used"


# A relay and its console pinned apart: each pod template carries its own required
# nodeSelector, and only its own.
RELAY_NODES = "kubernetes.io/hostname=zeta-relay-node"
CONSOLE_NODES = "example.com/pool=static,topology.kubernetes.io/region=zeta-1"


@pytest.fixture(scope="session")
def placed_ws(tmp_path_factory) -> Path:
    ws = copy_repo(tmp_path_factory.mktemp("placed"))
    data = private_config(kubernetes={"web_console": True, "avoid_control_plane": False,
                                      "relay_node_selector": RELAY_NODES, "console_node_selector": CONSOLE_NODES})
    (ws / "relay.local.toml").write_text(dump_toml(data))
    run_cli(ws, "--target", "kubernetes")
    return ws


def test_relay_and_console_each_render_their_own_required_node_selector(placed_ws):
    k8s = placed_ws / ".build" / "kubernetes"
    sts = (k8s / "statefulset.yaml").read_text()
    deployment = (k8s / "console.yaml").read_text().split("\n---\n")[0]
    relay_line = '      nodeSelector: { "kubernetes.io/hostname": "zeta-relay-node" }\n'
    console_line = ('      nodeSelector: { "example.com/pool": "static", '
                    '"topology.kubernetes.io/region": "zeta-1" }\n')
    assert sts.count(relay_line) == 1 and "example.com/pool" not in sts
    assert deployment.count(console_line) == 1 and "zeta-relay-node" not in deployment
    assert "affinity:" not in sts and "affinity:" not in deployment, "avoid_control_plane is off here"


@pytest.mark.skipif(shutil.which("kubectl") is None, reason="kubectl is not installed")
def test_kustomize_places_each_node_selector_in_its_pod_spec(placed_ws):
    """kustomize parses the flow mappings and writes them back in block style, so a
    selector at the wrong depth or of the wrong shape shows here."""
    out = subprocess.run(["kubectl", "kustomize", str(placed_ws / ".build" / "kubernetes")],
                         capture_output=True, text=True, check=True).stdout
    docs = out.split("\n---\n")
    sts = next(d for d in docs if "\nkind: StatefulSet\n" in d)
    deployment = next(d for d in docs if "\nkind: Deployment\n" in d)
    for doc, want in ((sts, {"kubernetes.io/hostname": "zeta-relay-node"}),
                      (deployment, {"example.com/pool": "static", "topology.kubernetes.io/region": "zeta-1"})):
        assert pod_spec_node_selector(doc) == want, doc


def pod_spec_node_selector(doc: str) -> dict[str, str] | None:
    """spec.template.spec.nodeSelector of one kustomize-written (block style, two-space) workload."""
    lines, path, found = doc.splitlines(), [], None
    for i, line in enumerate(lines):
        if not line.strip() or line.lstrip().startswith("- "):
            continue
        depth = (len(line) - len(line.lstrip())) // 2
        path = path[:depth] + [line.strip().split(":", 1)[0]]
        if path == ["spec", "template", "spec", "nodeSelector"]:
            found = {}
            for entry in lines[i + 1:]:
                if not entry.startswith(" " * 8) or entry.startswith(" " * 9):
                    break
                key, _, value = entry.strip().partition(": ")
                found[key] = value
    return found


# A relay off every Traefik entry point, reached straight at its own port: an external IP
# on a private interface, and two source networks (RFC 5737 documentation ranges, one of
# them a single address, and an IPv6 one). Rendered from the configuration console_ws
# renders without the console, so it has a twin behind Traefik that differs in nothing else.
EXTERNAL_IP = "192.0.2.10"
SOURCES = ["192.0.2.0/24", "198.51.100.7", "2001:db8::/32"]
SOURCE_CIDRS = ["192.0.2.0/24", "198.51.100.7/32", "2001:db8::/32"]   # as NetworkPolicy ipBlocks name them
TWIN = "without-console"
DIRECT = {
    # profile: (ingress_enabled, external_ips, direct_sources)
    "direct": (False, [EXTERNAL_IP], SOURCES),           # members dial the external IP or the Service
    "sealed": (False, [], []),                           # only `kubectl port-forward` reaches it
    "both": (True, [], SOURCES),                         # Traefik, and in-cluster clients at the Service
}


@pytest.fixture(scope="session")
def direct_ws(tmp_path_factory) -> Path:
    ws = copy_repo(tmp_path_factory.mktemp("direct"))
    for profile, (ingress, external_ips, sources) in DIRECT.items():
        config = f"relay.{profile}.local.toml"
        data = private_config(kubernetes={"namespace": CONSOLE_NAMESPACE, "ingress_enabled": ingress,
                                          "external_ips": external_ips, "direct_sources": sources,
                                          "traefik_egress_network_policy": ingress})
        (ws / config).write_text(dump_toml(data))
        run_cli(ws, "--config", config, "--profile", profile, "--target", "kubernetes")
    return ws


def _isolation(networkpolicy: str) -> str:
    """The relay's own NetworkPolicy, the first document of networkpolicy.yaml."""
    return networkpolicy.split("\n---\n")[0]


def test_a_relay_without_ingress_has_no_route_and_admits_only_its_direct_sources(direct_ws, console_ws):
    k8s, bare = direct_ws / ".build" / "direct" / "kubernetes", console_ws / ".build" / TWIN / "kubernetes"
    files = {str(p.relative_to(k8s)) for p in k8s.rglob("*") if p.is_file()}
    twin_files = {str(p.relative_to(bare)) for p in bare.rglob("*") if p.is_file()}
    # No IngressRoute, and no Traefik egress door: no Traefik router can reach this relay.
    assert files == twin_files - {"ingressroute.yaml", "traefik-networkpolicy.yaml"}
    resources = re.findall(r"^  - (\S+\.yaml)$", (k8s / "kustomization.yaml").read_text(), re.MULTILINE)
    assert resources == ["namespace.yaml", "statefulset.yaml", "service.yaml", "networkpolicy.yaml"]
    # The relay itself is byte for byte its twin's: taking it off Traefik rolls no pod.
    for name in ("statefulset.yaml", "relay.yaml", "namespace.yaml"):
        assert (k8s / name).read_text() == (bare / name).read_text(), name
    service = (k8s / "service.yaml").read_text()
    assert service.endswith(f'  ports: [{{ name: ws, port: 5500, targetPort: ws }}]\n'
                            f'  externalIPs: ["{EXTERNAL_IP}"]\n  externalTrafficPolicy: Local\n')
    assert service.replace(f'  externalIPs: ["{EXTERNAL_IP}"]\n  externalTrafficPolicy: Local\n', "") \
        == (bare / "service.yaml").read_text()
    policy, twin_policy = (k8s / "networkpolicy.yaml").read_text(), (bare / "networkpolicy.yaml").read_text()
    assert policy.split("\n---\n")[1:] == twin_policy.split("\n---\n")[1:], "the default-deny policy is unchanged"
    isolation = _isolation(policy)
    assert "namespaceSelector" not in isolation, "Traefik is not a door without an IngressRoute"
    assert ("  ingress:\n    - from:\n" + "".join(f"        - ipBlock: {{ cidr: {c} }}\n" for c in SOURCE_CIDRS)
            + "      ports: [{ protocol: TCP, port: 5500 }]\n  egress: []") in isolation


def test_direct_sources_add_to_traefik_and_with_neither_no_one_connects(direct_ws, console_ws):
    bare = _isolation((console_ws / ".build" / TWIN / "kubernetes" / "networkpolicy.yaml").read_text())
    both = direct_ws / ".build" / "both" / "kubernetes"
    # Traefik keeps its door, its route and its egress policy; the networks join the same rule.
    assert {"ingressroute.yaml", "traefik-networkpolicy.yaml"} <= {p.name for p in both.iterdir()}
    doors = "".join(f"        - ipBlock: {{ cidr: {c} }}\n" for c in SOURCE_CIDRS)
    traefik_door = "      ports: [{ protocol: TCP, port: 5500 }]\n"
    assert _isolation((both / "networkpolicy.yaml").read_text()) == bare.replace(traefik_door, doors + traefik_door)
    assert "\n  externalIPs:" not in (both / "service.yaml").read_text()
    sealed = direct_ws / ".build" / "sealed" / "kubernetes"
    assert "  ingress: []\n  egress: []" in _isolation((sealed / "networkpolicy.yaml").read_text())
    assert "\n  externalIPs:" not in (sealed / "service.yaml").read_text()
    assert not (sealed / "ingressroute.yaml").exists()


@pytest.mark.skipif(shutil.which("kubectl") is None, reason="kubectl is not installed")
def test_kustomize_builds_the_tree_of_a_relay_without_ingress(direct_ws):
    out = subprocess.run(["kubectl", "kustomize", str(direct_ws / ".build" / "direct" / "kubernetes")],
                         capture_output=True, text=True, check=True).stdout
    docs = out.split("\n---\n")
    kinds = sorted(re.search(r"^kind: (\S+)", d, re.MULTILINE).group(1) for d in docs)
    assert kinds == sorted(["ConfigMap", "Namespace", "Service", "StatefulSet", "NetworkPolicy", "NetworkPolicy"])
    service = next(d for d in docs if "\nkind: Service\n" in d)
    assert f"  externalIPs:\n  - {EXTERNAL_IP}\n  externalTrafficPolicy: Local\n" in service
    isolation = next(d for d in docs if "name: nostr-relay-isolation" in d)
    assert "".join(f"    - ipBlock:\n        cidr: {c}\n" for c in SOURCE_CIDRS) in isolation
    assert "namespaceSelector" not in isolation


def test_verify_asks_the_external_ip_without_ingress_or_says_to_port_forward(direct_ws, tmp_path):
    cfg = hydrate.load_config(direct_ws / "relay.direct.local.toml")
    assert hydrate.nip11_url(cfg) == f"http://{EXTERNAL_IP}:5500/"
    assert hydrate.nip11_url(hydrate.load_config(direct_ws / "relay.both.local.toml")) \
        == f"https://{PRIVATE['relay_host']}/"
    config = tmp_path / "relay.v6.local.toml"
    config.write_text(dump_toml(private_config(kubernetes={
        "ingress_enabled": False, "traefik_egress_network_policy": False,
        "external_ips": ["2001:db8::5"], "direct_sources": ["2001:db8::/32"]})))
    assert hydrate.nip11_url(hydrate.load_config(config)) == "http://[2001:db8::5]:5500/"
    # A sealed relay has no address to ask: the CLI says how to reach it, and exits 2.
    done = run_cli(direct_ws, "--config", "relay.sealed.local.toml", "--verify", expect=2)
    assert f"kubectl -n {CONSOLE_NAMESPACE} port-forward svc/nostr-relay :5500" in done.stderr
    assert "--verify-url http://127.0.0.1:<port>/" in done.stderr


def test_verify_refuses_an_ingressroute_left_behind(direct_ws, monkeypatch, capsys):
    """An apply never deletes, so --verify of a relay without ingress reads its IngressRoute
    through kubectl (stood in for here: the real-contact path is an operator's --verify
    against the cluster) and refuses while one is left."""
    cfg = hydrate.load_config(direct_ws / "relay.direct.local.toml")
    sts = {"status": {"readyReplicas": 1, "updateRevision": "r1"}}
    pod = {"metadata": {"labels": {"controller-revision-hash": "r1"}}}

    def run(ingressroute: str | Exception) -> str:
        def kubectl(argv):
            kind = argv[argv.index("get") + 1]
            if kind == "ingressroute.traefik.io":
                assert argv[-6:] == ["get", kind, "nostr-relay", "--ignore-not-found", "-o", "name"]
                assert argv[argv.index("-n") + 1] == CONSOLE_NAMESPACE
                if isinstance(ingressroute, Exception):
                    raise ingressroute
                return ingressroute
            return json.dumps({"statefulset": sts, "pod": pod}[kind])
        monkeypatch.setattr(hydrate, "run_kubectl", kubectl)
        hydrate.verify_rollout(cfg)
        return capsys.readouterr().out

    with pytest.raises(hydrate.VerifyError, match="still routes https://.* kubectl -n relay-two delete ingressroute"):
        run("ingressroute.traefik.io/nostr-relay\n")
    assert f"ingress: none. No IngressRoute in {CONSOLE_NAMESPACE} routes the relay" in run("")
    missing = hydrate.ApplyError('error: the server doesn\'t have a resource type "ingressroute"')
    assert "ingress: none. The cluster has no Traefik IngressRoute type" in run(missing)
    with pytest.raises(hydrate.ApplyError, match="Unauthorized"):
        run(hydrate.ApplyError("error: Unauthorized"))


def test_a_render_writes_and_removes_files_inside_its_output_directory_only(tmp_path):
    """A reused build directory may hold links or a manifest someone else wrote. A render
    follows no link out of its output directory and removes nothing a manifest names outside
    it: each is refused before anything is written or removed, and the file elsewhere is as it
    was. A clean re-render still removes its own stale files and keeps the operator's."""
    outside = tmp_path / "outside"
    outside.mkdir()
    victim = outside / "victim.txt"
    victim.write_text("the operator's own file")
    build = tmp_path / "build"
    out = build / "compose"
    out.mkdir(parents=True)

    def refused(files: dict, says: str) -> None:
        with pytest.raises(hydrate.HydrateError, match=says):
            hydrate.write_target("compose", files, build)
        assert victim.read_text() == "the operator's own file"
        assert not (out / "compose.yaml").exists() or (out / "compose.yaml").is_symlink()

    (out / "compose.yaml").symlink_to(victim)                       # a linked output file
    refused({"compose.yaml": "x"}, "symbolic link")
    (out / "compose.yaml").unlink()
    (out / "sub").symlink_to(outside, target_is_directory=True)     # a linked folder on the way
    refused({"sub/victim.txt": "x"}, "symbolic link")
    (out / "sub").unlink()
    (out / ".hydrated").symlink_to(victim)                          # a linked manifest
    refused({"compose.yaml": "x"}, "symbolic link")
    (out / ".hydrated").unlink()
    for listed in ("../outside/victim.txt", str(victim), "a/../../outside/victim.txt", "./x", "a//b"):
        (out / ".hydrated").write_text(f"{listed}\n")                # a manifest naming elsewhere
        refused({"compose.yaml": "x"}, "not a path inside")
    for name in ("../escape.txt", "/etc/escape", "a/./b"):
        refused({name: "x"}, "not a path inside")
    (out / ".hydrated").unlink()
    linked = tmp_path / "linked-build"
    linked.symlink_to(build, target_is_directory=True)               # a linked output directory
    with pytest.raises(hydrate.HydrateError, match="symbolic link"):
        hydrate.write_target("compose", {"compose.yaml": "x"}, linked)

    (out / ".hydrated").write_text("old.txt\nnested/old.txt\n")
    for stale in ("old.txt", "nested/old.txt"):
        (out / stale).parent.mkdir(exist_ok=True)
        (out / stale).write_text("stale")
    (out / ".env").write_text("the operator's")
    hydrate.write_target("compose", {"compose.yaml": "x", "console/index.html": "y"}, build)
    assert not (out / "old.txt").exists() and not (out / "nested" / "old.txt").exists()
    assert (out / ".env").read_text() == "the operator's" and victim.read_text() == "the operator's own file"
    assert (out / "compose.yaml").read_text() == "x" and (out / "console" / "index.html").read_text() == "y"
    assert (out / ".hydrated").read_text() == "compose.yaml\nconsole/index.html\n"


def test_a_render_replaces_files_and_follows_no_folder_swapped_after_its_check(tmp_path, monkeypatch):
    """A file of the output tree hard-linked to a file elsewhere shares that file: a render that
    opened it and truncated it would write through the link. It is replaced by a new file: the
    file elsewhere keeps what it held, the output holds the render with the permissions the
    replaced file had, and no temporary file stays behind. A folder on the way swapped for a
    link after every path was checked, just before the writes, redirects no write and no
    removal: the render is refused, and the file elsewhere is as it was."""
    outside = tmp_path / "outside"
    outside.mkdir()
    victim = outside / "victim.txt"
    victim.write_text("the operator's own file")
    build = tmp_path / "build"
    out = build / "compose"
    out.mkdir(parents=True)
    os.link(victim, out / "compose.yaml")                            # a hard link out of the tree
    victim.chmod(0o640)
    hydrate.write_target("compose", {"compose.yaml": "rendered"}, build)
    assert victim.read_text() == "the operator's own file"
    assert (out / "compose.yaml").read_text() == "rendered"
    assert (out / "compose.yaml").stat().st_ino != victim.stat().st_ino
    assert stat.S_IMODE((out / "compose.yaml").stat().st_mode) == 0o640
    assert sorted(p.name for p in out.iterdir()) == [".hydrated", "compose.yaml"]

    checked = hydrate._output_path

    def swapped_after_the_last_check(folder: str, last: str):
        def check(where, name, named_by):
            path = checked(where, name, named_by)
            if name == last:                                         # every path is checked by now
                (out / folder).rmdir()
                (out / folder).symlink_to(outside, target_is_directory=True)
            return path
        return check

    for folder, files, listed in (("sub", {"sub/victim.txt": "rendered"}, "stale.txt"),      # a write
                                  ("gone", {"compose.yaml": "x"}, "gone/victim.txt")):       # a removal
        (out / folder).mkdir()
        (out / ".hydrated").write_text(f"{listed}\n")
        monkeypatch.setattr(hydrate, "_output_path", swapped_after_the_last_check(folder, listed))
        with pytest.raises(hydrate.HydrateError, match="symbolic link"):
            hydrate.write_target("compose", files, build)
        monkeypatch.setattr(hydrate, "_output_path", checked)
        assert victim.read_text() == "the operator's own file", folder
        (out / folder).unlink()


# ========================================================================== compose
def test_compose_hydrates_one_host_with_the_same_relay_config(build):
    compose = build / "compose"
    assert {p.name for p in compose.iterdir()} == {"compose.yaml", "Caddyfile", "relay.yaml", ".env.example", ".hydrated"}
    stack = (compose / "compose.yaml").read_text()
    for line in (f"image: {hydrate.NCLI_IMAGE}", 'user: "65532:65532"', "read_only: true", "cap_drop: [ALL]",
                 'security_opt: ["no-new-privileges:true"]', 'cpus: "2"', "memory: 4G",
                 "NCLI_NIP11_URL: wss://${RELAY_HOST:?Set RELAY_HOST}", 'ports: ["80:80", "443:443"]'):
        assert line in stack, line
    relay_service = stack.split("  relay:\n", 1)[1].split("\nvolumes:", 1)[0]
    assert "ports:" not in relay_service.replace("# No `ports:`", "")
    env = (compose / ".env.example").read_text()
    assert f"RELAY_HOST={RELAY_HOST}\n" in env and "RELAY_SIGNING_KEY=\n" in env
    shared = (compose / "relay.yaml").read_text()
    assert shared == (build / "kubernetes" / "relay.yaml").read_text()
    for line in ('name: "Private campaign relay"', "auth_required: true", "membership_required: true",
                 "inviteMaxUses: 1", "memberClaims: true", "create: [members]", "pendingJoins: true",
                 "moderationLog: true", "recipientOnlyKinds: [1059, 4410, 4411]", "homepage: true",
                 "perPubkey: {events: 60, per: 1m, burst: 60}", "perPubkey: {events: 300, per: 1m, burst: 150}",
                 "maxBlobBytes: 104857600",
                 "maxUploadsPerSigner: 2", "membersOnly: {upload: true, download: true}"):
        assert line in shared, line


def test_member_claims_is_a_setting_and_a_configuration_from_before_it_keeps_true(tmp_path):
    """`member_claims` chooses whether every member mints invite codes. A configuration written
    before it was a setting has none, and renders what the relay always did; no Kubernetes or
    Compose relay names a role of its own."""
    data = example_dict()
    assert data["member_claims"] is True, "the example keeps what the relay always did"
    path = tmp_path / "relay.local.toml"
    for value, said in ((True, "  memberClaims: true\n"), (False, "  memberClaims: false\n")):
        path.write_text(dump_toml({**data, "member_claims": value}))
        for render in (hydrate.compose_files, hydrate.kubernetes_files):
            relay = render(hydrate.load_config(path))["relay.yaml"]
            assert said in relay and relay_settings(relay)["membership.memberClaims"] is value
            assert "roles:" not in relay.split("membership:")[1].split("groups:")[0]
    path.write_text(dump_toml({key: value for key, value in data.items() if key != "member_claims"}))
    assert hydrate.load_config(path)["relay"]["member_claims"] is True
    assert "  memberClaims: true\n" in hydrate.compose_files(hydrate.load_config(path))["relay.yaml"]
    path.write_text(dump_toml({**data, "member_claims": "false"}))
    with pytest.raises(hydrate.ConfigError, match="member_claims must be true or false"):
        hydrate.load_config(path)


def test_relay_yaml_turns_on_self_service_invites_groups_and_recipient_only_kinds(build):
    settings = relay_settings((build / "compose" / "relay.yaml").read_text())
    assert settings["membership.memberClaims"] is True, "members mint invites over REQ kind 28935"
    assert settings["membership.inviteMaxUses"] == 1 and settings["membership.inviteTTL"] == "168h"
    assert settings["groups.create"] == ["members"]
    assert settings["groups.pendingJoins"] is True and settings["groups.moderationLog"] is True
    assert settings["groups.roles.admin"] == [9000, 9001, 9002, 9005, 9008, 9009, 9010]
    assert settings["recipientOnlyKinds"] == [1059, 4410, 4411]
    assert settings["homepage"] is True, "the edges route GET / to the relay for a browser"
    assert settings["nip11.limitation.auth_required"] is True
    assert settings["nip11.limitation.membership_required"] is True


# ============================================================ the pinned ncli release
def docker_problem() -> str | None:
    """Why the pinned ncli image cannot run here, or None when a Docker daemon answers."""
    if shutil.which("docker") is None:
        return "docker is not installed: the pinned ncli release runs in its container image"
    done = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True,
                          check=False)
    if done.returncode != 0 or not done.stdout.strip():
        return f"no Docker daemon answers (docker info: {(done.stderr or done.stdout).strip()[:300]}); set DOCKER_HOST"
    return None


# The image's own shell writes the hydrated file inside the container, so no host path has
# to be shared with the Docker VM. The relay runs as it does in compose.yaml: UID 65532, a
# read-only root, and a writable data directory.
_NCLI_ENTRY = 'printf "%s" "$RELAY_YAML" > /tmp/relay.yaml && exec ncli relay --config /tmp/relay.yaml "$@"'
NCLI_CONFIG_IN_CONTAINER = "/tmp/relay.yaml"


def ncli_argv(*docker_args: str, ncli_args: tuple[str, ...] = (), nip11_url: str = f"wss://{RELAY_HOST}") -> list[str]:
    return ["docker", "run", "--user", "65532:65532", "--read-only", "--tmpfs", "/tmp",
            "--tmpfs", "/app/ncli/data:uid=65532,gid=65532", "-e", "RELAY_YAML", "-e", "NCLI_NIP11_PRIVKEY",
            "-e", f"NCLI_NIP11_URL={nip11_url}", "-e", "HOME=/app/ncli/data", *docker_args,
            "--entrypoint", "/bin/sh", hydrate.NCLI_IMAGE, "-c", _NCLI_ENTRY, "ncli", *ncli_args]


def ncli_env(relay_yaml: str) -> dict[str, str]:
    """The relay.yaml and a throwaway relay key, handed to docker through its environment."""
    return {**os.environ, "RELAY_YAML": relay_yaml, "NCLI_NIP11_PRIVKEY": os.urandom(32).hex()}


def ncli_check(relay_yaml: str, nip11_url: str = f"wss://{RELAY_HOST}") -> subprocess.CompletedProcess:
    return subprocess.run(ncli_argv("--rm", ncli_args=("--check", "--json"), nip11_url=nip11_url),
                          env=ncli_env(relay_yaml), capture_output=True, text=True, check=False)


def test_the_pinned_ncli_accepts_the_hydrated_relay_yaml(build, private_ws, path_ws):
    problem = docker_problem()
    if problem is not None:
        pytest.skip(problem)
    for config, url in ((build / "compose" / "relay.yaml", f"wss://{RELAY_HOST}"),
                        (private_ws / ".build" / "kubernetes" / "relay.yaml", f"wss://{PRIVATE['relay_host']}"),
                        (path_ws / ".build" / "kubernetes" / "relay.yaml", WIRE_URL)):
        done = ncli_check(config.read_text(), url)
        assert done.returncode == 0, f"ncli --check refuses {config}:\n{done.stdout}\n{done.stderr}"
        report = json.loads(done.stdout[done.stdout.index("{\n"):])
        assert report["ok"] is True and report["warnings"] == [], report
    # The controls: the same check refuses a key the release does not know, so its OK means
    # something, here for the two keys a relay_path sets as well. (Not by a change of case:
    # the release reads its keys case-blind, and takes publicUrl for publicURL.)
    for known, typo, named in (("  memberClaims: true", "  memberClaim: true", "membership.memberClaim"),
                               ("  publicURL:", "  publicURLs:", "blossom.publicURLs"),
                               ("\nhomepage:", "\nhomepages:", "homepages")):
        relay_yaml = (path_ws / ".build" / "compose" / "relay.yaml").read_text()
        assert relay_yaml.count(known) == 1, known
        refused = ncli_check(relay_yaml.replace(known, typo), WIRE_URL)
        assert refused.returncode != 0 and f"unknown config key: {named}" in refused.stdout + refused.stderr, named


@pytest.fixture(scope="session")
def console_server(console_ws):
    """The pinned console image serving the hydrated console as console.yaml runs it: its
    own command, UID 101, a read-only root with /tmp the only writable path, no
    capabilities, and the two files mounted read-only where the ConfigMap puts them."""
    problem = docker_problem()
    if problem is not None:
        pytest.skip(problem)
    k8s = console_build(console_ws)
    command = json.loads(re.search(r"command: (\[.*\])", (k8s / "console.yaml").read_text()).group(1))
    tag = os.urandom(4).hex()
    name, mounts = f"nostr-relay-deploy-console-{tag}", {"/etc/console": "nginx.conf", "/srv/console": "index.html"}
    volumes = {mount: f"nostr-relay-deploy-console-{tag}{mount.replace('/', '-')}" for mount in mounts}
    try:
        for mount, volume in volumes.items():
            subprocess.run(["docker", "volume", "create", volume], capture_output=True, check=True)
            subprocess.run(["docker", "run", "-i", "--rm", "--user", "0", "-v", f"{volume}:/dst", "--entrypoint", "sh",
                            hydrate.CONSOLE_IMAGE, "-c", f"cat > /dst/{mounts[mount]}"],
                           input=(k8s / "console" / mounts[mount]).read_bytes(), capture_output=True, check=True)
        started = subprocess.run(
            ["docker", "run", "-d", "--name", name, "--read-only", "--tmpfs", "/tmp:uid=101,gid=101",
             "--user", "101:101", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
             *(arg for mount, volume in volumes.items() for arg in ("-v", f"{volume}:{mount}:ro")),
             "-p", f"127.0.0.1::{hydrate.CONSOLE_PORT}", hydrate.CONSOLE_IMAGE, *command],
            capture_output=True, text=True, check=False)
        if started.returncode != 0:
            pytest.fail(f"docker run of the pinned console image failed:\n{started.stderr}")
        mapped = subprocess.run(["docker", "port", name, f"{hydrate.CONSOLE_PORT}/tcp"], capture_output=True,
                                text=True, check=True).stdout.splitlines()[0]
        origin = f"http://127.0.0.1:{mapped.rsplit(':', 1)[1]}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        while True:
            running = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name], capture_output=True,
                                     text=True, check=False).stdout.strip()
            if running != "true":
                logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True, check=False)
                pytest.fail(f"the console stopped before it served:\n{logs.stdout[-3000:]}{logs.stderr[-3000:]}")
            try:
                opener.open(origin + "/").close()
                break
            except (ConnectionError, urllib.error.URLError):
                time.sleep(0.1)                 # not listening yet; the container is still running
        yield name, origin
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
        subprocess.run(["docker", "volume", "rm", *volumes.values()], capture_output=True, check=False)


def _get(origin: str, method: str, path: str, headers: dict[str, str] | None = None):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(origin + path, method=method, headers=headers or {})
    try:
        with opener.open(request) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


# What nginx sends with the page besides its policy.
CONSOLE_HEADERS = {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache",
                   "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"}


def test_the_pinned_console_image_serves_the_page_under_its_policy(console_server, console_ws):
    name, origin = console_server
    k8s = console_build(console_ws)
    page = (k8s / "console" / "index.html").read_bytes()
    policy = re.search(r'add_header Content-Security-Policy "([^"]+)" always;',
                       (k8s / "console" / "nginx.conf").read_text()).group(1)
    for method in ("GET", "HEAD"):
        for path in ("/", *CONSOLE_PATHS):
            status, headers, body = _get(origin, method, path, {"Accept": "text/html"})
            assert (status, body) == (200, page if method == "GET" else b""), (method, path)
            assert headers["Content-Security-Policy"] == policy
            for header, value in CONSOLE_HEADERS.items():
                assert headers[header] == value, (method, path, header)
    for path in ("/index.html", "/nginx.conf", "/joined", "/JOIN/", "/join/index.html", "/docs/index.html", "/abouts",
                 "/managed/index.html", "/managers", "/mcp", "/openapi.json", f"/{SHA}", "/.well-known/nostr.json"):
        assert _get(origin, "GET", path)[0] == 404, path
    hydrate.verify_console(hydrate.load_config(console_ws / "relay.with-console.local.toml"), origin)
    logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True, check=False)
    assert "[emerg]" not in logs.stderr and "Read-only file system" not in logs.stderr, logs.stderr[-2000:]


def test_verify_finds_the_web_console_or_says_what_answers_instead(console_ws):
    """--verify's console check against a stand-in server; the pinned console image itself is
    verified in test_the_pinned_console_image_serves_the_page_under_its_policy."""
    cfg = hydrate.load_config(console_ws / "relay.with-console.local.toml")
    k8s = console_build(console_ws)
    page = (k8s / "console" / "index.html").read_bytes()
    policy = re.search(r'add_header Content-Security-Policy "([^"]+)" always;',
                       (k8s / "console" / "nginx.conf").read_text()).group(1)

    def serve(body: bytes, policy: str):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Security-Policy", policy)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    server = serve(page, policy)
    try:
        hydrate.verify_console(cfg, f"http://127.0.0.1:{server.server_address[1]}")
    finally:
        server.shutdown()
    for body, wrong, said in ((b"<!doctype html><title>relay</title>", "default-src 'none'", "is not the Web Console"),
                              (page, "default-src 'none'", "does not admit the page's own script")):
        server = serve(body, wrong)
        try:
            with pytest.raises(hydrate.VerifyError, match=said):
                hydrate.verify_console(cfg, f"http://127.0.0.1:{server.server_address[1]}")
        finally:
            server.shutdown()


def test_verify_asks_the_relay_and_its_console_under_the_path(hosted_ws, path_ws):
    """Under a relay_path, --verify asks for NIP-11 at https://<relay_host><relay_path>, and for
    the console at the path and its join path, which the edges route; a stand-in server records
    what is asked (the routes themselves are held above, and through Caddy)."""
    assert hydrate.nip11_url(hydrate.load_config(path_ws / "relay.local.toml")) == f"https://{RELAY_HOST}{WIRE}"
    cfg = hydrate.load_config(hosted_ws / "relay.local.toml")
    k8s = hosted_ws / ".build" / "kubernetes"
    page = (k8s / "console" / "index.html").read_bytes()
    policy = re.search(r'add_header Content-Security-Policy "([^"]+)" always;',
                       (k8s / "console" / "nginx.conf").read_text()).group(1)
    asked = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", policy)
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        hydrate.verify_console(cfg, f"http://127.0.0.1:{server.server_address[1]}")
    finally:
        server.shutdown()
    assert asked == [WIRE, f"{WIRE}/join/"]


def test_verify_reads_the_console_deployment_rollout(tmp_path, monkeypatch, capsys):
    """--verify on a relay with the Web Console also reads its Deployment, through kubectl
    (stood in for here: the real-contact path is an operator's --verify after an apply)."""
    config = tmp_path / "relay.local.toml"
    config.write_text(dump_toml(private_config(kubernetes={"web_console": True})))
    cfg = hydrate.load_config(config)
    sts = {"status": {"readyReplicas": 1, "updateRevision": "r1"}}
    pod = {"metadata": {"labels": {"controller-revision-hash": "r1"}}}

    def run(deployment):
        def kubectl(argv):
            kind = argv[argv.index("get") + 1]
            return json.dumps({"statefulset": sts, "pod": pod, "deployment": deployment}[kind])
        monkeypatch.setattr(hydrate, "run_kubectl", kubectl)
        hydrate.verify_rollout(cfg)
        return capsys.readouterr().out

    rolled = {"metadata": {"generation": 2}, "spec": {"replicas": 1},
              "status": {"observedGeneration": 2, "updatedReplicas": 1, "availableReplicas": 1}}
    assert f"console: deployment/{hydrate.CONSOLE_NAME} serves the applied revision (1/1 available)" in run(rolled)
    rolling = {**rolled, "status": {**rolled["status"], "observedGeneration": 1}}
    assert "console rollout IN PROGRESS" in run(rolling)
    with pytest.raises(hydrate.VerifyError, match="has no available replica"):
        run({**rolled, "status": {"availableReplicas": 0}})


def csp_of(nginx_conf: str) -> dict[str, str]:
    policy = re.search(r'add_header Content-Security-Policy "([^"]*)" always;', nginx_conf).group(1)
    return dict(part.strip().split(" ", 1) for part in policy.split(";"))


class _Collect(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags: list[tuple[str, dict]] = []
        self.style = ""
        self._in_style = False

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        self._in_style = tag == "style"

    def handle_endtag(self, tag):
        self._in_style = False if tag == "style" else self._in_style

    def handle_data(self, data):
        if self._in_style:
            self.style += data


# The console's connect-src: its own origin, and any wss: relay and ws: on this machine, for the Org
# viewer. Nothing else over HTTP unless [console] extra_script names it.
VIEWER_CONNECT = "'self' wss: ws://localhost:* ws://127.0.0.1:*"


def sha256_source(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


# ================================================================ edge-route parity
SHA = "ab" * 32
OTHER_HOST = "evil.example.org"
# `GET` and `HEAD /` are one route on both edges, whatever the headers: the relay behind it
# tells a WebSocket, a NIP-11 client and a browser apart. Every other path stays shut, but
# `/join` and `/join/`, where nostr-mailbox's invite links point, and the console's own
# `/docs`, `/managed` and `/about` pages are CONSOLE_ONLY: the IngressRoute sends them to the Web
# Console where `kubernetes.web_console = true`, and keeps them shut otherwise, as the Caddyfile does.
# Under a relay_path only the join paths are (PATH_PROBES): the hosted page there has no reading tabs.
# The pinned ncli has no page there (test_the_pinned_ncli_has_no_page_where_invite_links_point
# holds that against the image), so neither edge forwards them to a 404. The signup gateway's
# paths (/mcp, /openapi.json, /.well-known/oauth-protected-resource) stay shut: these
# templates route nothing to a gateway.
CONSOLE_ONLY = "console only"
JOIN_PATHS = ("/join", "/join/")
READING_PATHS = ("/docs", "/docs/", "/managed", "/managed/", "/about", "/about/")
CONSOLE_PATHS = (*JOIN_PATHS, *READING_PATHS)
PROBES = [
    ("websocket upgrade", "GET", "/", {"Upgrade": "websocket", "Connection": "Upgrade"}, None, True),
    ("NIP-11", "GET", "/", {"Accept": "application/nostr+json"}, None, True),
    ("plain GET /", "GET", "/", {}, None, True),
    ("browser GET /", "GET", "/", {"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}, None, True),
    ("browser HEAD /", "HEAD", "/", {"Accept": "text/html"}, None, True),
    ("NIP-11 inside a list Accept", "GET", "/", {"Accept": "application/nostr+json, */*"}, None, True),
    ("upgrade spelt WebSocket", "GET", "/", {"Upgrade": "WebSocket", "Connection": "Upgrade"}, None, True),
    ("POST / with upgrade", "POST", "/", {"Upgrade": "websocket"}, None, False),
    ("PUT /", "PUT", "/", {}, None, False),
    ("HEAD / NIP-11", "HEAD", "/", {"Accept": "application/nostr+json"}, None, True),
    ("CORS preflight", "OPTIONS", "/", {"Access-Control-Request-Method": "GET"}, None, False),
    ("the page under another name", "GET", "/index.html", {"Accept": "text/html"}, None, False),
    ("the ncli page's assets", "GET", "/_home/assets/home.js", {}, None, False),
    ("upload", "PUT", "/upload", {}, None, True),
    ("media upload", "PUT", "/media/upload", {}, None, True),
    ("POST upload", "POST", "/upload", {}, None, False),
    ("GET upload", "GET", "/upload", {}, None, False),
    ("upload subpath", "PUT", "/upload/x", {}, None, False),
    ("blob GET", "GET", f"/{SHA}", {}, None, True),
    ("blob HEAD", "HEAD", f"/{SHA}", {}, None, True),
    ("media blob with extension", "GET", f"/media/{SHA}.pdf", {}, None, True),
    ("media blob HEAD", "HEAD", f"/media/{SHA}", {}, None, True),
    ("blob DELETE", "DELETE", f"/{SHA}", {}, None, False),
    ("blob PUT", "PUT", f"/{SHA}", {}, None, False),
    ("uppercase hash", "GET", f"/{SHA.upper()}", {}, None, False),
    ("short hash", "GET", f"/{SHA[:-1]}", {}, None, False),
    ("nine-letter extension", "GET", f"/{SHA}.abcdefghi", {}, None, False),
    ("uppercase extension", "GET", f"/{SHA}.PDF", {}, None, False),
    ("blob subpath", "GET", f"/media/{SHA}/x", {}, None, False),
    ("other prefix", "GET", f"/files/{SHA}", {}, None, False),
    ("admin listener", "GET", "/admin", {}, None, False),
    ("metrics", "GET", "/metrics", {}, None, False),
    ("an admin API without a token", "GET", "/_admin/members", {}, None, False),
    ("upgrade on another host", "GET", "/", {"Upgrade": "websocket"}, OTHER_HOST, False),
    ("NIP-11 on another host", "GET", "/", {"Accept": "application/nostr+json"}, OTHER_HOST, False),
    ("the page on another host", "GET", "/", {"Accept": "text/html"}, OTHER_HOST, False),
    ("blob on another host", "GET", f"/{SHA}", {}, OTHER_HOST, False),
    ("documentation", "GET", "/docs", {"Accept": "text/html"}, None, CONSOLE_ONLY),
    ("documentation with a slash", "GET", "/docs/", {"Accept": "text/html"}, None, CONSOLE_ONLY),
    ("about page HEAD", "HEAD", "/about", {}, None, CONSOLE_ONLY),
    ("about page with a slash", "GET", "/about/", {"Accept": "text/html"}, None, CONSOLE_ONLY),
    ("under the documentation", "GET", "/docs/index.html", {"Accept": "text/html"}, None, False),
    ("a path that starts like about", "GET", "/abouts", {"Accept": "text/html"}, None, False),
    ("POST to the about page", "POST", "/about", {}, None, False),
    ("the about page on another host", "GET", "/about/", {"Accept": "text/html"}, OTHER_HOST, False),
    ("managed page", "GET", "/managed", {"Accept": "text/html"}, None, CONSOLE_ONLY),
    ("managed page with a slash", "GET", "/managed/", {"Accept": "text/html"}, None, CONSOLE_ONLY),
    ("managed page HEAD", "HEAD", "/managed/", {}, None, CONSOLE_ONLY),
    ("under the managed page", "GET", "/managed/index.html", {"Accept": "text/html"}, None, False),
    ("a path that starts like managed", "GET", "/managers", {"Accept": "text/html"}, None, False),
    ("the managed page in capitals", "GET", "/Managed", {"Accept": "text/html"}, None, False),
    ("POST to the managed page", "POST", "/managed", {}, None, False),
    ("the managed page on another host", "GET", "/managed", {"Accept": "text/html"}, OTHER_HOST, False),
    ("invite link page", "GET", "/join", {"Accept": "text/html"}, None, CONSOLE_ONLY),
    ("invite link page with a slash", "GET", "/join/", {"Accept": "text/html"}, None, CONSOLE_ONLY),
    ("invite link page HEAD", "HEAD", "/join/", {}, None, CONSOLE_ONLY),
    ("invite link page asked for NIP-11", "GET", "/join", {"Accept": "application/nostr+json"}, None, CONSOLE_ONLY),
    ("upgrade at the invite link page", "GET", "/join/", {"Upgrade": "websocket", "Connection": "Upgrade"}, None,
     CONSOLE_ONLY),
    ("POST to the invite link page", "POST", "/join/", {}, None, False),
    ("under the invite link page", "GET", "/join/index.html", {}, None, False),
    ("a path that starts like join", "GET", "/joined", {}, None, False),
    ("the invite link page in capitals", "GET", "/JOIN/", {}, None, False),
    ("the invite link page on another host", "GET", "/join/", {"Accept": "text/html"}, OTHER_HOST, False),
    ("MCP Streamable HTTP", "POST", "/mcp", {"Content-Type": "application/json"}, None, False),
    ("OpenAPI document", "GET", "/openapi.json", {}, None, False),
    ("a path under /mcp", "POST", "/mcp/s/", {}, None, False),
    ("a deeper path under /mcp", "POST", "/mcp/s/abc", {}, None, False),
    ("protected resource metadata", "GET", "/.well-known/oauth-protected-resource", {}, None, False),
    ("another well-known document", "GET", "/.well-known/nostr.json", {}, None, False),
]


def _header(headers: dict[str, str], name: str) -> str | None:
    return next((v for k, v in headers.items() if k.lower() == name.lower()), None)


class Routed(NamedTuple):
    """Where an edge sends a request: the backend ("relay" or "console"), the path that backend
    receives once the edge has rewritten it, and the response headers the edge sets over the
    backend's own."""
    backend: str
    path: str
    headers: dict[str, str]


# The backends, by the name each edge gives them.
BACKENDS = {"relay:5500": "relay", f"{hydrate.STATEFULSET_NAME}:5500": "relay", hydrate.SINGLE_UPSTREAM: "relay",
            f"{hydrate.CONSOLE_NAME}:{hydrate.CONSOLE_PORT}": "console"}
# The paths ncli answers at (relay.yaml keeps its default uploadPaths and blobPrefix): its root,
# its two upload paths and its blobs.
NCLI_ROOT_PATHS = ("/", "/upload", "/media/upload")
BLOB = re.compile(r"/(media/)?[0-9a-f]{64}([.][a-z0-9]{1,8})?")
NO_STORE = {"Cache-Control": hydrate.BLOB_CACHE_CONTROL}
HSTS = {"Strict-Transport-Security": "max-age=31536000"}


def _stripped(path: str, prefix: str, edge: str) -> str:
    """`path` without `prefix`, which a route only strips from a path it matched below it. An
    empty result is refused: what each proxy makes of one is not what these routes rely on (they
    set the root's path to `/` instead)."""
    if not path.startswith(prefix):
        return path
    rest = path[len(prefix):]
    assert rest.startswith("/"), f"{edge} would strip {prefix!r} from {path!r} and leave {rest!r}"
    return rest


def caddy_route(caddyfile: str, host: str, method: str, path: str, headers: dict[str, str], *,
                site: str = "{$RELAY_HOST}", backend: str = "relay:5500") -> Routed | None:
    """Evaluate the hydrated Caddyfile: named matchers, then the first `handle` block whose
    matcher matches, its directives applied in Caddy's own order (rewrite, uri, request_header,
    header, reverse_proxy or respond). Caddy 2's `path` matcher ignores case (caddy:2-alpine,
    2.11.9, answers PUT /UPLOAD from the relay) and its regular expressions do not. `site` is the
    one site it serves and `backend` the relay it proxies to: the compose target's, or the single
    container's (a port with no host name, which answers whatever host its platform sends it,
    after global options that turn Caddy's admin API and certificates off)."""
    lines = [ln.strip() for ln in caddyfile.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if lines[0] == "{":
        assert site != "{$RELAY_HOST}" and lines[1:4] == ["admin off", "auto_https off", "}"], lines[:4]
        lines = lines[4:]
    assert lines[0] == f"{site} {{", f"one site block, for {site} only"
    site_headers = {}
    matchers: dict[str, list[list[str]]] = {}
    handles: list[tuple[str | None, list[list[str]]]] = []
    state = None
    for line in lines[1:]:
        if line == "}":
            state = None
        elif line.startswith("@") and line.endswith("{"):
            state = ("matcher", line[1:-1].strip())
            matchers[state[1]] = []
        elif line.startswith("handle") and line.endswith("{"):
            name = line[len("handle"):-1].strip()
            handles.append((name[1:] if name else None, []))
            state = ("handle",)
        elif state and state[0] == "matcher":
            matchers[state[1]].append(shlex.split(line))
        elif state and state[0] == "handle":
            handles[-1][1].append(shlex.split(line))
        elif line.startswith("header "):
            _, field, value = shlex.split(line)
            assert field.startswith(">"), "only a deferred response header"
            site_headers[field[1:]] = value
        else:
            raise AssertionError(f"unknown site directive: {line}")
    if site == "{$RELAY_HOST}" and host != RELAY_HOST:
        return None

    def match(conditions: list[list[str]]) -> bool:
        for kind, *args in conditions:
            if kind == "path":
                assert not any("*" in a for a in args)
                ok = path.lower() in [a.lower() for a in args]
            elif kind == "method":
                ok = method in args
            elif kind == "header":
                assert len(args) == 2 and "*" not in args[1]
                ok = _header(headers, args[0]) == args[1]
            elif kind == "header_regexp":                   # Go's RE2; (?i) means the same in Python
                assert len(args) == 2
                value = _header(headers, args[0])
                ok = value is not None and re.search(args[1], value) is not None
            elif kind == "path_regexp":
                ok = re.search(args[0], path) is not None
            else:
                raise AssertionError(f"this evaluator does not know the Caddy matcher {kind!r}")
            if not ok:
                return False
        return True

    order = ("rewrite", "uri", "request_header", "header", "reverse_proxy", "respond")
    for name, directives in handles:
        if name is not None and not match(matchers[name]):
            continue
        unknown = [d[0] for d in directives if d[0] not in order]
        assert not unknown, f"this evaluator does not know the Caddy directive(s) {unknown}"
        upstream, overrides = path, site_headers.copy()
        for directive in sorted(directives, key=lambda d: order.index(d[0])):
            kind, *args = directive
            if kind == "rewrite":
                assert len(args) == 1 and "?" not in args[0], directive     # the path only; the query stays
                upstream = args[0]
            elif kind == "uri":
                assert args[0] == "strip_prefix" and len(args) == 2, directive
                upstream = _stripped(upstream, args[1], "Caddy")
            elif kind == "request_header":
                # The one request header an edge sets: a health check arrives as a NIP-11 request.
                assert args == ["Accept", hydrate.NIP11_TYPE] and upstream == "/", directive
            elif kind == "header":
                assert len(args) == 2 and args[0].startswith(">"), f"only a deferred set (>Field value): {directive}"
                overrides[args[0][1:]] = args[1]
            elif kind == "reverse_proxy":
                assert args == [backend], directive
                return Routed(BACKENDS[args[0]], upstream, overrides)
            else:
                assert args == ["404"], directive
                return None
        raise AssertionError(f"handle {name} ends in neither reverse_proxy nor respond")
    return None


_TRAEFIK_CALL = re.compile(r"([A-Za-z]+)\(((?:\s*`[^`]*`\s*,?)*)\)")
_TRAEFIK_ROUTE = re.compile(r"- match: '(.*)'\n\s+kind: Rule\n\s+priority: (\d+)\n"
                            r"\s+services: \[\{ name: (\S+), port: (\d+) \}\](?:\n\s+middlewares: \[(.*)\])?")


def traefik_middlewares(ingressroute: str) -> dict[str, tuple[str, object]]:
    """The Middlewares ingressroute.yaml defines, by name: ("replacePath", path),
    ("stripPrefix", [prefixes]) or ("headers", {response header: value}). Each sits in the
    IngressRoute's namespace, where its routes name it."""
    docs = ingressroute.split("\n---\n")
    namespace = re.search(r"kind: IngressRoute\nmetadata: \{ name: \S+, namespace: (\S+) \}", docs[0]).group(1)
    found = {}
    for doc in docs[1:]:
        assert "\nkind: Middleware\n" in doc, doc
        name, where = re.search(r"\nmetadata: \{ name: (\S+), namespace: (\S+) \}\n", doc).groups()
        assert where == namespace, f"Middleware {name} is in {where}, its IngressRoute in {namespace}"
        spec = doc.split("\nspec:\n", 1)[1]
        kinds = re.findall(r"^  (\w+):", spec, re.MULTILINE)
        assert len(kinds) == 1, f"one kind of middleware per Middleware: {name} has {kinds}"
        if kinds == ["replacePath"]:
            found[name] = ("replacePath", json.loads(re.fullmatch(r'  replacePath: \{ path: (".*") \}\n?', spec).group(1)))
        elif kinds == ["stripPrefix"]:
            found[name] = ("stripPrefix", json.loads(re.fullmatch(r"  stripPrefix: \{ prefixes: (\[.*\]) \}\n?", spec).group(1)))
        elif kinds == ["headers"]:
            fields = re.fullmatch(r"  headers:\n    customResponseHeaders: \{ ([\w-]+): (\".*\") \}\n?", spec)
            assert fields, f"only customResponseHeaders, one field: {spec!r}"
            found[name] = ("headers", {fields.group(1): json.loads(fields.group(2))})
        else:
            raise AssertionError(f"this evaluator does not know the Traefik middleware {kinds[0]!r}")
    return found


def traefik_route(ingressroute: str, host: str, method: str, path: str, headers: dict[str, str]) -> Routed | None:
    """Evaluate the hydrated IngressRoute's match rules (Traefik v3 rule syntax) and the
    Middlewares its matching route names, in order: where the request goes, with the path
    it arrives at and the response headers set over the backend's own; or None. Every route
    has the same priority, so no two rules may match one request: the order Traefik would
    pick is never what decides."""
    routes = _TRAEFIK_ROUTE.findall(ingressroute)
    assert len(routes) == len(re.findall(r"- match: ", ingressroute)) and len({r[1] for r in routes}) == 1
    middlewares = traefik_middlewares(ingressroute)

    def evaluate(rule: str) -> bool:
        tokens, at = [], 0
        while at < len(rule):
            if rule[at].isspace():
                at += 1
            elif rule.startswith(("&&", "||"), at):
                tokens.append(rule[at:at + 2])
                at += 2
            elif rule[at] in "()!":
                tokens.append(rule[at])
                at += 1
            else:
                m = _TRAEFIK_CALL.match(rule, at)
                assert m, f"cannot parse the Traefik rule at {rule[at:]!r}"
                tokens.append((m.group(1), re.findall(r"`([^`]*)`", m.group(2))))
                at = m.end()

        def call(name: str, args: list[str]) -> bool:
            if name == "Host":
                return host.lower() == args[0].lower()
            if name == "Path":
                return path == args[0]
            if name == "Method":
                return method == args[0]
            if name == "Header":
                return _header(headers, args[0]) == args[1]
            if name == "HeaderRegexp":                      # Go's RE2; (?i) and \+ mean the same in Python
                value = _header(headers, args[0])
                return value is not None and re.search(args[1], value) is not None
            if name == "PathRegexp":
                return re.search(args[0], path) is not None
            raise AssertionError(f"this evaluator does not know the Traefik matcher {name!r}")

        def either(i):
            value, i = both(i)
            while i < len(tokens) and tokens[i] == "||":
                other, i = both(i + 1)
                value = value or other
            return value, i

        def both(i):
            value, i = negation(i)
            while i < len(tokens) and tokens[i] == "&&":
                other, i = negation(i + 1)
                value = value and other
            return value, i

        def negation(i):
            if tokens[i] == "!":
                value, i = negation(i + 1)
                return not value, i
            if tokens[i] == "(":
                value, i = either(i + 1)
                assert tokens[i] == ")"
                return value, i + 1
            return call(*tokens[i]), i + 1

        value, end = either(0)
        assert end == len(tokens)
        return value

    matched = [route for route in routes if evaluate(route[0])]
    assert len(matched) <= 1, f"two routes match {method} {path} {headers}: {matched}"
    if not matched:
        return None
    _, _, name, port, named = matched[0]
    upstream, overrides = path, {}
    for middleware in re.findall(r"\{ name: (\S+) \}", named or ""):
        kind, value = middlewares[json.loads(middleware)]
        if kind == "replacePath":
            upstream = value
        elif kind == "stripPrefix":
            for prefix in value:
                if upstream.startswith(prefix):
                    upstream = _stripped(upstream, prefix, "Traefik")
                    break
        else:
            overrides.update(value)
    return Routed(BACKENDS[f"{name}:{port}"], upstream, overrides)


def traefik_service(ingressroute: str, host: str, method: str, path: str, headers: dict[str, str]) -> str | None:
    routed = traefik_route(ingressroute, host, method, path, headers)
    return routed.backend if routed else None


def _wire_or_nip11(method: str, headers: dict[str, str]) -> bool:
    upgrade = method == "GET" and (_header(headers, "Upgrade") or "").lower() == "websocket"
    return upgrade or (method in ("GET", "HEAD") and "application/nostr+json" in (_header(headers, "Accept") or "").lower())


def expected_route(method: str, path: str, headers: dict[str, str], admitted, *, console: bool,
                   base: str = "") -> Routed | None:
    """Where a probe of PROBES (or PATH_PROBES, under `base`) arrives: nowhere when it is not
    admitted, the console for CONSOLE_ONLY (with the console only), and otherwise the relay, at
    the probe's path with `base` taken off (`/` for `base` itself), a blob with NO_STORE. With the
    console, a browser at the root (`/` without a base) is the console's: the wire, NIP-11 (and
    its 400 for a list of types), uploads and blobs reach the relay."""
    if admitted is False:
        return None
    upstream = "/" if path == (base or "/") else path[len(base):]
    response = {} if base else HSTS
    if admitted == CONSOLE_ONLY:
        return Routed("console", upstream, response) if console else None
    if console and upstream == "/" and not _wire_or_nip11(method, headers):
        return Routed("console", upstream, response)
    return Routed("relay", upstream, response | NO_STORE if BLOB.fullmatch(upstream) else response)


def _assert_routed(routed: Routed | None, *, shared: bool = False) -> None:
    """A request the relay receives is for a path ncli answers, and a blob it sends back leaves
    the edge private and unstored; the console serves its own paths and nothing else."""
    if routed is None:
        return
    response = {} if shared else HSTS
    if routed.backend == "console":
        assert routed.path in ("/", *CONSOLE_PATHS) and routed.headers == response, routed
    elif BLOB.fullmatch(routed.path):
        assert routed.headers == response | NO_STORE, routed
    else:
        assert routed.path in NCLI_ROOT_PATHS and routed.headers == response, routed


@pytest.mark.parametrize("name, method, path, headers, host, admitted", PROBES, ids=[p[0] for p in PROBES])
def test_caddy_and_traefik_admit_the_same_routes(build, name, method, path, headers, host, admitted):
    host = host or RELAY_HOST
    ingressroute = (build / "kubernetes" / "ingressroute.yaml").read_text()
    assert len(re.findall(r"- match: '(.*)'", ingressroute)) == 3
    caddy = caddy_route((build / "compose" / "Caddyfile").read_text(), host, method, path, headers)
    traefik = traefik_route(ingressroute, host, method, path, headers)
    assert caddy == traefik == expected_route(method, path, headers, admitted, console=False)
    _assert_routed(caddy)


def single_files(**changes) -> dict[str, str]:
    """The single container's two files (render/), rendered as its start renders them: the
    example's relay settings with member claims off, and `changes` over them."""
    example = hydrate.load_config(hydrate.EXAMPLE_CONFIG, targets=[])["relay"]
    cfg = hydrate.parse_config({**example, "member_claims": False, **changes, "hygiene": {"forbidden_tokens": []}},
                               Path("the environment"), targets=[])
    return hydrate.single_container_files(cfg)


def single_route(method: str, path: str, headers: dict[str, str]) -> Routed | None:
    return caddy_route(single_files()["Caddyfile"], RELAY_HOST, method, path, headers, site=hydrate.SINGLE_LISTENER,
                       backend=hydrate.SINGLE_UPSTREAM)


# The single container is its platform's one port, not a host of its own: the platform's edge
# sends it its own host names only, so the probes that name another host have nothing to ask it.
SINGLE_PROBES = [probe for probe in PROBES if probe[4] is None]


@pytest.mark.parametrize("name, method, path, headers, host, admitted", SINGLE_PROBES,
                         ids=[p[0] for p in SINGLE_PROBES])
def test_the_single_container_admits_the_same_routes_on_its_own_port(name, method, path, headers, host, admitted):
    """A third edge on the one table: the single container's Caddyfile is the compose target's,
    filled for a plain-HTTP listener on the platform's port and a relay on loopback."""
    routed = single_route(method, path, headers)
    assert routed == expected_route(method, path, headers, admitted, console=False)
    _assert_routed(routed)


def test_the_single_container_adds_one_route_its_platforms_health_check():
    """/healthz reaches the relay as a request for its NIP-11 document (a bare `GET /` gets 400
    from ncli, witnessed against the image below), and is the only route beyond the table."""
    caddyfile = single_files()["Caddyfile"]
    for method in ("GET", "HEAD"):
        assert single_route(method, hydrate.SINGLE_HEALTH_PATH, {}) == Routed("relay", "/", HSTS)
    for method, path in (("POST", "/healthz"), ("GET", "/healthz/"), ("GET", "/healthz/x"), ("GET", "/health")):
        assert single_route(method, path, {}) is None, (method, path)
    assert f"request_header Accept {hydrate.NIP11_TYPE}" in caddyfile
    assert caddyfile.count("handle") == 5, "the health check, the root, uploads, blobs, and the 404"
    assert "healthz" not in hydrate.compose_files(hydrate.load_config(hydrate.EXAMPLE_CONFIG))["Caddyfile"].split(
        "{$RELAY_HOST} {")[1], "the compose target has no such route"


def test_the_single_container_keeps_invites_to_its_owner_and_is_its_hosts_root():
    relay = single_files()["relay.yaml"]
    settings = relay_settings(relay)
    assert settings["membership.memberClaims"] is False
    assert f"  roles:\n    {hydrate.OWNER_ROLE}: {{can: [createclaim]}}\n" in relay
    assert settings["nip11.limitation.auth_required"] is True and settings["nip11.limitation.membership_required"] is True
    assert settings["blossom.publicURL"] == "" and settings["homepage"] is True
    with pytest.raises(hydrate.ConfigError, match="single container is its host's root"):
        single_files(relay_path="/wire")
    with pytest.raises(hydrate.ConfigError, match="member_claims must be false"):
        single_files(member_claims=True)


@pytest.mark.parametrize("name, method, path, headers, host, admitted", PROBES, ids=[p[0] for p in PROBES])
def test_with_the_console_traefik_routes_a_browser_to_it_and_the_rest_as_before(console_ws, name, method, path,
                                                                                 headers, host, admitted):
    host = host or RELAY_HOST
    ingressroute = (console_build(console_ws) / "ingressroute.yaml").read_text().replace(PRIVATE["relay_host"], RELAY_HOST)
    routed = traefik_route(ingressroute, host, method, path, headers)
    assert routed == expected_route(method, path, headers, admitted, console=True)
    _assert_routed(routed)


def under_path(name: str, method: str, path: str, headers: dict[str, str], host: str | None, admitted) -> tuple:
    """A probe of PROBES asked under WIRE: the same request at WIRE + its path (WIRE itself for
    `/`). Two answers change: at WIRE only a WebSocket upgrade and a NIP-11 request reach the
    relay, and any other GET or HEAD there is the console's (CONSOLE_ONLY), as /join is; and the
    full console's reading pages (READING_PATHS) stay shut, since the hosted page has no tabs."""
    if path == "/" and admitted is True and not _wire_or_nip11(method, headers):
        admitted = CONSOLE_ONLY
    if path in READING_PATHS:
        admitted = False
    return (name, method, WIRE if path == "/" else WIRE + path, headers, host, admitted)


UPGRADE = {"Upgrade": "websocket", "Connection": "Upgrade"}
NIP11 = {"Accept": "application/nostr+json"}
PATH_PROBES = [under_path(*probe) for probe in PROBES] + [
    ("upgrade at a longer segment", "GET", f"{WIRE}x", UPGRADE, None, False),
    ("NIP-11 at a longer segment", "GET", f"{WIRE}x", NIP11, None, False),
    ("upload at a longer segment", "PUT", f"{WIRE}x/upload", {}, None, False),
    ("blob at a longer segment", "GET", f"{WIRE}x/{SHA}", {}, None, False),
    ("upgrade with a trailing slash", "GET", f"{WIRE}/", UPGRADE, None, CONSOLE_ONLY),
    ("NIP-11 with a trailing slash", "GET", f"{WIRE}/", NIP11, None, CONSOLE_ONLY),
    ("a browser with a trailing slash", "GET", f"{WIRE}/", {"Accept": "text/html"}, None, CONSOLE_ONLY),
    ("HEAD with a trailing slash", "HEAD", f"{WIRE}/", {}, None, CONSOLE_ONLY),
    ("the path twice", "GET", f"{WIRE}{WIRE}", UPGRADE, None, False),
    ("the path in capitals", "GET", WIRE.upper(), UPGRADE, None, False),
    ("NIP-11 at the path in capitals", "GET", WIRE.upper(), NIP11, None, False),
    ("upload under the path in capitals", "PUT", f"{WIRE.upper()}/upload", {}, None, False),
    ("upgrade at the host's root", "GET", "/", UPGRADE, None, False),
    ("NIP-11 at the host's root", "GET", "/", NIP11, None, False),
    ("a browser at the host's root", "GET", "/", {"Accept": "text/html"}, None, False),
    ("upload at the host's root", "PUT", "/upload", {}, None, False),
    ("media upload at the host's root", "PUT", "/media/upload", {}, None, False),
    ("blob at the host's root", "GET", f"/{SHA}", {}, None, False),
    ("media blob at the host's root", "HEAD", f"/media/{SHA}.pdf", {}, None, False),
    ("invite link page at the host's root", "GET", "/join/", {"Accept": "text/html"}, None, False),
    ("the gateway's API under the path", "GET", f"{WIRE}/api/me", {}, None, False),
    ("the gateway's sign-in under the path", "GET", f"{WIRE}/auth/login", {"Accept": "text/html"}, None, False),
    ("protected resource metadata for the path's MCP", "GET", f"/.well-known/oauth-protected-resource{WIRE}/mcp",
     {}, None, False),
]


@pytest.mark.parametrize("name, method, path, headers, host, admitted", PATH_PROBES, ids=[p[0] for p in PATH_PROBES])
def test_under_a_path_both_edges_route_alike_and_take_the_path_off(path_ws, name, method, path, headers, host,
                                                                    admitted):
    host = host or RELAY_HOST
    build = path_ws / ".build"
    ingressroute = (build / "kubernetes" / "ingressroute.yaml").read_text()
    assert len(re.findall(r"- match: '(.*)'", ingressroute)) == 3
    caddy = caddy_route((build / "compose" / "Caddyfile").read_text(), host, method, path, headers)
    traefik = traefik_route(ingressroute, host, method, path, headers)
    assert caddy == traefik == expected_route(method, path, headers, admitted, console=False, base=WIRE)
    _assert_routed(caddy, shared=True)


@pytest.mark.parametrize("name, method, path, headers, host, admitted", PATH_PROBES, ids=[p[0] for p in PATH_PROBES])
def test_under_a_path_with_the_console_traefik_routes_a_browser_to_the_hosted_page(hosted_ws, name, method, path,
                                                                                    headers, host, admitted):
    host = host or RELAY_HOST
    ingressroute = (hosted_ws / ".build" / "kubernetes" / "ingressroute.yaml").read_text()
    routed = traefik_route(ingressroute, host, method, path, headers)
    assert routed == expected_route(method, path, headers, admitted, console=True, base=WIRE)
    _assert_routed(routed, shared=True)


@pytest.mark.parametrize("base", ["", WIRE])
@pytest.mark.parametrize("console", [False, True])
def test_external_certificate_and_operator_chain_cover_every_route(tmp_path, base, console):
    data = private_config(relay_path=base, kubernetes={
        "web_console": console, "cert_resolver": "", "ingress_middlewares": ["on", "access-gate"]})
    if base and console:
        data["console"]["principal_url"] = PRINCIPAL
    config = tmp_path / "relay.local.toml"
    config.write_text(dump_toml(data))
    cfg = hydrate.load_config(config, ["kubernetes"])
    route = hydrate.kubernetes_files(cfg)["ingressroute.yaml"]
    assert "  entryPoints: [websecure]\n" in route
    assert "\n  tls: {}\n" in route and "certResolver" not in route
    prefix = ([] if base else ["nostr-relay-hsts"]) + ["on", "access-gate"]
    root = prefix + (["nostr-relay-path-root"] if base else [])
    strip = prefix + (["nostr-relay-path-strip"] if base else [])
    expected = [root]
    if console:
        expected.append(root)
        if base:
            expected.append(strip)
    expected.extend([strip, strip + ["nostr-relay-blob-no-store"]])
    assert route.count("- match: ") == len(expected)
    assert [[json.loads(name) for name in re.findall(r"\{ name: (\S+) \}", chain)]
            for *_, chain in _TRAEFIK_ROUTE.findall(route)] == expected


def test_legacy_profile_keeps_its_resolver_and_rejects_misspelled_middleware(tmp_path):
    data = private_config()
    del data["kubernetes"]["ingress_middlewares"]
    path = tmp_path / "relay.local.toml"
    cfg = hydrate.parse_config(data, path)
    route = hydrate.kubernetes_files(cfg)["ingressroute.yaml"]
    assert "tls: { certResolver: le }" in route
    assert traefik_route(route, PRIVATE["relay_host"], "GET", "/", NIP11) == Routed("relay", "/", HSTS)
    data["kubernetes"]["ingress_middleware"] = ["gate"]
    with pytest.raises(hydrate.ConfigError, match="unknown key 'ingress_middleware'"):
        hydrate.parse_config(data, path)


def test_the_edge_tables_hold_every_kind_of_route():
    """The tables reach every route each edge has, and a blob at both addresses with both
    methods, so the Cache-Control above is held for each."""
    for table, base, pages in ((PROBES, "", CONSOLE_PATHS), (PATH_PROBES, WIRE, JOIN_PATHS)):
        routed = [expected_route(m, p, h, a, console=True, base=base) for _, m, p, h, host, a in table if host is None]
        assert {(r.backend, r.path if not BLOB.fullmatch(r.path) else "blob") for r in routed if r} == {
            ("relay", "/"), ("relay", "/upload"), ("relay", "/media/upload"), ("relay", "blob"),
            ("console", "/"), *(("console", page) for page in pages)}
        blobs = {(m, p.startswith(f"{base}/media/")) for _, m, p, h, host, a in table
                 if host is None and a is True and BLOB.fullmatch(p[len(base):])}
        assert blobs == {("GET", False), ("HEAD", False), ("GET", True), ("HEAD", True)}


# ====================================================================== BIP-340 / NIP-01
# Test vectors 0-3 of the BIP-340 specification: secret, public key, aux, message, signature.
BIP340 = [
    ("0000000000000000000000000000000000000000000000000000000000000003",
     "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "0000000000000000000000000000000000000000000000000000000000000000",
     ("E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
     "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0")),
    ("B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
     "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
     "0000000000000000000000000000000000000000000000000000000000000001",
     "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
     ("6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341"
     "8906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A")),
    ("C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9",
     "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
     "C87AA53824B4D7AE2EB035A2B5BBBCCC080E76CDC6D1692C4B0B62D798E6D906",
     "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
     ("5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1B"
     "AB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7")),
    ("0B432B2677937381AEF05BB02A66ECD012773062CF3FA2549E44F58ED2401710",
     "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
     "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
     "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
     ("7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC"
     "97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3")),
]
P_FIELD = 2**256 - 2**32 - 977


@pytest.mark.parametrize("secret, pubkey, aux, msg, sig", BIP340)
def test_the_test_signer_reproduces_the_bip340_vectors(secret, pubkey, aux, msg, sig):
    assert pubkey_gen(bytes.fromhex(secret)).hex() == pubkey.lower()
    assert schnorr_sign(bytes.fromhex(msg), bytes.fromhex(secret), bytes.fromhex(aux)).hex() == sig.lower()
    assert schnorr_verify(bytes.fromhex(msg), bytes.fromhex(pubkey), bytes.fromhex(sig))
    flipped = sig[:-1] + format(int(sig[-1], 16) ^ 1, "X")
    assert not schnorr_verify(bytes.fromhex(msg), bytes.fromhex(pubkey), bytes.fromhex(flipped))


# The project's own source, the AWOW product family, and the two artist homage references.
SOURCE_LINKS = ("https://github.com/awowIO/crosswire", "https://github.com/awowIO/nostr-relay-deploy")
AWOW_LINKS = (
    "https://awow.io",
    "https://thisbit.ai",
    "https://maywe.email",
    "https://jobflux.io",
    "https://sums.to",
    "https://weights.fyi",
    "https://rattle.fyi",
    "https://zyxio.xyz",
)
ARTIST_LINKS = ("https://saulsteinbergfoundation.org", "https://www.munart.org")
ALLOWED_EXTERNAL_LINKS = (*SOURCE_LINKS, *AWOW_LINKS, *ARTIST_LINKS)


def console_page(console_ws: Path) -> tuple[str, dict[str, str]]:
    """The hydrated Web Console page and the policy nginx sends with it."""
    k8s = console_build(console_ws)
    return (k8s / "console" / "index.html").read_text(), csp_of((k8s / "console" / "nginx.conf").read_text())


@pytest.fixture(scope="session")
def page(console_ws) -> str:
    """The Web Console page as a Kubernetes relay with `web_console = true` serves it."""
    return console_page(console_ws)[0]


def _tab(page: str, name: str) -> str:
    """One tab's markup: from its page element to where the next page or the footer starts."""
    start = re.search(rf'<(?:div|article)[^>]* id="{name}" data-page', page).start()
    return page[start:min(m.start() for m in re.finditer(r'<(?:div|article)[^>]* data-page|<footer', page)
                          if m.start() > start)]


def _part(tab: str, name: str) -> str:
    """One part of a reading page: its section, from the tag that carries its id to the one that closes it."""
    start = re.search(rf'<section class="(?:band|step)" id="{name}"', tab).start()
    return tab[start:tab.index("</section>", start)]


def test_the_console_is_one_self_contained_full_width_page(console_ws, tmp_path):
    page, policy = console_page(console_ws)
    assert page.startswith("<!doctype html>\n<html lang=\"en\">")
    parsed = _parsed(page)
    tags = [t for t, _ in parsed.tags]
    for tag in ("html", "head", "meta", "title", "style", "body", "main", "script"):
        assert tag in tags, tag
    metas = [a for t, a in parsed.tags if t == "meta"]
    assert {"charset": "utf-8"} in metas
    assert any(a.get("name") == "viewport" and "width=device-width" in a.get("content", "") for a in metas)
    assert "http://" not in page.replace('xmlns="http://www.w3.org/2000/svg"', "")
    # The only external addresses are the project's source, AWOW's product links, and the two
    # artist references: every link opens in a new tab with noopener, and nothing loads remotely.
    assert set(re.findall(r"https://[^\s'\"<>]+", page)) == {*ALLOWED_EXTERNAL_LINKS, f"{SOURCE_LINKS[1]}.git"}
    links = [a for t, a in parsed.tags if t == "a" and "//" in a.get("href", "")]
    assert {a["href"] for a in links} == set(ALLOWED_EXTERNAL_LINKS)
    assert all((a.get("target"), a.get("rel")) == ("_blank", "noopener noreferrer") for a in links)
    assert [a.get("src") for t, a in parsed.tags if t in ("script", "link", "img", "iframe") and
            (a.get("src") or a.get("href"))] == [], "nothing loaded from anywhere"
    # The policy admits this script and this style, by hash. Over HTTP it reaches this origin only;
    # its WebSockets reach any wss: relay (the Org viewer reads one a visitor names) and ws: here.
    script = re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)
    style = re.search(r"<style>(.*?)</style>", page, re.DOTALL).group(1)
    assert policy["default-src"] == "'none'" and policy["frame-ancestors"] == "'none'"
    assert policy["script-src"] == sha256_source(script) and policy["style-src"] == sha256_source(style)
    assert policy["img-src"] == "'self' data:"
    assert policy["connect-src"] == VIEWER_CONNECT
    assert policy["form-action"] == "'none'"
    # The script parses: the same engine family as the browsers that run it.
    (tmp_path / "console.js").write_text(script)
    checked = subprocess.run(["node", "--check", str(tmp_path / "console.js")], capture_output=True, text=True,
                             check=False)
    assert checked.returncode == 0, checked.stderr
    for needle in ("['AUTH', proof]", "kinds: [28935], limit: 1", "28934, [['-'], ['claim', code]]",
                   "publish(9007, [['h', id]]", "kinds: [9021], '#h': [id]", "kinds: [1059, 4410, 4411], '#p'",
                   "'wss://' + location.host", "window.nostr",
                   "history.replaceState(null, '', location.pathname + location.search);"):
        assert needle in script, needle
    assert "innerHTML" not in script, "what the relay sends is text, never markup"
    # Full width, on paper.
    css = re.sub(r"/\*.*?\*/", "", style, flags=re.DOTALL)
    page_rule = re.search(r"\.page\s*\{([^}]*)\}", css).group(1)
    assert re.search(r"(^|;)\s*width:\s*100%", page_rule) and re.search(r"max-width:\s*none", page_rule)
    assert "padding-inline: clamp(20px, 3vw, 48px)" in page_rule
    assert re.findall(r"max-width\s*:\s*([^;}]+)", css) == ["none"], "no boxed max-width container anywhere"
    # Always bright chalk paper across every tab: no dark theme or auto-dark flip, and code on
    # stone between hairlines, never a dark slab.
    assert "prefers-color-scheme" not in css and "color-scheme: light dark" not in css
    assert "color-scheme: dark" not in css and "data-theme=dark" not in css
    assert '<meta name="color-scheme" content="light">' in page
    root = re.search(r":root\s*\{([^}]*)\}", css).group(1)
    assert "color-scheme: light;" in root and "--paper: #faf9f6;" in root and "--ink: #16181d;" in root
    for slab in (".post-code", ".snippet"):
        assert re.search(rf"\{slab}\s*\{{[^}}]*background: var\(--stone\)", css), slab
    # The policy admits no style attribute: the page carries none, and the script writes none.
    markup = page.replace(script, "").replace(style, "")
    assert not re.search(r"<[^>]*\sstyle=", markup)
    assert "setAttribute('style'" not in script and "cssText" not in script
    # Relay metadata and authenticated membership controls remain available to the console script.
    for needle in ('id="relay-url"', 'id="persona-npub"', 'id="room"', 'id="mint"', 'id="open-token"'):
        assert needle in page, needle
    assert "$('relay-url').textContent = RELAY_URL;" in script
    ids = set(re.findall(r'\bid="([^"]+)"', page))
    assert set(re.findall(r"\$\('([^']+)'\)", script)) - ids == {"request-card"}, \
        "every element the script reaches is on the page (the request link only where [console] names one)"


def test_the_console_takes_its_title_landing_request_link_and_extra_script_from_its_configuration(tmp_path):
    """[console] is the page's only seam: the header and title, the tab a bare address opens, a
    link for visitors without an invite, and one more script whose origins (and none other) the
    policy admits. With none of them set, the page names relay_name and loads nothing else."""
    parts = hydrate.console_parts()
    default = hydrate.load_config(REPO / "relay.toml.example")["console"]
    plain = hydrate.console_html(parts, default, "Private campaign relay")
    assert "<title>Private campaign relay</title>" in plain
    assert '<h1 class="wordmark">Private campaign relay</h1>' in plain
    assert 'data-landing="viewer"' in plain and 'id="request-card"' not in plain
    assert hydrate.console_policy(parts, default) == "; ".join([
        "default-src 'none'", f"script-src {sha256_source(parts['script'])}", f"style-src {sha256_source(parts['style'])}",
        "img-src 'self' data:", f"connect-src {VIEWER_CONNECT}", "base-uri 'none'", "form-action 'none'",
        "frame-ancestors 'none'"])

    console = {"title": "Ops <relay> & co", "landing": "relay",
               "request_access_url": "https://invites.example.com/ask?relay=ops&from=console",
               "extra_script": {"src": "https://widgets.example.com/w/k1.js", "origins": ["https://widgets.example.com",
                                "https://api.widgets.example.com"], "frame_origins": ["https://app.widgets.example.com"]},
               "principal_url": ""}
    data = example_dict()
    data["kubernetes"]["web_console"] = True
    data["console"] = console
    (tmp_path / "relay.local.toml").write_text(dump_toml(data))
    cfg = hydrate.load_config(tmp_path / "relay.local.toml", ["kubernetes"])
    files = hydrate.kubernetes_files(cfg)
    page = files["console/index.html"]
    assert "<title>Ops &lt;relay&gt; &amp; co</title>" in page
    assert '<h1 class="wordmark">Ops &lt;relay&gt; &amp; co</h1>' in page
    assert 'data-landing="relay"' in page
    link = next(a for t, a in _parsed(page).tags if a.get("id") == "request-access")
    assert link == {"class": "see", "id": "request-access", "href": console["request_access_url"],
                    "rel": "noopener noreferrer"}
    assert page.endswith('})();\n</script><script src="https://widgets.example.com/w/k1.js" defer></script>\n'
                         '</body>\n</html>\n')
    widgets = " https://widgets.example.com https://api.widgets.example.com"
    assert csp_of(files["console/nginx.conf"]) == {
        "default-src": "'none'",
        "script-src": sha256_source(parts["script"]) + widgets,
        "style-src": sha256_source(parts["style"]) + widgets,
        "img-src": "'self' data: blob:" + widgets,
        "connect-src": VIEWER_CONNECT + widgets,
        "font-src": widgets.strip(),
        "frame-src": "https://app.widgets.example.com",
        "base-uri": "'none'", "form-action": "'none'", "frame-ancestors": "'none'"}
    # A configuration with the console but without [console] is refused, by name.
    del data["console"]
    (tmp_path / "relay.local.toml").write_text(dump_toml(data))
    with pytest.raises(hydrate.ConfigError, match=r"missing section \[console\]: kubernetes.web_console = true"):
        hydrate.load_config(tmp_path / "relay.local.toml", ["kubernetes"])


def test_an_extra_script_names_where_it_asks_for_the_signed_in_persons_identity(tmp_path):
    """[console] extra_script may also say identity_url, a path on the page's own origin. Its tag then
    carries it as data-identity-url, where a review widget (Thisbit's) reads the signed-in person's
    signed identity: the gateway's GET /api/thisbit-identity on the full console, the Console's own
    route on the hosted page (the gateway there sees no cookie). The policy does not change: the page
    already reaches its own origin. Without it, or with "", the tag says none. Anything but a path on
    the page's own origin is refused, by name, and so is a key the table does not know."""
    widget = {"src": "https://widgets.example.com/w/pk_k1.js", "origins": ["https://widgets.example.com"],
              "frame_origins": []}

    def built(extra: dict, **relay) -> dict[str, str]:
        data = example_dict()
        data.update(relay)
        data["kubernetes"]["web_console"] = True
        data["console"]["extra_script"] = extra
        if relay.get("relay_path"):
            data["console"]["principal_url"] = PRINCIPAL
        (tmp_path / "relay.local.toml").write_text(dump_toml(data))
        return hydrate.kubernetes_files(hydrate.load_config(tmp_path / "relay.local.toml", ["kubernetes"]))

    def loaded(page: str) -> dict:
        return next(a for t, a in _parsed(page).tags if t == "script" and a.get("src"))

    full = built({**widget, "identity_url": "/api/thisbit-identity"})
    assert full["console/index.html"].endswith(
        '})();\n</script><script src="https://widgets.example.com/w/pk_k1.js" defer '
        'data-identity-url="/api/thisbit-identity"></script>\n</body>\n</html>\n')
    assert loaded(full["console/index.html"]) == {"src": widget["src"], "defer": None,
                                                  "data-identity-url": "/api/thisbit-identity"}
    for unasked in (widget, {**widget, "identity_url": ""}):
        plain = built(unasked)
        assert loaded(plain["console/index.html"]) == {"src": widget["src"], "defer": None}
        assert csp_of(plain["console/nginx.conf"]) == csp_of(full["console/nginx.conf"])
    assert "connect-src 'self'" in full["console/nginx.conf"], "the widget reaches its identity on the page's origin"
    hosted = built({**widget, "identity_url": "/api/v1/review/identity"}, relay_path=WIRE)
    assert loaded(hosted["console/index.html"])["data-identity-url"] == "/api/v1/review/identity"
    assert csp_of(hosted["console/nginx.conf"])["connect-src"] == "'self' https://widgets.example.com"
    for bad in ("https://relay.example.com/api/thisbit-identity", "//widgets.example.com/id", "api/thisbit-identity",
                "/api/id#x", "/api//id", "/api/id\"onload=\"x", 7):
        with pytest.raises(hydrate.ConfigError, match=r"console.extra_script.identity_url must be a path on the "
                                                      r"page's own origin|console.extra_script.identity_url must be"):
            built({**widget, "identity_url": bad})
    with pytest.raises(hydrate.ConfigError, match=r"optionally identity_url; unknown: identity"):
        built({**widget, "identity": "/api/thisbit-identity"})


# The console's invite-link reader, between these two lines.
READER = re.compile(r"^// BEGIN invite-link reader\n.*?^// END invite-link reader\n", re.DOTALL | re.MULTILINE)


def invite_token(**bundle) -> str:
    """An nm1_ token as nostr-mailbox's cli._encode_invite_token writes one: base64url,
    unpadded, of the bundle's JSON with sorted keys."""
    return nm1(json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode())


def nm1(raw: bytes) -> str:
    return "nm1_" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def read_links(tmp_path: Path, reader: str, fragments: list[str]) -> list:
    """The pages' own reader, run under Node on each fragment: what it returned, or
    {"error": <message>} where it threw."""
    program = tmp_path / "read_links.cjs"
    program.write_text(reader + """
const fragments = JSON.parse(require("node:fs").readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(fragments.map((f) => {
  try { return readInviteLink(f); } catch (err) { return { error: err.message }; }
})));
""")
    cases = tmp_path / "fragments.json"
    cases.write_text(json.dumps(fragments))
    done = subprocess.run(["node", str(program), str(cases)], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_the_console_reads_nostr_mailbox_invite_links(console_ws, tmp_path):
    served = READER.search(console_page(console_ws)[0])
    assert served
    trust = {"schema": "cf.transport/1", "relay": f"wss://{RELAY_HOST}", "campaign": "my-campaign",
             "operator_pubkeys": [NIP19_NPUB]}
    code = hashlib.sha256(b"a relay invite code").hexdigest()
    relay_invite = invite_token(**trust, code=code, member="roland")
    dialled = invite_token(**{**trust, "relay": "ws://127.0.0.1:7777"}, relay_auth_url=f"wss://{RELAY_HOST}",
                           code=code)
    topic_invite = invite_token(**trust, code=code, topic="wave-7", group_code="g" * 43, redeem="ab" * 32,
                                epochs={"1": "cd" * 32}, current=1, owner=NIP19_HEX)
    elsewhere = invite_token(**{**trust, "relay": "wss://relay.other.example"}, code=code)
    got = read_links(tmp_path, served.group(0), [
        f"#{relay_invite}",
        f"#{relay_invite}&topic=wave-7&role=read-only&ticket=t1",
        f"#join={relay_invite}&topic=wave-7",
        f"#{dialled}",
        f"#{topic_invite}",
        f"#{elsewhere}",
        f"#invite={code}",
        "", "#", "#drop=npub1x/inbox",
        "#nm1_not!base64",
        "#" + nm1(b"not json"),
        "#" + nm1(b"[1, 2]"),
        "#" + nm1(json.dumps(trust).encode()),
        "#" + nm1(json.dumps({**trust, "schema": "cf.transport/2", "code": code}).encode()),
        "#" + nm1(json.dumps({**trust, "relay": "https://relay.example.com", "code": code}).encode()),
    ])
    relay_link = {"token": relay_invite, "code": code, "relay": f"wss://{RELAY_HOST}", "host": RELAY_HOST,
                  "campaign": "my-campaign", "member": "roland", "topic": None, "role": None, "channel": False}
    assert got[0] == relay_link
    assert got[1] == {**relay_link, "topic": "wave-7", "role": "read-only"}
    assert got[2] == {**relay_link, "topic": "wave-7"}
    assert got[3] == {**relay_link, "token": dialled, "member": None}, "the public name, not the loopback dial"
    assert got[4] == {**relay_link, "token": topic_invite, "member": None, "topic": "wave-7", "channel": True}
    assert (got[5]["host"], got[5]["relay"]) == ("relay.other.example", "wss://relay.other.example")
    assert got[6] == {"token": None, "code": code, "topic": None, "role": None}
    assert got[7:10] == [None, None, None]
    assert [g["error"] for g in got[10:]] == [
        "the invite link is incomplete", "the invite could not be decoded",
        "the link contains no invite", "the invite code is missing",
        "this invite format is unsupported", "the invite uses an unsupported relay address"]


# ============================================ self-service: the pinned ncli, as deployed
class Refused(Exception):
    """The relay closed a REQ; the message is its reason."""


class Wire:
    """One socket, read the same way on the ncli relay and on nostr-mailbox's loopback relay.
    ncli repeats a refusal as a NOTICE before its CLOSED and answers a CLOSE with CLOSED
    "closed"; both are skipped here. ncli also closes an invite request itself after its EOSE
    (`closes_claims`); the loopback relay just ends it at EOSE."""

    def __init__(self, ws: WsClient, *, closes_claims: bool):
        self.ws = ws
        self.closes_claims = closes_claims
        self.closed: set[str] = set()

    def frame(self) -> list:
        while True:
            f = self.ws.recv()
            if f[0] == "NOTICE" or (f[0] == "CLOSED" and f[1] in self.closed):
                continue
            return f

    def auth(self, key: Key, url: str = f"wss://{RELAY_HOST}") -> None:
        answer, proof = self.prove(key, url)
        assert answer[:3] == ["OK", proof["id"], True], answer

    def prove(self, key: Key, url: str) -> tuple[list, dict]:
        """Answer the relay's NIP-42 challenge with a proof that names `url`: the relay's answer,
        and the proof."""
        verb, challenge = self.ws.recv()
        assert verb == "AUTH"
        proof = key.event(22242, [["relay", url], ["challenge", challenge]])
        self.ws.send(["AUTH", proof])
        return self.frame(), proof

    def publish(self, event: dict) -> tuple[bool, str]:
        self.ws.send(["EVENT", event])
        answer = self.frame()
        assert answer[:2] == ["OK", event["id"]], answer
        return answer[2], answer[3]

    def req(self, *filters: dict) -> tuple[str, list[dict]]:
        """Open a subscription and read it to EOSE. Refused when the relay closes it."""
        sub = os.urandom(6).hex()
        self.ws.send(["REQ", sub, *filters])
        events = []
        while True:
            f = self.frame()
            if f[:2] == ["EOSE", sub]:
                return sub, events
            if f[:2] == ["CLOSED", sub]:
                raise Refused(f[2])
            assert f[:2] == ["EVENT", sub], f
            events.append(f[2])

    def close(self, sub: str) -> None:
        self.closed.add(sub)
        self.ws.send(["CLOSE", sub])

    def read(self, *filters: dict) -> list[dict]:
        sub, events = self.req(*filters)
        self.close(sub)
        return events

    def refusal(self, *filters: dict) -> str:
        with pytest.raises(Refused) as caught:
            self.read(*filters)
        return str(caught.value)

    def live(self, sub: str) -> dict:
        f = self.frame()
        assert f[:2] == ["EVENT", sub], f
        return f[2]

    def quiet(self) -> None:
        """Nothing is queued for this socket: the next frame after a fresh REQ is its EOSE."""
        assert self.read({"ids": ["0" * 64]}) == []

    def invite(self) -> dict:
        """NIP-43: REQ kind 28935 answers one relay-signed invite, EOSE, and closes itself."""
        sub = os.urandom(6).hex()
        self.ws.send(["REQ", sub, {"kinds": [28935], "limit": 1}])
        f = self.frame()
        if f[:2] == ["CLOSED", sub]:
            raise Refused(f[2])
        assert f[:2] == ["EVENT", sub], f
        assert self.frame() == ["EOSE", sub]
        if self.closes_claims:
            assert self.frame() == ["CLOSED", sub, "one-shot invite request completed"]
        self.closed.add(sub)
        return f[2]


class NcliRelay:
    """The pinned ncli release, running on the hydrated relay.yaml in its own image."""
    name = "ncli"

    def __init__(self, container: str, port: int):
        self.container, self.port = container, port
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def connect(self) -> Wire:
        return Wire(WsClient(self.port), closes_claims=True)

    def admin(self, *args: str) -> str:
        """`ncli relay ...` inside the container, as nostr-mailbox's `--compose` runs it."""
        argv = ["docker", "exec", self.container, "ncli", "relay", *args, "--config", NCLI_CONFIG_IN_CONTAINER]
        done = subprocess.run(argv, capture_output=True, text=True, check=False)
        if done.returncode != 0:
            pytest.fail(f"{shlex.join(argv)} exited {done.returncode}\n{done.stdout}\n{done.stderr}")
        return done.stdout

    def http(self, method: str, headers: dict[str, str], path: str = "/"):
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", method=method, headers=headers)
        try:
            with self.opener.open(request) as response:
                return response.status, response.headers, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, exc.read()

    def running(self) -> bool:
        done = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", self.container],
                              capture_output=True, text=True, check=False)
        return done.stdout.strip() == "true"

    def wait_until_serving(self) -> None:
        while True:
            if not self.running():
                logs = subprocess.run(["docker", "logs", self.container], capture_output=True, text=True, check=False)
                pytest.fail(f"the ncli relay stopped before it served:\n{logs.stdout[-3000:]}{logs.stderr[-3000:]}")
            try:
                if self.http("GET", {"Accept": "application/nostr+json"})[0] == 200:
                    return
            except (ConnectionError, urllib.error.URLError):
                pass                            # not listening yet; the container is still running
            time.sleep(0.1)


def booted_ncli(relay_yaml: str, nip11_url: str = f"wss://{RELAY_HOST}", docker_args: tuple[str, ...] = ()):
    """The pinned ncli relay on `relay_yaml`, serving on a loopback port, removed afterwards."""
    problem = docker_problem()
    if problem is not None:
        pytest.skip(problem)
    name = f"nostr-relay-deploy-test-{os.urandom(4).hex()}"
    started = subprocess.run(ncli_argv("-d", "--name", name, "-p", "127.0.0.1::5500", *docker_args,
                                       nip11_url=nip11_url),
                             env=ncli_env(relay_yaml), capture_output=True, text=True, check=False)
    if started.returncode != 0:
        pytest.fail(f"docker run of the pinned ncli image failed:\n{started.stderr}")
    try:
        mapped = subprocess.run(["docker", "port", name, "5500/tcp"], capture_output=True, text=True,
                                check=True).stdout.splitlines()[0]
        relay = NcliRelay(name, int(mapped.rsplit(":", 1)[1]))
        relay.wait_until_serving()
        yield relay
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)


@pytest.fixture(scope="session")
def ncli_relay(build):
    yield from booted_ncli((build / "compose" / "relay.yaml").read_text())


@pytest.fixture
def limited_ncli_relay(tmp_path):
    """The pinned ncli relay hydrated with events_per_minute = 3."""
    data = example_dict()
    data["events_per_minute"] = 3
    (tmp_path / "relay.local.toml").write_text(dump_toml(data))
    yield from booted_ncli(hydrate.compose_files(hydrate.load_config(tmp_path / "relay.local.toml"))["relay.yaml"])


class Loopback:
    """nostr-mailbox's in-process relay (nostr_mailbox.loopback.LoopbackRelay), switched on as
    this repository's relay.yaml switches ncli: NIP-42 proofs name wss://<relay_host>, members
    mint invites (memberClaims), and its NIP-29 groups and recipient-only kinds are on. `admin`
    does what `ncli relay members add` and `ncli relay invites create` do. It is a stand-in for
    the page and client tests; what ncli itself answers is witnessed against the image."""
    name = "loopback"

    def __init__(self, relay):
        self.relay = relay
        self.port = int(relay.url.rsplit(":", 1)[1])
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def connect(self) -> Wire:
        return Wire(WsClient(self.port), closes_claims=False)

    def admin(self, *args: str) -> str:
        if args[:2] == ("members", "add") and len(args) == 3:
            self.relay.add_member(args[2])
            return ""
        if args[:2] == ("invites", "create"):
            return json.dumps({"code": self.relay.create_invite()})
        raise AssertionError(f"the loopback relay has no admin command {args}")

    def http(self, method: str, headers: dict[str, str], path: str = "/"):
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", method=method, headers=headers)
        try:
            with self.opener.open(request) as response:
                return response.status, response.headers, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, exc.read()


@pytest.fixture
def loopback_relay():
    if not os.environ.get("NOSTR_MAILBOX_SRC"):
        pytest.skip("set NOSTR_MAILBOX_SRC=<nostr-mailbox checkout>/src: the loopback relay is "
                    "nostr-mailbox's")
    sys.path.insert(0, os.environ["NOSTR_MAILBOX_SRC"])
    from nostr_mailbox.loopback import LoopbackRelay  # type: ignore[import-not-found]

    with LoopbackRelay(public_url=f"wss://{RELAY_HOST}", member_claims=True) as relay:
        yield Loopback(relay)


@pytest.fixture
def relay(ncli_relay):
    """The relay the deployment targets run: the pinned ncli on the hydrated relay.yaml."""
    return ncli_relay


@pytest.fixture(params=["loopback", "ncli"])
def any_relay(request):
    """A relay for the console and nostr-mailbox's CLI to talk to: nostr-mailbox's loopback relay,
    and the pinned ncli."""
    return request.getfixturevalue(f"{request.param}_relay")


def enrolled(relay, count: int) -> list[tuple[Key, Wire]]:
    """`count` fresh keys, enrolled by the operator's admin path, each with a signed-in socket."""
    out = []
    for _ in range(count):
        key = fresh_key()
        relay.admin("members", "add", key.pubkey)
        wire = relay.connect()
        wire.auth(key)
        out.append((key, wire))
    return out


def relay_pubkey(relay) -> str:
    status, _, body = relay.http("GET", {"Accept": "application/nostr+json"})
    assert status == 200
    document = json.loads(body)
    return document["pubkey"] if relay.name == "ncli" else document["self"]


def d_of(event: dict) -> str:
    return next((t[1] for t in event["tags"] if t[0] == "d" and len(t) > 1), "")


def test_a_member_mints_a_single_use_invite_over_the_websocket(relay, build):
    settings = relay_settings((build / "compose" / "relay.yaml").read_text())
    [(_alice, a)] = enrolled(relay, 1)
    invite = a.invite()
    assert invite["kind"] == 28935 and invite["content"] == ""
    assert invite["pubkey"] == relay_pubkey(relay) and event_is_signed(invite), "signed by the relay's own key"
    assert invite["tags"][0] == ["-"]
    code = next(t[1] for t in invite["tags"] if t[0] == "claim")
    listed = next(i for i in json.loads(relay.admin("invites", "list", "--json"))["invites"] if i["code"] == code)
    assert listed["max_uses"] == settings["membership.inviteMaxUses"] == 1 and listed["uses"] == 0
    assert listed["expires_at"] - listed["created_at"] == duration_seconds(settings["membership.inviteTTL"])

    newcomer, second = fresh_key(), fresh_key()
    n = relay.connect()
    n.auth(newcomer)
    assert n.refusal({"ids": ["0" * 64]}).startswith("restricted:")
    assert n.refusal({"kinds": [28935], "limit": 1}).startswith("restricted:"), "a stranger mints nothing"
    assert n.publish(newcomer.event(28934, [["-"], ["claim", code]]))[0] is True
    assert n.read({"ids": ["0" * 64]}) == [], "the code enrolled the newcomer"
    s = relay.connect()
    s.auth(second)
    assert s.publish(second.event(28934, [["-"], ["claim", code]]))[0] is False, "and only the newcomer"
    assert s.refusal({"ids": ["0" * 64]}).startswith("restricted:")
    anonymous = relay.connect()
    assert anonymous.ws.recv()[0] == "AUTH"
    with pytest.raises(Refused, match="^auth-required:"):
        anonymous.invite()


def test_members_run_private_nip29_groups_themselves(relay):
    (alice, a), (bob, b), (carol, c) = enrolled(relay, 3)
    g = f"standup-{os.urandom(4).hex()}"
    need = f"restricted: valid membership in group {g} is required"
    assert a.publish(alice.event(9007, [["h", g]])) == (True, f"info: group {g} created.")
    state = {e["kind"]: e for e in a.read({"kinds": [39000, 39001, 39002], "#d": [g]})}
    assert set(state) == {39000, 39001, 39002}
    assert all(e["pubkey"] == relay_pubkey(relay) and event_is_signed(e) for e in state.values())
    assert {"private", "closed"} <= {t[0] for t in state[39000]["tags"] if len(t) == 1}
    assert ["p", alice.pubkey, "admin"] in state[39001]["tags"]
    assert [t for t in state[39002]["tags"] if t[0] == "p"] == [["p", alice.pubkey]]

    # Bob is a member of the relay, not of the group: none of it is his to read or write.
    assert b.refusal({"#h": [g]}) == need
    assert b.refusal({"kinds": [39000], "#d": [g]}) == need
    assert g not in {d_of(e) for e in b.read({"kinds": [39000]})}
    assert b.publish(bob.event(9, [["h", g]], "may I post?")) == (False, f"restricted: only members may post in group {g}")
    assert b.publish(bob.event(9007, [["h", g]])) == (False, "duplicate: a group with that id already exists.")

    # pendingJoins: his join request waits for the group's admin.
    ask = bob.event(9021, [["h", g]], "the standup notes, please")
    assert b.publish(ask) == (True, "info: your join request is pending admin approval.")
    assert [e["id"] for e in a.read({"kinds": [9021], "#h": [g]})] == [ask["id"]]
    assert b.publish(bob.event(9000, [["h", g], ["p", bob.pubkey]])) == (
        False, "restricted: you may not add members to this group.")
    assert a.publish(alice.event(9000, [["h", g], ["p", bob.pubkey]])) == (True, "info: member added.")
    assert a.read({"kinds": [9021], "#h": [g]}) == [], "an accepted request is no longer pending"
    seats = a.read({"kinds": [39002], "#d": [g]})[0]
    assert {t[1] for t in seats["tags"] if t[0] == "p"} == {alice.pubkey, bob.pubkey}

    # In, bob posts and reads; carol, outside, sees none of it, not even the group's existence.
    note = bob.event(9, [["h", g]], "hello group")
    assert b.publish(note) == (True, "")
    assert b.read({"kinds": [9], "#h": [g]}) == [note]
    assert note["id"] not in {e["id"] for e in c.read({"kinds": [9]})}
    assert c.refusal({"#h": [g]}) == need
    assert g not in {d_of(e) for e in c.read({"kinds": [39002], "#p": [alice.pubkey]})}
    # moderationLog: the group reads the moderation it accepted.
    assert {e["kind"] for e in b.read({"kinds": [9000, 9007], "#h": [g]})} == {9000, 9007}

    # Only an admin edits the metadata, and an edit replaces it whole.
    assert b.publish(bob.event(9002, [["h", g], ["name", "mine now"]])) == (
        False, "restricted: only a group admin may edit this group's metadata.")
    edit = alice.event(9002, [["h", g], ["name", "Standup"], ["private"], ["closed"]])
    assert a.publish(edit) == (True, "info: group metadata updated.")
    meta = a.read({"kinds": [39000], "#d": [g]})[0]
    assert sorted(t for t in meta["tags"] if t[0] != "d") == [["closed"], ["name", "Standup"], ["private"]]

    # Removed, bob is outside again.
    assert a.publish(alice.event(9001, [["h", g], ["p", bob.pubkey]])) == (True, "info: member removed.")
    assert b.refusal({"#h": [g]}) == need
    assert b.publish(bob.event(9, [["h", g]], "still here?")) == (False, f"restricted: only members may post in group {g}")
    assert c.publish(carol.event(9021, [["h", f"no-such-{g}"]])) == (False, "restricted: no such group.")


def test_a_group_invite_code_admits_one_key_at_once(relay):
    """NIP-29 9009: an admin registers a code, and a join request carrying it is admitted at
    once, one key, once. The code is for the group's admins to read, and the request that
    spent it is not kept. nostr-mailbox's `topic invite` and `join` run on exactly this."""
    (alice, a), (bob, b), (carol, c) = enrolled(relay, 3)
    g = f"invites-{os.urandom(4).hex()}"
    code = os.urandom(16).hex()
    assert a.publish(alice.event(9007, [["h", g]])) == (True, f"info: group {g} created.")
    assert b.publish(bob.event(9009, [["h", g], ["code", code]])) == (
        False, "restricted: only a group admin may create invites.")
    assert a.publish(alice.event(9009, [["h", g]])) == (False, "invalid: nip29: missing code tag (invite code)")
    invite = alice.event(9009, [["h", g], ["code", code]])
    assert a.publish(invite) == (True, "info: invite created.")
    assert [e["id"] for e in a.read({"kinds": [9009], "#h": [g]})] == [invite["id"]]

    assert b.publish(bob.event(9021, [["h", g], ["code", code]], "with the code")) == (
        True, "info: welcome to the group!")
    seats = a.read({"kinds": [39002], "#d": [g]})[0]
    assert {t[1] for t in seats["tags"] if t[0] == "p"} == {alice.pubkey, bob.pubkey}
    assert [e["kind"] for e in b.read({"kinds": [9007], "#h": [g]})] == [9007], "in, bob reads the group"
    assert b.read({"kinds": [9009], "#h": [g]}) == [], "a code is for the group's admins"
    assert a.read({"kinds": [9021], "#h": [g]}) == [], "the request that spent the code is not kept"
    assert b.publish(bob.event(9021, [["h", g], ["code", code]], "again")) == (
        True, "duplicate: you are already a member of this group.")

    # One key, once: the spent code, and one never registered, admit nobody else.
    for tried in (code, os.urandom(16).hex()):
        assert c.publish(carol.event(9021, [["h", g], ["code", tried]])) == (
            False, "restricted: that is an invalid invite code.")
    assert c.refusal({"#h": [g]}) == f"restricted: valid membership in group {g} is required"


def test_recipient_only_kinds_reach_only_the_key_they_name(relay, build):
    kinds = relay_settings((build / "compose" / "relay.yaml").read_text())["recipientOnlyKinds"]
    (alice, a), (bob, b), (_carol, c) = enrolled(relay, 3)
    to_bob, _ = b.req({"kinds": kinds, "authors": [alice.pubkey]})
    _to_carol, _ = c.req({"kinds": kinds, "authors": [alice.pubkey]})
    base = int(time.time())
    public = alice.event(1, [["p", bob.pubkey]], "anyone may read this", created_at=base - 60)
    assert a.publish(public) == (True, "")
    sealed = []
    for i, kind in enumerate(kinds):
        event = alice.event(kind, [["p", bob.pubkey]], f"sealed for bob, kind {kind}", created_at=base - i)
        assert a.publish(event) == (True, ""), kind
        assert b.live(to_bob) == event, "the recipient gets it live"
        sealed.append(event)
    c.quiet()                                   # and no one else does
    assert sorted(e["id"] for e in b.read({"kinds": kinds})) == sorted(e["id"] for e in sealed)
    assert c.read({"kinds": kinds}) == []
    assert c.read({"ids": [e["id"] for e in sealed]}) == [], "not even by id"
    assert a.read({"kinds": kinds, "authors": [alice.pubkey]}) == [], "not even to their author"
    # The pinned ncli applies `limit` before it drops what the reader may not see, so a hidden
    # newer event leaves this answer empty. README says so.
    newest = c.read({"authors": [alice.pubkey], "limit": 1})
    assert newest == [], "ncli changed how limit meets recipientOnlyKinds: update this and the README"


def test_a_gift_wrap_under_a_one_time_key_is_refused_like_any_stranger(relay):
    """A members-only relay takes events only by enrolled authors, so a NIP-59 gift wrap
    signed by a one-time key is refused, whoever sends it."""
    (_alice, a), (bob, _b) = enrolled(relay, 2)
    wrap = fresh_key().event(1059, [["p", bob.pubkey]], "sealed under a one-time key")
    assert a.publish(wrap)[0] is False


def test_root_answers_a_browser_and_a_nip11_client(relay):
    for method in ("GET", "HEAD"):
        status, headers, body = relay.http(method, {"Accept": "text/html"})
        assert status == 200 and headers["Content-Type"].startswith("text/html"), (method, status)
        assert (body == b"") == (method == "HEAD")
        status, headers, _ = relay.http(method, {"Accept": "application/nostr+json"})
        assert status == 200 and headers["Content-Type"] == "application/nostr+json", (method, status)
    assert relay.http("GET", {"Accept": "application/nostr+json, */*"})[0] == 400, "ncli does not guess"


def test_the_pinned_ncli_has_no_page_where_invite_links_point(relay):
    """The pinned ncli answers 404 at /join, /docs, /managed and /about (with or without a slash), which is
    why the Caddyfile keeps them shut, and the IngressRoute opens them only to the Web Console
    (CONSOLE_ONLY in the edge table).
    Should a later ncli serve a page there, this fails: decide what those edges do with it."""
    for path in CONSOLE_PATHS:
        status, _, _ = relay.http("GET", {"Accept": "text/html"}, path=path)
        assert status == 404, (path, status)


# ======================================== a relay under a path: the pinned ncli, and Caddy
@pytest.fixture(scope="session")
def path_ncli_relay(path_ws):
    """The pinned ncli on the relay.yaml hydrated with relay_path = WIRE, signing as WIRE_URL."""
    yield from booted_ncli((path_ws / ".build" / "compose" / "relay.yaml").read_text(), WIRE_URL)


def blossom_request(port: int, method: str, path: str, *, host: str | None = None, data: bytes | None = None,
                    headers: dict[str, str] | None = None):
    """One Blossom request on loopback, naming `host` (when given) as the edges see it."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method, data=data,
                                     headers={**({"Host": host} if host else {}), **(headers or {})})
    try:
        with opener.open(request) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


def upload_blob(port: int, key: Key, path: str, *, host: str | None = None) -> tuple[str, bytes]:
    """PUT a fresh text blob, signed for RELAY_HOST: (its sha256, the descriptor's URL)."""
    blob = b"a blob under a relay path " + os.urandom(8)
    sha = hashlib.sha256(blob).hexdigest()
    status, _, body = blossom_request(port, "PUT", path, host=host, data=blob, headers={
        "Authorization": key.blossom_auth("upload", sha, RELAY_HOST), "Content-Type": "text/plain"})
    assert status == 200, (status, body)
    descriptor = json.loads(body)
    assert descriptor["sha256"] == sha
    return sha, descriptor["url"]


# ncli's own Cache-Control on a blob it serves (nmilat nipB7/server/server.go), members-only or
# not. A shared cache may keep a response so marked, authenticated or not (RFC 9111 section 3.5),
# which is why both edges replace it.
NCLI_BLOB_CACHE_CONTROL = "public, max-age=31536000, immutable"


def test_the_pinned_ncli_under_a_path_signs_in_at_exactly_its_url_and_answers_at_its_root(path_ncli_relay):
    """What the edges' strip rests on, against the pinned release: NIP-42 proofs name exactly
    NCLI_NIP11_URL, path and all; the WebSocket and NIP-11 answer at `/` only, never at the path;
    and with blossom.publicURL an upload's descriptor carries the path, while the authorization's
    `server` tag still names the host."""
    relay = path_ncli_relay
    key = fresh_key()
    relay.admin("members", "add", key.pubkey)
    for url, accepted in ((WIRE_URL, True), (f"{WIRE_URL}/", False), (f"wss://{RELAY_HOST}", False),
                          (f"wss://{RELAY_HOST}{WIRE}x", False)):
        wire = relay.connect()
        answer, proof = wire.prove(key, url)
        assert answer[:3] == ["OK", proof["id"], accepted], (url, answer)
        wire.ws.close()
    status, headers, _ = relay.http("GET", {"Accept": "application/nostr+json"})
    assert status == 200 and headers["Content-Type"] == "application/nostr+json"
    for path in (WIRE, f"{WIRE}/"):
        assert relay.http("GET", {"Accept": "application/nostr+json"}, path=path)[0] == 404, path
    with pytest.raises(Closed, match="upgrade refused"):
        WsClient(relay.port, WIRE)
    sha, url = upload_blob(relay.port, key, "/upload")
    assert url == f"https://{RELAY_HOST}{WIRE}/media/{sha}.txt"
    status, headers, _ = blossom_request(relay.port, "GET", f"/media/{sha}.txt", headers={
        "Authorization": key.blossom_auth("get", sha, RELAY_HOST)})
    assert status == 200 and headers.get_all("Cache-Control") == [NCLI_BLOB_CACHE_CONTROL]


class HostWsClient(WsClient):
    """WsClient, naming `host` in its upgrade request as a browser at that host would."""

    def __init__(self, port: int, path: str, host: str):
        self.sock = socket.create_connection(("127.0.0.1", port))
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                           f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise Closed(f"the edge closed the upgrade: {head!r}")
            head += chunk
        status, _, self.buf = head.partition(b"\r\n\r\n")
        if b" 101 " not in status.split(b"\r\n")[0]:
            raise Closed(f"upgrade refused: {status!r}")


# Caddy as the compose target runs it, but over plain HTTP: RELAY_HOST names the site with an
# http:// scheme, so Caddy asks no certificate authority for one; the routes are the same.
_CADDY_ENTRY = ('printf "%s" "$CADDYFILE" > /etc/caddy/Caddyfile && '
                'exec caddy run --config /etc/caddy/Caddyfile --adapter caddyfile')


@contextlib.contextmanager
def caddy_in_front(compose: Path, nip11_url: str):
    """The compose target's own edge image (compose.yaml's `edge`) on its hydrated Caddyfile, in
    front of the pinned ncli on its hydrated relay.yaml, on a Docker network of their own where
    the relay answers as `relay`, as in compose.yaml: (the relay, the edge's loopback port)."""
    problem = docker_problem()
    if problem is not None:
        pytest.skip(problem)
    image = re.search(r"^  edge:\n    image: (\S+)$", (compose / "compose.yaml").read_text(), re.MULTILINE).group(1)
    tag = os.urandom(4).hex()
    network, name = f"nostr-relay-deploy-edge-{tag}", f"nostr-relay-deploy-caddy-{tag}"
    subprocess.run(["docker", "network", "create", network], capture_output=True, check=True)
    try:
        with contextlib.contextmanager(booted_ncli)((compose / "relay.yaml").read_text(), nip11_url,
                                                    ("--network", network, "--network-alias", "relay")) as relay:
            env = {**os.environ, "CADDYFILE": (compose / "Caddyfile").read_text()}
            started = subprocess.run(
                ["docker", "run", "-d", "--name", name, "--network", network, "-p", "127.0.0.1::80", "-e", "CADDYFILE",
                 "-e", f"RELAY_HOST=http://{RELAY_HOST}", "--entrypoint", "/bin/sh", image, "-c", _CADDY_ENTRY],
                env=env, capture_output=True, text=True, check=False)
            if started.returncode != 0:
                pytest.fail(f"docker run of {image} failed:\n{started.stderr}")
            mapped = subprocess.run(["docker", "port", name, "80/tcp"], capture_output=True, text=True,
                                    check=True).stdout.splitlines()[0]
            port = int(mapped.rsplit(":", 1)[1])
            while True:
                running = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name], capture_output=True,
                                         text=True, check=False).stdout.strip()
                if running != "true":
                    logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True, check=False)
                    pytest.fail(f"Caddy stopped before it served:\n{logs.stdout[-3000:]}{logs.stderr[-3000:]}")
                try:
                    blossom_request(port, "GET", "/", host=RELAY_HOST)
                    break
                except (ConnectionError, urllib.error.URLError):
                    time.sleep(0.1)             # not listening yet; the container is still running
            yield relay, port
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
        subprocess.run(["docker", "network", "rm", network], capture_output=True, check=False)


@pytest.mark.parametrize("base", ["", WIRE], ids=["at the root", "under a path"])
def test_caddy_takes_the_path_off_and_keeps_every_blob_out_of_shared_caches(build, path_ws, base):
    """The compose edge for real (Caddy, the image compose.yaml names) in front of the pinned
    ncli: a member signs in, reads NIP-11, uploads and downloads through it, and each request
    reaches ncli at its root paths. The descriptor names the public address, which the edge
    routes back to the blob; that blob, whole, partial or HEAD, leaves the edge as
    `private, no-store`, where ncli itself says `public, ... immutable`. Under a path, a browser
    at the path and anything at the host's own paths answer 404 at the edge."""
    compose = (path_ws if base else build.parent) / ".build" / "compose"
    url = f"wss://{RELAY_HOST}{base}"
    with caddy_in_front(compose, url) as (relay, port):
        key = fresh_key()
        relay.admin("members", "add", key.pubkey)
        root = base or "/"
        wire = Wire(HostWsClient(port, root, RELAY_HOST), closes_claims=True)
        wire.auth(key, url)
        assert wire.read({"ids": ["0" * 64]}) == [], "signed in and enrolled, through the edge"
        wire.ws.close()
        if base:
            wrong = Wire(HostWsClient(port, root, RELAY_HOST), closes_claims=True)
            answer, proof = wrong.prove(key, f"wss://{RELAY_HOST}")
            assert answer[:3] == ["OK", proof["id"], False], answer
            wrong.ws.close()
        status, headers, body = blossom_request(port, "GET", root, host=RELAY_HOST,
                                                headers={"Accept": "application/nostr+json"})
        assert status == 200 and headers["Content-Type"] == "application/nostr+json"
        assert headers.get_all("Strict-Transport-Security") == (None if base else ["max-age=31536000"])
        assert json.loads(body)["limitation"]["auth_required"] is True
        sha, descriptor = upload_blob(port, key, f"{base}/upload", host=RELAY_HOST)
        public = f"https://{RELAY_HOST}{base}/media/{sha}.txt"
        assert descriptor == public
        path = urllib.parse.urlsplit(public).path
        for method, extra, wanted in (("GET", {}, 200), ("HEAD", {}, 200), ("GET", {"Range": "bytes=0-3"}, 206)):
            status, headers, _ = blossom_request(port, method, path, host=RELAY_HOST, headers={
                "Authorization": key.blossom_auth("get", sha, RELAY_HOST), **extra})
            assert status == wanted, (method, extra, status)
            assert headers.get_all("Cache-Control") == [hydrate.BLOB_CACHE_CONTROL], (method, extra)
            assert headers.get_all("Strict-Transport-Security") == (None if base else ["max-age=31536000"])
        status, headers, _ = blossom_request(port, "GET", path, host=RELAY_HOST)
        assert status == 401, "members only, through the edge too"
        status, headers, _ = blossom_request(relay.port, "GET", f"/media/{sha}.txt", headers={
            "Authorization": key.blossom_auth("get", sha, RELAY_HOST)})
        assert headers.get_all("Cache-Control") == [NCLI_BLOB_CACHE_CONTROL], "the edge, not ncli, makes it private"
        if base:
            for method, at, headers in (("GET", base, {"Accept": "text/html"}), ("GET", f"{base}/", NIP11),
                                        ("GET", "/", NIP11), ("GET", f"/media/{sha}.txt", {}),
                                        ("PUT", "/upload", {}), ("GET", f"{base.upper()}", NIP11)):
                status, answer, _ = blossom_request(port, method, at, host=RELAY_HOST, headers=headers)
                assert (status, answer.get("Server")) == (404, "Caddy"), (method, at, status)


# ============================================================ the single container's image
# `NAME=value …`, each passed to the build as --build-arg. A Docker daemon that cannot reach the
# registries names the same pinned digests under tags it already holds; the Dockerfile itself, and
# what it copies in, are always this repository's.
RENDER_BUILD_ARGS = "RENDER_BUILD_ARGS"
SINGLE_PORT = 10000


@pytest.fixture(scope="session")
def relay_image():
    """render/Dockerfile built from this repository, as render.yaml asks Render to build it."""
    problem = docker_problem()
    if problem is not None:
        pytest.skip(problem)
    tag = f"nostr-relay-deploy-single-{os.urandom(4).hex()}"
    args = [part for item in shlex.split(os.environ.get(RENDER_BUILD_ARGS, "")) for part in ("--build-arg", item)]
    built = subprocess.run(["docker", "build", "-f", str(REPO / "render" / "Dockerfile"), "-t", tag, *args, str(REPO)],
                           capture_output=True, text=True, check=False)
    if built.returncode != 0:
        pytest.fail(f"docker build of render/Dockerfile failed:\n{built.stdout[-3000:]}{built.stderr[-3000:]}")
    yield tag
    subprocess.run(["docker", "rmi", "-f", tag], capture_output=True, check=False)


class SingleContainer:
    """One run of the image on a volume: its environment, its loopback port, its logs."""

    def __init__(self, image: str, volume: str):
        self.image, self.volume = image, volume
        self.name = f"nostr-relay-deploy-single-{os.urandom(4).hex()}"
        self.port = 0

    def argv(self, env: dict[str, str], *flags: str) -> list[str]:
        return ["docker", "run", *flags, "-v", f"{self.volume}:/app/ncli/data",
                *(part for name, value in env.items() for part in ("-e", f"{name}={value}")), self.image]

    def refused(self, env: dict[str, str]) -> tuple[int, str]:
        """A start that must not serve: (its exit status, what it said)."""
        done = subprocess.run(self.argv(env, "--rm"), capture_output=True, text=True, check=False)
        return done.returncode, done.stderr

    def start(self, env: dict[str, str]) -> None:
        started = subprocess.run(self.argv(env, "-d", "--name", self.name, "-p", f"127.0.0.1::{SINGLE_PORT}"),
                                 capture_output=True, text=True, check=False)
        if started.returncode != 0:
            pytest.fail(f"docker run of the single container failed:\n{started.stderr}")
        mapped = subprocess.run(["docker", "port", self.name, f"{SINGLE_PORT}/tcp"], capture_output=True, text=True,
                                check=True).stdout.splitlines()[0]
        self.port = int(mapped.rsplit(":", 1)[1])
        while True:
            state = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", self.name], capture_output=True,
                                   text=True, check=False).stdout.strip()
            if state != "true":
                pytest.fail(f"the single container stopped before it served:\n{self.logs()[-3000:]}")
            try:
                # As a platform's health check asks: no Accept of its own, no host it knows.
                if blossom_request(self.port, "GET", hydrate.SINGLE_HEALTH_PATH)[0] == 200:
                    return
            except (ConnectionError, urllib.error.URLError):
                pass
            time.sleep(0.1)

    def exec(self, *argv: str) -> str:
        done = subprocess.run(["docker", "exec", self.name, *argv], capture_output=True, text=True, check=False)
        if done.returncode != 0:
            pytest.fail(f"docker exec {shlex.join(argv)} exited {done.returncode}\n{done.stdout}\n{done.stderr}")
        return done.stdout

    def logs(self) -> str:
        done = subprocess.run(["docker", "logs", self.name], capture_output=True, text=True, check=False)
        return done.stdout + done.stderr

    def stop(self) -> int:
        subprocess.run(["docker", "stop", self.name], capture_output=True, check=True)
        status = subprocess.run(["docker", "inspect", "-f", "{{.State.ExitCode}}", self.name], capture_output=True,
                                text=True, check=True).stdout.strip()
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True, check=False)
        return int(status)


_WHO_RUNS = """
import os
for pid in sorted(int(name) for name in os.listdir("/proc") if name.isdigit() and int(name) != os.getpid()):
    try:
        status = dict(line.split(":\\t", 1) for line in open(f"/proc/{pid}/status").read().splitlines() if ":\\t" in line)
    except OSError:
        continue
    print(status["Name"], status["Uid"].split()[0], status["Gid"].split()[0])
"""


def test_the_single_container_serves_one_owners_relay_and_refuses_another_identity(relay_image):
    """The image itself, as a platform runs it: built from render/Dockerfile, on a volume, with the
    environment render.yaml gives it. The pinned ncli and Caddy run in it unprivileged; the edge
    serves the one route table and the health check on PORT; the owner named by OWNER_NPUB is the
    one key enrolled and the only one that mints invites; a blob leaves private and unstored. On
    the same disk, a start with no owner, another owner or another signing secret serves nothing,
    and the first owner's start serves the same relay with the members it had."""
    owner, member, stranger, usurper = (fresh_key() for _ in range(4))
    volume = f"nostr-relay-deploy-single-{os.urandom(4).hex()}"
    subprocess.run(["docker", "volume", "create", volume], capture_output=True, check=True)
    env = {"PORT": str(SINGLE_PORT), "RELAY_HOST": RELAY_HOST, "OWNER_NPUB": single_entrypoint().npub(owner.pubkey),
           "RELAY_SIGNING_SECRET": base64.b64encode(os.urandom(32)).decode()}     # as Render generates one
    url = f"wss://{RELAY_HOST}"
    running = SingleContainer(relay_image, volume)

    def signed_in(key: Key) -> Wire:
        wire = Wire(HostWsClient(running.port, "/", RELAY_HOST), closes_claims=True)
        wire.auth(key, url)
        return wire

    try:
        # Before any disk holds a relay: nothing starts without an owner, or with a secret key as one.
        status, said = running.refused({name: value for name, value in env.items() if name != "OWNER_NPUB"})
        assert status == 2 and "OWNER_NPUB is not set" in said, said
        status, said = running.refused({**env, "OWNER_NPUB": "nsec1" + "q" * 58})
        assert status == 2 and "holds an nsec, a SECRET key" in said, said

        running.start(env)
        # Every process of the container but this listing itself: the start, the relay and the edge.
        assert sorted(running.exec("python3", "-c", _WHO_RUNS).splitlines()) == [
            "caddy 65532 65532", "ncli 65532 65532", "python3 65532 65532"], "nothing in it runs as root"
        status, headers, body = blossom_request(running.port, "GET", "/", host=RELAY_HOST, headers=NIP11)
        document = json.loads(body)
        assert status == 200 and headers.get_all("Strict-Transport-Security") == ["max-age=31536000"]
        assert document["limitation"]["auth_required"] is True and document["limitation"]["membership_required"] is True
        # A platform's bare check of `/` is no browser and no NIP-11 client: ncli answers 400, so
        # the health check has a route of its own, which answers only while the relay does.
        assert blossom_request(running.port, "GET", "/")[0] == 400
        status, headers, body = blossom_request(running.port, "HEAD", hydrate.SINGLE_HEALTH_PATH)
        assert status == 200 and headers["Content-Type"] == hydrate.NIP11_TYPE
        for method, path in (("GET", "/metrics"), ("GET", "/admin/membership/members"), ("POST", "/"),
                             ("GET", "/_admin/members"), ("DELETE", f"/{SHA}"), ("POST", hydrate.SINGLE_HEALTH_PATH)):
            status, headers, _ = blossom_request(running.port, method, path, host=RELAY_HOST)
            assert (status, headers.get("Server")) == (404, "Caddy"), (method, path, status)

        # The owner is enrolled, in the owner's role, and nobody else is.
        record = json.loads(running.exec("cat", f"/app/ncli/data/{single_entrypoint().IDENTITY_FILE}"))
        assert (record["owner"], record["relay"]) == (owner.pubkey, document["self"])
        listed = json.loads(running.exec("relay-admin", "members", "list", "--json"))["members"]
        assert [(row["pubkey"], row.get("roles")) for row in listed] == [(owner.pubkey, [hydrate.OWNER_ROLE])]
        outside = signed_in(stranger)
        assert outside.refusal({"ids": ["0" * 64]}).startswith("restricted:"), "a key nobody invited reads nothing"
        assert outside.refusal({"kinds": [28935], "limit": 1}).startswith("restricted:"), "and mints nothing"
        outside.ws.close()

        # The owner mints; whoever redeems is a member; a member mints nothing.
        inviting = signed_in(owner)
        [code] = [tag[1] for tag in inviting.invite()["tags"] if tag[0] == "claim"]
        inviting.ws.close()
        joining = Wire(HostWsClient(running.port, "/", RELAY_HOST), closes_claims=True)
        joining.auth(member, url)
        accepted, said = joining.publish(member.event(28934, [["-"], ["claim", code]]))
        assert accepted, said
        joining.quiet()
        assert joining.refusal({"kinds": [28935], "limit": 1}).startswith("restricted:"), "invites are the owner's"
        joining.ws.close()

        # A member's blob leaves the edge private and unstored, where ncli itself calls it public.
        sha, descriptor = upload_blob(running.port, member, "/upload", host=RELAY_HOST)
        assert descriptor == f"https://{RELAY_HOST}/media/{sha}.txt"
        for method, extra, wanted in (("GET", {}, 200), ("HEAD", {}, 200), ("GET", {"Range": "bytes=0-3"}, 206)):
            status, headers, _ = blossom_request(running.port, method, f"/media/{sha}.txt", host=RELAY_HOST, headers={
                "Authorization": member.blossom_auth("get", sha, RELAY_HOST), **extra})
            assert status == wanted, (method, extra, status)
            assert headers.get_all("Cache-Control") == [hydrate.BLOB_CACHE_CONTROL], (method, extra)
        assert blossom_request(running.port, "GET", f"/media/{sha}.txt", host=RELAY_HOST)[0] == 401
        assert "ncli" in running.logs() and env["RELAY_SIGNING_SECRET"] not in running.logs()
        assert running.stop() == 0, "SIGTERM stops the edge and the relay, and the start reports a clean stop"

        # The same disk, another identity: nothing serves, and each refusal says what to put back.
        for change, says in (({"OWNER_NPUB": ""}, "OWNER_NPUB is not set"),
                             ({"OWNER_NPUB": usurper.pubkey}, "Changing the variable replaces nobody"),
                             ({"RELAY_SIGNING_SECRET": base64.b64encode(os.urandom(32)).decode()},
                              "the secret was changed or generated again")):
            status, said = running.refused({**env, **change})
            assert status == 2 and says in said, (change, said[-1500:])
        running.start(env)
        listed = json.loads(running.exec("relay-admin", "members", "list", "--json"))["members"]
        assert {row["pubkey"]: row.get("roles") for row in listed} == {owner.pubkey: [hydrate.OWNER_ROLE],
                                                                      member.pubkey: None}, "no usurper was enrolled"
        again = signed_in(member)
        again.quiet()
        again.ws.close()
        status, _, body = blossom_request(running.port, "GET", "/", host=RELAY_HOST, headers=NIP11)
        assert json.loads(body)["self"] == record["relay"], "the same relay, by its own key"
        assert running.stop() == 0
    finally:
        subprocess.run(["docker", "rm", "-f", running.name], capture_output=True, check=False)
        subprocess.run(["docker", "volume", "rm", "-f", volume], capture_output=True, check=False)


def nostr_mailbox_cli(home: Path, *args: str) -> dict:
    """nostr-mailbox's own CLI, in a home of its own. `--home` also keeps `join` from
    installing plugins and tools on this machine, which it does for a default home, and
    `custody` keeps the home's keys out of this machine's Keychain."""
    src = Path(os.environ["NOSTR_MAILBOX_SRC"])
    script = src.parent / "skills" / "nostr-mailbox" / "scripts" / "nostr_mailbox.py"
    if not script.is_file():
        script = src / "scripts" / "nostr_mailbox.py"
    done = subprocess.run([sys.executable, str(script), "--home", str(home), *args], capture_output=True,
                          text=True, env={**os.environ, **custody(home)}, check=False)
    if done.returncode != 0:
        pytest.fail(f"nostr-mailbox {shlex.join(args)} exited {done.returncode}\n{done.stdout}\n{done.stderr}")
    return json.loads(done.stdout)


@pytest.mark.skipif(not os.environ.get("NOSTR_MAILBOX_SRC"),
                    reason="set NOSTR_MAILBOX_SRC=<nostr-mailbox checkout>/src to run "
                           "nostr-mailbox's own CLI against both relays")
def test_a_nostr_mailbox_join_url_admits_a_newcomer(any_relay, page, tmp_path):
    """The operator's `setup` and `invite`, then a newcomer's `join '<join_url>'` and
    `relay check`: nostr-mailbox's own CLI, start to finish, on each relay. The Web Console's
    reader reads the very code the CLI then redeems from the join_url."""
    relay = any_relay
    sys.path.insert(0, os.environ["NOSTR_MAILBOX_SRC"])
    from nostr_mailbox import bech32  # type: ignore[import-not-found]

    url = f"ws://127.0.0.1:{relay.port}"
    setup = nostr_mailbox_cli(tmp_path / "operator", "setup", "--relay", url, "--campaign", "demo")
    trust = Path(setup["trust_file"])
    # The operator dials the relay on loopback; NIP-42 proofs and the join_url name the
    # relay's public host, as for a seat that reaches the relay through a port-forward.
    trust.write_text(trust.read_text() + f'relay_auth_url = "wss://{RELAY_HOST}"\n')
    relay.admin("members", "add", bech32.pubkey_hex(setup["npub"]))
    invite = nostr_mailbox_cli(tmp_path / "operator", "invite")
    assert invite["via"] == "websocket (NIP-43 kind 28935)", "a member mints it: memberClaims is on"
    token = invite["token"]
    assert invite["join_url"] == f"https://{RELAY_HOST}/join/#{token}"
    [read] = read_links(tmp_path, READER.search(page).group(0), ["#" + invite["join_url"].split("#", 1)[1]])
    assert (read["code"], read["host"], read["campaign"], read["channel"]) == (invite["code"], RELAY_HOST,
                                                                              "demo", False)
    joined = nostr_mailbox_cli(tmp_path / "newcomer", "join", invite["join_url"])
    assert (joined["joined"], joined["campaign"]) == (url, "demo")
    check = nostr_mailbox_cli(tmp_path / "newcomer", "relay", "check")
    assert (check["ok"], check["authenticated"], check["relay_access"]) == (True, True, True)


def test_minting_invites_spends_the_key_read_budget_on_ncli(limited_ncli_relay, build):
    """The pinned ncli answers a member's mint (REQ kind 28935) from limits.reads: READS_PER_EVENT
    times events_per_minute a minute, half of that as its burst. So a key mints more codes than it
    may write events, is refused once its reads run out, and another key mints on. The write
    budget stays events_per_minute."""
    reads, burst = hydrate.read_budget(3)                       # limited_ncli_relay: 3 events a minute
    assert (reads, burst) == (15, 7)
    [(_alice, a), (_bob, b)] = enrolled(limited_ncli_relay, 2)
    started, minted = time.monotonic(), 0
    while True:
        try:
            a.invite()
        except Refused as refused:
            reason = str(refused)
            break
        minted += 1
        refilled = math.ceil((time.monotonic() - started) * reads / 60)    # the bucket refills as this runs
        assert minted <= burst + refilled, f"{minted} codes minted: the read budget did not hold"
    assert reason.startswith("rate-limited"), reason
    assert minted > 3, f"{minted} codes: a key reads (and mints) more than it may write"
    assert b.invite()["kind"] == 28935, "the budget is per key"
    settings = relay_settings((build / "compose" / "relay.yaml").read_text())
    assert settings["limits.events.perPubkey"] == "{events: 60, per: 1m, burst: 60}"
    assert settings["limits.reads.perPubkey"] == "{events: 300, per: 1m, burst: 150}"


# A page's whole script, run under Node against a stand-in DOM: elements by id that record
# text, values and `hidden`, a location and history, localStorage and sessionStorage, and a
# fetch that answers from the scenario and records every request. It is a test double, said
# openly: no browser lays the page out or enforces its CSP here. What it shows is what the
# script itself sends, and when, from the page's own markup (which ids start hidden). Beside
# the page's own controls, a step can `check` a box, `publish` a signed event to the relay from
# a socket of its own (signed in as the key given) while the page runs, and wait `until` an
# element's text holds a phrase, for as long as the scenario's wait. A control the script built
# inside an element (a roster row's picker or button) has no id: `click-in`, `choose-in` and
# `peek-in` reach it as the nth one of a class inside that element. A reply with `stream` is a
# text/event-stream whose chunks are read one by one and which stays open until a `release` step
# names its `end`; a page follows it only where the scenario says `streams`, which is what gives
# the page an AbortController.
PAGE_RUNNER = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const [scriptPath, scenarioPath] = process.argv.slice(2);
const scenario = JSON.parse(fs.readFileSync(scenarioPath, 'utf8'));
const elements = new Map(), requests = [];
function element(id) {
  if (!elements.has(id)) {
    const node = { id: id, value: '', className: '', checked: false, dataset: scenario.datasets[id] || {}, type: 'button',
      hidden: scenario.hidden.includes(id), listeners: {}, parentElement: { className: '' }, children: [], text: '',
      get textContent() { return this.text; }, set textContent(v) { this.text = v; this.children = []; },
      addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); },
      attrs: {}, getAttribute(k) { return this.attrs[k]; }, setAttribute(k, v) { this.attrs[k] = String(v); },
      appendChild(child) { this.children.push(child); return child; }, prepend(child) { this.children.unshift(child); },
      focus() {}, reset() {}, scrollIntoView() { requests.push({ scrolledTo: id }); } };
    elements.set(id, node);
  }
  return elements.get(id);
}
let fresh = 0;
const sandbox = {
  document: { head: { append() {} }, getElementById: element, querySelectorAll: () => [], createElement: () => element('#new' + (++fresh)),
              createTextNode: text => ({ text: text, children: [] }), documentElement: { dataset: {} }, title: '',
              visibilityState: 'visible', addEventListener() {} },
  location: { hash: scenario.hash, host: scenario.host, origin: 'https://' + scenario.host, pathname: scenario.path, search: '', assign(url) { requests.push({ navigate: url }); }, reload() { requests.push({ reload: true }); } },
  history: { replaceState(_state, _title, url) { requests.push({ replaceState: url }); } },
  localStorage: { items: new Map(), getItem(k) { return this.items.get(k) ?? null; },
    setItem(k, v) { this.items.set(k, v); requests.push({ stored: k, value: v }); },
    removeItem(k) { this.items.delete(k); }, get length() { return this.items.size; },
    key(i) { return Array.from(this.items.keys())[i]; } },
  sessionStorage: { items: new Map(), getItem(k) { return this.items.get(k) ?? null; },
    setItem(k, v) { this.items.set(k, v); requests.push({ tabStored: k, value: v }); },
    removeItem(k) { this.items.delete(k); requests.push({ tabRemoved: k }); } },
  matchMedia: () => ({ matches: false }),
  addEventListener() {}, clearTimeout, requestAnimationFrame() {}, cancelAnimationFrame() {},
  navigator: { clipboard: { writeText: async text => requests.push({ copied: text }) } },
  console: console, crypto: globalThis.crypto, TextEncoder, TextDecoder, URL, URLSearchParams,
  atob, btoa, setTimeout, Promise, JSON, Uint8Array, Array, Object, Map, Error, String, Math, Date,
  fetch: async (url, init) => {
    init = init || {};
    requests.push({ url: String(url), method: init.method || 'GET', headers: Object.assign({}, init.headers || {}),
                    body: init.body || null, credentials: init.credentials || null });
    const queue = scenario.replies[String(url)] || [];
    const reply = queue.length ? queue.shift() : { status: 200, body: JSON.stringify({ name: 'test relay', limitation: {} }) };
    if (reply.hold) await held(reply.hold).promise;   // answered once a `release` step names it
    if (reply.stream) {
      const chunks = reply.stream.slice();
      return { ok: true, status: reply.status, json: async () => JSON.parse(chunks.join('')),
               headers: { get: (name) => name.toLowerCase() === 'content-type' ? 'text/event-stream; charset=utf-8' : null },
               body: { getReader: () => ({ read: async () => {
                 if (chunks.length) return { done: false, value: new TextEncoder().encode(chunks.shift()) };
                 await held(reply.end).promise;                // open until a `release` step names it
                 return { done: true, value: undefined };
               } }) } };
    }
    const answer = { ok: reply.status >= 200 && reply.status < 300, status: reply.status,
                     json: async () => JSON.parse(reply.body), text: async () => reply.body };
    answer.clone = () => answer;
    return answer;
  },
};
if (scenario.streams) sandbox.AbortController = AbortController;
sandbox.window = sandbox;
vm.createContext(sandbox);
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
const holds = new Map(), started = [];
function held(name) {
  if (!holds.has(name)) { let resolve; const promise = new Promise((r) => { resolve = r; }); holds.set(name, { promise, resolve }); }
  return holds.get(name);
}
// A control the script built inside element `id`: the nth (from 0) whose class list holds `cls`.
function inside(id, cls, nth) {
  const hits = [];
  (function walk(node) {
    for (const child of node.children || []) {
      if (String(child.className || '').split(' ').includes(cls)) hits.push(child);
      walk(child);
    }
  })(element(id));
  if (!hits[nth]) throw new Error('#' + id + ' holds ' + hits.length + ' .' + cls + ': there is no number ' + nth);
  return hits[nth];
}
function deadline() { return Date.now() + scenario.wait_s * 1000; }
async function until(id, phrase) {
  const by = deadline();
  while (!String(element(id).textContent).includes(phrase)) {
    if (Date.now() > by) throw new Error('#' + id + ' never said ' + JSON.stringify(phrase) + '; it says ' + JSON.stringify(element(id).textContent));
    await settle();
  }
}
// A key that signs outside the page (an extension, or a socket of the scenario's own), with the
// console's own BIP-340 arithmetic, loaded on its own: the relay checks every signature it makes.
let signer = null;
function signing() {
  if (!signer) {
    const context = vm.createContext({ crypto: globalThis.crypto, TextEncoder, BigInt, Uint8Array, Array, Error });
    signer = vm.runInContext(fs.readFileSync(scenario.nm1, 'utf8') + fs.readFileSync(scenario.secp256k1, 'utf8') +
      '\n({ getPublicKey, schnorrSign, sha256, utf8, hexOf, unhex });', context);
  }
  return signer;
}
function secretKey(hex) {
  const api = signing(), secret = api.unhex(hex);
  return { secret: secret, pubkey: api.hexOf(api.getPublicKey(secret)) };
}
async function signEvent(key, kind, tags, content, createdAt) {
  const api = signing();
  const id = await api.sha256(api.utf8(JSON.stringify([0, key.pubkey, createdAt, kind, tags, content])));
  return { id: api.hexOf(id), pubkey: key.pubkey, created_at: createdAt, kind: kind, tags: tags, content: content,
           sig: api.hexOf(await api.schnorrSign(id, key.secret)) };
}
async function publishAs(secret, event) {
  const key = secretKey(secret), ws = new WebSocket('ws://127.0.0.1:' + scenario.port), queue = [], waiting = [];
  ws.onmessage = (m) => { const f = JSON.parse(m.data); const w = waiting.shift(); if (w) w(f); else queue.push(f); };
  const by = deadline();
  const frame = async () => {
    while (!queue.length) { if (Date.now() > by) throw new Error('the relay did not answer the publishing socket'); await settle(); }
    return queue.shift();
  };
  const [verb, challenge] = await frame();
  if (verb !== 'AUTH') throw new Error('expected an AUTH challenge, got ' + verb);
  const proof = await signEvent(key, 22242, [['relay', 'wss://' + scenario.host], ['challenge', challenge]], '', Math.floor(Date.now() / 1000));
  ws.send(JSON.stringify(['AUTH', proof]));
  const authed = await frame();
  if (authed[0] !== 'OK' || authed[2] !== true) throw new Error('AUTH refused: ' + JSON.stringify(authed));
  ws.send(JSON.stringify(['EVENT', event]));
  const ok = await frame();
  if (ok[0] !== 'OK' || ok[2] !== true) throw new Error('EVENT refused: ' + JSON.stringify(ok));
  ws.close();
}
(async () => {
  if (scenario.port) {
    sandbox.WebSocket = class extends WebSocket {
      constructor(url) { super('ws://127.0.0.1:' + scenario.port); requests.push({ dial: url }); }
      send(message) { requests.push({ frame: JSON.parse(message) }); super.send(message); }
      close() { requests.push({ socketClosed: true }); super.close(); }
    };
    sandbox.fetch = async (url, init) => {
      requests.push({ url, headers: init.headers });
      return fetch('http://127.0.0.1:' + scenario.port + url, init);
    };
  }
  if (scenario.extension) {
    const key = secretKey(scenario.extension);
    sandbox.nostr = { getPublicKey: () => key.pubkey,
      signEvent: (e) => signEvent(key, e.kind, e.tags, e.content, e.created_at) };
  }
  for (const id of scenario.hidden) element(id);
  vm.runInContext(fs.readFileSync(scriptPath, 'utf8'), sandbox);
  await settle();
  for (const [verb, id, value] of scenario.steps) {
    if (verb === 'set') element(id).value = value;
    if (verb === 'check') element(id).checked = value;
    if (verb === 'publish') await publishAs(id, value);
    if (verb === 'until') await until(id, value);
    if (['submit', 'click', 'input', 'keydown', 'change'].includes(verb)) {
      for (const fn of element(id).listeners[verb] || []) await fn({ key: value, preventDefault() {} });
    }
    // A click whose work goes on while the next steps run (its reply held until `release`).
    if (verb === 'start') for (const fn of element(id).listeners.click || []) started.push(fn({ preventDefault() {} }));
    if (verb === 'release') held(id).resolve();
    if (verb === 'peek') requests.push({ peek: id, text: String(element(id).textContent), value: element(id).value, hidden: element(id).hidden });
    if (verb === 'click-in') for (const fn of inside(id, value[0], value[1]).listeners.click || []) await fn({ preventDefault() {} });
    if (verb === 'choose-in') {
      const picker = inside(id, value[0], value[1]);
      picker.value = value[2];
      for (const fn of picker.listeners.change || []) await fn({ preventDefault() {} });
    }
    if (verb === 'peek-in') {
      const node = inside(id, value[0], value[1]);
      requests.push({ peek: id + ' .' + value[0], text: String(node.textContent), value: node.value });
    }
    if (verb === 'mark') requests.push({ mark: id });
    await settle();
  }
  await Promise.all(started);
  await settle();
  const seen = {};
  // What an element holds, as nested [className, text, children…] lists: what a feed shows.
  const tree = (node) => [node.className || '', node.text === undefined ? '' : String(node.text), ...(node.children || []).map(tree)];
  for (const [id, node] of elements) if (!id.startsWith('#new')) seen[id] = { text: node.textContent, value: node.value, hidden: node.hidden, disabled: node.disabled, className: node.className, attrs: node.attrs, dataset: node.dataset, ...(node.open ? { open: true } : {}), ...(node.children.length ? { children: node.children.map(tree) } : {}) };
  process.stdout.write(JSON.stringify({ requests: requests, elements: seen }) + "\n", () => process.exit(0));
})().catch((err) => { console.error(err); process.exit(1); });
"""


# How long a page step waits on the relay: the console's own wait for one answer, nostr-mailbox's
# event.DEFAULT_WAIT_S. A witness that passes never waits this long.
PAGE_WAIT_S = 25


def run_page(tmp_path: Path, page: str, *, hash: str = "", steps: list | None = None,
             replies: dict | None = None, path: str = "/join/", relay_port: int | None = None,
             extension: str | None = None, host: str = RELAY_HOST, streams: bool = False) -> dict:
    """Run `page`'s script under PAGE_RUNNER: what it requested, and its elements after."""
    script = re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)
    tags = _parsed(page).tags
    hidden = sorted({a["id"] for _, a in tags if "hidden" in a and "id" in a})
    datasets = {a["id"]: {k[5:]: v for k, v in a.items() if k.startswith("data-")} for _, a in tags if "id" in a}
    (tmp_path / "page.js").write_text(script)
    (tmp_path / "runner.cjs").write_text(PAGE_RUNNER)
    (tmp_path / "scenario.json").write_text(json.dumps({"hash": hash, "host": host, "hidden": hidden,
                                                        "wait_s": PAGE_WAIT_S, "streams": streams,
                                                        "steps": steps or [], "replies": replies or {}, "path": path,
                                                        "datasets": datasets, "port": relay_port,
                                                        "extension": extension,
                                                        "nm1": str(REPO / "templates/console/nm1.js"),
                                                        "secp256k1": str(REPO / "templates/console/secp256k1.js")}))
    done = subprocess.run(["node", str(tmp_path / "runner.cjs"), str(tmp_path / "page.js"),
                           str(tmp_path / "scenario.json")], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def bearers(requests: list[dict]) -> list[dict]:
    return [r for r in requests if "url" in r and any(k.lower() == "authorization" for k in r["headers"])]


def test_an_invite_link_opens_the_console_and_sends_its_token_nowhere(console_ws, tmp_path):
    """Reading a link at boot must never send its bearer token anywhere or enable member controls."""
    code = hashlib.sha256(b"a code the console reads").hexdigest()
    token = invite_token(schema="cf.transport/1", relay=f"wss://{RELAY_HOST}", campaign="agents",
                         operator_pubkeys=[NIP19_NPUB], campaign_key="cd" * 32, code=code)
    opened = run_page(tmp_path, console_page(console_ws)[0], hash=f"#{token}")
    requests, seen = opened["requests"], opened["elements"]
    assert requests[0] == {"replaceState": "/join/"}, "the fragment leaves the address bar first"
    assert bearers(requests) == [] and [r["url"] for r in requests if "url" in r] == ["/", "/api/me"], \
        "only NIP-11 and the account probe at boot"
    probe = next(r for r in requests if r.get("url") == "/api/me")
    assert (probe["method"], probe["headers"], probe["body"]) == \
        ("GET", {"Accept": "application/json", "X-Crosswire-Requested-With": "1"}, None)
    assert token not in json.dumps(requests) and code not in json.dumps(requests)
    assert not any("dial" in r or "stored" in r for r in requests), "no socket and nothing kept"
    assert seen["open-invite"]["text"] == "Redeem this invite" and seen["link-card"]["hidden"] is False
    assert seen["link-command"]["text"] == f"crosswire join {token}"
    assert seen["workspace"]["hidden"] is True


def _principal_jwt(exp: int) -> str:
    """A token shaped like the Console's principal, for the page to hold and send: the page reads
    only its `exp`, and the gateway (gateway/tests) checks the signature, which is none here."""
    def part(data: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")
    return f"{part({'alg': 'EdDSA', 'typ': 'JWT'})}.{part({'exp': exp, 'account_id': '42'})}.c2ln"


def test_the_hosted_page_signs_in_with_the_consoles_principal_and_sends_the_gateway_no_cookie(hosted_ws, tmp_path):
    """The hosted page asks its origin's Console (POST [console] principal_url, with the Console's
    own cookie) for a principal for `<origin>/wire`, and sends it as a bearer to the gateway under
    /wire, cookies omitted. A principal the gateway refuses as principal_invalid is asked for once
    more and the request repeated. It keeps the principal in memory: nothing is stored. An invite
    link's token waits in the address until the account is in view, then moves to the join field."""
    page = (hosted_ws / ".build" / "kubernetes" / "console" / "index.html").read_text()
    stale, fresh = _principal_jwt(4102444800), _principal_jwt(4102444801)
    me = {**{k: v for k, v in ACCOUNT_ME.items() if k != "logout_url"}, "principal": True,
          "relay_url": WIRE_URL, "mcp_url": f"https://{RELAY_HOST}{WIRE}/mcp"}
    ran = run_page(tmp_path, page, path=f"{WIRE}/join/", hash="#nm1_abc", replies={
        PRINCIPAL: [{"status": 200, "body": json.dumps({"token": stale})},
                    {"status": 200, "body": json.dumps({"token": fresh})}],
        f"{WIRE}/api/me": [{"status": 401, "body": json.dumps({"error": "principal_invalid", "message": "expired"})},
                           {"status": 200, "body": json.dumps(me)}]})
    requests, els = ran["requests"], ran["elements"]
    asked = [r for r in requests if r.get("url") == PRINCIPAL]
    assert [(r["method"], r["credentials"], json.loads(r["body"])) for r in asked] == \
        [("POST", "same-origin", {"audience": f"https://{RELAY_HOST}{WIRE}"})] * 2
    assert all(r["headers"]["X-Crosswire-Requested-With"] == "1" and "Authorization" not in r["headers"] for r in asked)
    gateway = [r for r in requests if "url" in r and r["url"] != PRINCIPAL]
    assert gateway and all(r["url"].startswith(f"{WIRE}/") for r in gateway), [r["url"] for r in gateway]
    assert all(r["credentials"] == "omit" for r in gateway), "no cookie goes to the gateway"
    assert [r["headers"]["Authorization"] for r in gateway if r["url"] == f"{WIRE}/api/me"][:2] == \
        [f"Bearer {stale}", f"Bearer {fresh}"]
    assert all(r["headers"]["Authorization"] == f"Bearer {fresh}" for r in gateway[2:])
    assert not any("stored" in r or "tabStored" in r for r in requests), "the principal lives in memory only"
    assert els["account"]["hidden"] is False and els["account-mcp"]["text"] == f"https://{RELAY_HOST}{WIRE}/mcp"
    assert els["account-join-token"]["value"] == "nm1_abc"
    assert {"replaceState": f"{WIRE}/join/"} in requests

    # Nobody signed in to the Console: the gateway is never asked, the page links to the Console's
    # sign-in (a path on this origin only), and an invite link's token stays in the address.
    for login_url, href in (("/login?next=/wire/", "/login?next=/wire/"), ("//attacker.example/login", "/")):
        out = run_page(tmp_path, page, path=f"{WIRE}/join/", hash="#nm1_abc", replies={
            PRINCIPAL: [{"status": 401, "body": json.dumps({"login_url": login_url})}]})
        assert [r["url"] for r in out["requests"] if "url" in r] == [PRINCIPAL]
        assert out["elements"]["account"]["hidden"] is True and out["elements"]["account-card"]["hidden"] is False
        assert out["elements"]["account-login"]["attrs"]["href"] == href
        assert not any("replaceState" in r for r in out["requests"])


HOSTED_ME = {**{k: v for k, v in {
    "enabled": True, "authenticated": True, "relay_url": WIRE_URL, "mcp_url": f"https://{RELAY_HOST}{WIRE}/mcp",
    "user": {"email": "ada@example.com", "name": "Ada", "npub": NIP19_NPUB, "pubkey": NIP19_HEX},
    "rooms": [{"slug": "main", "group_id": "main-7e7e9c42a91b", "created_at": 1}],
    "quotas": {"rooms": {"used": 1, "limit": 5, "remaining": 4},
               "invites_today": {"used": 0, "limit": 20, "remaining": 20, "resets_at": 86400}}}.items()},
             "principal": True}


def test_the_hosted_page_is_crosswire_with_a_way_back_to_its_workspace(hosted_ws, console_ws, tmp_path):
    """On a company's origin the page is Crosswire, never a bare relay console: its title and mark say
    Crosswire unless [console] names a title (the relay's NIP-11 name is no page title there), the mark
    leads to the page's own root (/wire/), a crumb before it leads back to the origin's root (the
    company workspace), and the footer names it too. Signed in, the header shows the account as a
    quiet pill that only says who is signed in. The full console, the root of its own origin, has no
    crumb, and its mark stays where it was. Both pages are the same chalk paper: one stylesheet, light
    only, so a system in dark mode changes neither."""
    page = (hosted_ws / ".build" / "kubernetes" / "console" / "index.html").read_text()
    full = console_page(console_ws)[0]
    tags = _parsed(page).tags
    assert "<title>Crosswire</title>" in page and '<h1 class="wordmark">Crosswire</h1>' in page
    crumb = next(a for _, a in tags if a.get("id") == "workspace-home")
    assert crumb == {"class": "crumb", "id": "workspace-home", "href": "/", "title": "Back to your workspace"}
    brand = next(a for _, a in tags if a.get("class") == "brand-link")
    assert brand == {"class": "brand-link", "href": f"{WIRE}/"}
    assert page.index('id="workspace-home"') < page.index('class="brand-link"') < page.index('class="wordmark"')
    assert 'id="workspace-home"' not in full and next(
        a for _, a in _parsed(full).tags if a.get("class") == "brand-link") == {"class": "brand-link", "href": "#"}
    cfg = hydrate.load_config(hosted_ws / "relay.local.toml")
    named = hydrate.console_html(hydrate.console_parts(hosted=True), {**cfg["console"], "title": "Acme rooms"},
                                 cfg["relay"]["relay_name"], base=WIRE, relay=WIRE_URL)
    assert "<title>Acme rooms</title>" in named and '<h1 class="wordmark">Acme rooms</h1>' in named
    assert cfg["relay"]["relay_name"] not in page, "the relay's NIP-11 name is no title on the company's origin"
    # One paper: the hosted page's stylesheet is the full console's, light only.
    style = re.search(r"<style>(.*?)</style>", page, re.DOTALL).group(1)
    assert style == re.search(r"<style>(.*?)</style>", full, re.DOTALL).group(1)
    assert "prefers-color-scheme" not in style and "color-scheme: dark" not in style
    assert '<meta name="color-scheme" content="light">' in page
    signed_in = run_page(tmp_path, page, path=f"{WIRE}/", replies={
        PRINCIPAL: [{"status": 200, "body": json.dumps({"token": _principal_jwt(4102444800)})}],
        f"{WIRE}/api/me": [{"status": 200, "body": json.dumps(HOSTED_ME)}]})["elements"]
    assert signed_in["relay-name"]["text"] == "Crosswire"
    assert (signed_in["header-account"]["hidden"], signed_in["header-account-label"]["text"]) == (False, "Ada")
    assert signed_in["header-account"]["attrs"]["title"] == "Signed in as Ada · ada@example.com"
    assert signed_in["header-signin"]["hidden"] is True and signed_in["account-signout"]["hidden"] is True


def test_the_hosted_page_signs_in_alike_at_wire_and_at_wire_slash(hosted_ws, tmp_path):
    """The edge serves the hosted page at /wire, /wire/ and /wire/join/. Wherever it opened, it asks
    the Console for a principal for the one base `<origin>/wire` and calls the gateway at /wire/api/…,
    with the same requests in the same order: no path of its own address leaks into either."""
    page = (hosted_ws / ".build" / "kubernetes" / "console" / "index.html").read_text()
    token = _principal_jwt(4102444800)
    calls, shown = {}, {}
    for path in (WIRE, f"{WIRE}/", f"{WIRE}/join/"):
        ran = run_page(tmp_path, page, path=path, replies={
            PRINCIPAL: [{"status": 200, "body": json.dumps({"token": token})}],
            f"{WIRE}/api/me": [{"status": 200, "body": json.dumps(HOSTED_ME)}]})
        calls[path] = [(r["url"], r["method"], r["headers"].get("Authorization"), r["credentials"],
                        json.loads(r["body"]) if r["body"] else None) for r in ran["requests"] if "url" in r]
        shown[path] = (ran["elements"]["account"]["hidden"], ran["elements"]["account-card"]["hidden"])
    assert calls[WIRE] == calls[f"{WIRE}/"] == calls[f"{WIRE}/join/"], calls
    assert calls[WIRE][0] == (PRINCIPAL, "POST", None, "same-origin", {"audience": f"https://{RELAY_HOST}{WIRE}"})
    assert calls[WIRE][1] == (f"{WIRE}/api/me", "GET", f"Bearer {token}", "omit", None)
    assert all(url.startswith(f"{WIRE}/api/") for url, *_ in calls[WIRE][1:])
    assert set(shown.values()) == {(False, True)}, "signed in at every one of its addresses"


def test_the_hosted_page_never_strands_a_person_on_a_bare_refusal(hosted_ws, console_ws, tmp_path):
    """Nobody signed in to the Console: one action, the Console's sign-in, which comes back here. The
    Console or the gateway refusing this person (403): their words on the card, and a sign-in as
    someone else; the header offers no sign-in that would come back to the same refusal. Anything
    else (a principal the gateway still refuses after a fresh one, a Console that answers 500): what
    happened on the card and Try again, which asks for a fresh principal and opens the account once
    it holds. No state shows a bare status code, and none is written where it cannot be seen (the
    workspace's own status line, hidden while there is no account). The full console's card keeps the
    words of its markup: its gateway signs in with its own provider."""
    page = (hosted_ws / ".build" / "kubernetes" / "console" / "index.html").read_text()
    me_url = f"{WIRE}/api/me"

    def card(els: dict) -> dict:
        return {"title": els["account-card-title"]["text"], "action": els["account-login"]["text"],
                "href": els["account-login"]["attrs"].get("href"), "status": els["account-card-status"]["text"],
                "sign-in": not els["account-login"]["hidden"], "retry": not els["account-retry"]["hidden"],
                "header": not els["header-signin"]["hidden"], "card": not els["account-card"]["hidden"],
                "account": not els["account"]["hidden"],
                "hidden-status": els.get("account-status", {}).get("text", "")}

    def principal_reply(n: int) -> dict:
        return {"status": 200, "body": json.dumps({"token": _principal_jwt(4102444800 + n)})}

    signed_out = run_page(tmp_path, page, path=f"{WIRE}/", replies={
        PRINCIPAL: [{"status": 401, "body": json.dumps({"login_url": "/login?next=/wire/"})}]})
    assert card(signed_out["elements"]) == {
        "title": "Sign in to Crosswire", "action": "Sign in with your work account", "href": "/login?next=/wire/",
        "status": "", "sign-in": True, "retry": False, "header": True, "card": True, "account": False,
        "hidden-status": ""}
    assert signed_out["elements"]["header-signin"]["attrs"]["href"] == "/login?next=/wire/"

    not_member = "Your account is not a member of this company."
    console_refused = run_page(tmp_path, page, path=f"{WIRE}/", replies={
        PRINCIPAL: [{"status": 403, "body": json.dumps({"message": not_member})}]})
    assert [r["url"] for r in console_refused["requests"] if "url" in r] == [PRINCIPAL], "the gateway is not asked"
    assert card(console_refused["elements"]) == {
        "title": "This account can’t open Crosswire here", "action": "Sign in with another account", "href": "/",
        "status": not_member, "sign-in": True, "retry": False, "header": False, "card": True, "account": False,
        "hidden-status": ""}

    unlisted = "This relay admits addresses at acme.example only."
    gateway_refused = run_page(tmp_path, page, path=f"{WIRE}/", replies={
        PRINCIPAL: [principal_reply(0)],
        me_url: [{"status": 403, "body": json.dumps({"error": "not_admitted", "message": unlisted})}]})
    assert card(gateway_refused["elements"]) == {**card(console_refused["elements"]), "status": unlisted}

    refused = "the Console principal was refused: Signature verification failed. Ask the Console for a new principal."
    invalid = {"status": 401, "body": json.dumps({"error": "principal_invalid", "message": refused})}
    stuck = run_page(tmp_path, page, path=f"{WIRE}/", replies={
        PRINCIPAL: [principal_reply(0), principal_reply(1), principal_reply(2)],
        me_url: [invalid, invalid, {"status": 200, "body": json.dumps(HOSTED_ME)}]},
        steps=[["until", "account-card-title", "couldn’t open"], ["peek", "account-card-status"],
               ["peek", "account-retry"], ["peek", "account-login"], ["peek", "header-signin"],
               ["click", "account-retry"]])
    peeks = {r["peek"]: r for r in stuck["requests"] if "peek" in r}
    assert peeks["account-card-status"]["text"] == "Crosswire did not accept this workspace’s sign-in: " + refused
    assert (peeks["account-retry"]["hidden"], peeks["account-login"]["hidden"], peeks["header-signin"]["hidden"]) == (
        False, True, True), "Try again, and no sign-in that would come back to the same answer"
    asked = [r["url"] for r in stuck["requests"] if r.get("url") == PRINCIPAL]
    assert len(asked) == 3, "the retry asks the Console for a fresh principal"
    after = card(stuck["elements"])
    assert (after["account"], after["card"], after["retry"], after["status"]) == (True, False, False, "")

    down = run_page(tmp_path, page, path=f"{WIRE}/", replies={PRINCIPAL: [{"status": 500, "body": "<html>oops"}]})
    assert card(down["elements"]) == {
        "title": "Crosswire couldn’t open your rooms", "action": "Sign in", "href": "/",
        "status": "The console issued no sign-in for this workspace (HTTP 500).", "sign-in": False, "retry": True,
        "header": False, "card": True, "account": False, "hidden-status": ""}

    full = run_page(tmp_path, console_page(console_ws)[0], path="/", replies={
        "/api/me": [{"status": 200, "body": json.dumps(SIGNED_OUT)}]})["elements"]
    assert "account-card-title" not in full and "account-card-lede" not in full and full["account-login"]["text"] == "", \
        "the full console's card says what its markup says: the script writes none of its words"
    assert (full["account-retry"]["hidden"], full["account-login"]["hidden"], full["account-card-status"]["text"]) == (
        True, False, "")


def test_a_pasted_invite_gets_the_preview_a_clicked_link_gets(console_ws, tmp_path):
    page = console_page(console_ws)[0]
    code = hashlib.sha256(b"a pasted code").hexdigest()
    token = invite_token(schema="cf.transport/1", relay=f"wss://{RELAY_HOST}", campaign="agents",
                         operator_pubkeys=[NIP19_NPUB], code=code, member="boaz")
    for steps, fragment in (([], f"#{token}"), ([["set", "open-token", token], ["input", "open-token"]], "")):
        preview = run_page(tmp_path, page, hash=fragment, steps=steps)
        assert token not in json.dumps(preview["requests"])
        assert not any("dial" in r or "stored" in r for r in preview["requests"])
        els = preview["elements"]
        assert not els["link-card"]["hidden"] and els["link-command"]["text"] == f"crosswire join {token}"
        assert els["link-about"]["text"] == "An invite to campaign agents on this relay, for boaz."
    for given in (f"https://{RELAY_HOST}/join/#{token}", token, f"#join={token}"):
        seen = run_page(tmp_path, page, steps=[["set", "open-token", given], ["submit", "open-form"]])
        assert bearers(seen["requests"]) == []
        els = seen["elements"]
        assert els["open-token"]["value"] == "", "the pasted token does not linger in the field"
        assert not els["link-card"]["hidden"], given
        assert els["link-about"]["text"] == "An invite to campaign agents on this relay, for boaz."
        assert els["link-command"]["text"] == f"crosswire join {token}"
    seen = run_page(tmp_path, page, steps=[["set", "open-token", code], ["submit", "open-form"]])
    assert seen["elements"]["open-invite"]["text"] == "Redeem this invite", "retain the claim for retry"


ACCOUNT_ME = {"enabled": True, "authenticated": True, "relay_url": f"wss://{RELAY_HOST}",
              "mcp_url": f"https://{RELAY_HOST}/mcp", "logout_url": "/auth/logout",
              "user": {"email": "ada@example.com", "name": "Ada", "npub": NIP19_NPUB, "pubkey": NIP19_HEX},
              "rooms": [{"slug": "main", "group_id": "main-7e7e9c42a91b", "created_at": 1}],
              "quotas": {"rooms": {"used": 1, "limit": 5, "remaining": 4},
                         "invites_today": {"used": 0, "limit": 20, "remaining": 20, "resets_at": 86400}}}
SIGNED_OUT = {"enabled": True, "authenticated": False, "login_url": "/auth/login", "relay_url": f"wss://{RELAY_HOST}",
              "mcp_url": f"https://{RELAY_HOST}/mcp"}


def test_the_relay_tab_shows_the_hosted_account_only_where_a_gateway_answers(page, tmp_path):
    """gateway/ answers GET /api/me beside the relay. Where nothing does (a relay without the
    gateway), the tab is exactly as it was: no account card, no panel, and the request link
    [console] names. Signed out, a sign-in card takes the link's place beside "Have an invite
    link?"; signed in, the panel mints CLI invites and makes rooms with same-origin fetches
    that carry X-Crosswire-Requested-With, never a form post."""
    relay_tab = _tab(page, "relay")
    assert 'id="account" aria-labelledby="account-title" hidden' in relay_tab
    assert '<div class="invite-slot" id="account-card" hidden>' in relay_tab
    assert '<a class="account-go" id="account-login" href="#relay">Start free or sign in</a>' in relay_tab, \
        "the sign-in address comes from /api/me; the markup links nowhere else"
    # The front door is the email sign-in, ahead of the invite card; a key of one's own and the CLI
    # are the advanced ways in, and say so. The card says plainly who holds a hosted account's keys.
    assert relay_tab.index('id="account-card"') < relay_tab.index('id="invited-card"')
    assert '<h3 id="account-card-title">Start free with your email</h3>' in relay_tab
    custody = relay_tab[relay_tab.index('id="account-card-custody"'):relay_tab.index('id="invited-card"')]
    for said in ("<strong>Hosted keys.</strong>", "makes your signing key and keeps it", "encrypted on its server",
                 "whoever runs this relay could read those rooms", "keys that never leave your device",
                 '<a href="#architecture">host your own relay</a>'):
        assert said in custody, said
    for summary in ("<summary>Advanced: sign in with your own key or a browser extension</summary>",
                    "<summary>Advanced: join with the CLI instead</summary>"):
        assert summary in relay_tab, summary
    # The hosted page signs in with its Console and holds no raw key: it carries none of that copy.
    hosted_body = hydrate.console_parts(hosted=True)["body"]
    assert 'id="account-card"' in hosted_body and "account-card-custody" not in hosted_body
    assert "Advanced:" not in hosted_body and 'id="account-card-closed" hidden' in hosted_body
    # The request link where [console] names one: shown without a gateway, put away by one.
    linked = hydrate.console_html(hydrate.console_parts(), {
        **hydrate.load_config(REPO / "relay.toml.example")["console"],
        "request_access_url": "https://invites.example.com/ask"}, "a relay")
    assert '<div class="invite-slot" id="request-card">' in _tab(linked, "relay")

    def shown(els: dict) -> tuple:
        return tuple(not els[name]["hidden"] for name in ("account-card", "account", "request-card"))

    # Nothing that is not a gateway's {enabled: true} answer shows the account.
    for reply in ({"status": 404, "body": "not found"}, {"status": 200, "body": "<!doctype html>"},
                  {"status": 200, "body": json.dumps({"name": "a relay", "limitation": {}})}):
        assert shown(run_page(tmp_path, linked, path="/", replies={"/api/me": [reply]})["elements"]) == (
            False, False, True)

    signed_out = run_page(tmp_path, page, path="/", replies={"/api/me": [{"status": 200, "body": json.dumps(SIGNED_OUT)}]})
    els = signed_out["elements"]
    assert shown(els) == (True, False, False) and els["account-login"]["attrs"]["href"] == "/auth/login"
    assert els["account-card-closed"]["hidden"], "new accounts are open unless the gateway says otherwise"
    for signups, hidden in (("open", True), ("closed", False)):
        told = run_page(tmp_path, page, path="/", replies={"/api/me": [
            {"status": 200, "body": json.dumps({**SIGNED_OUT, "signups": signups})}]})["elements"]
        assert told["account-card-closed"]["hidden"] is hidden, signups
        assert shown(told) == (True, False, False), "an account that exists still signs in"
    elsewhere = {**SIGNED_OUT, "login_url": "//attacker.example/auth/login"}
    hostile = run_page(tmp_path, page, path="/", replies={"/api/me": [{"status": 200, "body": json.dumps(elsewhere)}]})
    assert hostile["elements"]["account-login"]["attrs"]["href"] == "/auth/login", "only a path on this origin"

    invite = {"token": "nm1_x", "join_url": f"https://{RELAY_HOST}/join/#nm1_x",
              "cli_command": f"crosswire join 'https://{RELAY_HOST}/join/#nm1_x'", "relay_code": "c", "room": "main",
              "group_id": "main-7e7e9c42a91b", "epochs_in_token": [1], "expires_in_s": 604800, "expires_at": 2}
    after_mint = {**ACCOUNT_ME, "quotas": {**ACCOUNT_ME["quotas"],
                                           "invites_today": {"used": 1, "limit": 20, "remaining": 19, "resets_at": 86400}}}
    with_ops = {**after_mint, "rooms": [*ACCOUNT_ME["rooms"], {"slug": "ops", "group_id": "ops-7e7e9c42a91b",
                                                               "created_at": 3}],
                "quotas": {**after_mint["quotas"], "rooms": {"used": 2, "limit": 5, "remaining": 3}}}
    me = [{"status": 200, "body": json.dumps(body)} for body in (ACCOUNT_ME, after_mint, with_ops)]
    ran = run_page(tmp_path, page, path="/", replies={
        "/api/me": me, "/api/invites": [{"status": 201, "body": json.dumps(invite)}],
        "/api/rooms": [{"status": 201, "body": json.dumps({"room": with_ops["rooms"][1]})}]},
        steps=[["click", "account-mint"], ["set", "account-new-room", "#ops"], ["submit", "account-room-form"]])
    els, requests = ran["elements"], ran["requests"]
    assert shown(els) == (False, True, False)
    assert (els["account-name"]["text"], els["account-email"]["text"], els["account-npub"]["text"]) == (
        "Ada", "ada@example.com", NIP19_NPUB)
    assert els["account-mcp"]["text"] == f"https://{RELAY_HOST}/mcp"
    # The invite minted for #main is a bearer secret with #main's keys: once #ops is in view it
    # leaves the page, its text included, so it cannot be copied as an invite into #ops.
    assert (els["account-cli"]["text"], els["account-join"]["text"]) == ("", "")
    assert els["account-invite"]["hidden"] is True
    assert els["account-quota"]["text"].startswith("19 of 20 CLI invites left today")
    assert els["account-rooms-note"]["text"].startswith("2 of 5 rooms") and els["account-room"]["value"] == "ops"
    assert els["account-status"]["text"] == "Room #ops is ready."
    writes = [r for r in requests if r.get("method") == "POST"]
    assert [(r["url"], json.loads(r["body"])) for r in writes] == [("/api/invites", {"room": "main"}),
                                                                   ("/api/rooms", {"slug": "ops"})]
    assert all(r["headers"] == {"Content-Type": "application/json", "X-Crosswire-Requested-With": "1"} for r in writes)
    assert [r["url"] for r in requests if r.get("url") == "/api/me"] == ["/api/me"] * 3, "each write reads the account again"

    minted = {"/api/me": [me[0], {"status": 200, "body": json.dumps(with_ops)}],
              "/api/invites": [{"status": 201, "body": json.dumps(invite)}]}
    fresh = run_page(tmp_path, page, path="/", steps=[["click", "account-mint"]], replies=minted)["elements"]
    assert (fresh["account-cli"]["text"], fresh["account-join"]["text"]) == (invite["cli_command"], invite["join_url"])
    assert fresh["account-invite"]["hidden"] is False and fresh["account-room"]["value"] == "main"
    switched = run_page(tmp_path, page, path="/", replies=minted, steps=[
        ["click", "account-mint"], ["set", "account-room", "ops"], ["change", "account-room"]])["elements"]
    assert (switched["account-cli"]["text"], switched["account-join"]["text"]) == ("", "")
    assert switched["account-invite"]["hidden"] is True, "switching rooms clears the other room's invite"
    gone = run_page(tmp_path, page, path="/", steps=[["click", "account-mint"], ["click", "account-signout"]], replies={
        **minted, "/api/me": [*minted["/api/me"], {"status": 200, "body": json.dumps(SIGNED_OUT)}],
        "/auth/logout": [{"status": 200, "body": ""}]})["elements"]
    assert (gone["account-cli"]["text"], gone["account-join"]["text"], gone["account-invite"]["hidden"]) == (
        "", "", True), "signing out takes the invite off the page, not just out of sight"
    # Signing out while a mint is on its way and an invite is pasted in the join field: the mint
    # answers while the sign-out still waits for /api/me (so the page still names the account),
    # and shows nothing; the pasted invite leaves the field.
    late = run_page(tmp_path, page, path="/", steps=[
        ["set", "account-join-token", invite["join_url"]], ["start", "account-mint"], ["start", "account-signout"],
        ["release", "mint"], ["peek", "account-cli"], ["peek", "account-join"], ["peek", "account-join-token"], ["peek", "account-status"],
        ["release", "probe"], ["release", "after"]], replies={
        "/api/me": [me[0], *({"status": 200, "body": json.dumps(SIGNED_OUT), "hold": hold} for hold in ("probe", "after"))],
        "/api/invites": [{"status": 201, "body": json.dumps(invite), "hold": "mint"}],
        "/auth/logout": [{"status": 200, "body": ""}]})
    peeks = {r["peek"]: r for r in late["requests"] if "peek" in r}
    assert (peeks["account-cli"]["text"], peeks["account-join"]["text"]) == ("", ""), \
        "a mint that answers during the sign-out puts nothing on the page"
    assert "minted" not in peeks["account-status"]["text"]
    assert peeks["account-join-token"]["value"] == "", "the pasted invite leaves the field as the sign-out starts"
    els = late["elements"]
    assert (els["account-cli"]["text"], els["account-join"]["text"], els["account-invite"]["hidden"]) == ("", "", True)
    assert els["account-join-token"]["value"] == "" and shown(els) == (True, False, False)

    refused = run_page(tmp_path, page, path="/", steps=[["click", "account-mint"]], replies={
        "/api/me": me[:1], "/api/invites": [{"status": 429, "body": json.dumps({
            "error": "invite_limit", "message": "You minted 20 of today's 20 CLI invites; more open at 00:00 UTC."})}]})
    assert refused["elements"]["account-status"]["text"].startswith("You minted 20 of today's 20 CLI invites")
    assert refused["elements"]["account-invite"]["hidden"] is True

    out = run_page(tmp_path, page, path="/", steps=[["click", "account-signout"]], replies={
        "/api/me": [me[0], {"status": 200, "body": json.dumps(SIGNED_OUT)}], "/auth/logout": [{"status": 200, "body": ""}]})
    logout = [r for r in out["requests"] if r.get("url") == "/auth/logout"]
    assert [(r["method"], r["headers"], r["body"]) for r in logout] == [("POST", {"X-Crosswire-Requested-With": "1"}, None)]
    assert shown(out["elements"]) == (True, False, False), "signed out: the sign-in card, and still no request form"


# The live room of a signed-in account (step 3 of the panel), as gateway/ answers it.
ROOM_FEED = "/api/rooms/main/messages?limit=50"
ROOM_POST = "/api/rooms/main/messages"
# What a peer may write into a room it is in: markup in every field a person can set.
HOSTILE = '<img src=x onerror="alert(1)">'
PEER_HEX = hashlib.sha256(b"a peer seat in the live room").hexdigest()
# The machine a hosted client's messages name: the hostname Kubernetes gave the gateway's pod.
GATEWAY_POD = "signup-gateway-6c8d9f7b5-x2k4q"


def _room_answer(*messages: dict, senders: tuple = ()) -> dict:
    return {"status": 200, "body": json.dumps({"room": "main", "group_id": "main-7e7e9c42a91b", "limit": 50,
                                               "total": len(messages), "messages": list(messages),
                                               "senders": list(senders), "rejected": 0})}


def _texts(tree: list) -> list[str]:
    """Every text in a stand-in element's tree ([className, text, children…])."""
    return [tree[1], *(t for child in tree[2:] for t in _texts(child))]


def test_the_live_room_reads_and_posts_from_the_relay_tab_and_shows_peers_as_text(page, tmp_path):
    """Step 3 of the account panel: the room is read when the Hosted relay tab opens, a post
    goes as JSON with X-Crosswire-Requested-With and an idempotency key, the room is read again
    to show it, and whatever a peer wrote is set as text. The script holds no way to parse
    markup at all (no innerHTML or its kin), so a room can never write HTML into the page."""
    script = re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "DOMParser",
                 "createContextualFragment", "srcdoc", "eval(", "new Function"):
        assert sink not in script, sink
    peer = {"id": "c" * 64, "created_at": 1_800_000_000, "at_iso": "2027-01-15T08:00:00Z", "pubkey": PEER_HEX,
            "npub": "npub1" + "q" * 58, "mine": False, "kind": "question", "subject": "",
            "meta": {"harness": "codex", "machine": HOSTILE, "session_id": "codex-session-1"},
            "body": "build is green " + HOSTILE, "urgency": "action", "action": True, "to": [HOSTILE],
            "reply_to": None, "refs": []}
    mine = {**peer, "id": "d" * 64, "created_at": 1_800_000_005, "pubkey": NIP19_HEX, "npub": NIP19_NPUB, "mine": True,
            "kind": "message", "meta": {"harness": "web-console", "machine": "gateway", "session_id": "web-1"},
            "body": "hello <b>agents</b>", "to": ["codex"], "reply_to": "c" * 64}
    seat = {"pubkey": PEER_HEX, "npub": peer["npub"], "mine": False, "harness": HOSTILE, "machines": [HOSTILE],
            "sessions": 1, "messages": 1, "last_at": peer["created_at"], "last_at_iso": peer["at_iso"]}
    # Seats as a gateway lists them: a hosted client posts from the gateway's own pod, a seat may
    # count its messages as message_count, and a gateway may count nothing at all.
    hosted = {"pubkey": NIP19_HEX, "npub": NIP19_NPUB, "mine": True, "harness": "web-console", "machines": [GATEWAY_POD],
              "sessions": 2, "message_count": 5, "messages": 4, "last_at": peer["created_at"]}
    roaming = {"pubkey": MEMBER_HEX, "npub": "npub1" + "m" * 58, "mine": False, "harness": "chatgpt",
               "machines": [GATEWAY_POD, "laptop", "gateway"], "sessions": 0, "message_count": 1234, "last_at": peer["created_at"]}
    uncounted = {"pubkey": ASKER_HEX, "npub": "npub1" + "z" * 58, "mine": False, "harness": "codex", "machines": [],
                 "sessions": 1, "messages": None, "last_at": peer["created_at"]}
    seats = (seat, hosted, roaming, uncounted)
    sent = {"room": "main", "group_id": "main-7e7e9c42a91b", "status": "posted", "id": mine["id"],
            "request_id": "0" * 32, "reply_to": None, "to": ["codex"], "harness": "web-console", "bytes_used_pct": 4.2}
    me = {"status": 200, "body": json.dumps(ACCOUNT_ME)}
    ran = run_page(tmp_path, page, path="/", hash="#relay", replies={
        "/api/me": [me], ROOM_FEED: [_room_answer(peer, senders=(seat,)), _room_answer(peer, mine, senders=seats)],
        ROOM_POST: [{"status": 201, "body": json.dumps(sent)}]},
        steps=[["until", "room-live-text", "Live"], ["set", "room-body", "hello <b>agents</b>"], ["set", "room-to", " codex "],
               ["mark", "send"], ["submit", "room-compose"], ["until", "room-status", "Sent"]])
    requests, els = ran["requests"], ran["elements"]
    urls = [r["url"] for r in requests if "url" in r]
    assert urls[:urls.index(ROOM_FEED) + 1] == ["/", "/api/me", ROOM_FEED], "the room is read once the account is"
    reads = [r for r in requests if r.get("url") == ROOM_FEED]
    assert len(reads) == 2 and all(r["method"] == "GET" and r["headers"] == {
        "Accept": "application/json", "X-Crosswire-Requested-With": "1"} for r in reads)
    [post] = [r for r in requests if r.get("method") == "POST"]
    assert (post["url"], post["headers"]) == (ROOM_POST, {"Content-Type": "application/json", "X-Crosswire-Requested-With": "1"})
    said = json.loads(post["body"])
    assert set(said) == {"body", "to", "request_id"} and (said["body"], said["to"]) == ("hello <b>agents</b>", "codex")
    assert re.fullmatch(r"[0-9a-f]{32}", said["request_id"])
    at = [i for i, r in enumerate(requests) if r.get("url") == ROOM_FEED]
    assert at[0] < requests.index({"mark": "send"}) < requests.index(post) < at[1], "read again after the post"

    assert els["room-name"]["text"] == "#main" and els["room-body"]["value"] == "", "the composer is cleared once sent"
    assert els["room-live"]["dataset"]["state"] == "live" and els["room-live-text"]["text"].startswith("Live · updated")
    assert els["room-status"]["text"] == "Sent to #main." and els["account-room"]["value"] == "main"
    assert els["room-feed-note"]["text"] == "Showing the newest 2 of 2 messages in #main, oldest first."
    assert [p[:2] for p in els["room-pills"]["children"]] == [["", "#main"]]
    oldest, newest = els["room-feed"]["children"]
    assert newest[0] == oldest[0] == "post"
    assert {"web-console", "you", "hello <b>agents</b>", "→ codex", "↩ “build is green " + HOSTILE + "”"} <= set(_texts(newest))
    shown = _texts(oldest)
    assert {"codex", HOSTILE, "build is green " + HOSTILE, "→ " + HOSTILE, "question", "action"} <= set(shown), \
        "a peer's markup is shown as the text it is"
    assert "npub1" + "q" * 7 + "…" + "q" * 4 in shown, "a peer is its key, shortened"
    assert "gateway" not in _texts(newest), "the gateway's own hostname says nothing about who posted"
    # In this room: each seat by its harness and key, then its messages in words, the machines it
    # wrote from (never the gateway's), its sessions and when it last wrote.
    row, own, roamer, bare = els["room-senders"]["children"]
    assert [r[0] for r in (row, own, roamer, bare)] == ["sender"] * 4 and HOSTILE in _texts(row)
    where = [next(child[1] for child in r[2:] if child[0] == "where") for r in (row, own, roamer, bare)]
    assert re.fullmatch("1 message · " + re.escape(HOSTILE) + r" · 1 session · \S.*", where[0]), where[0]
    assert re.fullmatch(r"5 messages · 2 sessions · \S.*", where[1]), "message_count where the gateway gives it"
    assert re.fullmatch(r"1[.,\u202f\xa0 ]?234 messages · laptop · \S.*", where[2]), where[2]
    assert where[3].startswith("1 session · ") and "message" not in where[3], \
        "a seat the gateway does not count gets no count, not a guessed one"
    assert {"web-console", " you"} <= set(_texts(own)) and {"chatgpt", " npub1mmmmmmm…mmmm"} <= set(_texts(roamer))
    assert not [r for r in (row, own, roamer, bare) if "count" in _classes(r)], "no bare number beside a seat"
    assert not [text for r in (row, own, roamer, bare) for text in _texts(r) if "gateway" in text], \
        "hosted clients read by their harness: the gateway's pod is named nowhere in the rail"

    # The session ended: the read answers 401, and the panel gives way to the sign-in card.
    ended = run_page(tmp_path, page, path="/", hash="#relay", replies={
        "/api/me": [me, {"status": 200, "body": json.dumps(SIGNED_OUT)}],
        ROOM_FEED: [{"status": 401, "body": json.dumps({"error": "signed_out", "message": "Sign in first."})}]},
        steps=[["until", "room-live-text", "No room"]])
    assert (ended["elements"]["account"]["hidden"], ended["elements"]["account-card"]["hidden"]) == (True, False)
    assert [r["url"] for r in ended["requests"] if "url" in r].count(ROOM_FEED) == 1

    # Refused: a body over the cap never leaves the page, and a refusal keeps what was written.
    big = run_page(tmp_path, page, path="/", hash="#relay", replies={"/api/me": [me], ROOM_FEED: [_room_answer()]},
                   steps=[["until", "room-live-text", "Live"], ["set", "room-body", "€" * 2731], ["submit", "room-compose"]])
    assert re.fullmatch(r"The message is 8.193 bytes, 101% of the 8.192-byte cap\. .*", big["elements"]["room-status"]["text"])
    assert not [r for r in big["requests"] if r.get("method") == "POST"]
    assert big["elements"]["room-feed-note"]["text"].startswith("No messages in #main yet.")
    busy = {"error": "busy", "message": "Your previous message is still on its way; send this one when it lands."}
    refused = run_page(tmp_path, page, path="/", hash="#relay", replies={
        "/api/me": [me], ROOM_FEED: [_room_answer()], ROOM_POST: [{"status": 429, "body": json.dumps(busy)}]},
        steps=[["until", "room-live-text", "Live"], ["set", "room-body", "hi"], ["submit", "room-compose"]])
    assert refused["elements"]["room-status"]["text"] == busy["message"]
    assert refused["elements"]["room-body"]["value"] == "hi" and refused["elements"]["room-send"]["text"] == "Send"

    # Another tab open: nothing is read until the Relay tab is.
    elsewhere = run_page(tmp_path, page, path="/", hash="#viewer", replies={"/api/me": [me]})
    assert ROOM_FEED not in [r.get("url") for r in elsewhere["requests"]]


# Rooms as a gateway that keeps room ACLs lists them at GET /api/me: what the account is in each
# (its keeper, which the page calls its owner, or a member with one of nostr-mailbox's three
# roles) and the newest epoch it holds, which the page never shows. The last room is listed as a
# gateway from before roles lists one.
ROOM_ACCESS = "/api/rooms/main/access"
ROOM_STREAM = "/api/rooms/main/stream?limit=50"
ROOM_ROLE = "/api/rooms/main/members/role"
MEMBER_HEX = hashlib.sha256(b"a hosted member of the keeper's room").hexdigest()
ASKER_HEX = hashlib.sha256(b"a key asking to join the room").hexdigest()
EMAIL_INVITE, BEARER_INVITE = (hashlib.sha256(b"an open invite " + kind).hexdigest() for kind in (b"email", b"bearer"))
JOIN_REQUEST = hashlib.sha256(b"a join request event").hexdigest()
KEPT_ME = {**ACCOUNT_ME, "rooms": [
    {"slug": "main", "group_id": "main-7e7e9c42a91b", "created_at": 1, "keeper": True, "role": "read-write", "epoch": 3,
     "held_epochs": [1, 2, 3]},
    {"slug": "ops", "group_id": "ops-1f1f9c42a91b", "created_at": 2, "keeper": False, "role": "read-only", "epoch": 2,
     "held_epochs": [2]},
    {"slug": "drop", "group_id": "drop-2a2a9c42a91b", "created_at": 3, "keeper": False, "role": "write-only", "epoch": 0,
     "held_epochs": []},
    {"slug": "old", "group_id": "old-3b3b9c42a91b", "created_at": 4}]}
ROSTER = (
    {"pubkey": NIP19_HEX, "npub": NIP19_NPUB, "hosted": True, "email": "ada@example.com", "name": "Ada",
     "role": "read-write", "keeper": True, "self": True},
    {"pubkey": MEMBER_HEX, "npub": "npub1" + "m" * 58, "hosted": True, "email": "bo@example.com", "name": HOSTILE,
     "role": "read-write", "keeper": False, "self": False},
    {"pubkey": PEER_HEX, "npub": "npub1" + "q" * 58, "hosted": False, "email": None, "name": None,
     "role": "read-only", "keeper": False, "self": False})
OPEN_INVITES = (
    {"id": EMAIL_INVITE, "target_email": "cy@example.com", "role": "read-only", "history": "from-now", "for": None,
     "created_at": 1_800_000_000, "expires_at": 1_800_604_800},
    {"id": BEARER_INVITE, "target_email": None, "role": "read-write", "history": "all", "for": None,
     "created_at": 1_800_000_100, "expires_at": 1_800_604_900})
WAITING = ({"id": JOIN_REQUEST, "pubkey": ASKER_HEX, "npub": "npub1" + "z" * 58, "hosted": False, "email": None,
            "name": None, "created_at": 1_800_000_200, "reason": "let me in " + HOSTILE},)
FORWARDABLE = "it can be forwarded until it is redeemed"


def _access(room: str = "main", **said) -> dict:
    """GET /api/rooms/<room>/access as its keeper reads it, unless `said` otherwise."""
    return {"status": 200, "body": json.dumps({
        "room": room, "group_id": f"{room}-7e7e9c42a91b", "keeper": True, "role": "read-write", "epoch": 3,
        "held_epochs": [1, 2, 3], "members": list(ROSTER), "invites": list(OPEN_INVITES), "requests": list(WAITING),
        **said})}


def _classes(tree: list) -> list[str]:
    """Every class name in a stand-in element's tree ([className, text, children…])."""
    return [tree[0], *(c for child in tree[2:] for c in _classes(child))]


def _kept(times: int) -> list[dict]:
    """GET /api/me answered `times` times for the keeper's account: once as the page opens, then
    once for each change it makes."""
    return [{"status": 200, "body": json.dumps(KEPT_ME)} for _ in range(times)]


def _writes(requests: list[dict]) -> list[tuple]:
    return [(r["method"], r["url"], json.loads(r["body"]) if r["body"] else None) for r in requests
            if r.get("method") in ("POST", "DELETE")]


def _said(node) -> list[str]:
    """Every string a run's elements hold: their text, and the text of all they were given."""
    if isinstance(node, dict):
        return [s for value in node.values() for s in _said(value)]
    if isinstance(node, list):
        return [s for value in node for s in _said(value)]
    return [node] if isinstance(node, str) else []


def _jargon(els: dict) -> list[str]:
    """What a run's elements say of keepers or epochs: the gateway's words for an owner and for a
    generation of a room's keys, neither of which the workspace says."""
    return [s for s in _said(els) if re.search(r"keeper|epoch", s, re.IGNORECASE)]


def test_the_rooms_rail_and_header_say_what_the_account_is_in_each_room(page, tmp_path):
    """GET /api/me names keeper, role and epoch per room. The rail says, under each room's name,
    and the header says, for the room in view, what the account is there: Owner where the gateway
    says keeper, or the member's role. The epoch is never shown: keys change under the hood. A
    room a gateway says nothing about gets no badge."""
    relay_tab = _tab(page, "relay")
    assert '<button type="button" id="room-manage" aria-controls="manage-drawer" aria-expanded="false">Manage</button>' in relay_tab
    assert '<section class="ws-drawer" id="manage-drawer" aria-labelledby="manage-title" hidden>' in relay_tab
    assert not [name for _, attrs in _parsed(page).tags for name in attrs if name.startswith("on")], \
        "no inline event handler anywhere: the policy admits the one script, by hash"
    me = {"status": 200, "body": json.dumps(KEPT_ME)}
    ran = run_page(tmp_path, page, path="/", replies={"/api/me": [me], ROOM_FEED: [_room_answer()]})["elements"]
    main, ops, drop, old = ran["room-pills"]["children"]
    assert main == ["", "#main", ["count", "0"], ["room-acl", "", ["acl", "Owner"]]]
    assert ops == ["", "#ops", ["room-acl", "", ["acl", "Read-only"]]]
    assert drop == ["", "#drop", ["room-acl", "", ["acl", "Write-only"]]]
    assert old == ["", "#old"], "a gateway that says nothing of roles gets no badge: nothing is guessed"
    assert (ran["room-acl"]["text"], ran["room-acl"]["hidden"], ran["room-acl"]["dataset"]) == ("Owner", False, {"acl": "owner"})
    assert not re.search(r"keeper|epoch", relay_tab, re.IGNORECASE), "the workspace's markup names neither"
    assert _jargon(ran) == [] and "room-epoch" not in ran, "a room's epoch is the gateway's business: it is shown nowhere"

    def header(room: str) -> tuple:
        els = run_page(tmp_path, page, path="/", replies={"/api/me": [me]}, steps=[
            ["set", "account-room", room], ["change", "account-room"]])["elements"]
        assert els["room-name"]["text"] == "#" + room and _jargon(els) == []
        return els["room-acl"]["text"], els["room-acl"]["hidden"]

    assert header("ops") == ("Read-only", False)
    assert header("drop") == ("Write-only", False)
    assert header("old") == ("", True)
    readwrite = {**KEPT_ME, "rooms": [{**KEPT_ME["rooms"][1], "role": "read-write"}]}
    els = run_page(tmp_path, page, path="/", replies={"/api/me": [{"status": 200, "body": json.dumps(readwrite)}]})["elements"]
    assert (els["room-acl"]["text"], els["room-acl"]["dataset"]) == ("Read & write", {"acl": "read-write"})


def test_the_manage_drawer_shows_a_room_s_access_and_its_owner_changes_it(page, tmp_path):
    """Manage opens a drawer on GET /api/rooms/<room>/access: what the account may do there and
    who else is in the room. The owner (the gateway's keeper) also picks each member's role,
    revokes (asked twice, and told that the member loses access to future messages at once),
    cancels an invite not yet redeemed, and approves or declines a request to join. Each change
    is one same-origin request with X-Crosswire-Requested-With, followed by a fresh read of the
    account and the room. What members and requesters call themselves is written as text. The
    drawer never says keeper or epoch."""
    opened = run_page(tmp_path, page, path="/", steps=[["click", "room-manage"]], replies={
        "/api/me": _kept(1), ROOM_FEED: [_room_answer()], ROOM_ACCESS: [_access()]})
    els = opened["elements"]
    [read] = [r for r in opened["requests"] if r.get("url") == ROOM_ACCESS]
    assert (read["method"], read["headers"]) == ("GET", {"Accept": "application/json", "X-Crosswire-Requested-With": "1"})
    assert (els["manage-drawer"]["hidden"], els["room-manage"]["attrs"]["aria-expanded"]) == (False, "true")
    assert (els["manage-room"]["text"], els["manage-status"]["text"]) == ("#main", "")
    assert (els["manage-acl"]["text"], els["manage-acl"]["dataset"]) == ("Owner", {"acl": "owner"})
    assert els["manage-acl-about"]["text"] == \
        "You own this room. You decide who is in it, what each member can do, and who gets an invite."
    assert _jargon(els) == [] and not {"manage-epoch", "manage-epoch-about"} & set(els), "no epoch in the drawer"
    # The roster: the owner's own row is a badge; every other member gets a role picker and Revoke.
    own, member, seat = els["manage-members"]["children"]
    assert own == ["acl-row", "", ["acl-who", "", ["", "Ada (you)"],
                                   ["", "ada@example.com · " + NIP19_NPUB[:12] + "…" + NIP19_NPUB[-4:]]], ["acl", "Owner"]]
    roles = ["acl-role", "", ["", "Read & write"], ["", "Read-only"], ["", "Write-only"]]
    assert member == ["acl-row", "", ["acl-who", "", ["", HOSTILE], ["", "bo@example.com · npub1mmmmmmm…mmmm"]],
                      ["acl-acts", "", roles, ["acl-revoke", "Revoke"]]], "a member's own name is shown as the text it is"
    assert seat == ["acl-row", "", ["acl-who", "", ["", "npub1qqqqqqq…qqqq"]], ["acl-acts", "", roles, ["acl-revoke", "Revoke"]]]
    assert els["manage-members-count"]["text"] == "3"
    assert els["manage-members-note"]["text"] == ("Pick a role to change what a member can do. Revoking removes a member. "
                                                  "They lose access to future messages immediately.")
    # What only the owner sees: the invite form, the invites not yet redeemed, the requests to join.
    assert [els[block]["hidden"] for block in ("manage-invite-block", "manage-invites-block", "manage-requests-block")] == [False] * 3
    locked, bearer = els["manage-invites"]["children"]
    assert locked[2][2] == ["", "cy@example.com"]
    assert locked[2][3][1].startswith("locked to this email · new messages only · expires ")
    assert locked[3] == ["acl-acts", "", ["acl", "Read-only"], ["acl-cancel", "Cancel"]]
    assert bearer[2][2] == ["", "CLI bearer link"]
    assert bearer[2][3][1].startswith("works once, for whoever holds it · includes past messages · expires ")
    assert bearer[3] == ["acl-acts", "", ["acl", "Read & write"], ["acl-cancel", "Cancel"]]
    [asking] = els["manage-requests"]["children"]
    assert asking == ["acl-row", "", ["acl-who", "", ["", "npub1zzzzzzz…zzzz"], ["acl-reason", "“let me in " + HOSTILE + "”"]],
                      ["acl-acts", "", roles, ["acl-approve", "Approve"], ["acl-decline", "Decline"]]]
    assert (els["manage-invites-count"]["text"], els["manage-requests-count"]["text"]) == ("2", "1")

    answered = {"status": 200, "body": json.dumps({"room": "main"})}
    revoke_url = f"/api/rooms/main/members/{PEER_HEX}"
    cancel_url, decline_url = f"/api/rooms/main/invites/{EMAIL_INVITE}", f"/api/rooms/main/requests/{JOIN_REQUEST}/decline"
    changed = run_page(tmp_path, page, path="/", replies={
        "/api/me": _kept(6), ROOM_FEED: [_room_answer()], ROOM_ACCESS: [_access() for _ in range(6)],
        ROOM_ROLE: [answered, answered], revoke_url: [answered], cancel_url: [{"status": 204, "body": ""}],
        decline_url: [answered]}, steps=[
        ["click", "room-manage"],
        ["choose-in", "manage-members", ["acl-role", 0, "read-only"]],
        ["mark", "armed"], ["click-in", "manage-members", ["acl-revoke", 1]],
        ["peek-in", "manage-members", ["acl-revoke", 1]], ["peek", "manage-status"], ["mark", "confirmed"],
        ["click-in", "manage-members", ["acl-revoke", 1]], ["peek", "manage-status"],
        ["click-in", "manage-invites", ["acl-cancel", 0]], ["peek", "manage-status"],
        ["choose-in", "manage-requests", ["acl-role", 0, "read-only"]], ["click-in", "manage-requests", ["acl-approve", 0]],
        ["click-in", "manage-requests", ["acl-decline", 0]]])
    requests, els = changed["requests"], changed["elements"]
    assert _writes(requests) == [
        ("POST", ROOM_ROLE, {"pubkey": MEMBER_HEX, "role": "read-only"}),
        ("DELETE", revoke_url, None), ("DELETE", cancel_url, None),
        ("POST", ROOM_ROLE, {"pubkey": ASKER_HEX, "role": "read-only"}),
        ("POST", decline_url, {})]
    for r in requests:
        if r.get("method") == "POST":
            assert r["headers"] == {"Content-Type": "application/json", "X-Crosswire-Requested-With": "1"}
        if r.get("method") == "DELETE":
            assert (r["headers"], r["body"]) == ({"X-Crosswire-Requested-With": "1"}, None)
    armed = requests[requests.index({"mark": "armed"}):requests.index({"mark": "confirmed"})]
    assert not [r for r in armed if "url" in r], "the first click on Revoke only arms it"
    assert [r["text"] for r in armed if "peek" in r] == ["Confirm revoke", (
        "Revoke npub1qqqqqqq…qqqq? They lose access to future messages immediately. Click Confirm revoke to go ahead.")]
    assert [r["text"] for r in requests[requests.index({"mark": "confirmed"}):] if r.get("peek") == "manage-status"] == [
        "npub1qqqqqqq…qqqq was revoked from #main and no longer has access to new messages.",
        "The gateway has cancelled the invite for cy@example.com into #main."]
    urls = [r["url"] for r in requests if "url" in r]
    assert (urls.count("/api/me"), urls.count(ROOM_ACCESS)) == (6, 6), "each change reads the account and the room again"
    assert (els["manage-status"]["text"], els["manage-status"]["className"]) == (
        "npub1zzzzzzz…zzzz’s request to join #main was declined.", "note good")

    # A member reads the roster and its own access; the owner's controls are not on its page, and a
    # key the owner has not approved is flagged without the controls only the owner has.
    stray = {**ROSTER[2], "role": None, "confirmed": False}
    as_member = _access(keeper=False, role="read-only", epoch=2, invites=[], requests=[], members=[
        {**ROSTER[1], "name": "Bo"}, {**ROSTER[0], "keeper": False, "role": "read-only"}, stray])
    theirs = {**KEPT_ME, "rooms": [{**KEPT_ME["rooms"][0], "keeper": False, "role": "read-only", "epoch": 2}]}
    els = run_page(tmp_path, page, path="/", steps=[["click", "room-manage"]], replies={
        "/api/me": [{"status": 200, "body": json.dumps(theirs)}], ROOM_ACCESS: [as_member]})["elements"]
    assert els["manage-acl"]["text"] == "Read-only" and _jargon(els) == []
    assert els["manage-acl-about"]["text"] == "The owner has asked you to read only. The relay accepts posts from members with the room key."
    assert [els[block]["hidden"] for block in ("manage-invite-block", "manage-invites-block", "manage-requests-block")] == [True] * 3
    built = [c for row in els["manage-members"]["children"] for c in _classes(row)]
    assert not {"acl-role", "acl-revoke", "acl-acts"} & set(built) and built.count("acl") == 2
    assert [_texts(row)[2] for row in els["manage-members"]["children"]] == ["Bo", "Ada (you)", "npub1qqqqqqq…qqqq"]
    assert els["manage-members"]["children"][2][2][3] == ["acl-flag", "Not approved by the room’s owner yet."]
    assert els["manage-members-note"]["text"] == "Only the room’s owner can change roles, revoke members and send invites."
    assert not els.get("manage-invites", {}).get("children") and not els.get("manage-requests", {}).get("children")

    # Refused: the gateway's own words beside the drawer, and the picker back at the role it kept.
    refusal = {"error": "not_keeper", "message": "Only the keeper of #main admits, removes and invites members."}
    refused = run_page(tmp_path, page, path="/", replies={
        "/api/me": _kept(1), ROOM_ACCESS: [_access()], ROOM_ROLE: [{"status": 403, "body": json.dumps(refusal)}]},
        steps=[["click", "room-manage"], ["choose-in", "manage-members", ["acl-role", 0, "write-only"]],
               ["peek-in", "manage-members", ["acl-role", 0]]])
    assert (refused["elements"]["manage-status"]["text"], refused["elements"]["manage-status"]["className"]) == (
        refusal["message"], "note bad")
    assert [r["value"] for r in refused["requests"] if "peek" in r] == ["read-write"]
    assert [r["url"] for r in refused["requests"] if "url" in r].count("/api/me") == 1, "a refused change changed nothing to read"
    # No longer a member: said in the page's own words (the owner), not the gateway's (the keeper).
    gone = {"error": "not_a_member", "message": "The relay no longer lets this account read or post in #main: its "
            "keeper removed it, or has not admitted it yet.", "field": "room", "room": "main"}
    els = run_page(tmp_path, page, path="/", steps=[["click", "room-manage"]], replies={
        "/api/me": _kept(1), ROOM_ACCESS: [{"status": 403, "body": json.dumps(gone)}]})["elements"]
    assert (els["manage-status"]["text"], els["manage-status"]["className"]) == (
        "You no longer have access to #main. Its owner removed you, or has not approved you yet.", "note bad")
    assert els["manage-drawer"]["hidden"] is False and not els["manage-members"].get("children")
    assert els["manage-acl"]["text"] == "Owner", "what /api/me said, until the room answers"
    odd = run_page(tmp_path, page, path="/", steps=[["click", "room-manage"]], replies={"/api/me": _kept(1)})["elements"]
    assert odd["manage-status"]["text"] == "The answer for #main was not its access list."
    ended = run_page(tmp_path, page, path="/", steps=[["click", "room-manage"]], replies={
        "/api/me": [*_kept(1), {"status": 200, "body": json.dumps(SIGNED_OUT)}],
        ROOM_ACCESS: [{"status": 401, "body": json.dumps({"error": "signed_out", "message": "Sign in first."})}]})["elements"]
    assert (ended["account"]["hidden"], ended["account-card"]["hidden"], ended["manage-drawer"]["hidden"]) == (True, False, True)

    # A key the relay seated that the owner never admitted comes with no role: the row says so,
    # its picker shows none of the three, and picking one admits it.
    seated = run_page(tmp_path, page, path="/", replies={
        "/api/me": _kept(2), ROOM_ACCESS: [_access(members=[ROSTER[0], stray]), _access()], ROOM_ROLE: [answered]},
        steps=[["click", "room-manage"], ["peek-in", "manage-members", ["acl-role", 0]],
               ["choose-in", "manage-members", ["acl-role", 0, "read-only"]]])
    [picker] = [r for r in seated["requests"] if "peek" in r]
    assert picker["value"] == "", "no role is shown as held"
    assert _writes(seated["requests"]) == [("POST", ROOM_ROLE, {"pubkey": PEER_HEX, "role": "read-only"})]
    unadmitted = run_page(tmp_path, page, path="/", steps=[["click", "room-manage"]], replies={
        "/api/me": _kept(1), ROOM_ACCESS: [_access(members=[ROSTER[0], stray])]})["elements"]["manage-members"]["children"][1]
    flag = "Not approved yet. Pick a role to approve this key, or revoke it."
    assert unadmitted[2][3] == ["acl-flag", flag]
    assert unadmitted[3][2] == [*roles, ["", "Choose a role"]] and unadmitted[3][3] == ["acl-revoke", "Revoke"]

    # One drawer at a time, and a drawer opened again reads the room again.
    both = run_page(tmp_path, page, path="/", replies={"/api/me": _kept(1), ROOM_ACCESS: [_access(), _access()]}, steps=[
        ["click", "room-manage"], ["click", "room-connect"], ["peek", "manage-drawer"], ["peek", "connect-drawer"],
        ["click", "room-manage"]])
    assert [(r["peek"], r["hidden"]) for r in both["requests"] if "peek" in r] == [("manage-drawer", True), ("connect-drawer", False)]
    els = both["elements"]
    assert (els["manage-drawer"]["hidden"], els["connect-drawer"]["hidden"]) == (False, True)
    assert (els["room-manage"]["attrs"]["aria-expanded"], els["room-connect"]["attrs"]["aria-expanded"]) == ("true", "false")
    assert [r["url"] for r in both["requests"] if "url" in r].count(ROOM_ACCESS) == 2


def test_the_manage_drawer_closes_with_its_room_and_stands_apart_from_the_feed(page, tmp_path):
    """The Manage drawer is about the room it was opened on: picking another room in the rail, or
    making one, closes it, and nothing is read until Manage is opened again, on the room then in
    view. It is drawn as a panel of its own, never a stretch of the conversation: bordered all
    round, raised on a shadow, set in from the column's edges, at most half the workspace tall
    and scrolling inside itself under a title, status and Close that stay in view."""
    ops_access = "/api/rooms/ops/access"
    # The rail's rooms are buttons with no class of their own: the second one is #ops.
    ran = run_page(tmp_path, page, path="/", replies={
        "/api/me": _kept(1), ROOM_ACCESS: [_access()],
        ops_access: [_access("ops", keeper=False, role="read-only", invites=[], requests=[])]}, steps=[
        ["click", "room-manage"], ["peek", "manage-drawer"],
        ["mark", "switched"], ["click-in", "room-pills", ["", 1]], ["peek", "manage-drawer"], ["peek", "room-name"],
        ["mark", "reopened"], ["click", "room-manage"]])
    requests, els = ran["requests"], ran["elements"]
    assert [(r["peek"], r["hidden"], r["text"]) for r in requests if "peek" in r] == [
        ("manage-drawer", False, ""), ("manage-drawer", True, ""), ("room-name", False, "#ops")]
    cut = [requests.index({"mark": name}) for name in ("switched", "reopened")]
    reads = [[r["url"] for r in part if r.get("url") in (ROOM_ACCESS, ops_access)]
             for part in (requests[:cut[0]], requests[cut[0]:cut[1]], requests[cut[1]:])]
    assert reads == [[ROOM_ACCESS], [], [ops_access]], "a closed drawer reads no room; opened again, it reads the one in view"
    assert (els["manage-drawer"]["hidden"], els["room-manage"]["attrs"]["aria-expanded"]) == (False, "true")
    assert (els["manage-room"]["text"], els["manage-acl"]["text"]) == ("#ops", "Read-only")
    assert [els[block]["hidden"] for block in ("manage-invite-block", "manage-invites-block", "manage-requests-block")] == [True] * 3

    # A room made while the drawer is open comes into view, and the drawer closes with the room it was about.
    lab = {"slug": "lab", "group_id": "lab-4c4c9c42a91b", "created_at": 5, "keeper": True, "role": "read-write", "epoch": 1}
    with_lab = {**KEPT_ME, "rooms": [*KEPT_ME["rooms"], lab]}
    made = run_page(tmp_path, page, path="/", replies={
        "/api/me": [*_kept(1), {"status": 200, "body": json.dumps(with_lab)}], ROOM_ACCESS: [_access()],
        "/api/rooms": [{"status": 201, "body": json.dumps({"room": lab})}]}, steps=[
        ["click", "room-manage"], ["set", "account-new-room", "lab"], ["submit", "account-room-form"]])["elements"]
    assert (made["room-name"]["text"], made["manage-drawer"]["hidden"], made["room-manage"]["attrs"]["aria-expanded"]) == (
        "#lab", True, "false")

    # The panel: one stylesheet on both pages (test_both_pages_share_one_design_system holds them equal).
    style = re.sub(r"/\*.*?\*/", "", re.search(r"<style>(.*?)</style>", page, re.DOTALL).group(1), flags=re.DOTALL)
    panel = re.search(r"#manage-drawer\s*\{([^}]*)\}", style).group(1)
    for said in ("border: 1px solid var(--rule-strong);", "border-top: 3px solid var(--ink);", "box-shadow: 0 ",
                 "margin: 10px var(--ws-pad) 14px;", "overflow-y: auto;"):
        assert said in panel, said
    # Capped, and why: half the workspace (the viewport under the sticky header), so the feed keeps the rest.
    assert "max-block-size: calc((100dvh - var(--top-h)) / 2);" in panel
    assert "block-size: calc(100dvh - var(--top-h));" in re.search(r"#account\s*\{([^}]*)\}", style).group(1)
    top = re.search(r"\.manage-top\s*\{([^}]*)\}", style).group(1)
    assert "position: sticky; top: 0;" in top and "background: var(--stone);" in top
    drawer = re.search(r'<section class="ws-drawer" id="manage-drawer".*?</section>', page, re.DOTALL)[0]
    assert re.match(r'<section [^>]*>\s*<div class="manage-top">\s*<div class="ws-drawer-head">.*?id="manage-close">Close</button></div></div>'
                    r'\s*<p class="note" id="manage-status" role="status" aria-live="polite"></p>\s*</div>', drawer, re.DOTALL), \
        "the title, Reload, Close and the status are the part that stays in view"


def test_the_owner_invites_by_email_or_bearer_link_with_a_role_and_a_history(page, tmp_path):
    """The owner's invite form posts {room, role, history, target_email} to /api/invites. Locked
    to an email is the default and is handed over as its link alone; a single-use CLI bearer link
    says, before and after it is minted, that it can be forwarded until it is redeemed. The role
    defaults to read-write and the history to from-now, which the form says as the messages the
    invited person will see; a write-only invite reads none, so no history is sent. An invite made
    here leaves the page with its room or its account, and the drawer closes with the room."""
    assert ('<option value="from-now" selected>New messages only</option>'
            '<option value="all">Include past messages</option>') in _tab(page, "relay")

    def minted(**terms) -> dict:
        return {"status": 201, "body": json.dumps({
            "id": BEARER_INVITE, "token": "nm1_x", "join_url": f"https://{RELAY_HOST}/join/#nm1_x",
            "cli_command": f"crosswire join 'https://{RELAY_HOST}/join/#nm1_x'", "relay_code": "c", "room": "main",
            "group_id": "main-7e7e9c42a91b", "epochs_in_token": [3], "expires_in_s": 604800, "expires_at": 2,
            "role": "read-write", "history": "from-now", "target_email": None, **terms})}

    link, command = f"https://{RELAY_HOST}/join/#nm1_x", f"crosswire join 'https://{RELAY_HOST}/join/#nm1_x'"
    shown = ["manage-invite-made", "manage-invite-link-row", "manage-invite-cli-row"]
    ran = run_page(tmp_path, page, path="/", replies={
        "/api/me": _kept(4), ROOM_ACCESS: [_access() for _ in range(4)],
        "/api/invites": [minted(target_email="cy@example.com"), minted(role="read-only", history="all"),
                         minted(role="write-only", history=None)]}, steps=[
        ["click", "room-manage"], ["peek", "manage-kind-note"], ["peek", "manage-history-note"],
        ["set", "manage-invite-email", " cy@example.com "], ["submit", "manage-invite-form"],
        *(["peek", name] for name in (*shown, "manage-invite-link", "manage-invite-cli", "manage-invite-made-note",
                                      "manage-invite-email")),
        ["mark", "bearer"], ["click", "manage-kind-bearer"], ["peek", "manage-kind-note"], ["peek", "manage-email-field"],
        ["set", "manage-invite-role", "read-only"], ["change", "manage-invite-role"],
        ["set", "manage-invite-history", "all"], ["change", "manage-invite-history"], ["peek", "manage-history-note"],
        ["submit", "manage-invite-form"],
        *(["peek", name] for name in (*shown, "manage-invite-link", "manage-invite-cli", "manage-invite-made-note")),
        ["mark", "write-only"], ["set", "manage-invite-role", "write-only"], ["change", "manage-invite-role"],
        ["peek", "manage-history-field"], ["peek", "manage-history-note"], ["submit", "manage-invite-form"]])
    requests, els = ran["requests"], ran["elements"]
    assert _writes(requests) == [
        ("POST", "/api/invites", {"room": "main", "role": "read-write", "history": "from-now", "target_email": "cy@example.com"}),
        ("POST", "/api/invites", {"room": "main", "role": "read-only", "history": "all"}),
        ("POST", "/api/invites", {"room": "main", "role": "write-only"})]
    cut = [requests.index({"mark": name}) for name in ("bearer", "write-only")]
    by_email, by_bearer, write_only = ({r["peek"]: r for r in part if "peek" in r}
                                       for part in (requests[:cut[0]], requests[cut[0]:cut[1]], requests[cut[1]:]))
    # Locked to an email, the default: this relay redeems it for that account alone, and it is handed over as a link.
    assert by_email["manage-kind-note"]["text"].startswith("The gateway checks the signed-in email.")
    assert "The link is still a secret" in by_email["manage-kind-note"]["text"] and FORWARDABLE not in by_email["manage-kind-note"]["text"]
    assert by_email["manage-history-note"]["text"] == "They can read messages sent from the time you create this invite."
    assert [by_email[name]["hidden"] for name in shown] == [False, False, True]
    assert (by_email["manage-invite-link"]["text"], by_email["manage-invite-cli"]["text"]) == (link, "")
    assert by_email["manage-invite-made-note"]["text"].startswith("Invite for cy@example.com into #main as Read & write.")
    assert by_email["manage-invite-email"]["value"] == "", "the address leaves the field once its invite is made"
    # A bearer link: the form says it can be forwarded, and so does the link once minted.
    assert FORWARDABLE in by_bearer["manage-kind-note"]["text"] and by_bearer["manage-email-field"]["hidden"] is True
    assert by_bearer["manage-history-note"]["text"] == "They will also see earlier messages in this room."
    assert [by_bearer[name]["hidden"] for name in shown] == [False, False, False]
    assert (by_bearer["manage-invite-link"]["text"], by_bearer["manage-invite-cli"]["text"]) == (link, command)
    assert by_bearer["manage-invite-made-note"]["text"].startswith("Bearer link into #main as Read-only.")
    assert FORWARDABLE in by_bearer["manage-invite-made-note"]["text"]
    # Write-only: nothing is read, so there is no history to pick or to send.
    assert write_only["manage-history-field"]["hidden"] is True
    assert write_only["manage-history-note"]["text"] == "Write-only members send sealed mail with the CLI. Choose a bearer link for this role."
    assert _jargon(els) == [] and _jargon([r for r in requests if "peek" in r]) == [], "no keeper or epoch in the invite copy"
    assert (els["manage-status"]["text"], els["manage-status"]["className"]) == ("Bearer link minted. It works once.", "note good")
    assert (els["manage-kind-email"]["attrs"]["aria-pressed"], els["manage-kind-bearer"]["attrs"]["aria-pressed"]) == ("false", "true")
    urls = [r["url"] for r in requests if "url" in r]
    assert (urls.count("/api/me"), urls.count(ROOM_ACCESS)) == (4, 4), "each invite reads the account and the room again"

    def left(els: dict) -> tuple:
        return (els["manage-invite-link"]["text"], els["manage-invite-cli"]["text"], els["manage-invite-made-note"]["text"],
                els["manage-invite-made"]["hidden"])

    # The link is a secret with #main's keys: it leaves the page with the room, and with the account.
    mint = [["click", "room-manage"], ["click", "manage-kind-bearer"], ["submit", "manage-invite-form"], ["peek", "manage-invite-cli"]]
    switched = run_page(tmp_path, page, path="/", steps=[*mint, ["set", "account-room", "ops"], ["change", "account-room"]], replies={
        "/api/me": _kept(2), ROOM_ACCESS: [_access(), _access()], "/api/invites": [minted()]})
    assert [r["text"] for r in switched["requests"] if "peek" in r] == [command]
    assert left(switched["elements"]) == ("", "", "", True), "another room in view: the invite into #main is gone"
    assert switched["elements"]["manage-drawer"]["hidden"] is True, "and so is the drawer that made it"
    assert switched["elements"]["room-manage"]["attrs"]["aria-expanded"] == "false"
    assert "/api/rooms/ops/access" not in [r.get("url") for r in switched["requests"]], "a closed drawer reads nothing"
    out = run_page(tmp_path, page, path="/", steps=[*mint, ["click", "account-signout"]], replies={
        "/api/me": [*_kept(2), {"status": 200, "body": json.dumps(SIGNED_OUT)}], ROOM_ACCESS: [_access(), _access()],
        "/api/invites": [minted()], "/auth/logout": [{"status": 200, "body": ""}]})
    assert [r["text"] for r in out["requests"] if "peek" in r] == [command]
    assert left(out["elements"]) == ("", "", "", True) and out["elements"]["manage-drawer"]["hidden"] is True

    refusal = {"error": "invalid_argument", "message": "target_email is one email address, and this one has no domain."}
    refused = run_page(tmp_path, page, path="/", replies={
        "/api/me": _kept(1), ROOM_ACCESS: [_access()], "/api/invites": [{"status": 400, "body": json.dumps(refusal)}]},
        steps=[["click", "room-manage"], ["set", "manage-invite-email", "cy@"], ["submit", "manage-invite-form"]])["elements"]
    assert (refused["manage-status"]["text"], refused["manage-status"]["className"]) == (refusal["message"], "note bad")
    assert refused["manage-invite-made"]["hidden"] is True and refused["manage-invite-email"]["value"] == "cy@"
    blank = run_page(tmp_path, page, path="/", replies={"/api/me": _kept(1), ROOM_ACCESS: [_access()]},
                     steps=[["click", "room-manage"], ["submit", "manage-invite-form"]])
    assert blank["elements"]["manage-status"]["text"] == "Enter the email address the invite is locked to."
    assert not _writes(blank["requests"]), "an invite locked to no address is never asked for"


def test_refresh_is_put_away_while_the_room_streams_and_comes_back_when_it_does_not(page, tmp_path):
    """While the room's event stream is open the room redraws itself, so Refresh is hidden; it is
    offered before the stream opens and again once the stream ends and the room is read on a timer."""
    assert '<button type="button" id="room-refresh">Refresh</button>' in page, "there until a stream opens"
    snapshot = json.loads(_room_answer()["body"])
    ran = run_page(tmp_path, page, path="/", streams=True, replies={
        "/api/me": [{"status": 200, "body": json.dumps(ACCOUNT_ME)}], ROOM_FEED: [_room_answer()],
        ROOM_STREAM: [{"status": 200, "hold": "opened", "end": "ended",
                       "stream": [": open\n\n", "event: snapshot\ndata: " + json.dumps(snapshot) + "\n\n"]}]}, steps=[
        ["until", "room-live-text", "Live · updated"], ["peek", "room-refresh"],
        ["release", "opened"], ["until", "room-live-text", "Live · streaming"], ["peek", "room-refresh"],
        ["release", "ended"], ["until", "room-live-text", "Live · reading every 15 s"], ["peek", "room-refresh"]])
    [stream] = [r for r in ran["requests"] if r.get("url") == ROOM_STREAM]
    assert stream["headers"] == {"Accept": "text/event-stream", "X-Crosswire-Requested-With": "1"}
    assert [r["hidden"] for r in ran["requests"] if r.get("peek") == "room-refresh"] == [False, True, False]
    assert ran["elements"]["room-refresh"]["hidden"] is False and ran["elements"]["room-live"]["dataset"]["state"] == "live"
    # Where the page cannot follow a stream at all, Refresh stays.
    polled = run_page(tmp_path, page, path="/", replies={
        "/api/me": [{"status": 200, "body": json.dumps(ACCOUNT_ME)}], ROOM_FEED: [_room_answer()]},
        steps=[["until", "room-live-text", "Live · updated"]])
    assert polled["elements"]["room-refresh"]["hidden"] is False
    assert ROOM_STREAM not in [r.get("url") for r in polled["requests"]]


def test_a_room_the_account_was_removed_from_says_so_and_is_no_longer_followed(page, tmp_path):
    """Once the relay no longer lets the account into the room in view (its owner removed it), the
    gateway answers 403 not_a_member: as the stream's `error` event, on a read and on a post. The
    page says so in its own words (the room's owner, never its keeper), stops following the room
    (no stream opened again, nothing read again unasked), puts Send away and keeps what it showed
    and what was being written. Refresh asks again: refused, nothing changes; answered, the room
    is followed again on its stream."""
    gone = {"error": "not_a_member", "field": "room", "room": "main",
            "message": "The relay no longer lets this account read or post in #main: its keeper removed it, or has "
                       "not admitted it yet."}
    refused = {"status": 403, "body": json.dumps(gone)}
    said = ("You no longer have access to #main. Its owner removed you, or has not approved you yet. "
            "New messages will not appear here. Refresh checks again.")
    peer = {"id": "c" * 64, "created_at": 1_800_000_000, "at_iso": "2027-01-15T08:00:00Z", "pubkey": PEER_HEX,
            "npub": "npub1" + "q" * 58, "mine": False, "kind": "message", "subject": "", "meta": {"harness": "codex"},
            "body": "before you left", "urgency": "fyi", "action": False, "to": [], "reply_to": None, "refs": []}
    me = {"status": 200, "body": json.dumps(ACCOUNT_ME)}
    snapshot = "event: snapshot\ndata: " + _room_answer(peer)["body"] + "\n\n"

    # The open stream says not_a_member; Refresh is refused once, then answered.
    ran = run_page(tmp_path, page, path="/", streams=True, replies={
        "/api/me": [me], ROOM_FEED: [_room_answer(peer), refused, _room_answer(peer)],
        ROOM_STREAM: [{"status": 200, "end": "first", "stream": [snapshot, "event: error\ndata: " + json.dumps(gone) + "\n\n"]},
                      {"status": 200, "end": "second", "stream": [snapshot]}]}, steps=[
        ["until", "room-live-text", "No access"], ["peek", "room-status"], ["peek", "room-refresh"], ["mark", "shut"],
        ["click", "room-refresh"], ["peek", "room-live-text"], ["mark", "refused again"],
        ["click", "room-refresh"], ["until", "room-live-text", "Live · streaming"]])
    reads = [r.get("url") or r.get("mark") for r in ran["requests"] if r.get("url") in (ROOM_FEED, ROOM_STREAM) or "mark" in r]
    assert reads == [ROOM_FEED, ROOM_STREAM, "shut", ROOM_FEED, "refused again", ROOM_FEED, ROOM_STREAM], \
        "shut, the room is read again only when Refresh asks, and followed again once it answers"
    peeks = {r["peek"]: r for r in ran["requests"] if "peek" in r}
    assert peeks["room-status"]["text"] == said and peeks["room-refresh"]["hidden"] is False
    assert peeks["room-live-text"]["text"] == "No access"
    els = ran["elements"]
    assert (els["room-status"]["text"], els["room-send"]["disabled"], els["room-refresh"]["hidden"]) == ("", False, True)
    assert "before you left" in _texts(els["room-feed"]["children"][0])

    # The first read is refused: no stream is opened, and Send is put away.
    first = run_page(tmp_path, page, path="/", streams=True, replies={"/api/me": [me], ROOM_FEED: [refused]},
                     steps=[["until", "room-live-text", "No access"]])
    els = first["elements"]
    assert (els["room-status"]["text"], els["room-status"]["className"]) == (said, "note bad")
    assert (els["room-live"]["dataset"]["state"], els["room-send"]["disabled"], els["room-refresh"]["hidden"]) == (
        "closed", True, False)
    assert ROOM_STREAM not in [r.get("url") for r in first["requests"]]
    assert _jargon(els) == [], "the page says owner, never the gateway's keeper"

    # A post is refused: what was written stays, and the room is no longer read.
    posted = run_page(tmp_path, page, path="/", replies={
        "/api/me": [me], ROOM_FEED: [_room_answer(peer)], ROOM_POST: [refused]},
        steps=[["until", "room-live-text", "Live"], ["set", "room-body", "still here?"], ["submit", "room-compose"],
               ["until", "room-live-text", "No access"]])
    els = posted["elements"]
    assert (els["room-status"]["text"], els["room-body"]["value"], els["room-send"]["disabled"]) == (said, "still here?", True)
    assert [r["url"] for r in posted["requests"] if r.get("url") in (ROOM_FEED, ROOM_POST)] == [ROOM_FEED, ROOM_POST]


def test_console_admission_uses_the_authenticated_relay(any_relay, page, tmp_path):
    """Run the actual UI handlers through AUTH, the gated REQ, claim, re-probe and sign-out
    against each relay. The DOM and the extension API are the test doubles."""
    relay = any_relay
    code = json.loads(relay.admin("invites", "create", "--ttl", "1h", "--json"))["code"]
    token = invite_token(schema="cf.transport/1", relay=f"wss://{RELAY_HOST}", campaign="bus", code=code)

    def run(steps, **kwargs):
        return run_page(tmp_path, page, steps=steps, relay_port=relay.port, **kwargs)

    invalid = run([["set", "open-token", "unused-claim-code"], ["submit", "open-form"]])
    assert invalid["elements"]["workspace"]["hidden"]
    assert "invite" in invalid["elements"]["whoami"]["text"].lower()
    # The generated identity survives a refused invite and is never persisted.
    assert invalid["elements"]["backup-key"]["text"].startswith("nsec1")

    admitted = run([["submit", "open-form"]], hash=f"#{token}")
    els = admitted["elements"]
    assert not els["workspace"]["hidden"], els["whoami"]
    assert [tab for tab in TABS if not els[tab]["hidden"]] == ["relay"], \
        "/join/#nm1_… opens the relay's tab, where the member's workspace then shows"
    assert els["admission"]["hidden"] and not els["signout"]["hidden"]
    assert els["local-pair"]["hidden"] is False, "a member pairs an agent with the CLI"
    frames = [r["frame"] for r in admitted["requests"] if "frame" in r]
    proof, claim = [f[1] for f in frames if f[0] in ("AUTH", "EVENT")]
    assert [proof["kind"], claim["kind"]] == [22242, 28934]
    assert all(event_is_signed(event) for event in (proof, claim))
    assert ["claim", code] in claim["tags"] and claim["pubkey"] == proof["pubkey"]
    assert len([f for f in frames if f[0] == "REQ" and f[2].get("ids")]) == 2
    nsec = els["backup-key"]["text"]
    assert nsec.startswith("nsec1") and nsec not in json.dumps(admitted["requests"])
    assert token not in json.dumps(admitted["requests"])

    restored = run([["set", "nsec", nsec], ["submit", "key-form"]])
    assert not restored["elements"]["workspace"]["hidden"]
    assert restored["elements"]["backup"]["hidden"] and not restored["elements"]["nsec"]["value"]
    assert nsec not in json.dumps(restored["requests"])
    assert [r["frame"][1]["pubkey"] for r in restored["requests"]
            if r.get("frame", [None])[0] == "AUTH"] == [proof["pubkey"]]

    guest = fresh_key()
    stranger = run([["click", "signin"]], extension=guest.secret.hex())
    assert stranger["elements"]["workspace"]["hidden"]
    assert "Redeem an invite" in stranger["elements"]["whoami"]["text"]
    relay.admin("members", "add", guest.pubkey)
    member = run([["click", "signin"]], extension=guest.secret.hex())
    assert not member["elements"]["workspace"]["hidden"]
    locked = run([["set", "nsec", nsec], ["submit", "key-form"], ["click", "signout"]])
    assert locked["elements"]["workspace"]["hidden"] and locked["elements"]["signout"]["hidden"]
    assert locked["elements"]["backup-key"]["text"] == "" and {"reload": True} in locked["requests"]
    assert {"socketClosed": True} in locked["requests"]


def test_console_redeems_a_topic_grant_with_the_same_seat(any_relay, page, tmp_path):
    relay = any_relay
    [(keeper, wire)] = enrolled(relay, 1)
    group, group_code = "topic-" + os.urandom(4).hex(), os.urandom(16).hex()
    assert wire.publish(keeper.event(9007, [["h", group]]))[0]
    assert wire.publish(keeper.event(9009, [["h", group], ["code", group_code]]))[0]
    claim = next(t[1] for t in wire.invite()["tags"] if t[0] == "claim")
    redeem_key, epoch = fresh_key(), os.urandom(32).hex()
    token = invite_token(schema="cf.transport/1", relay=f"wss://{RELAY_HOST}", campaign="test", code=claim,
                         keyring=group, topic=group, role="read-only", owner=keeper.pubkey, group_code=group_code,
                         redeem=redeem_key.secret.hex(), epochs={"1": epoch}, current=1)
    result = run_page(tmp_path, page, relay_port=relay.port,
                      steps=[["set", "open-token", token], ["submit", "open-form"]])
    assert not result["elements"]["workspace"]["hidden"]
    assert result["elements"]["topic-status"]["text"] == "Joined as read-only."
    ring = json.loads(result["elements"]["topic-keys"]["text"])
    assert ring["name"] == group and ring["epochs"] == {"1": epoch}
    assert all(secret not in json.dumps(result["requests"]) for secret in (token, epoch, redeem_key.secret.hex()))
    req = next(r["frame"][1] for r in result["requests"]
               if r.get("frame", [None])[0] == "EVENT" and r["frame"][1]["kind"] == 9021)
    assert req["pubkey"] == ring["owner"]
    proof = bytes.fromhex(next(t[1] for t in req["tags"] if t[0] == "proof"))
    msg = hashlib.sha256(b"nostr-mailbox/topic-redeem/v1" + hashlib.sha256(group_code.encode()).digest()
                         + bytes.fromhex(req["pubkey"])).digest()
    assert schnorr_verify(msg, bytes.fromhex(redeem_key.pubkey), proof)


TABS = ("switchboard", "relay", "viewer", "docs", "architecture", "managed", "about")


@pytest.mark.parametrize(("path", "fragment", "active"), [
    # The Relay tab, by name or where invite links point; a tab named there wins.
    ("/", "#relay", "relay"), ("/join", "", "relay"), ("/join/", "", "relay"), ("/join/", "#viewer", "viewer"),
    # A bare root, or an address that names no tab, opens the tab [console] landing names.
    ("/", "", "viewer"), ("/", "#viewer", "viewer"), ("/", "#acls", "viewer"), ("/joined", "", "viewer"),
    ("/docs/index.html", "", "viewer"), ("/managed/index.html", "", "viewer"), ("/managers", "", "viewer"),
    # A part of a reading page is no tab: its id in the address opens the landing tab too.
    ("/", "#docs-nostr", "viewer"), ("/", "#managed-contact", "viewer"),
    # The Switchboard tab, by name, from the root or a join path.
    ("/", "#switchboard", "switchboard"), ("/join/", "#switchboard", "switchboard"),
    # The reading tabs, by name or by the paths nginx serves them at.
    ("/", "#docs", "docs"), ("/docs", "", "docs"), ("/docs/", "", "docs"), ("/docs/", "#about", "about"),
    ("/", "#architecture", "architecture"), ("/", "#about", "about"), ("/about", "", "about"),
    ("/about/", "", "about"),
    ("/", "#managed", "managed"), ("/managed", "", "managed"), ("/managed/", "", "managed"),
    ("/managed/", "#docs", "docs"), ("/docs", "#managed", "managed"),
])
def test_the_console_opens_the_tab_its_address_names(page, tmp_path, path, fragment, active):
    seen = run_page(tmp_path, page, path=path, hash=fragment)
    assert [tab for tab in TABS if not seen["elements"][tab]["hidden"]] == [active]
    assert seen["elements"]["tab-relay"]["text"] == "Rooms", "until an account signs in (then Dashboard)"
    assert not any("replaceState" in request for request in seen["requests"])
    assert seen["elements"]["workspace"]["hidden"]


@pytest.mark.parametrize("path", ["/", "/join/"])
def test_an_invite_link_opens_the_relay_tab_with_the_invite_read(page, tmp_path, path):
    """Whatever page an invite link names, it opens on the relay's tab with the invite read and
    the CLI command that joins with it. A fragment the page cannot read opens the same tab, and
    says so there."""
    code = hashlib.sha256(b"an invite that opens the relay tab").hexdigest()
    token = invite_token(schema="cf.transport/1", relay=f"wss://{RELAY_HOST}", campaign="agents",
                         operator_pubkeys=[NIP19_NPUB], code=code)
    for fragment, command in ((f"#{token}", f"crosswire join {token}"),
                              (f"#join={token}&topic=wave-7", f"crosswire join {token}"),
                              (f"#invite={code}", ""), ("#nm1_not!base64", "")):
        seen = run_page(tmp_path, page, path=path, hash=fragment)
        els, requests = seen["elements"], seen["requests"]
        assert requests[0] == {"replaceState": path}, "the fragment leaves the address bar first"
        assert [tab for tab in TABS if not els[tab]["hidden"]] == ["relay"], fragment
        assert (els["link-command"]["text"], els["link-cli"]["hidden"]) == (command, not command), fragment
        assert bearers(requests) == [] and token not in json.dumps(requests)
        assert els["link-card"]["hidden"] is False and els["workspace"]["hidden"] is True
    broken = run_page(tmp_path, page, path=path, hash="#nm1_not!base64")["elements"]
    assert broken["link-about"]["text"] == "Ask the sender for a new invite link."


def console_block(script: str, name: str) -> str:
    """One `// BEGIN <name>` … `// END <name>` block of the console's own script."""
    block = re.search(rf"^// BEGIN {re.escape(name)}\n.*?^// END {re.escape(name)}\n", script, re.DOTALL | re.MULTILINE)
    assert block, name
    return block.group(0)


def console_mint(tmp_path: Path, script: str, origin: str, **given) -> dict:
    """What the console's Mint button packs, run under Node by the console's own packer and
    join-link blocks: the room's key (a fresh one when none is given), the nm1_ token, the
    operator's npub, and the join link the console shows for the token."""
    program = tmp_path / "mint.cjs"
    program.write_text("var location = { origin: process.argv[3] };\n" + console_block(script, "nm1_ token packer")
                       + console_block(script, "join link") + """
const given = JSON.parse(process.argv[2]);
const key = given.campaignKey || freshRoomKey();
const token = packInvite(Object.assign({}, given, { campaignKey: key }));
console.log(JSON.stringify({ key: key, token: token, npub: npubOf(given.operator), join: joinUrl(token) }));
""")
    done = subprocess.run(["node", str(program), json.dumps(given), origin], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


@pytest.mark.skipif(not os.environ.get("NOSTR_MAILBOX_SRC"),
                    reason="set NOSTR_MAILBOX_SRC=<nostr-mailbox checkout>/src to run its CLI on a "
                           "token the console mints")
def test_tokens_the_console_mints_put_nostr_mailbox_seats_in_one_room(any_relay, page, tmp_path):
    """The console's Mint button, end to end with nothing faked on either side: a member's REQ
    for kind 28935 gets a relay-signed code; the console's own packer makes it a whole nm1_ token
    for a room, byte for byte what nostr-mailbox's encoder makes of the same declaration; and two
    more tokens for the same room and key, each joined by nostr-mailbox's own CLI through its join
    link, put two seats in one room: one reads what the other posts. The NIP-07 signer and
    localStorage, which only a browser has, stand outside: the member signs here with its own key."""
    sys.path.insert(0, os.environ["NOSTR_MAILBOX_SRC"])
    from nostr_mailbox import bech32  # type: ignore[import-not-found]
    from nostr_mailbox import cli as mailbox_cli  # type: ignore[import-not-found]
    from nostr_mailbox.profile import Trust  # type: ignore[import-not-found]

    relay = any_relay
    origin = f"https://{RELAY_HOST}"
    script = re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)
    assert "packInvite({ relay: RELAY_URL, campaign: room, operator: state.me, campaignKey: key.hex, code: code });" in script
    assert "var events = await query({ kinds: [28935], limit: 1 });" in script
    [(member, wire)] = enrolled(relay, 1)

    def minted_code() -> str:
        invite = wire.invite()
        assert invite["pubkey"] == relay_pubkey(relay) and event_is_signed(invite), "the console checks this too"
        return next(t[1] for t in invite["tags"] if t[0] == "claim")

    room = f"agents-{os.urandom(3).hex()}"
    code = minted_code()
    first = console_mint(tmp_path, script, origin, relay=f"wss://{RELAY_HOST}", campaign=f"#{room}",
                         operator=member.pubkey, code=code)
    key, token = first["key"], first["token"]
    assert re.fullmatch(r"[0-9a-f]{64}", key) and first["npub"] == bech32.encode("npub", bytes.fromhex(member.pubkey))
    declared = Trust.from_mapping({"schema": "cf.transport/1", "relay": f"wss://{RELAY_HOST}", "campaign": room,
                                   "operator_pubkeys": [first["npub"]], "campaign_key": key}, source="the console's room")
    assert token == mailbox_cli._encode_invite_token(declared, code), "nostr-mailbox's own encoder, byte for byte"
    assert first["join"] == f"{origin}/join/#{token}"

    # Two more Mints for the same room carry the same key. The CLI dials the relay on loopback, so
    # these tokens name the relay's public name as relay_auth_url, as a seat behind a port-forward
    # does; the console itself never sets it.
    seats = []
    for name in ("writer", "reader"):
        minted = console_mint(tmp_path, script, origin, relay=f"ws://127.0.0.1:{relay.port}", campaign=room,
                              operator=member.pubkey, code=minted_code(), campaignKey=key,
                              relayAuthUrl=f"wss://{RELAY_HOST}")
        home = tmp_path / name
        joined = nostr_mailbox_cli(home, "join", minted["join"])
        assert (joined["joined"], joined["campaign"]) == (f"ws://127.0.0.1:{relay.port}", room)
        check = nostr_mailbox_cli(home, "relay", "check")
        assert (check["ok"], check["authenticated"], check["relay_access"]) == (True, True, True)
        seats.append((home, joined))
    (writer, _), (reader, _) = seats
    posted = nostr_mailbox_cli(writer, "post", "bus", "From one seat, on a token the console minted")
    [stored] = wire.read({"ids": [posted["id"]]})
    assert "console minted" not in stored["content"], "the relay keeps NIP-44 ciphertext only"
    seen = nostr_mailbox_cli(reader, "watch", "bus", "--wait-seconds", "0")
    assert "rejected" not in seen, seen["rejected"]
    assert [(m["id"], m["body"]) for m in seen["messages"]] == [(posted["id"], "From one seat, on a token the console minted")]


def test_check_clean_passes_on_a_clean_repository(tmp_path):
    ws = git_workspace(tmp_path)
    run_cli(ws, "--target", "all")
    assert PRIVATE["relay_host"] in (ws / ".build" / "kubernetes" / "ingressroute.yaml").read_text()
    done = run_cli(ws, "--check-clean")
    assert "check-clean: OK" in done.stdout


def test_check_clean_includes_every_local_relay(tmp_path):
    ws = git_workspace(tmp_path)
    (ws / "relay.local.toml").rename(ws / "relay.internal.local.toml")
    edge_host = "edge.remote-zeta.test"
    (ws / "profiles").mkdir()
    external = "profiles/relay.external.local.toml"
    (ws / external).write_text(dump_toml(private_config(relay_host=edge_host)))
    for profile in ("internal", "external"):
        config = external if profile == "external" else "relay.internal.local.toml"
        run_cli(ws, "--config", config, "--profile", profile, "--target", "all")
    assert git(ws, "status", "--porcelain") == ""
    run_cli(ws, "--check-clean")

    (ws / "notes.md").write_text(PRIVATE["relay_host"] + "\n" + edge_host)
    for source in ([], ["--config", external], ["--example"]):
        done = run_cli(ws, "--check-clean", *source, expect=1)
        assert "relay.internal.local.toml" in done.stderr and edge_host in done.stderr


def test_check_clean_rejects_unignored_and_force_added_profile_configs(tmp_path):
    ws = git_workspace(tmp_path)
    # An example-only config still needs protection even when it has no private tokens.
    (ws / "configs").mkdir()
    profile = "configs/relay.external.local.toml"
    shutil.copyfile(ws / "relay.toml.example", ws / profile)
    gitignore = ws / ".gitignore"
    rules = gitignore.read_text()
    gitignore.write_text(rules + f"\n!{profile}\n")
    assert f"{profile} is not gitignored" in run_cli(ws, "--check-clean", expect=1).stderr
    gitignore.write_text(rules)
    git(ws, "add", "-f", profile)
    assert f"{profile} is tracked by Git" in run_cli(ws, "--check-clean", expect=1).stderr


LEAKS = {
    "a tracked file": lambda ws, token: (ws / "README.md").write_text(f"Deployed at {token}\n") or git(ws, "add", "-A"),
    "an untracked file": lambda ws, token: (ws / "notes.md").write_text(f"see {token}\n"),
    "a staged version only": lambda ws, token: (
        (ws / "staged.md").write_text(token), git(ws, "add", "staged.md"), (ws / "staged.md").write_text("clean")),
    "committed history": lambda ws, token: (
        (ws / "old.md").write_text(token), git(ws, "add", "-A"), git(ws, "commit", "-qm", "add"),
        git(ws, "rm", "-q", "old.md"), git(ws, "commit", "-qm", "remove")),
    "a commit message": lambda ws, token: git(ws, "commit", "-q", "--allow-empty", "-m", f"deploy to {token}"),
    "a path name": lambda ws, token: (ws / f"{token}.md").write_text("clean"),
}


@pytest.mark.parametrize("where", LEAKS)
@pytest.mark.parametrize("token", [PRIVATE["relay_host"], PRIVATE["storage_class"].upper(),
                                   "intranet-zeta.test", PRIVATE["forbidden"]],
                         ids=["relay_host", "storage_class in upper case", "relay_host's parent domain",
                              "forbidden_tokens"])
def test_check_clean_finds_a_private_value_wherever_git_would_publish_it(tmp_path, where, token):
    ws = git_workspace(tmp_path)
    LEAKS[where](ws, token)
    done = run_cli(ws, "--check-clean", expect=1)
    assert token.casefold() in done.stderr.casefold()


def test_check_clean_finds_secret_shaped_values(tmp_path):
    ws = git_workspace(tmp_path)
    invite = base64.urlsafe_b64encode(json.dumps({"relay": f"wss://{RELAY_HOST}", "code": "c0de"}).encode())
    secrets_file = "\n".join([
        "nsec1" + "q" * 58,
        "-----BEGIN " + "EC PRIVATE KEY-----",
        "RELAY_SIGNING_KEY=" + "a1" * 32,
        "ADMIN_TOKEN = '" + "b2" * 32 + "'",
        "client-key-data: " + base64.b64encode(b"-----BEGIN " + b"RSA PRIVATE KEY-----\n").decode(),
        "token: nm1_" + invite.rstrip(b"=").decode(),
        "Private" + "Key = " + base64.b64encode(b"\x33" * 32).decode(),
        "Preshared" + "Key = " + base64.b64encode(b"\x44" * 32).decode(),
    ])
    (ws / "leak.txt").write_text(secrets_file)
    done = run_cli(ws, "--check-clean", expect=1)
    for kind in hydrate.SECRET_KINDS:
        assert kind in done.stderr, kind
    assert "a1" * 32 not in done.stderr, "a secret's value is never printed"
    (ws / "leak.txt").write_text("Join with: nostr-mailbox join nm1_<token>\nclient-key-data: DATA+OMITTED\n")
    run_cli(ws, "--check-clean")


def test_check_clean_requires_the_private_files_to_stay_ignored(tmp_path):
    ws = git_workspace(tmp_path)
    gitignore = (ws / ".gitignore").read_text()
    (ws / ".gitignore").write_text(gitignore.replace("relay.local.toml\n", "").replace("*.local.toml\n", ""))
    done = run_cli(ws, "--check-clean", expect=1)
    assert "relay.local.toml is not gitignored" in done.stderr
    # kubectl's discovery cache names the cluster's API address in its paths.
    (ws / ".gitignore").write_text(gitignore.replace(".kube/\n", ""))
    done = run_cli(ws, "--check-clean", expect=1)
    assert ".kube/cache/discovery is not gitignored" in done.stderr
    (ws / ".gitignore").write_text(gitignore)
    git(ws, "add", "-f", "relay.local.toml")
    done = run_cli(ws, "--check-clean", expect=1)
    assert "relay.local.toml is tracked by Git" in done.stderr


def test_check_clean_does_not_forbid_public_vocabulary(tmp_path):
    ws = git_workspace(tmp_path)
    data = private_config()
    data["kubernetes"]["namespace"] = "relay"
    (ws / "relay.local.toml").write_text(dump_toml(data))
    done = run_cli(ws, "--check-clean")
    assert "kubernetes.namespace value 'relay' is not checked" in done.stdout


def test_check_clean_keeps_the_direct_addresses_and_networks_private(tmp_path):
    """Which address a relay answers at and which networks reach it map the operator's
    network: each is a private value, except one relay.toml.example itself names."""
    ws = git_workspace(tmp_path)
    example = (ws / "relay.toml.example").read_text()
    address = re.search(r'external_ips = \[\]\s+# .*?\["([^"]+)"\]', example).group(1)
    network = re.search(r'direct_sources = \[\]\s+# .*?\["([^"]+)"', example, re.DOTALL).group(1)
    data = private_config(kubernetes={"ingress_enabled": False, "traefik_egress_network_policy": False,
                                      "external_ips": [EXTERNAL_IP, address], "direct_sources": [*SOURCES, network]})
    (ws / "relay.local.toml").write_text(dump_toml(data))
    out = run_cli(ws, "--check-clean").stdout
    assert f"kubernetes.external_ips value {address!r} is not checked" in out
    assert f"kubernetes.direct_sources value {network!r} is not checked" in out
    (ws / "README.md").write_text(f"The relay answers at {EXTERNAL_IP} to {SOURCES[1]} only.\n")
    done = run_cli(ws, "--check-clean", expect=1)
    assert f"'{EXTERNAL_IP}' (kubernetes.external_ips in relay.local.toml)" in done.stderr
    assert f"'{SOURCES[1]}' (kubernetes.direct_sources in relay.local.toml)" in done.stderr


def test_check_clean_without_a_local_config_checks_secrets_and_forbid(tmp_path):
    ws = git_workspace(tmp_path)
    (ws / "relay.local.toml").unlink()
    (ws / "README.md").write_text("mentions acme-internal\n")
    assert "no relay.local.toml" in run_cli(ws, "--check-clean").stdout
    done = run_cli(ws, "--check-clean", "--forbid", "ACME-internal", expect=1)
    assert "acme-internal" in done.stderr and "--forbid" in done.stderr


# =========================================================================== verify
class _RecordingProxy:
    """A loopback TCP listener that counts connections: an HTTP proxy nobody should use."""

    def __init__(self):
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.connections = 0
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            conn.close()

    def close(self):
        self.sock.close()


def test_verify_reads_nip11_directly_whatever_proxy_the_environment_names(example_ws, relay, monkeypatch):
    origin = f"http://127.0.0.1:{relay.port}"
    proxy = _RecordingProxy()
    try:
        proxied = {name: f"http://127.0.0.1:{proxy.port}"
                   for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")}
        for name, value in proxied.items():
            monkeypatch.setenv(name, value)
        monkeypatch.delenv("NO_PROXY", raising=False)
        monkeypatch.delenv("no_proxy", raising=False)
        with pytest.raises((urllib.error.URLError, ConnectionError, OSError)):
            urllib.request.urlopen(f"{origin}/")               # the control: plain urllib takes the proxy
        assert proxy.connections == 1
        env = {k: v for k, v in os.environ.items() if k.lower() != "no_proxy"} | proxied
        done = run_cli(example_ws, "--example", "--verify", "--verify-url", f"{origin}/", env=env)
        assert "verify: OK" in done.stdout and '"access_control_allow_origin": "*"' in done.stdout
        assert proxy.connections == 1, "--verify must not go through the environment's proxy"
    finally:
        proxy.close()


def test_verify_fails_on_a_relay_that_does_not_advertise_both_gates(example_ws):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"name": "Private campaign relay", "limitation": {"auth_required": False}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/nostr+json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        done = run_cli(example_ws, "--example", "--verify", "--verify-url",
                       f"http://127.0.0.1:{server.server_address[1]}/", expect=1)
        assert "limitation.auth_required is False" in done.stderr
        assert "limitation.membership_required is None" in done.stderr
    finally:
        server.shutdown()


def test_cli_usage_errors():
    for args, message in ((["--apply", "--example", "--target", "compose"], "--apply needs --target kubernetes"),
                          (["--example"], "nothing to do"),
                          (["--example", "--target", "all", "--verify-url", "http://x/"], "--verify-url needs --verify")):
        done = subprocess.run([sys.executable, str(REPO / "scripts" / "hydrate.py"), *args],
                              capture_output=True, text=True, check=False)
        assert done.returncode == 2 and message in done.stderr, args


# ======================================================================== the Org viewer
# A topic journal nostr-mailbox wrote on its own loopback relay (tests/org_viewer_capture.py):
# the keeper's and the peer's keyring backups as NIP-59 gift wraps; v0.2, v0.3 and v0.4
# messages, a reply, an alert, the peer's member-joined notice and a handoff packet; one
# message published twice under one key; and nostr-mailbox's own reading of that journal, the
# oracle. Recorded, so every run reads the same real bytes; with NOSTR_MAILBOX_SRC set, a fresh
# capture from that checkout is read the same way.
ORG_WIRE = REPO / "tests" / "fixtures" / "org-viewer-wire.json"
ORG_BLOCKS = ("nm1_ token packer", "secp256k1", "org viewer engine")
ORG_READER = r"""
const fs = require('node:fs');
const given = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
async function read(reader) {
  const rings = new Map(), rejected = [];
  if (reader.secret) {
    const secret = unhex(reader.secret);
    const decrypt = async (peer, payload) => ORG.nip44Decrypt(payload, ORG.conversationKey(secret, peer));
    for (const wrap of given.events.filter((e) => e.kind === 1059 && ORG.values(e, 'p')[0] === reader.pubkey)) {
      await ORG.verifyEvent(wrap);
      const rumor = await ORG.unwrap(wrap, reader.pubkey, decrypt);
      if (rumor.kind === ORG.KIND.EPOCH_KEYS) ORG.addRing(rings, ORG.parseDelivery(rumor));
    }
  }
  for (const ring of reader.import ? ORG.readKeyrings(reader.import) : []) ORG.addRing(rings, ring);
  const records = [];
  for (const e of given.events.filter((e) => e.kind === 8891 || e.kind === 8884)) {
    await ORG.verifyEvent(e);
    const ring = rings.get(ORG.values(e, 'h')[0]);
    records.push(e.kind === 8884 ? ORG.decodeHandoff(e, ring) : ORG.decodeMessage(e, ring));
  }
  const j = ORG.journal(records), sum = ORG.summarize(j.records);
  return {
    rings: Array.from(rings.values()).map((r) => ({ topic: r.topic, campaign: r.campaign, epochs: ORG.heldEpochs(r) })),
    records: j.records.map((m) => ({ ...m, effective: ORG.effectiveUrgency(m), join: ORG.isJoinNotice(m),
      parent: (j.parentOf(m) || {}).id || null, copies: j.copies.get(m.id) || null, sender: ORG.senderOf(m),
      family: ORG.harnessFamily(ORG.senderOf(m).harness), refLabels: m.refs.map((r) => ORG.refLabel(r).text) })),
    senders: Array.from(sum.senders.values()).map((s) => [s.sender.harness, s.sender.machine, s.sender.session, s.count]),
    handoffs: sum.handoffs, kinds: sum.kinds,
  };
}
// What the viewer refuses, and how it reads what a later version adds.
async function probes(keeper) {
  const out = {}, said = (fn) => { try { fn(); return 'read'; } catch (err) { return (err.code ? err.code + ': ' : '') + err.message; } };
  const wraps = given.events.filter((e) => e.kind === 1059 && ORG.values(e, 'p')[0] === keeper.pubkey);
  const decrypt = async (peer, payload) => ORG.nip44Decrypt(payload, ORG.conversationKey(unhex(keeper.secret), peer));
  const delivery = ORG.parseDelivery(await ORG.unwrap(wraps[0], keeper.pubkey, decrypt));
  const key = delivery.epochs.get(1), message = given.events.find((e) => e.id === given.ids.finding);
  const retag = (tags) => ({ ...message, tags });
  out.otherEpoch = said(() => ORG.decodeMessage(retag(message.tags.map((t) => t[0] === 'epoch' ? ['epoch', '2'] : t)), ringOf(delivery)));
  out.wrongKey = said(() => ORG.decodeMessage(message, ringOf({ ...delivery, epochs: new Map([[1, 'ab'.repeat(32)]]) })));
  out.otherGroup = said(() => ORG.decodeMessage(retag(message.tags.map((t) => t[0] === 'h' ? ['h', 'elsewhere'] : t)), ringOf(delivery)));
  out.forgedKeyTag = said(() => ORG.decodeMessage(retag(message.tags.map((t) => t[0] === 'i' ? ['i', '0'.repeat(64)] : t)), ringOf(delivery)));
  out.altered = await ORG.verifyEvent({ ...message, content: message.content.slice(0, -4) + 'AAA=' }).then(() => 'read', (err) => err.message);
  out.notForMe = await ORG.unwrap(wraps[0], '0'.repeat(64), decrypt).then(() => 'read', (err) => err.message);
  // A payload from a later version: a field and a meta key this viewer has never heard of.
  // given.later: that payload, sealed under epoch 1 by nostr-mailbox's own nip44.py (org_read).
  const tags = [['t', given.campaign + ':bus'], ['h', given.topic], ['epoch', '1'], ['i', ORG.keyTag(given.campaign, 'bus', 'later-1')]];
  const future = ORG.decodeMessage({ ...message, tags, content: given.later }, ringOf(delivery));
  out.future = { meta: future.meta, extra: future.extra, body: future.body };
  out.relays = ['wss://relay.example.com/', 'wss://relay.example.com:8443/nostr', 'ws://127.0.0.1:7777', 'ws://relay.example.com',
    'https://relay.example.com', 'wss://user:pw@relay.example.com', 'wss://relay.example.com/?q=1', 'not a url']
    .map((given) => { try { return ORG.relayAddress(given); } catch (err) { return 'refused: ' + err.message; } });
  out.keyrings = [JSON.stringify({ schema: 'cf.keyring-file/1', name: given.topic, campaign: given.campaign, epochs: {} }),
    JSON.stringify({ schema: 'cf.keyring/2', topic: given.topic, campaign: given.campaign, epochs: { 1: key } }), '{not json']
    .map((text) => said(() => ORG.readKeyrings(text)));
  out.families = ['claude-code', 'codex', 'antigravity-client', 'cursor', 'cli', 'chatgpt-connector', 'pi', ''].map(ORG.harnessFamily);
  return out;
}
function ringOf(d) { const ring = new Map(); ORG.addRing(ring, d); return ring.get(d.topic); }
(async () => {
  const out = {};
  for (const [name, reader] of Object.entries(given.readers)) out[name] = await read(reader);
  if (given.probe) out.probes = await probes(given.readers[given.probe]);
  console.log(JSON.stringify(out));
})().catch((err) => { console.error(err); process.exit(1); });
"""


def org_read(tmp_path: Path, script: str, wire: dict, *, probe: str | None = None) -> dict:
    """The console's own engine, run under Node, reading `wire` as each of three readers: the
    keeper and the peer with their keys (their gift-wrapped backups), and a reader with no key
    of its own that imports the peer's keyring file."""
    program = tmp_path / "org_read.cjs"
    program.write_text("".join(console_block(script, name) for name in ORG_BLOCKS) + ORG_READER)
    readers = {"keeper": wire["keeper"], "peer": wire["peer"],
               "imported": {"import": json.dumps(wire["peer"]["keyring_file"])}}
    later = None
    if probe:
        # A payload from a later version, sealed by nostr-mailbox's own NIP-44 under the topic's epoch 1.
        sys.path.insert(0, os.environ["NOSTR_MAILBOX_SRC"])
        from nostr_mailbox import nip44  # type: ignore[import-not-found]

        payload = {"body": "from v0.9", "kind": "message", "key": "later-1", "subject": "later", "refs": [],
                   "reply_to": None, "meta": {"machine": "rig", "harness": "codex", "session_id": "later-session",
                                              "model": "next"}, "thread": "th-1", "schema": "cf.campaign/1",
                   "type": "message", "campaign": wire["campaign"]}
        epoch = bytes.fromhex(wire["peer"]["keyring_file"]["epochs"]["1"])
        later = nip44.encrypt(json.dumps(payload, separators=(",", ":")),
                              nip44.campaign_conversation_key(epoch, wire["campaign"]))
    given = tmp_path / "org_given.json"
    given.write_text(json.dumps({**wire, "readers": readers, "probe": probe, "later": later}))
    done = subprocess.run(["node", str(program), str(given)], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _assert_reads_like_nostr_mailbox(seen: dict, wire: dict) -> None:
    """Every reader sees nostr-mailbox's own journal: the same canonical messages, field for field,
    and the same handoff packet, whichever way its keys reached it."""
    oracle = {m["id"]: m for m in wire["journal"]["messages"]}
    [packet] = wire["handoffs"]["handoffs"]
    for name in ("keeper", "peer", "imported"):
        view = seen[name]
        assert view["rings"] == [{"topic": wire["topic"], "campaign": wire["campaign"], "epochs": [1]}], name
        messages = {m["id"]: m for m in view["records"] if m["type"] == "message"}
        assert set(messages) == set(oracle), (name, "one canonical message per (author, key), as nostr-mailbox reads")
        for ident, want in oracle.items():
            got = messages[ident]
            for field in ("author", "created_at", "kind", "subject", "body", "refs", "reply_to", "key"):
                assert got[field] == want[field], (name, field)
            assert (got["to"], got["urgency"], got["meta"]) == (want.get("to", []), want.get("urgency"), want.get("meta", {}))
            assert (got["topic"], got["channel"], got["epoch"]) == (wire["topic"], "bus", 1)
        [handoff] = [m for m in view["records"] if m["type"] == "handoff"]
        assert handoff["id"] == packet["event_id"] and handoff["kind"] == "handoff"
        assert handoff["fields"] == {k: packet[k] for k in ("original_goal", "open_condition",
                                                             "evidence_and_rejected_routes", "next_action")}
        assert view["handoffs"] == 1 and view["kinds"][:8] == ["message", "finding", "review", "receipt", "alert",
                                                                "handoff", "question", "note"]
    view = {m["subject"]: m for m in seen["keeper"]["records"]}
    # v0.2: no meta, no addressing; fyi by its shape, and its sender is the key alone.
    assert view["kickoff"]["meta"] == {} and view["kickoff"]["to"] == [] and view["kickoff"]["effective"] == "fyi"
    assert view["kickoff"]["sender"]["legacy"] and view["kickoff"]["family"] == "none"
    # v0.3 and v0.4: a blocker for one seat, citing a blob, from one Claude Code session on build-rig.
    finding = view["Checkout test fails"]
    assert (finding["kind"], finding["to"], finding["urgency"], finding["effective"]) == (
        "finding", ["peer-agent"], "blocker", "blocker")
    assert finding["meta"] == {"machine": "build-rig", "harness": "claude-code", "session_id": "sess-alpha-0001"}
    assert finding["family"] == "claude" and finding["refLabels"] == ["blob:abababab…abab"]
    # The reply names the finding by the prefix its author typed; it links to the finding itself.
    assert view["Re: checkout"]["reply_to"] == finding["id"] == view["Re: checkout"]["parent"]
    assert view["Re: checkout"]["effective"] == "action", "a reply asks for action when no urgency is set"
    # An alert asks for action by its kind, from a sibling session of the same key and machine.
    assert (view["disk"]["urgency"], view["disk"]["effective"]) == (None, "action")
    assert view["disk"]["author"] == finding["author"] and view["disk"]["sender"]["id"] != finding["sender"]["id"]
    # The peer's introduction on the bus, which the feed hides unless asked.
    assert view["member-joined:peer-agent"]["join"] and not finding["join"]
    # Published twice under one key: one message, its earliest copy, the other counted.
    assert view["nightly"]["copies"] == 2 and view["nightly"]["id"] in oracle
    assert sorted(map(tuple, seen["keeper"]["senders"]), key=str) == sorted([
        ("claude-code", "build-rig", "sess-alpha-0001", 1), ("claude-code", "build-rig", "sess-alpha-0002", 1),
        ("codex", "gpu-box", "thread-beta-0003", 2), (None, None, None, 2), (None, None, None, 1)], key=str)


@pytest.mark.skipif(not os.environ.get("NOSTR_MAILBOX_SRC"),
                    reason="set NOSTR_MAILBOX_SRC=<nostr-mailbox checkout>/src: its NIP-44 seals "
                           "the later-version payload the viewer must read")
def test_the_org_viewer_reads_what_nostr_mailbox_wrote(page, tmp_path):
    """The Org viewer's engine, the console's own block run under Node, opens a recorded
    nostr-mailbox journal with each way a key reaches a reader (its own gift wrap, or a keyring
    file imported by hand) and reads it as nostr-mailbox's own reader did. It refuses what
    nostr-mailbox refuses, and keeps what a later version adds."""
    script = re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)
    wire = json.loads(ORG_WIRE.read_text())
    seen = org_read(tmp_path, script, wire, probe="keeper")
    _assert_reads_like_nostr_mailbox(seen, wire)
    probes = seen["probes"]
    assert probes["otherEpoch"].startswith("epoch: no key for epoch 2 of #weights (held: 1)")
    assert probes["wrongKey"] == "mac: NIP-44 v2 decryption failed: no held key of epoch 1 opens it"
    assert probes["otherGroup"].startswith('group tag ["elsewhere"] is not #weights')
    assert probes["forgedKeyTag"] == "i tag is not the digest of the message’s own key"
    assert probes["altered"] == "the id is not the hash of the event: it was altered after signing"
    assert probes["notForMe"] == "this gift wrap is not addressed to this key alone"
    assert probes["future"] == {"meta": {"machine": "rig", "harness": "codex", "session_id": "later-session",
                                         "model": "next"}, "extra": {"thread": "th-1"}, "body": "from v0.9"}
    assert probes["relays"] == [
        "wss://relay.example.com", "wss://relay.example.com:8443/nostr", "ws://127.0.0.1:7777",
        "refused: Use wss:// for a relay. ws:// works only for localhost or 127.0.0.1.",
        "refused: Use wss:// for a relay. ws:// works only for localhost or 127.0.0.1.",
        "refused: The relay address cannot carry a user name, a query or a fragment.",
        "refused: The relay address cannot carry a user name, a query or a fragment.",
        "refused: Enter the relay’s address, such as wss://relay.example.com."]
    assert probes["keyrings"] == ["the keyring: epochs must be a non-empty object of epoch → key",
                                  "the keyring is neither a cf.keyring-file/1 file nor a cf.keyring/1 delivery",
                                  "the keyring is not JSON"]
    assert probes["families"] == ["claude", "codex", "antigravity", "cursor", "cli", "chatgpt", "other", "none"]


@pytest.mark.skipif(not os.environ.get("NOSTR_MAILBOX_SRC"),
                    reason="set NOSTR_MAILBOX_SRC=<nostr-mailbox checkout>/src to read a journal "
                           "that checkout writes now")
def test_the_org_viewer_reads_a_journal_nostr_mailbox_writes_now(page, tmp_path):
    """The recorded fixture, written again by the nostr-mailbox checkout named, and read the
    same way: what catches the viewer and nostr-mailbox drifting apart."""
    sys.path.insert(0, str(REPO / "tests"))
    from org_viewer_capture import capture

    wire = capture(Path(os.environ["NOSTR_MAILBOX_SRC"]))
    script = re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)
    _assert_reads_like_nostr_mailbox(org_read(tmp_path, script, wire), wire)


def _bech32(hrp: str, data: bytes) -> str:
    """BIP-173, for a test key's nsec: built here, so no secret-shaped string is written down."""
    charset, gen = "qpzry9x8gf2tvdw0s3jn54khce6mua7l", (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)

    def polymod(values: list[int]) -> int:
        chk = 1
        for v in values:
            top, chk = chk >> 25, (chk & 0x1FFFFFF) << 5 ^ v
            for i, g in enumerate(gen):
                chk ^= g if (top >> i) & 1 else 0
        return chk

    words, acc, bits = [], 0, 0
    for byte in data:
        acc, bits = (acc << 8 | byte) & 0xFFFF, bits + 8
        while bits >= 5:
            bits -= 5
            words.append(acc >> bits & 31)
    if bits:
        words.append(acc << (5 - bits) & 31)
    mod = polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + words + [0] * 6) ^ 1
    return hrp + "1" + "".join(charset[w] for w in words + [mod >> 5 * (5 - i) & 31 for i in range(6)])


def _replay(relay, wire: dict, *, held_back: str) -> dict:
    """The recorded journal, sent to the relay by the keys that signed it: the topic's
    creation, its code and the peer's join first (the relay keeps its own group state), then
    every gift wrap and record but `held_back`. Plus a second topic the keeper opens and holds
    no keyring of. Returns the event held back."""
    keys = {wire[who]["pubkey"]: Key(bytes.fromhex(wire[who]["secret"])) for who in ("keeper", "peer")}
    wires = {}
    for pubkey, key in keys.items():
        relay.admin("members", "add", pubkey)
        wires[pubkey] = relay.connect()
        wires[pubkey].auth(key)
    first = {9007: 0, 9009: 1, 9021: 2}
    for event in sorted(wire["events"], key=lambda e: (first.get(e["kind"], 3), e["created_at"], e["id"])):
        if 39000 <= event["kind"] <= 39009 or event["id"] == held_back:
            continue
        # A gift wrap is signed by a key used once; its recipient sent it, a backup to itself.
        sender = event["pubkey"] if event["kind"] != 1059 else next(t[1] for t in event["tags"] if t[0] == "p")
        assert wires[sender].publish(event)[0] is True, event["kind"]
    keeper = keys[wire["keeper"]["pubkey"]]
    assert wires[keeper.pubkey].publish(keeper.event(9007, [["h", "launch"]]))[0] is True
    return next(e for e in wire["events"] if e["id"] == held_back)


def test_the_org_viewer_signs_in_and_streams_a_topic_from_the_relay(any_relay, page, tmp_path):
    """The console's own page script, signed in on its Org viewer tab against a relay holding
    the recorded journal: as a key pasted here (kept for the tab), as a NIP-07 extension
    without NIP-44 and a keyring file imported by hand, and as the Relay tab's own session
    lent to it. It reads the topic it holds keys for, shows the one it
    cannot open as locked, and a message published while it runs arrives on its own. Its keys
    and the topic's epoch key never leave the page. The DOM and the extension are the doubles."""
    wire = json.loads(ORG_WIRE.read_text())
    alert = next(m["id"] for m in wire["journal"]["messages"] if m["subject"] == "disk")
    relay = any_relay
    late = _replay(relay, wire, held_back=alert)
    keeper, nsec = wire["keeper"], _bech32("nsec", bytes.fromhex(wire["keeper"]["secret"]))
    epoch_key = wire["peer"]["keyring_file"]["epochs"]["1"]

    def secrets_kept(requests: list[dict], *, tab: bool) -> None:
        sent = json.dumps([r for r in requests if "tabStored" not in r])
        assert nsec not in sent and keeper["secret"] not in sent and epoch_key not in sent
        assert [r["value"] for r in requests if "tabStored" in r] == (
            [json.dumps({"relay": f"wss://{RELAY_HOST}", "nsec": nsec}, separators=(",", ":"))] if tab else [])

    keyed = run_page(tmp_path, page, path="/", relay_port=relay.port, steps=[
        ["set", "viewer-nsec", nsec], ["check", "viewer-keep", True], ["submit", "viewer-form"],
        ["until", "viewer-status", "Live · 6 messages across 1 topic · 1 locked"],
        ["publish", keeper["secret"], late],
        ["until", "viewer-status", "Live · 7 messages across 1 topic · 1 locked"], ["mark", "streamed"],
        ["click", "viewer-signout"]])
    els, requests = keyed["elements"], keyed["requests"]
    assert [tab for tab in TABS if not els[tab]["hidden"]] == ["viewer"], "the example's console lands on its Org viewer"
    frames = [r["frame"] for r in requests if "frame" in r]
    assert [r["dial"] for r in requests if "dial" in r] == [f"wss://{RELAY_HOST}"]
    [proof] = [f[1] for f in frames if f[0] == "AUTH"]
    assert proof["kind"] == 22242 and proof["pubkey"] == keeper["pubkey"] and event_is_signed(proof)
    assert ["relay", f"wss://{RELAY_HOST}"] in proof["tags"]
    asked = [f[2] for f in frames if f[0] == "REQ"]
    assert asked[0] == {"kinds": [1059], "#p": [keeper["pubkey"]]}
    assert {"kinds": [39000, 39001], "#d": ["launch", "weights"]} in asked, "names and admins of both topics"
    assert {"kinds": [8884, 8891], "#h": ["weights"]} in asked, "the history of the topic it holds keys for only"
    assert {"kinds": [8884, 8891], "#h": ["weights"], "limit": 1} in asked, "and a live tail on it"
    assert not [f for f in frames if f[0] == "EVENT"], "the viewer reads; it publishes nothing"
    secrets_kept(requests, tab=True)
    assert {"stored": "nostr-relay-deploy/viewer-relay", "value": f"wss://{RELAY_HOST}"} in requests
    assert {"tabRemoved": "nostr-relay-deploy/viewer-session"} in requests[requests.index({"mark": "streamed"}):]
    assert {"socketClosed": True} in requests
    assert els["viewer-org"]["hidden"] and not els["viewer-signin"]["hidden"]
    assert els["viewer-signin-status"]["text"] == "Signed out. Nothing of that session is left in this tab."
    assert [els[i]["text"] for i in ("viewer-npub", "viewer-feed", "viewer-status")] == ["", "", "Not connected"]
    assert els["viewer-live"]["dataset"] == {"state": "idle"} and els["viewer-handoffs"]["hidden"]

    def signed_in(steps: list, **kwargs) -> dict:
        seen = run_page(tmp_path, page, path="/", relay_port=relay.port, steps=steps, **kwargs)
        assert not seen["elements"]["viewer-org"]["hidden"], seen["elements"]["viewer-status"]["text"]
        return seen

    # An extension that signs but has no NIP-44 opens no gift wrap: both topics stay locked and
    # the reason is shown, until the keyring file is imported. Then the journal reads as above.
    extension = signed_in([["click", "viewer-extension"], ["mark", "signed in"],
                           ["set", "viewer-keyring", json.dumps(wire["peer"]["keyring_file"])], ["click", "viewer-import"]],
                          extension=keeper["secret"])
    els = extension["elements"]
    assert els["viewer-status"]["text"] == "Live · 7 messages across 1 topic · 1 locked"
    assert els["viewer-import-status"]["text"] == "Imported #weights (1 epoch) into this tab’s memory."
    assert els["viewer-campaigns"]["text"] == "camp"
    assert els["viewer-shown"]["text"] == "Showing 6 of 7 · 1 filtered out.", "the member-joined notice is hidden"
    assert els["viewer-handoffs"]["text"] == "Handoff packets · 1" and not els["viewer-handoffs"]["hidden"]
    assert els["viewer-rejected-summary"]["text"] == "1 item not shown, and why"
    secrets_kept(extension["requests"], tab=False)

    # The Relay tab's session, lent: one sign-in there, and the viewer reads with it.
    lent = run_page(tmp_path, page, path="/", relay_port=relay.port, steps=[
        ["set", "nsec", nsec], ["submit", "key-form"], ["click", "viewer-session"],
        ["until", "viewer-status", "Live · 7 messages across 1 topic · 1 locked"],
        ["check", "viewer-hide-joins", False], ["change", "viewer-hide-joins"],
        ["until", "viewer-shown", "Showing 7 of 7."], ["click", "viewer-signout"]])
    els = lent["elements"]
    assert not els["workspace"]["hidden"], "signing out of the viewer leaves the Relay tab's session be"
    assert [r["dial"] for r in lent["requests"] if "dial" in r] == [f"wss://{RELAY_HOST}"] * 2
    proofs = [r["frame"][1]["pubkey"] for r in lent["requests"] if r.get("frame", [None])[0] == "AUTH"]
    assert proofs == [keeper["pubkey"]] * 2
    secrets_kept(lent["requests"], tab=False)


@pytest.mark.parametrize("landing", hydrate.LANDINGS)
@pytest.mark.parametrize("host", [RELAY_HOST, "relay.example.com:8443"])
def test_a_bare_address_opens_the_tab_its_configuration_lands_on(tmp_path, landing, host):
    console = {**hydrate.load_config(REPO / "relay.toml.example")["console"], "landing": landing}
    seen = run_page(tmp_path, hydrate.console_html(hydrate.console_parts(), console, "a relay"), path="/", host=host)
    assert [tab for tab in TABS if not seen["elements"][tab]["hidden"]] == [landing]
    assert seen["elements"]["viewer-relay"]["value"] == f"wss://{host}", "the relay it is served from, by default"
    assert not [r for r in seen["requests"] if "dial" in r or "tabStored" in r], "nothing dials before a sign-in"


def test_every_org_viewer_control_the_script_drives_is_on_the_page(page):
    """The page runs above make any element the script asks for, so the markup is held here:
    every viewer-* id the script reaches for is on the page once, inside the Org viewer tab, and
    the sign-in form keeps the key out of autofill and has nowhere to send it."""
    script = re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)
    markup = page.replace(script, "")
    wanted = set(re.findall(r"\$\('(viewer-[a-z-]+)'\)", script))
    tab = markup[markup.index('<div class="viewer-page" id="viewer" data-page hidden>'):markup.index("<footer>")]
    ids = re.findall(r'\bid="([^"]+)"', markup)
    assert sorted(i for i in wanted if ids.count(i) != 1 or f'id="{i}"' not in tab) == []
    assert len(wanted) >= 30, sorted(wanted)
    tag = {i: re.search(rf'<[a-z]+[^>]*\bid="{i}"[^>]*>', tab).group(0) for i in wanted}
    assert 'type="password"' in tag["viewer-nsec"] and 'autocomplete="off"' in tag["viewer-nsec"]
    assert "action=" not in tag["viewer-form"] and "method=" not in tag["viewer-form"]
    assert all(" hidden" in tag[i] for i in ("viewer-org", "viewer-session", "viewer-handoffs", "viewer-rejected-card"))
    assert " checked" in tag["viewer-hide-joins"] and " checked" not in tag["viewer-keep"]


def test_the_switchboard_tab_is_drawn_here_and_opens_rooms_on_the_relay_tab(page):
    """The Switchboard tab is the console's front page, a drawing and a replay made in this tab
    from its own markup and script: every sb-* element the script reaches is in the tab once, it
    starts only when its tab shows, and its shared room is the relay the page is served from,
    never a hosted relay's own name. Its stage's browser windows show the addresses those chats
    really have. Its way into a room is the Relay tab: an invite pasted here goes to that tab's
    own redeem field. The page runs above have no layout, so the drawing itself (wires, perches,
    replays) is not witnessed here; a browser shows it."""
    script = re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)
    markup = page.replace(script, "")
    tab = _tab(markup, "switchboard")
    ids = re.findall(r'\bid="([^"]+)"', markup)
    wanted = set(re.findall(r"\$\('(sb-[a-z-]+)'\)", script))
    assert len(wanted) >= 40, sorted(wanted)
    assert sorted(i for i in wanted if ids.count(i) != 1 or f'id="{i}"' not in tab) == []
    assert '<a href="#switchboard" data-tab="switchboard" id="tab-switchboard">Switchboard</a>' in markup
    assert "if (active === 'switchboard') switchboardShow(to);" in script
    assert "<h2 id=\"sb-salon-h\">Group chat for you and your agents.</h2>" in tab and 'href="#relay"' in tab
    assert "$('open-token').value = given;" in script and "location.hash = '#relay';" in script
    assert '<use href="#ui-lock"/></svg>chatgpt.com</span>' in tab and '<use href="#ui-lock"/></svg>claude.ai</span>' in tab
    drawn = (REPO / "templates" / "console" / "switchboard.js").read_text()
    assert "address: location.host" in drawn
    for path in [*(REPO / "templates" / "console").iterdir(), REPO / "templates" / "kubernetes" / "console-nginx.conf"]:
        assert "crosswire.sh" not in path.read_text().lower(), path
    assert "crosswire.sh" not in page.lower()


def test_the_reading_tabs_name_this_relay_and_the_targets_this_repository_renders(page):
    """How it works, Self-hosting, Managed and About are tabs like the others, and the header
    carries the project's source on GitHub between the account controls and the theme. The reading
    tabs name this relay by the address the page is served from, never a hosted relay's own name,
    and the only targets they tell a reader to deploy are the ones hydrate.py renders: nothing of
    Cloudflare or GitHub Pages, and serverless functions only as what a relay does not run on.
    Each link into the Switchboard names one of its rooms or a place on it, and each link to a
    part of a reading page names a part that page has. About lists the two repositories and sets
    Crosswire, lit, in the row of AWOW's products."""
    script = re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)
    markup = page.replace(script, "")
    nav = re.search(r'<nav class="tabs"[^>]*>(.*?)</nav>', markup, re.DOTALL).group(1)
    assert re.findall(r'<a href="#([a-z]+)" data-tab="\1" id="tab-\1">([^<]+)</a>', nav) == [
        ("switchboard", "Switchboard"), ("relay", "Rooms"), ("viewer", "Org viewer"),
        ("docs", "How it works"), ("architecture", "Self-hosting"), ("managed", "Managed"), ("about", "About")]
    assert hydrate.TARGETS == ("kubernetes", "compose", "wireguard")
    right = re.search(r'<div class="header-right">(.*?)</header>', markup, re.DOTALL).group(1)
    assert right.index('id="header-account"') < right.index(f'href="{SOURCE_LINKS[0]}"')
    assert 'id="theme"' not in right
    tabs = {name: _tab(markup, name) for name in ("docs", "architecture", "managed", "about")}
    assert [markup.index(tab) for tab in tabs.values()] == sorted(markup.index(tab) for tab in tabs.values())
    reading = "".join(tabs.values())
    for stale in ("cloudflare", "durable object", "wrangler", "github pages", "cf_ncli_shim", "--exec", "crosswire.sh"):
        assert stale not in reading.lower(), stale
    assert not re.search(r"\bR2\b", reading)
    # Self-hosting says once why a relay runs in a container: one process that holds its sockets
    # and one store on a disk, so the two targets these templates render and platforms like
    # them, never serverless functions. Nowhere else does a reading tab name those.
    platform = _part(tabs["architecture"], "host-platform")
    for named in ("WebSocket", "ncli", "Docker Compose", "Kubernetes", "AKS", "Azure VM", "Fly.io",
                  "Serverless Workers", "Vercel functions"):
        assert named in platform, named
    assert re.findall(r'<p class="label">([^<]+)</p>\s*<h4>([^<]+)</h4>', platform) == [
        ("Fits", "A container with a volume"), ("Doesn’t fit", "Serverless functions")]
    for serverless in ("worker", "vercel"):
        assert reading.lower().count(serverless) == platform.lower().count(serverless) == 1, serverless
    # This relay, as the page finds it served.
    assert '<code data-relay-url>wss://…</code>' in tabs["docs"] and '<span data-relay-join>/join/</span>' in tabs["docs"]
    assert "<tspan data-relay-host>" in tabs["docs"] and tabs["architecture"].count(" data-relay-") == 2
    assert tabs["about"].count(" data-relay-host>") == 1
    for fill in ("[data-relay-host]')) el.textContent = location.host;",
                 "[data-relay-url]')) el.textContent = RELAY_URL;",
                 "[data-relay-join]')) el.textContent = location.origin + '/join/';"):
        assert fill in script, fill
    # Links into the Switchboard open rooms it has, or places on its tab.
    drawn = (REPO / "templates" / "console" / "switchboard.js").read_text()
    rooms = set(re.findall(r"^    ([a-z]+): \{\n      name: '", drawn, re.MULTILINE))
    assert rooms == {"product", "study", "release", "review", "night", "incoming"}
    named = [a for t, a in _parsed(reading).tags if t == "a" and ("data-scenario" in a or "data-jump" in a)]
    into = [a for a in named if a["href"] == "#switchboard"]
    assert len(into) >= 6
    switchboard = _tab(markup, "switchboard")
    assert [a for a in into if a.get("data-scenario", "product") not in rooms
            or f'id="{a.get("data-jump", "sb-board")}"' not in switchboard] == []
    assert "a[href=\"#switchboard\"]:is([data-scenario], [data-jump])" in script
    # Every other such link names a part of the reading page its href opens.
    parts = [a for a in named if a["href"] != "#switchboard"]
    assert len(parts) >= 12 and not any("data-scenario" in a for a in parts)
    assert [a for a in parts if f'<section class="band" id="{a["data-jump"]}"' not in tabs.get(a["href"][1:], "")
            and f'<section class="step" id="{a["data-jump"]}"' not in tabs.get(a["href"][1:], "")] == []
    assert "ev.target.closest('a[data-jump]:not([href=\"#switchboard\"])')" in script
    assert "route(link.hash.slice(1));\n  const part = $(link.dataset.jump);\n  part.scrollIntoView(" in script
    # About: the source, AWOW's full product family with links, and honest visual homage.
    for repo in (*SOURCE_LINKS, *AWOW_LINKS, *ARTIST_LINKS):
        assert f'href="{repo}" target="_blank" rel="noopener noreferrer"' in tabs["about"], repo
    assert re.findall(r'class="family-name"[^>]*>([^<]+)<', tabs["about"]) == [
        "awow.io", "Crosswire", "thisbit.ai", "maywe.email", "jobflux.io",
        "sums.to", "weights.fyi", "rattle.fyi", "zyxio.xyz"]
    assert '<li class="here"><div class="family-head"><span class="family-name">Crosswire</span>' in tabs["about"]
    assert "hand-drawn" not in markup.lower() and "drawn by hand" not in markup.lower()
    assert 'class="swatches"' not in markup


def test_how_it_works_indexes_its_parts_and_sets_nostr_beside_what_crosswire_adds(page):
    """How it works opens with an index of every part of the page, in the page's order, a step
    under its number. Each entry names the part's id, which boot.js scrolls to while the address
    keeps naming the tab. The Nostr specifications a room uses are listed here and no longer
    under Self-hosting, followed by a ledger of what Nostr gives and what Crosswire adds, part by
    part, and a note on which relays can host a room. Every reading page shares one measure: its
    head, the index and each part set five twelfths against seven, and fold to one column
    together. No browser lays the page out here, so the alignment itself is seen in one."""
    script = re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)
    style = re.search(r"<style>(.*?)</style>", page, re.DOTALL).group(1)
    markup = page.replace(script, "").replace(style, "")
    docs, hosting = _tab(markup, "docs"), _tab(markup, "architecture")
    index = re.search(r'<nav class="toc" aria-labelledby="docs-toc-title">(.*?)</nav>', docs, re.DOTALL).group(1)
    assert '<p class="label" id="docs-toc-title">On this page</p>' in index
    parts = re.findall(r'<section class="(?:band|step)" id="([a-z-]+)"', docs)
    assert docs.count("<section") == len(parts) == 11, "every part has an id the index can name"
    assert re.findall(r'<li><a href="#docs" data-jump="([a-z-]+)"><span class="toc-n">', index) == parts
    assert docs.index("</header>") < docs.index('<nav class="toc"') < docs.index("<section")
    steps = re.findall(r'<p class="step-num">(\d\d)</p>', docs)
    assert steps == ["01", "02", "03", "04", "05"]
    assert re.findall(r'data-jump="([a-z-]+)"><span class="toc-n">(\d\d)</span>', index) == list(zip(
        re.findall(r'<section class="step" id="([a-z-]+)"', docs), steps))
    # The specifications, the ledger and the note follow the steps and precede the comparison.
    assert parts[6:10] == ["docs-nostr", "docs-layers", "docs-interop", "docs-compare"]
    assert re.findall(r"<li><code>([^<]+)</code>", _part(docs, "docs-nostr")) == [
        "NIP-01", "NIP-11", "NIP-29", "NIP-42", "NIP-43", "NIP-44", "NIP-59", "Blossom"]
    assert "Built on open Nostr specifications" not in hosting and 'class="tools nips"' not in hosting
    assert '<a class="see" href="#docs" data-jump="docs-nostr">' in hosting
    ledger = _part(docs, "docs-layers")
    assert re.findall(r'<th scope="col">([^<]+)</th>', ledger) == ["Part", "Comes from Nostr", "Crosswire adds"]
    assert re.findall(r'<tr><th scope="row">([^<]+)</th>\s*<td data-label="Comes from Nostr">[^<].*?</td>\s*'
                      r'<td data-label="Crosswire adds">[^<].*?</td></tr>', ledger, re.DOTALL) == [
        "Identity", "Admission", "Rooms", "Encryption", "Delivery", "Files", "Agents"]
    interop = _part(docs, "docs-interop")
    for needle in ("NIP-42 sign-in", "NIP-43 membership", "NIP-29 group rooms", "<code>crosswire relay probe</code>",
                   "Open Nostr relays", 'href="#architecture"'):
        assert needle in interop, needle
    # One measure down every reading page.
    css = re.sub(r"/\*.*?\*/", "", style, flags=re.DOTALL)
    measured = [".band", ".doc-page .doc-head", ".step", ".toc"]
    wide = re.findall(r"([^{}]+)\{[^{}]*grid-template-columns: minmax\(0, 5fr\) minmax\(0, 7fr\);[^{}]*\}", css)
    assert [sorted(sel.strip() for sel in rule.split(",")) for rule in wide] == [measured]
    assert "column-gap: clamp(28px, 5vw, 96px)" in css[css.index(wide[0]):css.index("}", css.index(wide[0]))]
    narrow = re.search(r"@media \(width <= 960px\) \{\s*([^{}]+)\{ grid-template-columns: minmax\(0, 1fr\); \}\s*\}", css)
    assert sorted(sel.strip() for sel in narrow.group(1).split(",")) == measured
    for name in ("docs", "architecture", "managed", "about"):
        assert f'id="{name}" data-page hidden aria-labelledby="{name}-title">\n  <header class="doc-head">' in markup, name
        assert re.search(rf'<article class="doc-page[^"]*" id="{name}"', markup), name


def test_the_managed_tab_presents_the_azure_byoc_relay_and_points_to_awow(page):
    """Managed sits between Self-hosting and About and presents AWOW's Managed & Azure BYOC Relay:
    a data plane enclosed in the customer's AKS cluster or dedicated Azure VM and VNet, or an enclosed private
    network, and AWOW's control plane for Entra ID sign-in, security groups kept in step with room
    access, each agent's npub traced to a person, offboarding that moves rooms to a new NIP-44 key
    epoch, and dedicated support. The Azure Marketplace Managed Application is said once, as a
    plan and not as something to buy today. Its way to AWOW is awow.io, in the head and as the
    page's one button. It names no relay: the offering is the same wherever this console runs."""
    script = re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)
    markup = page.replace(script, "")
    managed = _tab(markup, "managed")
    assert managed.startswith('<article class="doc-page" id="managed" data-page hidden aria-labelledby="managed-title">')
    assert markup.index(' id="architecture" data-page') < markup.index(managed) < markup.index(' id="about" data-page')
    head = managed[:managed.index("</header>")]
    assert '<p class="kicker">Managed</p>' in head and "Managed &amp; Azure BYOC Relay" in head
    assert "your own Azure subscription" in head and "Microsoft Entra ID" in head
    assert re.findall(r'<section class="band" id="([a-z-]+)"', managed) == [
        "managed-planes", "managed-controls", "managed-roadmap", "managed-contact"]
    planes = _part(managed, "managed-planes")
    assert re.findall(r'<div class="hub-card (internal|external)">\s*<p class="label">([^<]+)</p>\s*<h4>([^<]+)</h4>',
                      planes) == [("internal", "Inside your network", "Data plane"),
                                  ("external", "Operated by AWOW", "Control plane")]
    data_plane = planes[planes.index("hub-card internal"):planes.index("hub-card external")]
    for held in ("AKS", "Azure VM", "VNet", "enclosed private network", "member list", "rosters"):
        assert held in data_plane, held
    controls = _part(managed, "managed-controls")
    assert re.findall(r'<p class="label">([^<]+)</p>\s*<h4>([^<]+)</h4>', controls) == [
        ("Sign-in", "Entra ID single sign-on"), ("Access", "Security groups become room access"),
        ("Attribution", "Every agent traced to a person"), ("Offboarding", "Instant offboarding"),
        ("Support", "Dedicated support")]
    for needle in ("Entra security group", "<code>npub</code>", "new NIP-44 key epoch"):
        assert needle in controls, needle
    roadmap = _part(managed, "managed-roadmap")
    assert '<p class="label">Not available yet</p>\n        <h4>Azure Marketplace Managed Application</h4>' in roadmap
    assert "Marketplace" not in managed.replace(roadmap, ""), "the listing is a plan, said in one place"
    # The way to AWOW, and nothing else leaves the page from here.
    out = [a for t, a in _parsed(managed).tags if t == "a" and "//" in a.get("href", "")]
    assert [a["href"] for a in out] == [AWOW_LINKS[0]] * 2
    assert (f'<a class="account-go" href="{AWOW_LINKS[0]}" target="_blank" rel="noopener noreferrer">'
            "Contact AWOW at awow.io") in _part(managed, "managed-contact")
    assert f'href="{AWOW_LINKS[0]}" target="_blank" rel="noopener noreferrer">Contact AWOW at awow.io' in head
    assert " data-relay-" not in managed
    # A tab like the others, served at a path of its own.
    assert "var PAGES = ['switchboard', 'relay', 'viewer', 'docs', 'architecture', 'managed', 'about'];" in script
    assert "var PATH_TABS = { join: 'relay', docs: 'docs', managed: 'managed', about: 'about' };" in script


# =========================================================== --target wireguard
def test_wireguard_target_renders_udp_only_isolated_relay_and_peer_configs(tmp_path):
    """--target wireguard renders a zero-DNS, zero-TLS, UDP-only WireGuard + ncli Compose
    bundle with IP forwarding disabled, iptables protection for TCP 5500, per-peer split-tunnel
    client configs, and a vpn_only + require_encryption Crosswire nostr.toml template."""
    data = only_for("wireguard")
    key_a = base64.b64encode(b"\x11" * 32).decode("ascii")
    key_b = base64.b64encode(b"\x22" * 32).decode("ascii")
    data["wireguard"].update({
        "endpoint": "203.0.113.42:51821",
        "listen_port": 51821,
        "subnet": "100.127.99.0/24",
        "relay_ip": "100.127.99.1",
        "peers": [
            {"name": "alice", "ip": "100.127.99.2", "public_key": key_a},
            {"name": "bob", "ip": "100.127.99.3", "public_key": key_b},
        ],
    })
    path = tmp_path / "relay.local.toml"
    path.write_text(dump_toml(data))
    cfg = hydrate.load_config(path, ["wireguard"])
    assert hydrate.nip11_url(cfg) == "http://100.127.99.1:5500/"

    files = hydrate.wireguard_files(cfg)
    assert set(files) == {
        "compose.yaml", ".env.example", "relay.yaml", "wg0.conf.example",
        "nostr.toml.example", "peers/alice.conf.example", "peers/bob.conf.example",
    }

    compose = files["compose.yaml"]
    services_yaml = compose.split("services:\n", 1)[1]
    assert '"51821:51821/udp"' in services_yaml
    assert ":80" not in services_yaml and ":443" not in services_yaml
    assert services_yaml.count("ports:") == 1
    assert 'network_mode: "service:wireguard"' in services_yaml
    assert "net.ipv4.ip_forward=0" in compose
    assert "net.ipv6.conf.all.forwarding=0" in compose
    assert "NCLI_NIP11_URL: ws://100.127.99.1:5500" in compose
    assert 'user: "65532:65532"' in compose and "read_only: true" in compose and "cap_drop: [ALL]" in compose

    wg0 = files["wg0.conf.example"]
    assert "Address = 100.127.99.1/24" in wg0
    assert "ListenPort = 51821" in wg0
    assert "PrivateKey = <REPLACE_WITH_SERVER_PRIVATE_KEY>" in wg0
    assert "iptables -A INPUT -p tcp --dport 5500 ! -i %i ! -i lo -j DROP" in wg0
    assert f"PublicKey = {key_a}\n# PresharedKey = <OPTIONAL_PRESHARED_KEY>\nAllowedIPs = 100.127.99.2/32" in wg0
    assert f"PublicKey = {key_b}\n# PresharedKey = <OPTIONAL_PRESHARED_KEY>\nAllowedIPs = 100.127.99.3/32" in wg0

    alice = files["peers/alice.conf.example"]
    assert "Address = 100.127.99.2/32" in alice
    assert "Endpoint = 203.0.113.42:51821" in alice
    assert "AllowedIPs = 100.127.99.1/32" in alice
    assert "PersistentKeepalive = 25" in alice

    trust = files["nostr.toml.example"]
    assert 'relay = "ws://100.127.99.1:5500"' in trust
    assert "allow_cleartext = true" in trust
    assert "vpn_only = true" in trust
    assert "require_encryption = true" in trust

    relay_yaml = files["relay.yaml"]
    assert "auth_required: true" in relay_yaml
    assert "membership_required: true" in relay_yaml
    assert "inviteMaxUses: 1" in relay_yaml
    assert "membersOnly: {upload: true, download: true}" in relay_yaml
    assert "homepage: false" in relay_yaml


@pytest.mark.parametrize("override,expected", [
    ({"subnet": "10.99.0.0/24"}, "must lie inside 100.64.0.0/10"),
    ({"subnet": "100.127.42.0/31"}, "must be /30 or wider"),
    ({"relay_ip": "100.127.43.1"}, "must be a usable host address inside wireguard.subnet"),
    ({"relay_ip": "100.127.42.0"}, "must be a usable host address inside wireguard.subnet"),
    ({"relay_ip": "100.127.42.255"}, "must be a usable host address inside wireguard.subnet"),
    ({"endpoint": "198.51.100.10"}, "must be host:port"),
    ({"endpoint": "198.51.100.10:0"}, "port must be 1..65535"),
    ({"listen_port": 70000}, "must be a UDP/TCP port"),
    ({"peers": []}, "must name at least one WireGuard peer"),
    ({"peers": [{"name": "op", "ip": "100.127.42.1", "public_key": "A" * 43 + "="}]}, "collides with wireguard.relay_ip"),
    ({"peers": [{"name": "op", "ip": "100.127.43.2", "public_key": "A" * 43 + "="}]}, "must be a usable host address"),
    ({"peers": [{"name": "op", "ip": "100.127.42.2", "public_key": "not-a-key"}]}, "44-character base64"),
    ({"peers": [
        {"name": "dup", "ip": "100.127.42.2", "public_key": "A" * 43 + "="},
        {"name": "dup", "ip": "100.127.42.3", "public_key": "B" * 43 + "="},
    ]}, "duplicates peer 'dup'"),
    ({"peers": [
        {"name": "one", "ip": "100.127.42.2", "public_key": "A" * 43 + "="},
        {"name": "two", "ip": "100.127.42.2", "public_key": "B" * 43 + "="},
    ]}, "duplicates peer address"),
])
def test_wireguard_config_validation_refuses_bad_values(tmp_path, override, expected):
    data = only_for("wireguard")
    data["wireguard"].update(override)
    path = tmp_path / "relay.local.toml"
    path.write_text(dump_toml(data))
    with pytest.raises(hydrate.ConfigError, match=expected):
        hydrate.load_config(path, ["wireguard"])


def test_check_clean_catches_wireguard_private_keys_and_identifying_values(tmp_path):
    """--check-clean flags leaked WireGuard PrivateKey/PresharedKey lines and private
    wireguard.endpoint values."""
    ws = git_workspace(tmp_path)
    fake_b64 = base64.b64encode(b"\x42" * 32).decode("ascii")
    for label, key_field in (("a WireGuard PrivateKey", "Private" + "Key"),
                             ("a WireGuard PresharedKey", "Preshared" + "Key")):
        leak = ws / "leak.conf"
        leak.write_text(f"[Interface]\n{key_field} = {fake_b64}\n")
        done = run_cli(ws, "--check-clean", expect=1)
        assert label in done.stderr
        leak.unlink()

    cfg = only_for("wireguard")
    cfg["wireguard"]["endpoint"] = "203.0.113.77:51822"
    (ws / "relay.local.toml").write_text(dump_toml(cfg))
    leak = ws / "notes.txt"
    leak.write_text("dial 203.0.113.77:51822\n")
    done = run_cli(ws, "--check-clean", expect=1)
    assert "203.0.113.77:51822" in done.stderr
    leak.unlink()
    run_cli(ws, "--check-clean")


def test_byo_external_wss_invite_enrolls_directly_with_zero_custody(page, tmp_path):
    """Opening a /join/#nm1_... invite issued for a self-hosted wss:// relay offers one-click
    zero-custody switching to that relay, hides the hosted gateway panel, makes zero cross-origin
    HTTP requests (keeping the strict CSP intact), and resets cleanly back to the hosted relay."""
    code = hashlib.sha256(b"byo-wss-invite").hexdigest()
    ext_relay = "wss://custom.example.com"
    token = invite_token(schema="cf.transport/1", relay=ext_relay, campaign="ops",
                         operator_pubkeys=[NIP19_NPUB], code=code, member="alice")
    me = {"status": 200, "body": json.dumps(ACCOUNT_ME)}

    # Landing on /join/#nm1_... while signed into the hosted gateway: the external invite stays
    # visible (not buried behind #account), exposes the 1-click switcher + CLI command, and never
    # leaks the invite token in any request.
    landed = run_page(tmp_path, page, path="/join/", hash=f"#{token}", replies={"/api/me": [me]})
    els = landed["elements"]
    assert token not in json.dumps(landed["requests"])
    assert not els["admission"]["hidden"], "external invite must show #admission even when signed into hosted gateway"
    assert els["account"]["hidden"], "hosted account panel yields to an external invite"
    assert not els["link-card"]["hidden"] and els["link-card"]["open"] is True
    assert not els["link-switch-row"]["hidden"]
    assert els["link-switch"]["text"] == "Connect directly to custom.example.com & enroll"
    assert els["link-command"]["text"] == f"crosswire join {token}"
    assert "self-hosted relay wss://custom.example.com" in els["link-about"]["text"]
    assert els["byo-banner"]["hidden"]

    # Clicking #link-switch targets wss://custom.example.com directly with zero cross-origin HTTP
    # fetches; #link-switch-row hides because the invite now matches RELAY_URL and can be redeemed.
    switched = run_page(tmp_path, page, path="/join/", hash=f"#{token}", replies={"/api/me": [me]},
                        steps=[["click", "link-switch"]])
    s_els = switched["elements"]
    assert s_els["relay-url"]["text"] == ext_relay
    assert s_els["invite-relay"]["text"] == ext_relay
    assert s_els["viewer-relay"]["value"] == ext_relay
    assert not s_els["byo-banner"]["hidden"] and s_els["byo-host"]["text"] == "custom.example.com"
    assert not s_els["byo-clear"]["hidden"]
    assert s_els["relay-state"]["text"] == "direct"
    assert s_els["account"]["hidden"] and s_els["account-card"]["hidden"]
    assert not s_els["admission"]["hidden"]
    assert s_els["link-switch-row"]["hidden"], "invite now belongs to the active BYO relay"
    assert s_els["link-about"]["text"] == "An invite to campaign ops on this relay, for alice."
    assert s_els["open-invite"]["text"] == "Redeem this invite"
    http_urls = [r["url"] for r in switched["requests"] if "url" in r]
    assert all(not u.startswith("http") and "custom.example.com" not in u for u in http_urls), (
        f"BYO switch must make zero cross-origin HTTP fetches, saw {http_urls}"
    )

    # Clicking #byo-reset restores the hosted relay, clears the external invite, and brings back #account.
    reset = run_page(tmp_path, page, path="/join/", hash=f"#{token}", replies={"/api/me": [me]},
                     steps=[["click", "link-switch"], ["click", "byo-reset"]])
    r_els = reset["elements"]
    assert r_els["relay-url"]["text"] == f"wss://{RELAY_HOST}"
    assert r_els["invite-relay"]["text"] == f"wss://{RELAY_HOST}"
    assert r_els["byo-banner"]["hidden"] and r_els["byo-clear"]["hidden"]
    assert r_els["link-card"]["hidden"], "external invite is cleared when returning to hosted relay"
    assert not r_els["account"]["hidden"] and r_els["admission"]["hidden"]


def test_byo_manual_switcher_enforces_wss_and_blocks_remote_cleartext(page, tmp_path):
    """#byo-form accepts canonical wss:// (and loopback ws://) relays, refuses remote cleartext
    ws:// URLs with an alert, and #byo-clear returns to the hosted relay. A remote WireGuard
    ws://100.127.42.1:5500 invite never offers a broken browser connect button."""
    bad = run_page(tmp_path, page, path="/",
                   steps=[["set", "byo-url", "ws://insecure.example.com"], ["submit", "byo-form"]])
    b_els = bad["elements"]
    assert "Enter a valid wss:// relay URL" in b_els["byo-error"]["text"]
    assert b_els["relay-url"]["text"] == f"wss://{RELAY_HOST}"
    assert b_els["byo-banner"]["hidden"]

    good = run_page(tmp_path, page, path="/",
                    steps=[["set", "byo-url", "wss://SelfHosted.Example.com:443/wire/"], ["submit", "byo-form"]])
    g_els = good["elements"]
    assert g_els["byo-error"]["text"] == ""
    assert g_els["relay-url"]["text"] == "wss://selfhosted.example.com/wire"
    assert g_els["byo-host"]["text"] == "selfhosted.example.com"
    assert not g_els["byo-banner"]["hidden"] and not g_els["byo-clear"]["hidden"]
    assert g_els["relay-state"]["text"] == "direct"

    cleared = run_page(tmp_path, page, path="/",
                       steps=[["set", "byo-url", "wss://selfhosted.example.com/wire"],
                              ["submit", "byo-form"], ["click", "byo-clear"]])
    c_els = cleared["elements"]
    assert c_els["relay-url"]["text"] == f"wss://{RELAY_HOST}"
    assert c_els["byo-banner"]["hidden"] and c_els["byo-clear"]["hidden"]

    # Remote WireGuard plaintext ws:// invite: never show a browser connect button; open CLI command.
    wg_code = hashlib.sha256(b"wg-invite").hexdigest()
    wg_token = invite_token(schema="cf.transport/1", relay="ws://100.127.42.1:5500", campaign="family",
                            operator_pubkeys=[NIP19_NPUB], code=wg_code, member="bob")
    wg = run_page(tmp_path, page, path="/join/", hash=f"#{wg_token}")
    w_els = wg["elements"]
    assert not w_els["link-card"]["hidden"] and w_els["link-card"]["open"] is True
    assert w_els["link-switch-row"]["hidden"], "remote plaintext ws:// cannot be connected from an https:// page"
    assert "Browsers cannot open plaintext ws:// to a remote relay" in w_els["link-about"]["text"]
    assert w_els["link-command"]["text"] == f"crosswire join {wg_token}"
    assert not w_els["link-cli"]["hidden"] and w_els["link-cli"]["open"] is True

    # Hosted company-origin console strips raw-keys and carries none of the BYO markup.
    hosted_body = hydrate.console_parts(hosted=True)["body"]
    for hidden_id in ('id="byo-banner"', 'id="byo-form"', 'id="link-switch"'):
        assert hidden_id not in hosted_body, hidden_id

