"""Witnesses for the signup gateway (gateway/).

Real here: the SQLite file and AES-256-GCM sealing; the relay, which is nostr-mailbox's
LoopbackRelay, in this process on real loopback sockets (NIP-42 on every socket, NIP-43 member
enrollment and invites, NIP-29 groups, NIP-59 gift wraps served only to their recipients),
configured as templates/shared/relay.yaml configures ncli; nostr-mailbox, both inside the
gateway (its CLI commands and its MCP handler) and as a newcomer's own CLI in a subprocess; HTTP
between the gateway and the OpenID provider; and, for the event streams (GET /mcp and a room's
stream), a real uvicorn server. The deployed ncli relay is witnessed against the real binary by
tests/test_hydrate.py's ncli tests. LoopbackRelay is not ncli, and differs from it in two things
these tests touch. It keeps a join request (9021) that spent a group code, which ncli drops. And
it answers a non-member's read of a private group with nothing, where ncli refuses it
(`restricted:`): the gateway reads not_a_member from that refusal, so `NcliRefusals` below
refuses those reads as ncli does (witnessed against the image by
test_members_run_private_nip29_groups_themselves).

Stand-in: the OpenID provider (`Issuer` below: a JWKS, an authorization step the test plays,
which grants one audience per authorization as the signin service's consent step does, and a
token endpoint that checks client_secret_basic, the redirect URI and the PKCE verifier).
Hydra itself, its login and consent screens and Dynamic Client Registration are NOT exercised
here: that is a coverage hole, to be closed with a scoped run against a real Hydra (the signin
service's local stack) before the gateway is trusted in production. So is a real browser's
cookie policy: `Browser` below applies RFC 6265bis's SameSite rules as written, and a real
Chromium run across the provider's hosts is what witnesses them.

Run from the repository root:

    NOSTR_MAILBOX_SRC=<nostr-mailbox checkout>/src \\
      uv run --no-project --python 3.12 --with-requirements gateway/requirements.txt \\
      --with pytest python -m pytest -q gateway/tests
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import logging
import math
import os
import re
import secrets
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

import httpx
import hydrate
import jwt
import pytest
import uvicorn
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from fastapi.testclient import TestClient
from jwt import ImmatureSignatureError, InvalidAudienceError, MissingRequiredClaimError
from jwt.algorithms import ECAlgorithm, RSAAlgorithm
from jwt.jwk_set_cache import JWKSetCache
from nostr_mailbox import bech32, cli, giftwrap, mcp, origin, secp256k1
from nostr_mailbox import keyring as keyrings
from nostr_mailbox._files import write_private
from nostr_mailbox.groups import CREATE_GROUP, DELETE_EVENT, GROUP_MEMBERS, JOIN_REQUEST, Topic
from nostr_mailbox.identity import LocalSigner
from nostr_mailbox.keyring import KeyRing, keyring_path
from nostr_mailbox.loopback import LoopbackRelay
from nostr_mailbox.profile import Kind, ProfileError, Trust
from nostr_mailbox.relay import RelayClient, RelayError, RelayTimeout

from gateway import hosted_console, migrate, roster
from gateway.app import FEED_LIMIT_MAX, MESSAGE_BODY_MAX_BYTES, create_app
from gateway.config import ConfigError, Settings
from gateway.errors import ApiError
from gateway.mcp_bridge import BOARD_READS, Bridge, needed_scope
from gateway.membership import REVOCATION_LIMIT_S
from gateway.oidc import (
    CLOCK_LEEWAY_S,
    SCOPE_INVITE,
    SCOPE_POST,
    SCOPE_READ,
    SCOPES_SUPPORTED,
    TOOL_SCOPES,
    Verifier,
)
from gateway.perimeter import (
    ATTESTATION_HEADER,
    ATTESTATION_MAX_S,
    POLICIES,
    TRANSPORTS,
    IngressPolicy,
    Refused,
)
from gateway.provisioning import INVITE_TTL_S, PERSONA, Provisioner, ring_covers
from gateway.store import DAY_S, QuotaExceeded, Sealer, SealError, Store, day_start
from gateway.thisbit import ASSERTION_LIFETIME_S
from gateway.tokens import TokenRewriter

RELAY_HOST = "relay.example.com"                 # the example configuration's relay
PUBLIC_ORIGIN = f"https://{RELAY_HOST}"
MCP_URL = f"{PUBLIC_ORIGIN}/mcp"
RELAY_PUBLIC = f"wss://{RELAY_HOST}"
CSRF = {"X-Crosswire-Requested-With": "1"}
# What a client of the relay's public host sends: a gateway served on a loopback port (`served`)
# answers only requests that name a host it serves (gateway/perimeter.py).
AT_RELAY_HOST = {"Host": RELAY_HOST}


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


# ============================================================================ the relay
class NcliRefusals(LoopbackRelay):
    """LoopbackRelay, refusing a non-member's read of a private group as the pinned ncli does: a
    REQ whose filter names the group by `#h` or `#d` is CLOSED `restricted: valid membership in
    group <id> is required`, where LoopbackRelay answers it with no events."""

    def _req(self, connection, sub_id: str, filters: list) -> None:
        with self._lock:
            for flt in filters:
                named = [*flt.get("#h", []), *flt.get("#d", [])] if isinstance(flt, dict) else []
                for gid in named:
                    group = self.groups.get(gid)
                    if group is not None and group.private and connection.pubkey not in group.members:
                        connection.send(["CLOSED", sub_id, f"restricted: valid membership in group {gid} is required"])
                        return
        super()._req(connection, sub_id, filters)


@pytest.fixture(scope="session")
def relay_server(request):
    """nostr-mailbox's LoopbackRelay on a loopback port, switched as templates/shared/relay.yaml
    switches ncli: NIP-42 and membership required, members mint single-use invites over the
    WebSocket (`memberClaims`), gift wraps and pairwise envelopes served only to their recipients
    (`recipientOnlyKinds`, on by default), NIP-29 groups. It knows itself by the public URL every
    NIP-42 proof names, and is dialled at its loopback `url`, as the gateway dials the relay's
    in-cluster Service. `add_member` is what `ncli relay members add` does."""
    relay_type = getattr(request, "param", NcliRefusals)
    with relay_type(public_url=RELAY_PUBLIC, member_claims=True) as relay:
        yield relay


def relay_client(relay_server: LoopbackRelay, secret: bytes) -> RelayClient:
    return RelayClient(relay_server.url, LocalSigner(secret), auth_url=RELAY_PUBLIC)


# ===================================================================== the provider
class ConsentRefused(Exception):
    """The provider's consent step refused the authorization request: the person stays on the
    provider's error page (HTTP 400) and never comes back to the gateway."""

    def __init__(self, error: str, description: str):
        super().__init__(f"{error}: {description}")
        self.error, self.description = error, description


class Issuer:
    """A stand-in OpenID provider: JWKS with an RSA and an EC key, the authorization step
    played by `approve`, and a token endpoint that checks what Hydra checks of a confidential
    client: HTTP Basic credentials, the redirect URI, a single-use code and its PKCE verifier.
    The gateway's client is registered for PUBLIC_ORIGIN and its /mcp, and `approve` grants
    what the signin service's consent step grants: exactly one audience per authorization, one
    the client is registered for (Hydra's own ceiling), else 400 `invalid_target`."""

    def __init__(self):
        self.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ec = ec.generate_private_key(ec.SECP256R1())
        self.stranger = rsa.generate_private_key(public_exponent=65537, key_size=2048)   # not in the JWKS
        keys = []
        for kid, key, algorithm, alg in (("rsa-1", self.rsa, RSAAlgorithm, "RS256"),
                                         ("ec-1", self.ec, ECAlgorithm, "ES256")):
            jwk = algorithm.to_jwk(key.public_key(), as_dict=True)
            keys.append({**jwk, "kid": kid, "alg": alg, "use": "sig"})
        self.jwks = {"keys": keys}
        self.client_id = f"gateway-{secrets.token_hex(4)}"
        self.client_secret = "s/" + secrets.token_urlsafe(24) + ":+"    # exercises the form-encoding
        self.client_audiences = [PUBLIC_ORIGIN, MCP_URL]
        self.grants: dict[str, dict] = {}
        self.exchanges: list[dict] = []
        issuer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _json(self, status: int, body: dict) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path == "/.well-known/jwks.json":
                    return self._json(200, issuer.jwks)
                return self._json(404, {"error": "not_found"})

            def do_POST(self):
                if self.path != "/oauth2/token":
                    return self._json(404, {"error": "not_found"})
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
                scheme, _, credentials = self.headers.get("Authorization", "").partition(" ")
                user, _, password = base64.b64decode(credentials).decode().partition(":") if scheme == "Basic" else ("", "", "")
                issuer.exchanges.append({"form": form, "client": unquote(user)})
                if (unquote(user), unquote(password)) != (issuer.client_id, issuer.client_secret):
                    return self._json(401, {"error": "invalid_client"})
                grant = issuer.grants.pop(form.get("code", ""), None)
                if grant is None or form.get("grant_type") != "authorization_code":
                    return self._json(400, {"error": "invalid_grant", "error_description": "unknown or used code"})
                if form.get("redirect_uri") != grant["redirect_uri"]:
                    return self._json(400, {"error": "invalid_grant", "error_description": "redirect_uri"})
                verifier = form.get("code_verifier", "")
                if b64url(hashlib.sha256(verifier.encode()).digest()) != grant["challenge"]:
                    return self._json(400, {"error": "invalid_grant", "error_description": "PKCE verifier"})
                now = int(time.time())
                claims = {"iss": issuer.url, "sub": grant["sub"], "aud": [issuer.client_id], "iat": now,
                          "exp": now + 3600, "nonce": grant["nonce"], "email": grant["email"], "name": grant["name"],
                          **grant["override"]}
                id_token = issuer.sign(claims, key=grant["key"])
                access = issuer.access_token(grant["sub"], aud=grant["audience"], scp=grant["scope"].split())
                issued = {"access_token": access, "id_token": id_token, "token_type": "bearer",
                          "expires_in": 3600, "scope": grant["scope"]}
                issuer.exchanges[-1]["issued"] = issued
                return self._json(200, issued)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        # The branded authorization origin: another name for the same machine, as an
        # id.<brand> host fronts the provider's own issuer host.
        self.auth_origin = f"http://localhost:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def sign(self, claims: dict, *, key: str = "rsa") -> str:
        signer, kid, alg = {"rsa": (self.rsa, "rsa-1", "RS256"), "ec": (self.ec, "ec-1", "ES256"),
                            "stranger": (self.stranger, "rsa-1", "RS256")}[key]
        return jwt.encode(claims, signer, algorithm=alg, headers={"kid": kid})

    def access_token(self, sub: str, *, aud, key: str = "ec", lifetime: int = 3600, **extra) -> str:
        now = int(time.time())
        return self.sign({"iss": self.url, "sub": sub, "aud": aud, "iat": now, "exp": now + lifetime,
                          "client_id": "dcr-client", "scp": ["openid", "offline_access", *TOOL_SCOPES], **extra}, key=key)

    def approve(self, location: str, *, sub: str, email: str | None = None, name: str | None = None,
                key: str = "rsa", **override) -> tuple[str, str]:
        """The person signs in and consents: (code, state) for the redirect back, or
        ConsentRefused where the signin service's consent step answers 400."""
        repeated = {k: v for k, v in parse_qs(urlsplit(location).query).items() if len(v) > 1}
        if repeated:
            raise ConsentRefused("invalid_request", f"OAuth parameters must not be repeated: {sorted(repeated)}")
        query = {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}
        assert (query["response_type"], query["code_challenge_method"], query["client_id"]) == (
            "code", "S256", self.client_id)
        audience = query.get("audience", "").split()
        if len(audience) > 1:
            raise ConsentRefused("invalid_target", "Request one audience per authorization.")
        if not set(audience) <= set(self.client_audiences):
            raise ConsentRefused("invalid_request", f"Requested audience {audience} has not been whitelisted "
                                 "by the OAuth 2.0 Client.")
        code = secrets.token_urlsafe(16)
        self.grants[code] = {"challenge": query["code_challenge"], "nonce": query["nonce"],
                             "redirect_uri": query["redirect_uri"], "audience": audience,
                             "scope": query["scope"], "sub": sub, "email": email, "name": name, "key": key,
                             "override": override}
        return code, query["state"]

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture(scope="session")
def issuer():
    provider = Issuer()
    yield provider
    provider.stop()


# ====================================================================== the gateway
class Gateway:
    def __init__(self, client: TestClient, app, env: dict, issuer: Issuer, relay_server: LoopbackRelay):
        self.client, self.app, self.env, self.issuer = client, app, env, issuer
        self.relay_server = relay_server
        self.settings: Settings = app.state.settings
        self.store: Store = app.state.store
        self.provisioner: Provisioner = app.state.provisioner

    def sign_in(self, sub: str, *, email: str | None = None, name: str | None = None, at: str = "", **approve):
        """A browser sign-in, at the client's base origin or at the served origin `at`. On a public
        gateway the provider vouches for a verified address of the subject's own unless the test
        says what it vouches for (`email`, `email_verified`): no gateway admits less."""
        if not self.settings.admission.restricted:
            email = email if email is not None or "email_verified" in approve else signup_address(sub)
            approve.setdefault("email_verified", True)
        login = self.client.get(f"{at}/auth/login", follow_redirects=False)
        assert login.status_code == 302, login.text
        code, state = self.issuer.approve(login.headers["location"], sub=sub, email=email, name=name, **approve)
        return self.client.get(f"{at}/auth/callback", params={"code": code, "state": state}, follow_redirects=False)

    def bearer(self, sub: str, **kwargs) -> dict:
        """A remote MCP client's bearer: one audience, this gateway's /mcp, as the issuer grants it.
        On a public gateway it carries a verified address of the subject's own unless the test says
        otherwise, as `sign_in` does: a bearer makes an account for nothing less."""
        if not self.settings.admission.restricted and not {"email", "email_verified", "ext"} & kwargs.keys():
            kwargs.update(email=signup_address(sub), email_verified=True)
        token = self.issuer.access_token(sub, aud=[MCP_URL], **kwargs)
        return {"Authorization": f"Bearer {token}"}

    def post_json(self, path: str, body, **headers):
        return self.client.post(path, json=body, headers={"X-Crosswire-Requested-With": "1", **headers})


def signup_address(sub: str) -> str:
    """The address the stand-in provider vouches for when a test names none: the subject's own."""
    return f"{re.sub(r'[^a-z0-9]+', '-', sub.lower()).strip('-') or 'someone'}@signup.example"


def gateway_env(tmp_path: Path, relay_url: str, issuer: Issuer, gateway_secret: bytes, **overrides) -> dict:
    return {"PUBLIC_ORIGIN": PUBLIC_ORIGIN, "RELAY_PUBLIC_URL": RELAY_PUBLIC,
            "RELAY_INTERNAL_URL": relay_url, "OIDC_ISSUER": issuer.url,
            "OIDC_AUTH_ORIGIN": issuer.auth_origin, "OIDC_CLIENT_ID": issuer.client_id,
            "OIDC_CLIENT_SECRET": issuer.client_secret, "SESSION_SECRET": secrets.token_urlsafe(48),
            "KEY_ENCRYPTION_KEY": os.urandom(32).hex(), "GATEWAY_NSEC": gateway_secret.hex(),
            "DATA_DIR": str(tmp_path / "data"), **overrides}


@pytest.fixture
def make_gateway(tmp_path, relay_server, issuer, monkeypatch):
    """A gateway whose own key is an enrolled member, with `overrides` in its environment.
    nostr-mailbox reads the harness, session and machine a post comes from in this process's
    environment (`origin`), so the shell these tests run in (a Claude Code or Codex session,
    say) is taken out of it: a deployed gateway refuses to start with those set."""
    for name in (*origin.ENVIRONMENT, *(n for n in os.environ if n.startswith("CLAUDE_CODE_"))):
        monkeypatch.delenv(name, raising=False)
    opened = []

    def make(*, relay: LoopbackRelay | None = None, base_url: str = PUBLIC_ORIGIN, **overrides) -> Gateway:
        relay = relay or relay_server
        secret = secp256k1.generate_secret()
        relay.add_member(secp256k1.pubkey_gen(secret).hex())
        env = gateway_env(tmp_path / f"g{len(opened)}", relay.url, issuer, secret, **overrides)
        app = create_app(Settings.from_env(env))
        client = TestClient(app, base_url=base_url)
        client.__enter__()
        opened.append(client)
        return Gateway(client, app, env, issuer, relay)

    yield make
    for client in opened:
        client.__exit__(None, None, None)


@pytest.fixture
def gateway(make_gateway) -> Gateway:
    return make_gateway()


def new_sub() -> str:
    return f"kratos-{secrets.token_hex(8)}"


@contextlib.contextmanager
def served(app, *, grace: float | None = None, uds: Path | None = None):
    """`app` on a real uvicorn server at a loopback port (the TestClient waits for a response
    to end, and an event stream does not): its origin. On the way out the server stops as
    uvicorn does on SIGTERM: it waits `grace` seconds (default one relay timeout) for open
    responses, then cancels them. With `uds` it listens on that Unix socket instead (origin
    http://RELAY_HOST, reached with httpx's `uds` transport)."""
    wait = app.state.settings.relay_timeout_s
    if uds is None:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
    else:
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(uds))
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", lifespan="on",
                                           timeout_graceful_shutdown=wait if grace is None else grace))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + wait
    while not server.started:
        assert time.monotonic() < deadline, "uvicorn did not start"
        time.sleep(0.01)
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}" if uds is None else f"http://{RELAY_HOST}"
    finally:
        server.should_exit = True
        thread.join()


def mcp_call(gw: Gateway, headers: dict, method: str, params: dict | None = None, *, req_id=1):
    message = {"jsonrpc": "2.0", "id": req_id, "method": method, **({"params": params} if params else {})}
    return gw.client.post("/mcp", json=message, headers={**headers, "Accept": "application/json, text/event-stream"})


def tool(gw: Gateway, headers: dict, name: str, arguments: dict | None = None) -> dict:
    """One tools/call over /mcp: its result (`isError` and the structured payload)."""
    reply = mcp_call(gw, headers, "tools/call", {"name": name, "arguments": arguments or {}})
    assert reply.status_code == 200, reply.text
    result = reply.json()["result"]
    assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
    return result


def forwarded_declaration(home: Path, group: str, operators: list[str], dial_url: str) -> None:
    """A newcomer's own declaration of topic `group`, written by hand for a machine that reaches
    the relay through a port-forward: it dials loopback and names the relay's public URL, as
    nostr-mailbox supports. Mode 0600 from the start: nostr-mailbox reads a declaration only
    when nobody but its owner may read or write it."""
    write_private(home / "topics" / f"{group}.toml",
                  f'schema = "cf.transport/1"\nrelay = "{dial_url}"\ncampaign = "crosswire"\n'
                  f'operator_pubkeys = {json.dumps(operators)}\ngroup = "{group}"\nkeyring = "{group}"\n'
                  f'relay_auth_url = "{RELAY_PUBLIC}"\n')


def nostr_mailbox_cli(home: Path, *args: str, env: dict | None = None) -> dict:
    """nostr-mailbox's own CLI, as a newcomer runs it, in a home of its own (`--home` also
    keeps `join` from installing plugins on this machine). `env` adds variables, such as
    the CROSSWIRE_* ones that say which harness, machine and session a post comes from."""
    added = env or {}
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p),
           "CROSSWIRE_SECRET_STORE": "plaintext",
           "CROSSWIRE_KEYCHAIN": str(home / ".absent.keychain-db"),
           "CONTEXTFEED_STATE_DIR": str(home / ".no-contextfeed")}
    for name in ("NOSTR_MAILBOX_TRUST", "NOSTR_MAILBOX_IDENTITY", "NOSTR_MAILBOX_SEAT",
                 "CROSSWIRE_SESSION_ID", *origin.ENVIRONMENT):
        if name not in ("CROSSWIRE_SECRET_STORE", "CROSSWIRE_KEYCHAIN", "CONTEXTFEED_STATE_DIR"):
            env.pop(name, None)
    env.update(added)
    home.mkdir(parents=True, exist_ok=True)
    done = subprocess.run([sys.executable, "-m", "nostr_mailbox", "--home", str(home), *args],
                          capture_output=True, text=True, env=env, cwd=home, check=False)
    assert done.returncode == 0, f"nostr-mailbox {' '.join(args)}\n{done.stdout}\n{done.stderr}"
    return json.loads(done.stdout)


# ================================================================ storage and crypto
def test_sealed_values_round_trip_and_refuse_tampering(tmp_path):
    key = os.urandom(32)
    store = Store(tmp_path / "gateway.db", Sealer(key))
    store.migrate()
    alice, bob = secp256k1.generate_secret(), secp256k1.generate_secret()
    for sub, secret in (("alice", alice), ("bob", bob)):
        store.insert_user(sub, f"{sub}@example.com", sub.title(), secret=secret,
                          pubkey=secp256k1.pubkey_gen(secret).hex(), campaign_key="ab" * 32, now=time.time(),
                          daily_limit=10)
    ring = json.dumps({"epochs": {"1": "cd" * 32}})
    room = store.insert_room("alice", "main", "main-abc", ring, time.time())
    assert store.user_secret("alice") == alice and store.campaign_key("bob") == "ab" * 32
    assert store.room_keyring(room) == ring
    raw = b"".join(path.read_bytes() for path in tmp_path.glob("gateway.db*"))     # the database and its WAL
    for plain in (alice, alice.hex().encode(), bech32.encode(bech32.NSEC, alice).encode(), b"cd" * 32):
        assert plain not in raw, "nothing secret is stored in the clear"

    db = sqlite3.connect(tmp_path / "gateway.db")
    sealed = dict(db.execute("SELECT sub, encrypted_nsec FROM users"))
    assert len(sealed["alice"]) == 1 + 12 + 32 + 16, "version, nonce, the 32-byte key and the GCM tag"
    # The same plaintext seals differently every time: a fresh nonce per value.
    assert Sealer(key).seal(alice, Sealer.aad("nsec", "alice")) != Sealer(key).seal(alice, Sealer.aad("nsec", "alice"))
    # Bob's sealed key moved into Alice's row does not open as hers: the AAD names its owner.
    db.execute("UPDATE users SET encrypted_nsec = ? WHERE sub = 'alice'", (sealed["bob"],))
    db.commit()
    with pytest.raises(SealError, match="nsec"):
        store.user_secret("alice")
    flipped = bytearray(sealed["alice"])
    flipped[-1] ^= 1
    db.execute("UPDATE users SET encrypted_nsec = ? WHERE sub = 'alice'", (bytes(flipped),))
    db.commit()
    with pytest.raises(SealError):
        store.user_secret("alice")
    with pytest.raises(SealError):
        Store(tmp_path / "gateway.db", Sealer(os.urandom(32))).user_secret("bob")
    with pytest.raises(SealError, match="keyring"):
        Sealer(key).open(db.execute("SELECT encrypted_keyring FROM rooms").fetchone()[0],
                         Sealer.aad("keyring", "bob", "main-abc"))


def test_daily_signups_are_counted_and_taken_in_one_transaction(tmp_path):
    store = Store(tmp_path / "gateway.db", Sealer(os.urandom(32)))
    store.migrate()
    now = day_start(time.time()) + 3600
    outcomes: list = []

    def sign_up(n: int) -> None:
        secret = secp256k1.generate_secret()
        try:
            store.insert_user(f"user-{n}", None, None, secret=secret, pubkey=secp256k1.pubkey_gen(secret).hex(),
                              campaign_key="ef" * 32, now=now, daily_limit=2)
            outcomes.append("created")
        except QuotaExceeded as exc:
            outcomes.append(exc)

    threads = [threading.Thread(target=sign_up, args=(n,)) for n in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    refused = [o for o in outcomes if isinstance(o, QuotaExceeded)]
    assert outcomes.count("created") == 2 and len(refused) == 4
    assert {(r.code, r.status, r.limit, r.extra["resets_at"]) for r in refused} == {
        ("daily_signups", 429, 2, day_start(now) + DAY_S)}
    secret = secp256k1.generate_secret()
    store.insert_user("tomorrow", None, None, secret=secret, pubkey=secp256k1.pubkey_gen(secret).hex(),
                      campaign_key="ef" * 32, now=now + DAY_S, daily_limit=2)


def test_configuration_is_refused_whole_when_a_value_is_unusable(tmp_path, issuer):
    env = gateway_env(tmp_path, "ws://127.0.0.1:1", issuer, secp256k1.generate_secret())
    assert Settings.from_env(env).dial_declaration == {
        "relay": "ws://127.0.0.1:1", "relay_auth_url": RELAY_PUBLIC, "allow_cleartext": True}
    assert Settings.from_env({**env, "RELAY_INTERNAL_URL": ""}).dial_declaration == {"relay": RELAY_PUBLIC}
    # Homes live beside the database unless HOMES_DIR (a memory-backed tmpfs, say) takes them off it.
    assert Settings.from_env(env).homes_dir == Path(env["DATA_DIR"]) / "homes"
    assert Settings.from_env({**env, "HOMES_DIR": str(tmp_path / "ram")}).homes_dir == tmp_path / "ram"
    # An account may stream every room it may keep at once, and at least one.
    assert Settings.from_env(env).room_streams_per_user == 5
    assert Settings.from_env({**env, "MAX_ROOMS_PER_USER": "0"}).room_streams_per_user == 1
    assert Settings.from_env({**env, "MAX_ROOM_STREAMS_PER_USER": "2"}).room_streams_per_user == 2
    for change, says in (({"OIDC_CLIENT_SECRET": ""}, "OIDC_CLIENT_SECRET is required"),
                         ({"PUBLIC_ORIGIN": "http://relay.example.com"}, "https"),
                         ({"PUBLIC_ORIGIN": "https://relay.example.com/console"}, "origin alone"),
                         ({"RELAY_PUBLIC_URL": "ws://relay.example.com"}, "wss://"),
                         ({"SESSION_SECRET": "short"}, "RFC 2104"),
                         ({"KEY_ENCRYPTION_KEY": "00" * 16}, "64 hex"),
                         ({"GATEWAY_NSEC": "nsec1notakey"}, "GATEWAY_NSEC"),
                         ({"MAX_ROOMS_PER_USER": "-1"}, "MAX_ROOMS_PER_USER"),
                         ({"HOMES_DIR": "relative/homes"}, "HOMES_DIR must be an absolute path"),
                         ({"MAX_ROOM_STREAMS_PER_USER": "0"}, "MAX_ROOM_STREAMS_PER_USER must be 1 or more"),
                         ({"MAX_MCP_SESSIONS_PER_USER": "many"}, "MAX_MCP_SESSIONS_PER_USER"),
                         ({"NOSTR_MAILBOX_TRUST": "/etc/nostr.toml"}, "every user"),
                         ({"CROSSWIRE_HARNESS": "claude-code"}, "CROSSWIRE_HARNESS"),
                         ({"CLAUDE_CODE_SESSION_ID": "one-session-for-all"}, "CLAUDE_CODE_SESSION_ID")):
        with pytest.raises(ConfigError, match=says):
            Settings.from_env({**env, **change})


# ===================================================================== discovery & 401
def test_protected_resource_metadata_and_the_mcp_challenge(gateway):
    expected = {"resource": f"{PUBLIC_ORIGIN}/mcp", "authorization_servers": [gateway.issuer.url],
                "scopes_supported": ["openid", "email", "profile", "offline_access", "crosswire.read", "crosswire.post",
                                     "crosswire.invite"],
                "bearer_methods_supported": ["header"]}
    for path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
        answer = gateway.client.get(path)
        assert (answer.status_code, answer.json(), answer.headers["access-control-allow-origin"]) == (200, expected, "*")
    challenge = f'Bearer resource_metadata="{PUBLIC_ORIGIN}/.well-known/oauth-protected-resource/mcp"'
    initialize = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    sub = new_sub()
    issuer = gateway.issuer
    refused = {
        "no bearer": {},
        "not a JWT": {"Authorization": "Bearer not-a-token"},
        "a key the provider never published": gateway.bearer(sub, key="stranger"),
        "another audience": {"Authorization": "Bearer " + issuer.access_token(sub, aud=["https://other.example"])},
        "this gateway and another resource": {"Authorization": "Bearer " + issuer.access_token(
            sub, aud=[MCP_URL, "https://other.example"])},
        "expired": gateway.bearer(sub, lifetime=-120),
        "another issuer": {"Authorization": "Bearer " + issuer.sign({
            "iss": "https://elsewhere.example", "sub": sub, "aud": PUBLIC_ORIGIN, "exp": int(time.time()) + 60})},
        "no subject": {"Authorization": "Bearer " + issuer.sign({
            "iss": issuer.url, "aud": PUBLIC_ORIGIN, "exp": int(time.time()) + 60})},
    }
    for why, headers in refused.items():
        for method, path in (("POST", "/mcp"), ("GET", "/mcp"), ("DELETE", "/mcp"), ("POST", "/tools/mailbox_list")):
            answer = gateway.client.request(method, path, json=initialize if method == "POST" else None,
                                            headers={**headers, "Accept": "application/json, text/event-stream"})
            assert answer.status_code == 401, (why, method, path, answer.text)
            wanted = challenge if why == "no bearer" else f'{challenge}, error="invalid_token"'
            assert answer.headers["www-authenticate"] == wanted, why
            assert answer.headers["access-control-allow-origin"] == "*"
            assert "WWW-Authenticate" in answer.headers["access-control-expose-headers"]
    assert gateway.store.user(sub) is None, "a refused bearer provisions nothing"
    preflight = gateway.client.options("/mcp", headers={"Origin": "https://chatgpt.com",
                                                        "Access-Control-Request-Method": "POST"})
    assert preflight.status_code == 204
    assert "Authorization" in preflight.headers["access-control-allow-headers"]
    assert "Mcp-Session-Id" in preflight.headers["access-control-allow-headers"]
    assert gateway.client.get("/healthz").json() == {"ok": True}


# ======================================================================= browser sign-in
class Browser:
    """One browser at PUBLIC_ORIGIN, keeping cookies as their Set-Cookie lines say and sending
    them as RFC 6265bis §5.8.3 says: path-matched, unexpired, and on a cross-site request only
    SameSite=None ones (Secure required), plus SameSite=Lax ones when it is a top-level GET
    navigation, such as the provider's redirect back to /auth/callback. A SameSite=Strict
    cookie stays behind on any cross-site request. Scripts never see an HttpOnly cookie, so
    nothing here reads one but the browser itself."""

    def __init__(self, client: TestClient):
        self.client = client
        self.jar: dict[str, tuple[str, dict]] = {}          # name -> (value, attributes, lowercased)

    def keep(self, response) -> None:
        for line in response.headers.get_list("set-cookie"):
            pair, *parts = [part.strip() for part in line.split(";")]
            name, _, value = pair.partition("=")
            attrs = {}
            for part in parts:
                key, _, val = part.partition("=")
                attrs[key.lower()] = val
            if "max-age" in attrs and int(attrs["max-age"]) <= 0:
                self.jar.pop(name, None)
            else:
                self.jar[name] = (value, attrs)

    @staticmethod
    def sends(attrs: dict, path: str, method: str, *, cross_site_navigation: bool) -> bool:
        cookie_path = attrs.get("path", "/")
        if not (cookie_path == "/" or path == cookie_path or path.startswith(cookie_path.rstrip("/") + "/")):
            return False
        same_site = attrs.get("samesite", "lax").lower()           # unset is Lax by default
        if not cross_site_navigation:
            return True
        if same_site == "none":
            return "secure" in attrs
        return same_site == "lax" and method in ("GET", "HEAD")

    def request(self, method: str, url: str, *, cross_site_navigation: bool = False, headers: dict | None = None,
                **kwargs):
        path = urlsplit(url).path
        sent = {name: value for name, (value, attrs) in self.jar.items()
                if self.sends(attrs, path, method, cross_site_navigation=cross_site_navigation)}
        self.client.cookies.clear()
        cookie = {"Cookie": "; ".join(f"{name}={value}" for name, value in sent.items())} if sent else {}
        response = self.client.request(method, url, headers={**(headers or {}), **cookie}, follow_redirects=False,
                                       **kwargs)
        self.client.cookies.clear()                                 # this jar, not the client's, holds them
        self.keep(response)
        return response


def test_login_sends_pkce_state_nonce_and_one_audience_this_gateway_admits(gateway):
    answer = gateway.client.get("/auth/login", follow_redirects=False)
    assert answer.status_code == 302 and answer.headers["cache-control"] == "no-store"
    location = urlsplit(answer.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == f"{gateway.issuer.auth_origin}/oauth2/auth"
    sent = parse_qs(location.query)
    assert all(len(values) == 1 for values in sent.values()), "no parameter is repeated"
    query = {k: v[0] for k, v in sent.items()}
    assert query["client_id"] == gateway.issuer.client_id
    assert query["redirect_uri"] == f"{PUBLIC_ORIGIN}/auth/callback"
    assert query["scope"] == "openid email profile"
    # One audience, /mcp, and the RFC 8707 resource and the RFC 9728 metadata name the same one.
    assert query["audience"] == query["resource"] == MCP_URL
    assert gateway.client.get("/.well-known/oauth-protected-resource/mcp").json()["resource"] == MCP_URL
    # The request this gateway sent before: two audiences, which the consent step refuses with a
    # 400 the person never comes back from.
    both = answer.headers["location"].replace(f"audience={quote(MCP_URL, safe='')}",
                                              f"audience={quote(f'{PUBLIC_ORIGIN} {MCP_URL}', safe='')}")
    assert both != answer.headers["location"]
    with pytest.raises(ConsentRefused) as refused:
        gateway.issuer.approve(both, sub=new_sub())
    assert (refused.value.error, refused.value.description) == ("invalid_target", "Request one audience per authorization.")
    assert query["code_challenge_method"] == "S256" and len(query["state"]) >= 8
    with sqlite3.connect(gateway.settings.data_dir / "gateway.db") as db:
        verifier, nonce = db.execute("SELECT verifier, nonce FROM oauth_states WHERE state = ?",
                                     (query["state"],)).fetchone()
    assert query["code_challenge"] == b64url(hashlib.sha256(verifier.encode()).digest())
    assert query["nonce"] == nonce and 43 <= len(verifier) <= 128
    cookie = answer.headers["set-cookie"]
    assert cookie.startswith("cw_oauth=") and query["state"] not in cookie, "the cookie carries a signed state"
    assert {"HttpOnly", "Secure", "SameSite=lax", "Path=/auth"} <= {part.strip() for part in cookie.split(";")}


def test_a_forged_replayed_or_cross_browser_sign_in_makes_no_session(gateway):
    sub = new_sub()
    # A token signed by a key the provider never published, a nonce or an audience that is
    # not this sign-in's: each one is refused, and nothing is provisioned.
    for approve, says in (({"key": "stranger"}, "Signature verification failed"),
                          ({"nonce": "a-nonce-from-elsewhere"}, "nonce"),
                          ({"azp": "another-client"}, "authorized party"),
                          ({"aud": ["someone-else"]}, "audience"),
                          ({"iss": "https://elsewhere.example"}, "issuer")):
        answer = gateway.sign_in(sub, **approve)
        assert answer.status_code == 400 and says.lower() in answer.text.lower(), (approve, answer.text)
        assert "cw_session" not in answer.headers.get("set-cookie", "")
    assert gateway.store.user(sub) is None
    # A completed sign-in replayed, even with its state cookie put back, is refused: the
    # state is single-use on the server.
    login = gateway.client.get("/auth/login", follow_redirects=False)
    code, state = gateway.issuer.approve(login.headers["location"], sub=sub, email=signup_address(sub),
                                         email_verified=True)
    bound = gateway.client.cookies.get("cw_oauth")
    assert gateway.client.get("/auth/callback", params={"code": code, "state": state},
                              follow_redirects=False).status_code == 302
    gateway.client.cookies.clear()
    gateway.client.cookies.set("cw_oauth", bound, domain=RELAY_HOST, path="/auth")
    replayed = gateway.client.get("/auth/callback", params={"code": code, "state": state}, follow_redirects=False)
    assert replayed.status_code == 400 and "already used" in replayed.text
    assert "cw_session" not in replayed.headers.get("set-cookie", "")
    sub = new_sub()
    # A callback carrying a state this browser did not start (login CSRF).
    login = gateway.client.get("/auth/login", follow_redirects=False)
    code, _ = gateway.issuer.approve(login.headers["location"], sub=sub)
    other = gateway.client.get("/auth/login", follow_redirects=False)       # replaces the browser's cookie
    _, others_state = gateway.issuer.approve(other.headers["location"], sub=sub)
    gateway.client.cookies.clear()
    stray = gateway.client.get("/auth/callback", params={"code": code, "state": others_state}, follow_redirects=False)
    assert stray.status_code == 400 and "another browser" in stray.text
    # A provider error comes back as words, with no session.
    refused = gateway.client.get("/auth/callback", params={"error": "access_denied",
                                                           "error_description": "The user said no"})
    assert refused.status_code == 400 and "access_denied (The user said no)" in refused.text
    assert gateway.store.user(sub) is None


def test_a_browser_signs_in_across_sites_then_reads_and_posts_its_room(gateway):
    """The whole browser path, with cookies kept and sent as a browser keeps and sends them:
    the console's Sign in link (same site), the provider's hosts (another site), the
    provider's redirect back (a cross-site, top-level GET), then the console's own fetches at
    /#relay. The access token that sign-in got beside its ID token opens /mcp."""
    browser, sub = Browser(gateway.client), new_sub()
    login = browser.request("GET", "/auth/login")
    assert login.status_code == 302, login.text
    flags = ("path", "samesite", "secure", "httponly")
    state_cookie = browser.jar["cw_oauth"][1]
    assert {k: state_cookie.get(k) for k in flags} == {"path": "/auth", "samesite": "lax", "secure": "", "httponly": ""}
    code, state = gateway.issuer.approve(login.headers["location"], sub=sub, email="grace@example.com", name="Grace",
                                         email_verified=True)
    back = browser.request("GET", "/auth/callback?" + urlencode({"code": code, "state": state}),
                           cross_site_navigation=True)
    assert (back.status_code, back.headers["location"]) == (302, "/#relay"), back.text
    assert "cw_oauth" not in browser.jar, "the state cookie is spent"
    session = browser.jar["cw_session"][1]
    assert {k: session.get(k) for k in flags} == {"path": "/", "samesite": "lax", "secure": "", "httponly": ""}
    assert 0 < int(session["max-age"]) <= 3600, "the session lasts as long as the ID token says"

    # The console at /#relay: same-origin fetches, as templates/console/workspace.js sends them.
    me = browser.request("GET", "/api/me", headers={"Accept": "application/json"}).json()
    assert (me["authenticated"], me["user"]["email"], me["user"]["name"]) == (True, "grace@example.com", "Grace")
    assert [room["slug"] for room in me["rooms"]] == ["main"]
    room = "/api/rooms/main/messages"
    empty = browser.request("GET", f"{room}?limit=50", headers={"Accept": "application/json", **CSRF})
    assert (empty.status_code, empty.json()["messages"]) == (200, []), empty.text
    posted = browser.request("POST", room, json={"body": "first words from the browser"},
                             headers={"Origin": PUBLIC_ORIGIN, **CSRF})
    assert posted.status_code == 201, posted.text
    shown = browser.request("GET", room, headers=CSRF).json()["messages"]
    assert [(m["body"], m["mine"], m["meta"].get("harness")) for m in shown] == [
        ("first words from the browser", True, "web-console")]
    invite = browser.request("POST", "/api/invites", json={"room": "main"}, headers=CSRF)
    assert (invite.status_code, invite.json()["room"]) == (201, "main"), invite.text

    # The browser sign-in's access token names /mcp alone, and /mcp admits it as this account.
    issued = gateway.issuer.exchanges[-1]["issued"]
    assert jwt.decode(issued["access_token"], options={"verify_signature": False})["aud"] == [MCP_URL]
    opened = mcp_call(gateway, {"Authorization": f"Bearer {issued['access_token']}"}, "initialize",
                      {"protocolVersion": "2025-06-18"})
    assert opened.status_code == 200 and opened.headers.get("mcp-session-id"), opened.text

    # Had the state cookie been SameSite=Strict, the browser would keep it back on the
    # provider's redirect, and every sign-in would end on the failure page.
    strict = Browser(gateway.client)
    login = strict.request("GET", "/auth/login")
    value, attrs = strict.jar["cw_oauth"]
    strict.jar["cw_oauth"] = (value, {**attrs, "samesite": "strict"})
    code, state = gateway.issuer.approve(login.headers["location"], sub=new_sub())
    stuck = strict.request("GET", "/auth/callback?" + urlencode({"code": code, "state": state}),
                           cross_site_navigation=True)
    assert stuck.status_code == 400 and "another browser" in stuck.text


def test_tokens_from_an_issuer_clock_a_moment_ahead_are_admitted(gateway):
    """The issuer stamps `iat` and `nbf` in whole seconds. When its clock runs even slightly
    ahead of the gateway's, a fresh token's stamp can be a second past the gateway's now; one
    tick of leeway admits it. A clock further ahead is still refused, and said so."""
    ahead = int(time.time()) + 1
    signed = gateway.sign_in(new_sub(), iat=ahead)
    assert (signed.status_code, signed.headers.get("location")) == (302, "/#relay"), signed.text
    verifier = Verifier(gateway.settings)
    assert verifier.access_token(gateway.issuer.access_token("early", aud=[MCP_URL], iat=ahead, nbf=ahead), base=PUBLIC_ORIGIN).sub == "early"
    far = int(time.time()) + 30
    refused = gateway.sign_in(new_sub(), iat=far)
    assert refused.status_code == 400 and "not yet valid" in refused.text, refused.text
    with pytest.raises(ImmatureSignatureError):
        verifier.access_token(gateway.issuer.access_token("early", aud=[MCP_URL], nbf=far), base=PUBLIC_ORIGIN)


def test_a_bearer_names_this_gateway_and_nothing_else(gateway):
    """An access token for /mcp names PUBLIC_ORIGIN, its /mcp, or both. One that also names
    another resource was granted for that one too, and is refused: a grant for any of the
    issuer's resources must not replay here."""
    verifier, issuer = Verifier(gateway.settings), gateway.issuer
    for aud in ([MCP_URL], [PUBLIC_ORIGIN], [PUBLIC_ORIGIN, MCP_URL], MCP_URL):
        assert verifier.access_token(issuer.access_token("someone", aud=aud), base=PUBLIC_ORIGIN).sub == "someone", aud
    for aud in ([MCP_URL, "https://other.example"], ["https://other.example", PUBLIC_ORIGIN]):
        with pytest.raises(InvalidAudienceError, match="other.example"):
            verifier.access_token(issuer.access_token("someone", aud=aud), base=PUBLIC_ORIGIN)


class FailurePage(HTMLParser):
    """The failure page as a browser reads it: its tags, its links, and the alert's text."""

    def __init__(self, text: str):
        super().__init__()
        self.tags: list[str] = []
        self.links: list[str] = []
        self.alert: str | None = None
        self._in_alert = False
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.tags.append(tag)
        if tag == "a":
            self.links.append(attrs.get("href"))
        if attrs.get("id") == "auth-error":
            self._in_alert, self.alert = True, ""

    def handle_endtag(self, tag):
        if tag == "p":
            self._in_alert = False

    def handle_data(self, data):
        if self._in_alert:
            self.alert += data


def test_a_sign_in_that_cannot_finish_says_why_on_a_page_that_runs_nothing(make_gateway, relay_server):
    gateway = make_gateway()
    browser = Browser(gateway.client)
    login = browser.request("GET", "/auth/login")
    _, state = gateway.issuer.approve(login.headers["location"], sub=new_sub())
    said = '<script>alert("x")</script> & more'
    ended = browser.request("GET", "/auth/callback?" + urlencode(
        {"error": "access_denied", "error_description": said, "state": state}), cross_site_navigation=True)
    assert ended.status_code == 400
    assert ended.headers["content-type"].startswith("text/html")
    assert ended.headers["cache-control"] == "no-store"
    assert ended.headers["content-security-policy"].startswith("default-src 'none'")
    page = FailurePage(ended.text)
    assert page.alert == f"Sign-in did not complete: access_denied ({said})"
    assert "script" not in page.tags and page.links == ["/auth/login", "/#relay"]
    assert ended.text.startswith("<!doctype html>") and '<html lang="en">' in ended.text
    # The provider ended this browser's own sign-in: its state is spent, here and in the browser.
    assert "cw_oauth" not in browser.jar
    with sqlite3.connect(gateway.settings.data_dir / "gateway.db") as db:
        assert db.execute("SELECT 1 FROM oauth_states WHERE state = ?", (state,)).fetchone() is None
    # A provider error that names another browser's sign-in leaves that sign-in alone.
    other = Browser(gateway.client)
    _, others = gateway.issuer.approve(other.request("GET", "/auth/login").headers["location"], sub=new_sub())
    assert browser.request("GET", "/auth/callback?" + urlencode({"error": "access_denied", "state": others}),
                           cross_site_navigation=True).status_code == 400
    with sqlite3.connect(gateway.settings.data_dir / "gateway.db") as db:
        assert db.execute("SELECT 1 FROM oauth_states WHERE state = ?", (others,)).fetchone() is not None

    # Text beyond ASCII in the state or in a cookie is a stale sign-in or no session, not a 500.
    login = browser.request("GET", "/auth/login")
    odd = browser.request("GET", "/auth/callback?" + urlencode({"code": "c", "state": "stätë"}),
                          cross_site_navigation=True)
    assert odd.status_code == 400 and "another browser" in FailurePage(odd.text).alert
    gateway.client.cookies.clear()
    me = gateway.client.get("/api/me", headers={"Cookie": "cw_session=a.\xe9".encode("latin-1")})
    assert (me.status_code, me.json()["authenticated"]) == (200, False)

    # The provider unreachable at the code exchange: a 502 page that says so, not a bare 500.
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    nowhere = f"http://127.0.0.1:{closed.getsockname()[1]}"
    closed.close()                                          # nothing listens there now
    cut_off = make_gateway(OIDC_ISSUER=nowhere)
    stranded = Browser(cut_off.client)
    code, state = cut_off.issuer.approve(stranded.request("GET", "/auth/login").headers["location"], sub=new_sub())
    down = stranded.request("GET", "/auth/callback?" + urlencode({"code": code, "state": state}),
                            cross_site_navigation=True)
    assert down.status_code == 502 and "could not be reached" in FailurePage(down.text).alert, down.text
    assert "cw_session" not in stranded.jar


def test_sign_in_provisions_a_relay_member_with_a_private_room_it_keeps(gateway, relay_server):
    sub = new_sub()
    signed = gateway.sign_in(sub, email="ada@example.com", name="Ada")
    assert (signed.status_code, signed.headers["location"]) == (302, "/#relay"), signed.text
    session = next(c for c in signed.headers.get_list("set-cookie") if c.startswith("cw_session="))
    assert {"HttpOnly", "Secure", "SameSite=lax", "Path=/"} <= {part.strip() for part in session.split(";")}
    exchange = gateway.issuer.exchanges[-1]
    assert exchange["client"] == gateway.issuer.client_id and exchange["form"]["grant_type"] == "authorization_code"

    me = gateway.client.get("/api/me").json()
    user = gateway.store.user(sub)
    group = f"main-{user.pubkey[:12]}"
    assert me == {
        "enabled": True, "authenticated": True, "relay_url": RELAY_PUBLIC, "mcp_url": f"{PUBLIC_ORIGIN}/mcp",
        "logout_url": "/auth/logout",
        "user": {"email": "ada@example.com", "name": "Ada", "npub": bech32.encode(bech32.NPUB, bytes.fromhex(user.pubkey)),
                 "pubkey": user.pubkey},
        "rooms": [{"slug": "main", "group_id": group, "created_at": me["rooms"][0]["created_at"], "keeper": True,
                   "role": "read-write", "epoch": 1, "held_epochs": [1]}],
        "quotas": {"rooms": {"used": 1, "limit": 5, "remaining": 4},
                   "invites_today": {"used": 0, "limit": 20, "remaining": 20,
                                     "resets_at": day_start(time.time()) + DAY_S}}}

    # On the relay: the hosted key is a member, and it created the room and is its admin.
    secret = gateway.store.user_secret(sub)
    with relay_client(relay_server, secret) as relay:
        assert gateway.provisioner._reads(relay)
        topic = Topic(relay, group)
        made = topic.creation()
        assert made.pubkey == user.pubkey and [list(t) for t in made.tags[1:]] == [["private"], ["restricted"], ["closed"]]
        assert topic.admins() == {user.pubkey}
    with relay_client(relay_server, secp256k1.generate_secret()) as stranger:
        assert not gateway.provisioner._reads(stranger), "an unenrolled key is still refused"

    # The home is what `crosswire setup` and `topic create` leave on a laptop.
    home = gateway.provisioner.home_of(sub)
    root = Trust.load(home / "nostr.toml")
    assert (root.relay, root.relay_auth_url, root.allow_cleartext) == (relay_server.url, RELAY_PUBLIC, True)
    assert (root.campaign, root.operator_pubkeys) == ("crosswire", frozenset({user.pubkey}))
    assert root.campaign_key == gateway.store.campaign_key(sub)
    room_trust = Trust.load(home / "topics" / f"{group}.toml")
    assert (room_trust.group, room_trust.keyring, room_trust.campaign_key) == (group, group, None)
    ring_file = keyring_path(home, PERSONA, group)
    for private in (home / "identities" / "default.json", ring_file):
        assert stat.S_IMODE(private.stat().st_mode) == 0o600
    ring = json.loads(ring_file.read_text())
    assert (ring["owner"], ring["relay"], sorted(ring["epochs"]), "registry" in ring) == (user.pubkey, RELAY_PUBLIC, ["1"], True)
    room = gateway.store.room(sub, "main")
    assert gateway.store.room_keyring(room) == ring_file.read_text()

    # Signing in again is the same account, key and room.
    again = gateway.sign_in(sub)
    assert again.status_code == 302
    assert gateway.store.user(sub).pubkey == user.pubkey and len(gateway.store.rooms(sub)) == 1

    # A lost home is written again from the database, the same key and the same keyring.
    shutil.rmtree(home)
    gateway.provisioner.materialize(gateway.store.user(sub))
    assert json.loads(ring_file.read_text()) == ring
    assert Trust.load(home / "nostr.toml") == root

    # Signing out ends the browser session.
    out = gateway.client.post("/auth/logout", headers={"X-Crosswire-Requested-With": "1"}, follow_redirects=False)
    assert (out.status_code, out.headers["location"]) == (302, "/#relay")
    assert gateway.client.get("/api/me").json() == {
        "enabled": True, "authenticated": False, "login_url": "/auth/login", "relay_url": RELAY_PUBLIC,
        "mcp_url": f"{PUBLIC_ORIGIN}/mcp", "signups": "open"}


def test_first_sign_ins_at_once_make_one_key_one_enrollment_and_one_room(gateway, relay_server):
    sub = new_sub()
    with ThreadPoolExecutor(max_workers=4) as pool:      # .result() re-raises what a thread raised
        results = [f.result() for f in [pool.submit(gateway.provisioner.ensure_user_provisioned, sub, None, None)
                                        for _ in range(4)]]
    assert len({user.pubkey for user in results}) == 1 and len(gateway.store.rooms(sub)) == 1
    group = gateway.store.rooms(sub)[0].group_id
    with relay_client(relay_server, gateway.store.user_secret(sub)) as relay:
        assert len(relay.query_all({"kinds": [CREATE_GROUP], "#h": [group]})) == 1


def test_a_relay_outage_at_first_sign_in_is_resumed_with_the_same_key(make_gateway, relay_server):
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    nowhere = f"ws://127.0.0.1:{closed.getsockname()[1]}"
    closed.close()                                          # nothing listens there now
    down = make_gateway(RELAY_INTERNAL_URL=nowhere)
    sub = new_sub()
    failed = down.sign_in(sub)
    assert failed.status_code == 502 and "could not be set up" in failed.text
    assert "cw_session" not in failed.headers.get("set-cookie", "")
    half = down.store.user(sub)
    assert half.joined_relay_at is None and down.store.rooms(sub) == [], "the key is kept before the relay is asked"
    assert down.client.get("/api/me").json()["authenticated"] is False
    # The relay is back (the same data, the right address): signing in again finishes the job.
    with TestClient(create_app(Settings.from_env({**down.env, "RELAY_INTERNAL_URL": relay_server.url})),
                    base_url=PUBLIC_ORIGIN) as client:
        up = Gateway(client, client.app, down.env, down.issuer, relay_server)
        assert up.sign_in(sub).status_code == 302
        user = up.store.user(sub)
        assert user.pubkey == half.pubkey and user.joined_relay_at is not None
        assert [room.slug for room in up.store.rooms(sub)] == ["main"]


# ================================================================== the console's API
def test_api_writes_are_same_site_only(gateway):
    gateway.sign_in(new_sub())
    for headers in ({}, {"Origin": "https://attacker.example"},
                    {"Origin": "https://attacker.example", "X-Crosswire-Requested-With": "1"},
                    {"Origin": "null", "X-Crosswire-Requested-With": "1"}):
        answer = gateway.client.post("/api/rooms", json={"slug": "ops"}, headers=headers)
        assert (answer.status_code, answer.json()["error"]) == (403, "cross_site"), headers
    made = gateway.client.post("/api/rooms", json={"slug": "ops"}, headers={"Origin": PUBLIC_ORIGIN})
    assert made.status_code == 201, made.text
    assert gateway.post_json("/api/rooms", {"slug": "Not A Room"}).json()["error"] == "invalid_room"
    assert gateway.post_json("/api/rooms", {"slug": "ops"}).json()["error"] == "room_exists"
    assert gateway.post_json("/api/invites", {"room": "nope"}).status_code == 404
    gateway.client.cookies.clear()
    assert gateway.post_json("/api/rooms", {"slug": "x"}).json() == {
        "error": "signed_out", "message": "Sign in first.", "login_url": "/auth/login"}
    assert gateway.client.post("/auth/logout", follow_redirects=False).status_code == 403


def test_quotas_hold_for_rooms_invites_and_daily_signups(make_gateway):
    gw = make_gateway(MAX_DAILY_SIGNUPS="1", MAX_ROOMS_PER_USER="2", MAX_INVITES_PER_USER_DAY="1")
    sub = new_sub()
    assert gw.sign_in(sub).status_code == 302
    assert gw.post_json("/api/rooms", {"slug": "ops"}).status_code == 201
    third = gw.post_json("/api/rooms", {"slug": "more"})
    assert (third.status_code, third.json()["error"], third.json()["limit"], third.json()["used"]) == (409, "room_limit", 2, 2)
    assert gw.post_json("/api/invites", {"room": "ops"}).status_code == 201
    again = gw.post_json("/api/invites", {"room": "main"})
    assert (again.status_code, again.json()["error"]) == (429, "invite_limit")
    assert again.json()["resets_at"] == day_start(time.time()) + DAY_S
    assert gw.client.get("/api/me").json()["quotas"] == {
        "rooms": {"used": 2, "limit": 2, "remaining": 0},
        "invites_today": {"used": 1, "limit": 1, "remaining": 0, "resets_at": day_start(time.time()) + DAY_S}}
    # Today's one signup is taken: a second account is refused before it gets a key.
    late = new_sub()
    gw.client.cookies.clear()
    refused = gw.sign_in(late)
    assert refused.status_code == 429 and "00:00 UTC" in refused.text
    assert gw.store.user(late) is None and "cw_session" not in refused.headers.get("set-cookie", "")
    mcp_refused = mcp_call(gw, gw.bearer(new_sub()), "initialize", {"protocolVersion": "2025-06-18"})
    assert (mcp_refused.status_code, mcp_refused.json()["error"]) == (429, "daily_signups")
    # The account that exists still signs in.
    assert gw.sign_in(sub).status_code == 302


# ================================================================ invites and the CLI
def test_a_cli_invite_admits_a_newcomer_who_talks_with_the_hosted_mcp(gateway, relay_server, tmp_path):
    """The whole loop with nothing faked between the console and a laptop: the console mints
    an invite; nostr-mailbox's own CLI redeems the join link; the CLI posts in the room; the
    hosted user reads it over /mcp and answers; the CLI reads the answer."""
    sub = new_sub()
    gateway.sign_in(sub)
    user = gateway.store.user(sub)
    group = f"main-{user.pubkey[:12]}"
    minted = gateway.post_json("/api/invites", {"room": "main"})
    assert minted.status_code == 201, minted.text
    invite = minted.json()
    token, join_url = invite["token"], invite["join_url"]
    assert join_url == f"{PUBLIC_ORIGIN}/join/#{token}"
    assert invite["cli_command"] == f"crosswire join '{join_url}'"
    # Unsaid, an invite gives read-write from now on: the room rotates first, and the token
    # holds the new epoch alone.
    assert (invite["room"], invite["group_id"], invite["epochs_in_token"]) == ("main", group, [2])
    assert (invite["role"], invite["history"], invite["target_email"]) == ("read-write", "from-now", None)
    assert invite["expires_in_s"] == INVITE_TTL_S == 7 * 24 * 3600
    assert invite["quotas"]["invites_today"]["used"] == 1

    # nostr-mailbox's own decoder takes it, and it declares the public relay alone.
    assert cli._token_from_link(join_url) == token
    code, bundle, member, extra = cli._decode_invite_token(token)
    assert code == invite["relay_code"] and member is None
    assert bundle == {"schema": "cf.transport/1", "relay": RELAY_PUBLIC, "campaign": "crosswire",
                      "operator_pubkeys": [bech32.encode(bech32.NPUB, bytes.fromhex(user.pubkey))],
                      "group": group, "keyring": group}
    assert (extra["topic"], extra["owner"], extra["role"], sorted(extra["epochs"])) == (group, user.pubkey, "read-write", ["2"])
    ring = json.loads(keyring_path(gateway.provisioner.home_of(sub), PERSONA, group).read_text())
    assert extra["epochs"]["2"] == ring["epochs"]["2"]
    assert gateway.store.room_keyring(gateway.store.room(sub, "main")) == json.dumps(ring, indent=2) + "\n", \
        "the keeper's registry, with the new invite in it, is sealed into the database"

    # The newcomer's machine reaches the relay through a port-forward: its declaration of
    # the topic dials loopback and names the relay's public URL, as nostr-mailbox supports.
    newcomer = tmp_path / "newcomer"
    newcomer.mkdir(mode=0o700)                          # nostr-mailbox keeps keys in owner-only folders
    (newcomer / "topics").mkdir(mode=0o700)
    forwarded_declaration(newcomer, group, bundle["operator_pubkeys"], relay_server.url)
    joined = nostr_mailbox_cli(newcomer, "join", join_url)
    assert (joined["topic"], joined["role"], joined["held_epochs"]) == (group, "read-write", [2])
    nostr_mailbox_cli(newcomer, "--topic", group, "post", "bus", "hello from a CLI seat")

    headers = gateway.bearer(sub)
    gateway.client.cookies.clear()
    opened = mcp_call(gateway, headers, "initialize", {"protocolVersion": "2025-06-18",
                                                        "clientInfo": {"name": "ChatGPT"}})
    assert opened.status_code == 200 and opened.headers["mcp-session-id"]
    headers = {**headers, "Mcp-Session-Id": opened.headers["mcp-session-id"]}
    history = tool(gateway, headers, "mailbox_history", {"channel": group, "headers_only": False})
    assert not history["isError"], history
    assert [m["body"] for m in history["structuredContent"]["messages"]] == ["hello from a CLI seat"]
    posted = tool(gateway, headers, "mailbox_post", {"channel": group, "body": "hello back from ChatGPT"})
    assert not posted["isError"], posted
    read = nostr_mailbox_cli(newcomer, "--topic", group, "read", "bus")
    bodies = {m["body"]: m for m in read["messages"]}       # one second orders them by id
    assert sorted(bodies) == ["hello back from ChatGPT", "hello from a CLI seat"]
    assert bodies["hello back from ChatGPT"]["meta"]["harness"] == "chatgpt"
    assert bodies["hello back from ChatGPT"]["author"] == user.pubkey


# ============================================================ the console's live room
CONSOLE = {"X-Crosswire-Requested-With": "1"}
ROW_FIELDS = {"id", "created_at", "at_iso", "pubkey", "npub", "mine", "meta", "kind", "subject", "body", "urgency",
              "action", "to", "reply_to", "refs"}


def feed(gw: Gateway, room: str = "main", **params):
    return gw.client.get(f"/api/rooms/{room}/messages", params=params, headers=CONSOLE)


def say(gw: Gateway, room: str, body, **headers):
    return gw.client.post(f"/api/rooms/{room}/messages", json=body, headers={**CONSOLE, **headers})


def browser_as(gw: Gateway, session: str | None) -> None:
    """The browser holds this session cookie and no other (None: signed out)."""
    gw.client.cookies.clear()
    if session is not None:
        name = "__Host-cw_session" if gw.settings.admission.restricted else "cw_session"
        gw.client.cookies.set(name, session, domain=RELAY_HOST, path="/")


def test_the_console_room_feed_round_trips_with_the_hosted_mcp_and_a_cli_seat(gateway, relay_server, tmp_path):
    """A brand-new account, nothing faked between them: the browser posts into #main, the
    account's hosted MCP session reads it as a peer's message and answers; a CLI seat the
    console invited posts too; the browser's feed shows all three, decrypted, with who wrote
    each (key, harness, machine, session) and the senders beside them, each with how many
    messages it wrote. A post the gateway signs for a client elsewhere (the browser, the hosted
    MCP) names no machine: not the gateway's own host, as every reader of the room sees it."""
    sub = new_sub()
    assert gateway.sign_in(sub, email="ada@example.com", name="Ada").status_code == 302
    user = gateway.store.user(sub)
    group = f"main-{user.pubkey[:12]}"
    empty = feed(gateway)
    assert empty.status_code == 200, empty.text
    assert empty.headers["cache-control"] == "no-store"
    assert empty.json() == {"room": "main", "group_id": group, "limit": 50, "total": 0, "messages": [], "senders": [],
                            "rejected": 0}

    # 1. The browser posts.
    first = say(gateway, "main", {"body": "hello agents, this is the browser", "to": "@chatgpt"})
    assert first.status_code == 201, first.text
    posted = first.json()
    assert (posted["room"], posted["group_id"], posted["status"], posted["harness"], posted["to"]) == (
        "main", group, "posted", "web-console", ["chatgpt"])
    assert len(posted["id"]) == 64 and len(posted["request_id"]) == 32

    # 2. The account's hosted MCP session reads it as a peer's (another session of the same
    # key), and answers it.
    headers = gateway.bearer(sub)
    opened = mcp_call(gateway, headers, "initialize", {"protocolVersion": "2025-06-18", "clientInfo": {"name": "ChatGPT"}})
    headers = {**headers, "Mcp-Session-Id": opened.headers["mcp-session-id"]}
    pending = tool(gateway, headers, "mailbox_watch", {"channel": group, "headers_only": False, "for_me": True})
    assert not pending["isError"], pending
    [seen] = pending["structuredContent"]["messages"]
    assert (seen["id"], seen["body"], seen["to"], seen["meta"]["harness"]) == (
        posted["id"], "hello agents, this is the browser", ["chatgpt"], "web-console")
    assert "machine" not in seen["meta"], "the gateway's host is no machine of the account's"
    answer = tool(gateway, headers, "mailbox_post", {"channel": group, "body": "ChatGPT here, I read you",
                                                     "reply_to": posted["id"][:8]})
    assert not answer["isError"], answer
    answer_id = answer["structuredContent"]["id"]

    # 3. A CLI seat the console invites joins and posts.
    invite = gateway.post_json("/api/invites", {"room": "main"}).json()
    _, bundle, _, _ = cli._decode_invite_token(invite["token"])
    newcomer = tmp_path / "newcomer"
    newcomer.mkdir(mode=0o700)                          # nostr-mailbox keeps keys in owner-only folders
    (newcomer / "topics").mkdir(mode=0o700)
    forwarded_declaration(newcomer, group, bundle["operator_pubkeys"], relay_server.url)
    seat = {"CROSSWIRE_HARNESS": "codex", "CROSSWIRE_MACHINE": "laptop", "CROSSWIRE_SESSION_ID": "codex-session-1"}
    nostr_mailbox_cli(newcomer, "join", invite["join_url"], env=seat)
    cli_said = nostr_mailbox_cli(newcomer, "--topic", group, "post", "bus", "Codex on the laptop, building now",
                                 "--kind", "question", env=seat)
    cli_key = json.loads((newcomer / "identities" / "default.json").read_text())["pubkey"]

    # 4. The browser reads all three.
    shown = feed(gateway)
    assert shown.status_code == 200, shown.text
    room = shown.json()
    assert (room["room"], room["group_id"], room["total"], room["rejected"]) == ("main", group, 3, 0)
    rows = {m["body"]: m for m in room["messages"]}
    assert set(rows) == {"hello agents, this is the browser", "ChatGPT here, I read you",
                         "Codex on the laptop, building now"}
    assert all(set(m) == ROW_FIELDS for m in room["messages"]), "the rows say what the console shows, and no more"
    assert [m["created_at"] for m in room["messages"]] == sorted(m["created_at"] for m in room["messages"]), \
        "oldest first"
    mine = rows["hello agents, this is the browser"]
    assert (mine["id"], mine["pubkey"], mine["mine"], mine["meta"]["harness"], mine["to"], mine["kind"]) == (
        posted["id"], user.pubkey, True, "web-console", ["chatgpt"], "message")
    assert (mine["urgency"], mine["action"]) == ("action", True), "addressed, so it asks for action"
    assert mine["at_iso"] == time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(mine["created_at"]))
    assert mine["npub"] == bech32.encode(bech32.NPUB, bytes.fromhex(user.pubkey))
    reply = rows["ChatGPT here, I read you"]
    assert (reply["id"], reply["mine"], reply["meta"]["harness"], reply["reply_to"]) == (
        answer_id, True, "chatgpt", posted["id"]), "the prefix it replied with is resolved to the whole id"
    codex = rows["Codex on the laptop, building now"]
    assert (codex["id"], codex["pubkey"], codex["mine"], codex["kind"], codex["urgency"]) == (
        cli_said["id"], cli_key, False, "question", "action")
    assert codex["meta"] == {"machine": "laptop", "harness": "codex", "session_id": "codex-session-1",
                             "agent": origin.codename("codex-session-1")}
    senders = {(s["pubkey"], s["harness"]): s for s in room["senders"]}
    assert set(senders) == {(user.pubkey, "web-console"), (user.pubkey, "chatgpt"), (cli_key, "codex")}
    assert senders[cli_key, "codex"] | {"last_at": 0, "last_at_iso": ""} == {
        "pubkey": cli_key, "npub": bech32.encode(bech32.NPUB, bytes.fromhex(cli_key)), "mine": False,
        "harness": "codex", "machines": ["laptop"], "sessions": 1, "messages": 1, "message_count": 1, "last_at": 0,
        "last_at_iso": ""}
    assert senders[user.pubkey, "web-console"]["mine"] and senders[user.pubkey, "web-console"]["messages"] == 1
    for hosted in ("web-console", "chatgpt"):
        assert "machine" not in rows[{"web-console": "hello agents, this is the browser",
                                      "chatgpt": "ChatGPT here, I read you"}[hosted]]["meta"]
        assert (senders[user.pubkey, hosted]["machines"], senders[user.pubkey, hosted]["message_count"]) == ([], 1)
    assert [s["last_at"] for s in room["senders"]] == sorted((s["last_at"] for s in room["senders"]), reverse=True)

    # The browser answers the CLI seat by a prefix of its message's id, and the CLI reads it.
    again = say(gateway, "main", {"body": "thanks, Codex", "reply_to": cli_said["id"][:10]})
    assert again.status_code == 201 and again.json()["reply_to"] == cli_said["id"], again.text
    read = nostr_mailbox_cli(newcomer, "--topic", group, "read", "bus", env=seat)
    thanks = next(m for m in read["messages"] if m["body"] == "thanks, Codex")
    assert (thanks["author"], thanks["reply_to"], thanks["meta"]["harness"]) == (user.pubkey, cli_said["id"], "web-console")
    assert "machine" not in thanks["meta"], "what the relay carries names no machine for a hosted post"

    # A retried send (the same request_id) posts once; a new one posts again, though it says the same.
    request_id = secrets.token_hex(16)
    once = say(gateway, "main", {"body": "ok", "request_id": request_id})
    twice = say(gateway, "main", {"body": "ok", "request_id": request_id})
    assert (once.status_code, twice.status_code, twice.json()["status"]) == (201, 200, "duplicate")
    assert once.json()["id"] == twice.json()["id"]
    assert say(gateway, "main", {"body": "ok"}).status_code == 201
    assert [m["body"] for m in feed(gateway).json()["messages"]].count("ok") == 2

    # ?limit= is clamped into 1..200, the journal's newest kept (nostr-mailbox orders it by
    # the author's clock in whole seconds, then by id); anything but a whole number is refused.
    whole = feed(gateway, limit=FEED_LIMIT_MAX).json()
    assert whole["total"] == len(whole["messages"]) == 6, "hello, the reply, the question, thanks and two oks"
    assert feed(gateway, limit=1).json()["messages"] == whole["messages"][-1:]
    assert feed(gateway, limit=3).json()["messages"] == whole["messages"][-3:]
    assert feed(gateway, limit=0).json()["limit"] == 1 and len(feed(gateway, limit=-3).json()["messages"]) == 1
    assert feed(gateway, limit=10 ** 6).json()["limit"] == FEED_LIMIT_MAX
    for wrong in ("ten", "1.5", "1_0", "9" * 5000):
        refused = feed(gateway, limit=wrong)
        assert (refused.status_code, refused.json()["error"], refused.json()["field"]) == (400, "invalid_argument",
                                                                                            "limit"), wrong


def test_the_feed_shows_no_machine_an_earlier_gateway_stamped_on_a_hosted_post(gateway, relay_server, tmp_path):
    """Posts an earlier gateway signed for the console or a hosted MCP client carry its pod's host
    name as `machine` (nostr-mailbox's fallback), under a session id the gateway gives its own
    clients. The feed and its senders show such a post without that machine, and keep the rest of
    its meta; a seat's own machine, under its own session, is shown as it said. Here a CLI seat
    writes both, as a gateway pod and as itself, so the relay carries exactly what such posts do."""
    sub = new_sub()
    assert gateway.sign_in(sub).status_code == 302
    group = gateway.store.room(sub, "main").group_id
    invite = gateway.post_json("/api/invites", {"room": "main"}).json()
    _, bundle, _, _ = cli._decode_invite_token(invite["token"])
    seat_home = tmp_path / "seat"
    seat_home.mkdir(mode=0o700)
    (seat_home / "topics").mkdir(mode=0o700)
    forwarded_declaration(seat_home, group, bundle["operator_pubkeys"], relay_server.url)
    pod = {"CROSSWIRE_HARNESS": "web-console", "CROSSWIRE_MACHINE": "crosswire-gateway-7d9f8c-x2k4q",
           "CROSSWIRE_SESSION_ID": "web-0123456789ab"}
    laptop = {"CROSSWIRE_HARNESS": "codex", "CROSSWIRE_MACHINE": "laptop", "CROSSWIRE_SESSION_ID": "codex-session-1"}
    nostr_mailbox_cli(seat_home, "join", invite["join_url"], env=laptop)
    for env, body in ((pod, "as an earlier gateway signed it"), (laptop, "from the laptop")):
        nostr_mailbox_cli(seat_home, "--topic", group, "post", "bus", body, env=env)
    raw = {m["body"]: m["meta"] for m in nostr_mailbox_cli(seat_home, "--topic", group, "read", "bus")["messages"]}
    assert raw["as an earlier gateway signed it"]["machine"] == pod["CROSSWIRE_MACHINE"], "the relay carries it"

    room = feed(gateway).json()
    rows = {m["body"]: m["meta"] for m in room["messages"]}
    assert rows["as an earlier gateway signed it"] == {"harness": "web-console", "session_id": "web-0123456789ab",
                                                       "agent": origin.codename("web-0123456789ab")}
    assert rows["from the laptop"]["machine"] == "laptop"
    senders = {s["harness"]: s for s in room["senders"]}
    assert (senders["web-console"]["machines"], senders["web-console"]["message_count"]) == ([], 1)
    assert (senders["codex"]["machines"], senders["codex"]["message_count"]) == (["laptop"], 1)


def test_a_room_route_answers_only_for_the_rooms_this_session_keeps(gateway):
    """User B cannot read or post into a room of user A's by its name, by its group id, or
    by a room name B does not keep, and is told the same 404 as for a room nobody keeps.
    Every account has a #main: each one's is its own."""
    alice, bob = new_sub(), new_sub()
    gateway.sign_in(alice)
    alice_session = gateway.client.cookies.get("cw_session")
    assert gateway.post_json("/api/rooms", {"slug": "alice-ops"}).status_code == 201
    assert say(gateway, "alice-ops", {"body": "alice's secret plan"}).status_code == 201
    assert say(gateway, "main", {"body": "alice in her main"}).status_code == 201
    alice_main = gateway.store.room(alice, "main").group_id

    browser_as(gateway, None)
    gateway.sign_in(bob)
    bob_main = gateway.store.room(bob, "main").group_id
    nobody = {"error": "unknown_room", "message": "You have no room by that name.", "field": "room"}
    for name in ("alice-ops", alice_main, "no-such-room", "Bad Name", "a" * 300, "-x", "ALICE-OPS"):
        got = feed(gateway, name)
        assert (got.status_code, got.json()) == (404, nobody), (name, got.text)
        sent = say(gateway, name, {"body": "bob was here"})
        assert (sent.status_code, sent.json()) == (404, nobody), (name, sent.text)
    own = feed(gateway, "main").json()
    assert (own["group_id"], own["messages"]) == (bob_main, []), "bob's #main is his own, and empty"
    assert bob_main != alice_main

    browser_as(gateway, alice_session)
    theirs = feed(gateway, "alice-ops").json()
    assert [m["body"] for m in theirs["messages"]] == ["alice's secret plan"], "nothing of bob's reached it"
    assert [m["body"] for m in feed(gateway, "main").json()["messages"]] == ["alice in her main"]

    # A forged or missing session is no one.
    browser_as(gateway, alice_session[:-4] + "AAAA")
    for answer in (feed(gateway, "alice-ops"), say(gateway, "alice-ops", {"body": "x"})):
        assert (answer.status_code, answer.json()["error"]) == (401, "signed_out")
    browser_as(gateway, None)
    assert feed(gateway, "main").status_code == 401


def test_room_messages_are_same_site_only_and_checked_before_anything_is_signed(gateway):
    gateway.sign_in(new_sub())
    # Cross-site: a page elsewhere, with or without the header, or a bare request that names no site.
    for headers in ({}, {"Origin": "https://attacker.example"},
                    {"Origin": "https://attacker.example", "X-Crosswire-Requested-With": "1"},
                    {"Origin": "null", "X-Crosswire-Requested-With": "1"}):
        posted = gateway.client.post("/api/rooms/main/messages", json={"body": "csrf"}, headers=headers)
        assert (posted.status_code, posted.json()["error"]) == (403, "cross_site"), headers
        read = gateway.client.get("/api/rooms/main/messages", headers=headers)
        assert (read.status_code, read.json()["error"]) == (403, "cross_site"), headers
    # What an HTML form can send (no preflight) is refused even from this origin.
    for content, kind in ((b"body=csrf", "application/x-www-form-urlencoded"), (b'{"body": "csrf"}', "text/plain")):
        form = gateway.client.post("/api/rooms/main/messages", content=content,
                                   headers={"Origin": PUBLIC_ORIGIN, "Content-Type": kind})
        assert (form.status_code, form.json()["error"]) == (415, "unsupported_media_type"), kind
    assert say(gateway, "main", {"body": "from the console"}, Origin=PUBLIC_ORIGIN).status_code == 201

    # Size: 8 KiB of UTF-8 is the cap, counted in bytes, not characters.
    at_cap = say(gateway, "main", {"body": "x" * MESSAGE_BODY_MAX_BYTES})
    assert at_cap.status_code == 201, at_cap.text
    for over in ("x" * (MESSAGE_BODY_MAX_BYTES + 1), "€" * (MESSAGE_BODY_MAX_BYTES // 3 + 1)):
        refused = say(gateway, "main", {"body": over})
        said = refused.json()
        assert (refused.status_code, said["error"], said["field"], said["cap"]) == (
            413, "message_too_large", "body", MESSAGE_BODY_MAX_BYTES), said
        assert said["bytes"] == len(over.encode()) and "% of the 8,192-byte cap" in said["message"]
    huge = gateway.client.post("/api/rooms/main/messages", content=b"{" + b" " * (mcp.MAX_FRAME_BYTES + 1) + b"}",
                               headers={**CONSOLE, "Content-Type": "application/json"})
    assert (huge.status_code, huge.json()["error"]) == (413, "body_too_large"), "refused before it is read whole"

    # Every other field is checked before anything is signed or sent.
    for body, field in (({"body": "   "}, "body"), ({"body": 7}, "body"), ({}, "body"),
                        ({"body": "x", "to": ""}, "to"), ({"body": "x", "to": ["a"]}, "to"),
                        ({"body": "x", "to": "s" * 129}, "to"), ({"body": "x", "reply_to": "abc"}, "reply_to"),
                        ({"body": "x", "reply_to": "Z" * 64}, "reply_to"), ({"body": "x", "request_id": "1"}, "request_id")):
        refused = say(gateway, "main", body)
        assert (refused.status_code, refused.json().get("field")) == (400, field), (body, refused.text)
    # JSON admits a lone surrogate, which UTF-8 (and so no relay) can carry.
    for raw, field in ((rb'{"body": "\ud800"}', "body"), (rb'{"body": "x", "to": "\udfff"}', "to")):
        refused = gateway.client.post("/api/rooms/main/messages", content=raw,
                                      headers={**CONSOLE, "Content-Type": "application/json"})
        assert (refused.status_code, refused.json()["field"]) == (400, field), refused.text
    for body in ([{"body": "x"}], "x", {"body": "x", "files": ["/etc/passwd"]}, {"body": "x", "persona": "other"}):
        refused = say(gateway, "main", body)
        assert refused.status_code == 400 and refused.json()["error"] in ("invalid_argument", "unknown_argument"), body
    # A reply to a message that is not in the room is nostr-mailbox's refusal, still a 400.
    stray = say(gateway, "main", {"body": "x", "reply_to": "ab" * 32})
    assert (stray.status_code, stray.json()["error"], stray.json()["field"]) == (400, "invalid_argument", "reply_to")
    bodies = [m["body"] for m in feed(gateway, limit=FEED_LIMIT_MAX).json()["messages"]]
    assert sorted(bodies) == ["from the console", "x" * MESSAGE_BODY_MAX_BYTES], "nothing refused was posted"


# ============================================================== the room's event stream
class Frames:
    """Server-Sent Events off an httpx stream. `next()` is (event, body, data as sent) for an
    event, (":", comment, None) for a comment, and None once the stream has ended."""

    def __init__(self, response):
        self.chunks, self.buffer = response.iter_bytes(), b""

    def next(self):
        while b"\n\n" not in self.buffer:
            chunk = next(self.chunks, None)
            if chunk is None:
                assert self.buffer == b"", f"the stream ended inside a frame: {self.buffer!r}"
                return None
            self.buffer += chunk
        frame, self.buffer = self.buffer.split(b"\n\n", 1)
        lines = frame.decode("utf-8").split("\n")
        if all(line.startswith(":") for line in lines):
            return ":", "\n".join(line[1:].strip() for line in lines), None
        fields = dict(line.split(": ", 1) for line in lines)
        assert set(fields) == {"event", "data"}, frame
        return fields["event"], json.loads(fields["data"]), fields["data"]

    def event(self):
        """The next event, and how many comments came before it."""
        comments = 0
        while (got := self.next()) is not None and got[0] == ":":
            comments += 1
        assert got is not None, "the stream ended"
        return got, comments


def room_stream(http: httpx.Client, url: str, session: str):
    """The console's read of a room's stream: fetch() with the session cookie and the
    console's header (an EventSource can send neither header, and is refused)."""
    return http.stream("GET", url, headers={**CONSOLE, "Accept": "text/event-stream", "Cookie": f"cw_session={session}"})


def until_unwatched(app, why: str) -> None:
    deadline = time.monotonic() + app.state.settings.relay_timeout_s
    while app.state.room_watch.streams or app.state.room_watch.lanes:
        assert time.monotonic() < deadline, why
        time.sleep(0.01)


def test_a_room_stream_is_refused_as_the_room_feed_is_before_it_opens(gateway):
    """The stream answers only where GET /messages answers: signed out, cross-site, a room
    this session does not keep and a malformed limit each get the feed's own refusal, as
    JSON, before any stream opens or any room is watched. It is a cookie route: no CORS."""
    alice, bob = new_sub(), new_sub()
    gateway.sign_in(alice)
    assert gateway.post_json("/api/rooms", {"slug": "alice-ops"}).status_code == 201
    alice_main = gateway.store.room(alice, "main").group_id
    browser_as(gateway, None)

    def refused(room: str = "main", headers: dict | None = None, **params):
        stream, fed = (gateway.client.get(f"/api/rooms/{room}/{route}", params=params,
                                          headers=CONSOLE if headers is None else headers)
                       for route in ("stream", "messages"))
        assert (stream.status_code, stream.json()) == (fed.status_code, fed.json()), (room, headers, params)
        assert stream.headers["content-type"] == "application/json"
        return stream.status_code, stream.json()["error"]

    assert refused() == (401, "signed_out")
    gateway.sign_in(bob)
    for headers in ({}, {"Origin": "https://attacker.example", **CONSOLE}, {"Origin": "null", **CONSOLE}):
        assert refused(headers=headers) == (403, "cross_site"), headers
    for name in ("alice-ops", alice_main, "no-such-room", "Bad Name"):
        assert refused(name) == (404, "unknown_room"), name
    assert refused(limit="ten") == (400, "invalid_argument")
    assert gateway.app.state.room_watch.streams == {}, "nothing refused is watched"
    preflight = gateway.client.options("/api/rooms/main/stream", headers={
        "Origin": "https://chatgpt.com", "Access-Control-Request-Method": "GET"})
    assert "access-control-allow-origin" not in preflight.headers


def test_a_room_stream_sends_the_feed_then_each_post_through_the_gateway_at_once(gateway):
    """Over a real uvicorn server, with the poll and the keepalive both longer than the client
    waits for a frame, so every frame after the first is a post waking the stream: the feed's
    own body comes at once, then a new snapshot for a post from the console, from the hosted
    MCP, and from an OpenAPI action. A stream whose client goes stops watching the room, and
    so does one still open when the server stops."""
    sub = new_sub()
    gateway.sign_in(sub)
    session = gateway.client.cookies.get("cw_session")
    group = gateway.store.room(sub, "main").group_id
    wait = gateway.settings.relay_timeout_s
    app = create_app(Settings.from_env({**gateway.env, "ROOM_STREAM_POLL_SECONDS": str(4 * wait),
                                        "ROOM_STREAM_KEEPALIVE_SECONDS": str(4 * wait)}))
    watch, bearer = app.state.room_watch, gateway.bearer(sub)

    def bodies(body: dict) -> set[str]:
        return {m["body"] for m in body["messages"]}

    with httpx.Client(headers=AT_RELAY_HOST, timeout=wait) as http, contextlib.ExitStack() as left_open:
        with served(app, grace=0) as base:
            with room_stream(http, f"{base}/api/rooms/main/stream", session) as stream:
                assert stream.status_code == 200
                assert stream.headers["content-type"].startswith("text/event-stream")
                assert {name: stream.headers.get(name) for name in ("cache-control", "x-accel-buffering", "connection")
                        } == {"cache-control": "no-cache, no-store", "x-accel-buffering": "no", "connection": "keep-alive"}
                assert "access-control-allow-origin" not in stream.headers
                frames = Frames(stream)
                (event, body, data), comments = frames.event()
                assert (event, comments, data) == ("snapshot", 0, feed(gateway).text), "the feed's body, byte for byte"
                assert body["messages"] == [] and set(watch.streams) == {group}

                sent = http.post(f"{base}/api/rooms/main/messages", json={"body": "from the console"},
                                 headers={**CONSOLE, "Cookie": f"cw_session={session}"})
                assert sent.status_code == 201, sent.text
                (event, body, data), _ = frames.event()
                assert (event, bodies(body)) == ("snapshot", {"from the console"})
                assert data == feed(gateway).text

                said = http.post(f"{base}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                    "name": "mailbox_post", "arguments": {"channel": group, "body": "from the hosted MCP"}}},
                    headers={**bearer, "Accept": "application/json, text/event-stream"})
                assert said.status_code == 200 and not said.json()["result"]["isError"], said.text
                (event, body, _), _ = frames.event()
                assert (event, bodies(body)) == ("snapshot", {"from the console", "from the hosted MCP"})

                acted = http.post(f"{base}/tools/mailbox_post", json={"channel": group, "body": "from an action"},
                                  headers=bearer)
                assert acted.status_code == 200, acted.text
                (event, body, _), _ = frames.event()
                assert (event, bodies(body)) == ("snapshot", {"from the console", "from the hosted MCP", "from an action"})
            until_unwatched(app, "the stream still watches the room after its client went")

            stream = left_open.enter_context(room_stream(http, f"{base}/api/rooms/main/stream", session))
            kept = Frames(stream)
            assert kept.event()[0][0] == "snapshot" and set(watch.streams) == {group}
        assert (watch.streams, watch.lanes) == ({}, {}), "a server that stops ends the streams still open, and their watch"


def until_counted(reads: list, count: int, wait: float, why: str) -> None:
    deadline = time.monotonic() + wait
    while len(reads) < count:
        assert time.monotonic() < deadline, why
        time.sleep(0.01)


def until_live(app, group: str, why: str) -> None:
    """Until the room's watch holds its subscription on the relay."""
    deadline = time.monotonic() + app.state.settings.relay_timeout_s
    while not app.state.room_watch.live(group):
        assert time.monotonic() < deadline, why
        time.sleep(0.01)


def counted_reads(app, monkeypatch) -> list:
    """Every journal read the app finishes from now on (Provisioner.read_room, run as it is)."""
    reads, read_room = [], app.state.provisioner.read_room

    def counted(*args):
        try:
            return read_room(*args)
        finally:
            reads.append(time.monotonic())

    monkeypatch.setattr(app.state.provisioner, "read_room", counted)
    return reads


def test_a_room_stream_is_woken_by_its_rooms_watch_and_reads_nothing_while_quiet(gateway, monkeypatch):
    """A post the stream's own process did not make (here another gateway process on the same
    relay, as a CLI seat's would be) arrives on the room's watch, one REQ held open on the relay,
    and shows at once: long before ROOM_STREAM_POLL_SECONDS, which here outlasts the test. While
    the room is quiet the stream reads nothing at all, and sends keepalive comments. One watch
    serves the room, and it stops with the room's last stream."""
    sub = new_sub()
    gateway.sign_in(sub)
    session = gateway.client.cookies.get("cw_session")
    group = gateway.store.room(sub, "main").group_id
    wait = gateway.settings.relay_timeout_s
    keepalive = 0.3
    app = create_app(Settings.from_env({**gateway.env, "ROOM_STREAM_POLL_SECONDS": str(4 * wait),
                                        "ROOM_STREAM_KEEPALIVE_SECONDS": str(keepalive)}))
    reads, watch = counted_reads(app, monkeypatch), app.state.room_watch
    with served(app) as base, httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=wait) as http:
        with room_stream(http, "/api/rooms/main/stream", session) as stream:
            frames = Frames(stream)
            (event, body, _), _ = frames.event()
            assert (event, body["messages"]) == ("snapshot", [])
            until_live(app, group, "the room's watch never opened its subscription")
            assert set(watch.lanes) == {group}
            # The first snapshot's read, and one more: the watch's subscription opening wakes the
            # stream once (for what landed before it was open), which finds nothing new.
            until_counted(reads, 2, wait, "the watch's opening woke no read")
            settled = len(reads)
            time.sleep(4 * keepalive)
            assert len(reads) == settled, f"{len(reads) - settled} read(s) of a quiet room while its watch was up"
            for _ in range(3):
                assert frames.next() == (":", "keepalive", None), "a quiet room sends nothing but keepalives"

            assert say(gateway, "main", {"body": "from elsewhere"}).status_code == 201
            landed = time.monotonic()
            (event, body, data), _ = frames.event()
            took = time.monotonic() - landed
            assert (event, [m["body"] for m in body["messages"]]) == ("snapshot", ["from elsewhere"])
            assert data == feed(gateway).text
            assert took < wait, f"{took:.2f} s: more than one relay wait ({wait} s)"
            assert len(reads) == settled + 1, "the post woke one read"
            lane = watch.lanes[group]
        until_unwatched(app, "the stream still watches the room after its client went")
        lane.thread.join(wait)
        assert not lane.thread.is_alive() and watch.lanes == {}, "the room's watch stops with its last stream"


def test_a_room_stream_reads_on_a_timer_only_while_its_rooms_watch_is_down(gateway, monkeypatch, caplog):
    """The room's watch loses its socket (shut under it, as a relay that restarts would) and
    cannot dial again (its relay address refuses): the stream then reads the room every
    ROOM_STREAM_POLL_SECONDS, so a post from elsewhere still shows. Once the watch can dial again
    it comes back by itself, wakes the stream once, and the timer stops."""
    sub = new_sub()
    gateway.sign_in(sub)
    session = gateway.client.cookies.get("cw_session")
    group = gateway.store.room(sub, "main").group_id
    wait, poll = gateway.settings.relay_timeout_s, 0.5
    app = create_app(Settings.from_env({**gateway.env, "ROOM_STREAM_POLL_SECONDS": str(poll),
                                        "ROOM_STREAM_KEEPALIVE_SECONDS": str(poll / 2)}))
    reads, watch = counted_reads(app, monkeypatch), app.state.room_watch
    caplog.set_level(logging.WARNING, logger="gateway")
    with socket.socket() as spare:                       # a loopback port nothing listens on
        spare.bind(("127.0.0.1", 0))
        closed_port = spare.getsockname()[1]
    dial = watch.dial
    with served(app) as base, httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=wait) as http:
        with room_stream(http, "/api/rooms/main/stream", session) as stream:
            frames = Frames(stream)
            assert frames.event()[0][0] == "snapshot"
            until_live(app, group, "the room's watch never opened its subscription")
            lane = watch.lanes[group]

            watch.dial = lambda user: RelayClient(f"ws://127.0.0.1:{closed_port}", app.state.provisioner.signer(user),
                                                  timeout_s=wait, auth_url=RELAY_PUBLIC)
            lane._client.interrupt()                   # the socket drops
            deadline = time.monotonic() + wait
            while watch.live(group):
                assert time.monotonic() < deadline, "the watch never noticed its socket drop"
                time.sleep(0.01)
            down = len(reads)
            assert say(gateway, "main", {"body": "while the watch was down"}).status_code == 201
            (event, body, _), _ = frames.event()
            assert (event, [m["body"] for m in body["messages"]]) == ("snapshot", ["while the watch was down"])
            time.sleep(2 * poll)
            assert len(reads) - down >= 2, "without its watch the stream reads the room on its timer"
            assert any("its watch dropped" in r.getMessage() for r in caplog.records)

            watch.dial = dial
            until_live(app, group, "the room's watch never came back")
            assert watch.lanes[group] is lane, "the same watch dialled again"
            time.sleep(2 * poll)                        # the wake its return made is read by now
            back = len(reads)
            time.sleep(3 * poll)
            assert len(reads) == back, "with its watch back, the timer stops"
            assert say(gateway, "main", {"body": "with the watch back"}).status_code == 201
            (event, body, _), _ = frames.event()
            assert [m["body"] for m in body["messages"]] == ["while the watch was down", "with the watch back"]
        until_unwatched(app, "the stream still watches the room after its client went")


# ====================================================================== hosted MCP
def test_remote_mcp_clients_get_cors_on_mcp_and_its_discovery_documents(gateway):
    """A browser-based MCP client, and a connector that checks CORS as one does (Claude's and
    ChatGPT's custom connectors), from any origin: preflights on /mcp and on both RFC 9728
    documents admit the headers it sends, and every answer lets it read Mcp-Session-Id and
    WWW-Authenticate. The cookie routes answer no CORS at all."""
    sent = {"authorization", "content-type", "accept", "mcp-session-id", "mcp-protocol-version"}
    exposed = {"mcp-session-id", "www-authenticate"}

    def names(value: str) -> set[str]:
        return {part.strip().lower() for part in value.split(",")}

    for site in ("https://claude.ai", "https://chatgpt.com"):
        for path in ("/mcp", "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
            for method in ("GET", "POST", "DELETE") if path == "/mcp" else ("GET",):
                preflight = gateway.client.options(path, headers={
                    "Origin": site, "Access-Control-Request-Method": method,
                    "Access-Control-Request-Headers": ",".join(sorted(sent))})
                assert preflight.status_code == 204, (path, method)
                assert preflight.headers["access-control-allow-origin"] == "*"
                assert method.lower() in names(preflight.headers["access-control-allow-methods"]), (path, method)
                assert sent <= names(preflight.headers["access-control-allow-headers"]), path
                assert exposed <= names(preflight.headers["access-control-expose-headers"]), path
            if path != "/mcp":
                document = gateway.client.get(path, headers={"Origin": site})
                assert (document.status_code, document.headers["access-control-allow-origin"]) == (200, "*")
                assert exposed <= names(document.headers["access-control-expose-headers"])
        opened = mcp_call(gateway, {**gateway.bearer(new_sub()), "Origin": site}, "initialize",
                          {"protocolVersion": "2025-06-18"})
        assert opened.status_code == 200 and opened.headers["mcp-session-id"], opened.text
        assert opened.headers["access-control-allow-origin"] == "*"
        assert exposed <= names(opened.headers["access-control-expose-headers"])
        gone = mcp_call(gateway, {**gateway.bearer(new_sub()), "Origin": site, "Mcp-Session-Id": "nope"}, "ping")
        assert (gone.status_code, gone.headers["access-control-allow-origin"]) == (404, "*")
    for path in ("/api/me", "/api/rooms/main/messages", "/api/rooms/main/stream", "/auth/login"):
        preflight = gateway.client.options(path, headers={"Origin": "https://chatgpt.com",
                                                          "Access-Control-Request-Method": "GET"})
        assert "access-control-allow-origin" not in preflight.headers, path


def test_hosted_mcp_provisions_a_new_subject_and_serves_its_tools_in_its_home(gateway):
    sub = new_sub()
    headers = gateway.bearer(sub, ext={"email": "grace@example.com", "email_verified": True, "name": "Grace"})
    opened = mcp_call(gateway, headers, "initialize", {"protocolVersion": "2025-06-18",
                                                        "clientInfo": {"name": "Claude"}})
    assert opened.status_code == 200, opened.text
    assert opened.json()["result"]["protocolVersion"] == "2025-06-18"
    user = gateway.store.user(sub)
    assert (user.email, user.name, user.joined_relay_at is not None) == ("grace@example.com", "Grace", True)
    sid = opened.headers["mcp-session-id"]
    headers = {**headers, "Mcp-Session-Id": sid}
    note = gateway.client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=headers)
    assert note.status_code == 202 and note.content == b""

    listed = mcp_call(gateway, headers, "tools/list").json()["result"]["tools"]
    assert [t["name"] for t in listed] == list(mcp.HANDLERS)
    properties = {t["name"]: set(t["inputSchema"]["properties"]) for t in listed}
    assert not any("persona" in p for p in properties.values()), "a hosted connection acts as its one identity"
    for name, argument in mcp.LOCAL_FILE_ARGUMENTS.items():
        assert argument not in properties[name], "no argument names a file on the gateway"

    group = f"main-{user.pubkey[:12]}"
    channels = tool(gateway, headers, "mailbox_list")["structuredContent"]
    assert group in {c["id"] for c in channels["channels"]} and "bus" not in {c["id"] for c in channels["channels"]}
    assert (channels["default_channel"], channels["default_room"]) == (group, "main")
    sent = tool(gateway, headers, "mailbox_post", {"channel": group, "body": "first note"})
    assert not sent["isError"], sent
    other = tool(gateway, headers, "mailbox_list", {"persona": "someone-else"})
    assert other["isError"] and other["structuredContent"]["field"] == "persona"
    with_file = tool(gateway, headers, "mailbox_post", {"channel": group, "body": "x", "files": ["/etc/passwd"]})
    assert with_file["isError"]

    # A batch is answered as one, and an SSE-only client gets one event.
    batch = gateway.client.post("/mcp", json=[{"jsonrpc": "2.0", "id": "a", "method": "ping"},
                                              {"jsonrpc": "2.0", "method": "notifications/initialized"}],
                                headers=headers)
    assert batch.json() == [{"jsonrpc": "2.0", "id": "a", "result": {}}]
    streamed = gateway.client.post("/mcp", json={"jsonrpc": "2.0", "id": 7, "method": "ping"},
                                   headers={**headers, "Accept": "text/event-stream"})
    assert streamed.headers["content-type"].startswith("text/event-stream")
    assert streamed.text == 'event: message\ndata: {"jsonrpc":"2.0","id":7,"result":{}}\n\n'

    # Another subject cannot use this session; a closed session is gone.
    stranger = {**gateway.bearer(new_sub()), "Mcp-Session-Id": sid}
    assert mcp_call(gateway, stranger, "tools/list").status_code == 404
    assert gateway.client.request("DELETE", "/mcp", headers=stranger).status_code == 404
    closed = gateway.client.request("DELETE", "/mcp", headers=headers)
    assert (closed.status_code, closed.json()) == (200, {"closed": sid})
    assert mcp_call(gateway, headers, "tools/list").status_code == 404
    assert gateway.client.post("/mcp", content=b"{", headers={**gateway.bearer(sub), "Content-Type": "application/json"}
                               ).json()["error"]["code"] == -32700


def test_mcp_invite_links_leave_public_and_joins_dial_inside(gateway):
    keeper, guest = new_sub(), new_sub()
    keeper_headers, guest_headers = gateway.bearer(keeper), gateway.bearer(guest)
    for headers in (keeper_headers, guest_headers):
        assert mcp_call(gateway, headers, "initialize", {"protocolVersion": "2025-06-18"}).status_code == 200
    group = f"main-{gateway.store.user(keeper).pubkey[:12]}"
    invited = tool(gateway, keeper_headers, "mailbox_invite", {"target": group})
    assert not invited["isError"], invited
    link = invited["structuredContent"]["join_url"]
    assert link.startswith(f"{PUBLIC_ORIGIN}/join/#nm1_")
    _, bundle, _, _ = cli._decode_invite_token(cli._token_from_link(link))
    assert bundle["relay"] == RELAY_PUBLIC and "relay_auth_url" not in bundle and "allow_cleartext" not in bundle

    joined = tool(gateway, guest_headers, "mailbox_join", {"token_or_url": link})
    assert not joined["isError"], joined
    assert (joined["structuredContent"]["status"], joined["structuredContent"]["channel"]) == ("joined", group)
    # The MCP join is the console's: the room is the guest's, sealed with the keeper's declaration.
    kept = gateway.store.room_by_group(guest, group)
    assert kept.joined and joined["structuredContent"]["room"] == kept.slug
    assert gateway.store.room_declaration(kept)["operator_pubkeys"] == [
        bech32.encode(bech32.NPUB, bytes.fromhex(gateway.store.user(keeper).pubkey))]
    held = Trust.load(gateway.provisioner.home_of(guest) / "topics" / f"{group}.toml")
    assert (held.relay, held.relay_auth_url) == (gateway.settings.relay_internal_url, RELAY_PUBLIC)
    assert not tool(gateway, guest_headers, "mailbox_post", {"channel": group, "body": "a guest says hi"})["isError"]

    # The keeper's key is its room's operator, and the bridge hands its MCP clients minting
    # alone (`HOSTED_OPERATOR_ACTS`): the room lists invite and no revoke, a revoke is refused
    # as nostr-mailbox refuses it to any MCP client, and no environment was set to allow it.
    rows = tool(gateway, keeper_headers, "mailbox_list")["structuredContent"]["channels"]
    assert {row["id"]: row.get("capabilities") for row in rows}[group] == ["read", "post", "board", "invite"]
    member = bech32.encode(bech32.NPUB, bytes.fromhex(gateway.store.user(guest).pubkey))
    withheld = tool(gateway, keeper_headers, "mailbox_revoke", {"channel": group, "member": member})
    assert withheld["isError"] and withheld["structuredContent"]["code"] == "operator_refused", withheld
    assert os.environ.get(mcp.ALLOW_OPERATOR_ENV, "0") == "0"

    # The same room over the OpenAPI wire, as a GPT Action calls it.
    read = gateway.client.post("/tools/mailbox_history", json={"channel": group, "headers_only": False},
                               headers=keeper_headers)
    assert read.status_code == 200, read.text
    assert [m["body"] for m in read.json()["messages"]] == ["a guest says hi"]

    # A token for any other relay is not redeemed here: the gateway dials this relay only.
    elsewhere = cli._encode_invite_token(Trust.from_mapping({**bundle, "relay": "wss://elsewhere.example"}), "a-code")
    refused = tool(gateway, guest_headers, "mailbox_join", {"token_or_url": elsewhere})
    assert refused["isError"] and refused["structuredContent"]["code"] == "foreign_relay"
    over_openapi = gateway.client.post("/tools/mailbox_join", json={"token_or_url": elsewhere}, headers=guest_headers)
    assert (over_openapi.status_code, over_openapi.json()["code"]) == (400, "foreign_relay")
    internal = cli._encode_invite_token(Trust.from_mapping({**bundle, "relay": "ws://10.0.0.7:5500",
                                                            "allow_cleartext": True}), "a-code")
    assert tool(gateway, guest_headers, "mailbox_join", {"token_or_url": internal})["structuredContent"]["code"] == \
        "foreign_relay"


def test_openapi_describes_the_tools_a_remote_client_is_offered(gateway):
    doc = gateway.client.get("/openapi.json")
    assert doc.headers["access-control-allow-origin"] == "*"
    doc = doc.json()
    assert (doc["openapi"], doc["servers"]) == ("3.1.0", [{"url": PUBLIC_ORIGIN}])
    assert set(doc["paths"]) == {f"/tools/{name}" for name in mcp.HANDLERS}
    for path, item in doc["paths"].items():
        properties = item["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]
        assert "persona" not in properties, path
        assert not set(properties) & set(mcp.LOCAL_FILE_ARGUMENTS.values()), path
        assert item["post"]["security"][0]["oauth2"][-1] == needed_scope(path.removeprefix("/tools/"), None), path
    flow = doc["components"]["securitySchemes"]["oauth2"]["flows"]["authorizationCode"]
    assert flow["authorizationUrl"] == f"{gateway.issuer.auth_origin}/oauth2/auth"
    assert flow["tokenUrl"] == f"{gateway.issuer.url}/oauth2/token"
    assert gateway.client.post("/tools/mailbox_nothing", headers=gateway.bearer(new_sub())).status_code == 404


def test_the_mcp_event_stream_stays_open_until_its_session_is_deleted(gateway):
    """Over a real uvicorn server: GET /mcp holds a text/event-stream open, and DELETE /mcp
    ends it."""
    with served(create_app(Settings.from_env(gateway.env))) as origin:
        headers = gateway.bearer(new_sub())
        with httpx.Client(headers=AT_RELAY_HOST, base_url=origin, timeout=gateway.settings.relay_timeout_s) as http:
            opened = http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                             "params": {"protocolVersion": "2025-06-18"}},
                               headers={**headers, "Accept": "application/json, text/event-stream"})
            assert opened.status_code == 200, opened.text
            headers = {**headers, "Mcp-Session-Id": opened.headers["mcp-session-id"]}
            with http.stream("GET", "/mcp", headers={**headers, "Accept": "text/event-stream"}) as stream:
                assert stream.status_code == 200 and stream.headers["content-type"].startswith("text/event-stream")
                assert stream.headers["mcp-session-id"] == headers["Mcp-Session-Id"]
                chunks = stream.iter_bytes()
                assert next(chunks).startswith(b": ready.")
                with httpx.Client(headers=AT_RELAY_HOST, base_url=origin, timeout=gateway.settings.relay_timeout_s) as other:
                    assert other.request("DELETE", "/mcp", headers=headers).status_code == 200
                assert b"".join(chunks) == b"", "the stream ends when its session closes"


# ===================================================================== private relays
# A private relay lists one domain and, beside it, one outside address. Every other test in this
# file runs a public gateway (neither list set), with ID and access tokens that carry no
# `email_verified`, so that is the witness that a public relay is unchanged.
PRIVATE = {"ALLOWED_EMAIL_DOMAINS": "work.example", "ALLOWED_EMAILS": "guest@partner.example"}
VOUCHED = {"email_verified": True}


def test_a_private_relays_lists_are_read_strictly_or_the_gateway_does_not_start(tmp_path, issuer):
    env = gateway_env(tmp_path, "ws://127.0.0.1:1", issuer, secp256k1.generate_secret())
    assert not Settings.from_env(env).admission.restricted, "neither list set: a public relay"
    private = Settings.from_env({**env, "ALLOWED_EMAIL_DOMAINS": " Work.Example,\n other.example ",
                                 "ALLOWED_EMAILS": "Guest@Partner.Example  x@y.example"}).admission
    assert (private.restricted, private.domains, private.addresses) == (
        True, frozenset({"work.example", "other.example"}), frozenset({"guest@partner.example", "x@y.example"}))
    assert Settings.from_env({**env, "ALLOWED_EMAILS": "guest@partner.example"}).admission.restricted
    # A list that renders empty stops the gateway: it must not leave a private relay open to all.
    for name, value in (("ALLOWED_EMAIL_DOMAINS", ""), ("ALLOWED_EMAIL_DOMAINS", " , "), ("ALLOWED_EMAILS", " ")):
        with pytest.raises(ConfigError, match=f"{name} is set but lists nothing"):
            Settings.from_env({**env, name: value})
    for domain in ("@work.example", "*.work.example", ".work.example", "work.example.", "work", "wörk.example",
                   "worK.example", "10.0.0.1", "-work.example", "work..example", "https://work.example",
                   "work.example/x", "work_example.com"):
        with pytest.raises(ConfigError, match="ALLOWED_EMAIL_DOMAINS"):
            Settings.from_env({**env, "ALLOWED_EMAIL_DOMAINS": domain})
    for address in ('"q"@work.example', "a@b@work.example", "nobody", "x@[192.0.2.1]", "x@work", "x.@work.example",
                    "x@work.example."):
        with pytest.raises(ConfigError, match="ALLOWED_EMAILS"):
            Settings.from_env({**env, "ALLOWED_EMAILS": address})
    for address in ("ä@work.example", "x@wor\u212a.example", "\u212aate@work.example"):
        with pytest.raises(ConfigError, match="is not ASCII"):
            Settings.from_env({**env, "ALLOWED_EMAILS": address})
    with pytest.raises(ConfigError, match="is not ASCII"):
        Settings.from_env({**env, "ALLOWED_EMAIL_DOMAINS": "work.example\u00a0other.example"})
    for value in ("nan", "inf"):
        with pytest.raises(ConfigError, match="ROOM_STREAM_POLL_SECONDS"):
            Settings.from_env({**env, "ROOM_STREAM_POLL_SECONDS": value})
    # What hosted posts carry: every meta key but machine, which would name the gateway's own pod.
    assert Settings.from_env(env).meta_keys == ("harness", "session_id", "owner", "agent", "workspace")
    assert Settings.from_env({**env, origin.META_KEYS_ENV: "harness session_id"}).meta_keys == ("harness", "session_id")
    for value in ("machine", "harness,machine"):
        with pytest.raises(ConfigError, match=f"{origin.META_KEYS_ENV} names machine"):
            Settings.from_env({**env, origin.META_KEYS_ENV: value})
    with pytest.raises(ConfigError, match="host"):
        Settings.from_env({**env, origin.META_KEYS_ENV: "harness,host"})


def test_a_private_relay_admits_verified_listed_addresses_and_refuses_the_rest_before_provisioning(make_gateway):
    """Through the browser's door: every refusal comes before anything is provisioned (no key,
    no daily signup, no session), and its page says why. The relay has three signups a day,
    and the refusals run first, so the three admitted sign-ins afterwards prove none was taken."""
    gw = make_gateway(MAX_DAILY_SIGNUPS="3", **PRIVATE)
    # Lowercasing would turn KELVIN SIGN into "k": without the ASCII check this would pose as work.example.
    assert "worK.example".lower() == "work.example"
    unlisted, unverified, missing, unreadable = (
        "does not admit addresses at", "admits verified email addresses only", "carried no email address",
        "so it is not admitted")
    refused = [
        ({"email": "mallory@elsewhere.example", **VOUCHED}, unlisted),
        # A listed domain admits that domain alone: no suffix, prefix or subdomain of it.
        ({"email": "mallory@evil-work.example", **VOUCHED}, unlisted),
        ({"email": "mallory@notwork.example", **VOUCHED}, unlisted),
        ({"email": "mallory@work.example.evil.test", **VOUCHED}, unlisted),
        ({"email": "mallory@sub.work.example", **VOUCHED}, unlisted),
        # A listed address admits that address alone, not its domain or a tagged variant.
        ({"email": "other@partner.example", **VOUCHED}, unlisted),
        ({"email": "guest+x@partner.example", **VOUCHED}, unlisted),
        # The provider must vouch for the address, with the JSON value true.
        ({"email": "ada@work.example"}, unverified),
        ({"email": "ada@work.example", "email_verified": False}, unverified),
        ({"email": "ada@work.example", "email_verified": "true"}, unverified),
        ({"email": "ada@work.example", "email_verified": 1}, unverified),
        ({"email": None, **VOUCHED}, missing),
        ({"email": ["ada@work.example"], **VOUCHED}, missing),
        # Anything that cannot be read strictly is refused, not repaired.
        ({"email": "mallory@worK.example", **VOUCHED}, unreadable),
        ({"email": "mallory@wоrk.example", **VOUCHED}, unreadable),        # a Cyrillic о
        ({"email": "mallory@work.example@evil.test", **VOUCHED}, unreadable),
        ({"email": "mallory@evil.test@work.example", **VOUCHED}, unreadable),
        ({"email": '"mallory"@work.example', **VOUCHED}, unreadable),
        ({"email": "mallory@work.example.", **VOUCHED}, unreadable),
        ({"email": "mallory@work.example\n", **VOUCHED}, unreadable),
        ({"email": " mallory@work.example", **VOUCHED}, unreadable),
        ({"email": "mallory@[192.0.2.1]", **VOUCHED}, unreadable),
    ]
    for claims, says in refused:
        sub = new_sub()
        browser_as(gw, None)
        answer = gw.sign_in(sub, **claims)
        assert answer.status_code == 403, (claims, answer.text)
        assert answer.headers["content-security-policy"].startswith("default-src 'none'")
        assert says in FailurePage(answer.text).alert, (claims, answer.text)
        assert gw.store.user(sub) is None, ("nothing is provisioned", claims)
        assert gw.client.get("/api/me").json()["authenticated"] is False, claims
    # Admitted: a verified address at the listed domain, in any case, and the listed address.
    for email in ("ada@work.example", "Grace.Hopper@WORK.Example", "guest@partner.example"):
        browser_as(gw, None)
        signed = gw.sign_in(new_sub(), email=email, **VOUCHED)
        assert (signed.status_code, signed.headers.get("location")) == (302, "/#relay"), (email, signed.text)
        me = gw.client.get("/api/me").json()
        assert (me["authenticated"], me["user"]["email"]) == (True, email)
        assert feed(gw).status_code == 200
        assert say(gw, "main", {"body": f"{email} is in"}).status_code == 201


def test_a_private_relays_sessions_end_when_their_admission_does(make_gateway):
    """A session holds while the address it was admitted with is still admitted and is still
    the account's recorded email: a later refused sign-in, narrower lists, and a cookie from
    before the relay went private each end it."""
    gw = make_gateway(**PRIVATE)
    ada = new_sub()

    def holds(session: str, client: TestClient | None = None) -> bool:
        client = client or gw.client
        client.cookies.clear()
        name = "__Host-cw_session" if client.app.state.settings.admission.restricted else "cw_session"
        client.cookies.set(name, session, domain=RELAY_HOST, path="/")
        return client.get("/api/me").json()["authenticated"]

    def admitted() -> str:
        browser_as(gw, None)
        assert gw.sign_in(ada, email="ada@work.example", **VOUCHED).status_code == 302
        return gw.client.cookies.get("__Host-cw_session")

    # The provider moved the account to an address this relay does not admit, or stopped vouching
    # for it: the refused sign-in, in another browser, ends the session this one holds.
    for later in ({"email": "ada@elsewhere.example", **VOUCHED}, {"email": "ada@work.example"}):
        session = admitted()
        assert holds(session) and feed(gw).status_code == 200
        browser_as(gw, None)
        assert gw.sign_in(ada, **later).status_code == 403
        assert not holds(session), later
        browser_as(gw, session)
        for answer in (feed(gw), say(gw, "main", {"body": "x"}), gw.post_json("/api/invites", {"room": "main"}),
                       gw.post_json("/api/rooms", {"slug": "ops"})):
            assert (answer.status_code, answer.json()["error"]) == (401, "signed_out"), later
    # Admitted again, the account is back, with the same key and room.
    session = admitted()
    assert holds(session) and [r.slug for r in gw.store.rooms(ada)] == ["main"]

    # The gateway restarted with narrower lists: the session they no longer admit is over. The
    # same lists after a restart keep it.
    for lists, kept in (({"ALLOWED_EMAIL_DOMAINS": "other.example"}, False),
                        ({"ALLOWED_EMAIL_DOMAINS": "other.example", "ALLOWED_EMAILS": "ada@work.example"}, True),
                        (PRIVATE, True)):
        env = {k: v for k, v in gw.env.items() if k not in PRIVATE}
        with TestClient(create_app(Settings.from_env({**env, **lists})), base_url=PUBLIC_ORIGIN) as client:
            assert holds(session, client) is kept, lists

    # A session from while the relay was public names no address: a private relay refuses it.
    public = {k: v for k, v in gw.env.items() if k not in PRIVATE}
    with TestClient(create_app(Settings.from_env(public)), base_url=PUBLIC_ORIGIN) as client:
        before = Gateway(client, client.app, public, gw.issuer, gw.relay_server)
        bob = new_sub()
        assert before.sign_in(bob, email="bob@work.example", **VOUCHED).status_code == 302
        older = client.cookies.get("cw_session")
        assert holds(older, client)
    assert not holds(older)


def test_a_private_relays_room_stream_ends_when_its_session_is_revoked(make_gateway):
    """Over a real uvicorn server: a stream checks its session again before each frame it sends,
    a quiet room's keepalive included, so one whose account is refused meanwhile says so in
    `event: error` and ends, though nothing was posted and nothing read the room."""
    gw = make_gateway(**PRIVATE)
    ada = new_sub()
    assert gw.sign_in(ada, email="ada@work.example", **VOUCHED).status_code == 302
    session = gw.client.cookies.get("__Host-cw_session")
    wait = gw.settings.relay_timeout_s
    app = create_app(Settings.from_env({**gw.env, "ROOM_STREAM_POLL_SECONDS": str(4 * wait),
                                        "ROOM_STREAM_KEEPALIVE_SECONDS": "0.3"}))
    with served(app) as base, httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=wait) as http:
        with http.stream("GET", "/api/rooms/main/stream", headers={**CONSOLE, "Cookie": f"__Host-cw_session={session}"}) as stream:
            frames = Frames(stream)
            assert frames.event()[0][0] == "snapshot"
            browser_as(gw, None)
            assert gw.sign_in(ada, email="ada@elsewhere.example", **VOUCHED).status_code == 403
            (event, body, _), _ = frames.event()
            assert (event, body["error"]) == ("error", "signed_out"), body
            assert frames.next() is None, "the stream ends"
        until_unwatched(app, "a revoked stream still watches the room")
        refused = http.get("/api/rooms/main/stream", headers={**CONSOLE, "Cookie": f"__Host-cw_session={session}"})
        assert (refused.status_code, refused.json()["error"]) == (401, "signed_out")


def test_a_private_relays_bearers_need_an_admitted_account_and_provision_nothing(make_gateway):
    """A bearer at /mcp or /tools/* needs its own verified, admitted email, and that email must
    be the recorded email of an account a browser sign-in made. A refusal is a 403 that MCP
    clients can read (CORS), with no challenge, so they do not loop through sign-in again."""
    gw = make_gateway(**PRIVATE)

    def answers(headers: dict) -> list:
        return [mcp_call(gw, headers, "initialize", {"protocolVersion": "2025-06-18"}),
                gw.client.post("/tools/mailbox_list", json={}, headers=headers)]

    def refused(headers: dict, code: str) -> None:
        for answer in answers(headers):
            assert (answer.status_code, answer.json()["error"]) == (403, code), answer.text
            assert answer.headers["access-control-allow-origin"] == "*"
            assert "www-authenticate" not in answer.headers

    # A verified, admitted address with no account: an account begins with a browser sign-in.
    newcomer = new_sub()
    refused(gw.bearer(newcomer, email="newcomer@work.example", **VOUCHED), "sign_in_required")
    refused(gw.bearer(newcomer, ext={"email": "newcomer@work.example", **VOUCHED}), "sign_in_required")
    assert gw.store.user(newcomer) is None, "a bearer provisions nothing on a private relay"
    # A token that fails its checks is still the 401 challenge.
    assert mcp_call(gw, gw.bearer(newcomer, key="stranger"), "initialize").status_code == 401

    ada = new_sub()
    assert gw.sign_in(ada, email="ada@work.example", **VOUCHED).status_code == 302
    gw.client.cookies.clear()
    # The token's own verified email, at the top level or under Hydra's `ext`, in any case.
    for headers in (gw.bearer(ada, email="ada@work.example", **VOUCHED),
                    gw.bearer(ada, ext={"email": "ADA@Work.Example", **VOUCHED}),
                    gw.bearer(ada, email="ada@work.example", **VOUCHED,
                              ext={"email": "ada@work.example", **VOUCHED})):
        for answer in answers(headers):
            assert answer.status_code == 200, answer.text
    for claims, code in (
            ({}, "email_missing"),
            ({"email": "ada@work.example"}, "email_unverified"),
            ({"email": "ada@work.example", "email_verified": "true"}, "email_unverified"),
            ({"ext": {"email": "ada@work.example", "email_verified": False}}, "email_unverified"),
            # A verified flag in one set of claims never vouches for the address in the other.
            ({"email": "ada@work.example", "ext": {"email": "ada@work.example", **VOUCHED}}, "email_unverified"),
            ({**VOUCHED, "ext": {"email": "ada@work.example"}}, "email_unverified"),
            ({"email_verified": False, "ext": {"email": "ada@work.example", **VOUCHED}}, "email_unverified"),
            ({"email": "ada@work.example", **VOUCHED, "ext": {"email_verified": 1}}, "email_unverified"),
            ({"email": "ada@work.example", **VOUCHED, "ext": {"email": "else@outside.example"}}, "email_unverified"),
            ({"email": "ada@work.example.evil.test", **VOUCHED}, "not_admitted"),
            ({"email": "ada@evil-work.example", **VOUCHED}, "not_admitted"),
            ({"email": "ada@worK.example", **VOUCHED}, "email_malformed"),
            ({"email": "ada@evil.test@work.example", **VOUCHED}, "email_malformed"),
            # Admitted, but not the address this account was admitted with.
            ({"email": "grace@work.example", **VOUCHED}, "sign_in_required")):
        refused(gw.bearer(ada, **claims), code)

    # An open MCP session ends with its account's admission. Readmission revives neither the
    # bearer issued before it (the revocation cutoff: a 401 challenge, so the client gets a new
    # token) nor the session opened under the earlier admission (404, so the client initializes).
    bearer = gw.bearer(ada, email="ada@work.example", **VOUCHED)
    opened = mcp_call(gw, bearer, "initialize", {"protocolVersion": "2025-06-18"})
    sid = opened.headers["mcp-session-id"]
    headers = {**bearer, "Mcp-Session-Id": sid}
    assert not tool(gw, headers, "mailbox_post", {"channel": gw.store.room(ada, "main").group_id,
                                                  "body": "from an admitted bearer"})["isError"]
    assert gw.sign_in(ada, email="ada@elsewhere.example", **VOUCHED).status_code == 403
    refused(headers, "sign_in_required")
    gw.client.cookies.clear()
    assert gw.sign_in(ada, email="ada@work.example", **VOUCHED).status_code == 302
    for stale in (mcp_call(gw, headers, "tools/list"), gw.client.post("/tools/mailbox_list", json={}, headers=bearer)):
        assert stale.status_code == 401, stale.text
        assert 'error="invalid_token"' in stale.headers["www-authenticate"]
    past_cutoff(gw, ada)
    fresh = gw.bearer(ada, email="ada@work.example", **VOUCHED)
    assert mcp_call(gw, {**fresh, "Mcp-Session-Id": sid}, "tools/list").status_code == 404
    assert mcp_call(gw, fresh, "initialize", {"protocolVersion": "2025-06-18"}).status_code == 200
    assert gw.client.post("/tools/mailbox_list", json={}, headers=fresh).status_code == 200


def past_cutoff(gw: Gateway, sub: str) -> None:
    """Wait until a token issued now is past `sub`'s revocation cutoff: from the first whole
    second after it, plus the one second the provider's clock may run ahead."""
    until = math.ceil(gw.store.private_user(sub).admission_cutoff) + CLOCK_LEEWAY_S
    time.sleep(max(0.0, until - time.time()))


def test_private_cookies_are_host_bound_and_logout_retires_only_that_session(make_gateway):
    gw = make_gateway(**PRIVATE)
    sub = new_sub()
    browser = Browser(gw.client)
    sessions = []
    for _ in range(2):
        auth = browser.request("GET", "/auth/login")
        code, state = gw.issuer.approve(auth.headers["location"], sub=sub, email="dev@work.example", **VOUCHED)
        path = "/auth/callback?" + urlencode({"code": code, "state": state})
        _, attrs = browser.jar["__Host-cw_oauth"]
        assert attrs["path"] == "/" and "secure" in attrs and "domain" not in attrs
        # A parent-domain cookie cannot supply the private gateway's state.
        unbound = gw.client.get(path, headers={"Cookie": f"cw_oauth={browser.jar['__Host-cw_oauth'][0]}"})
        assert unbound.status_code == 400
        assert browser.request("GET", path, cross_site_navigation=True).status_code == 302
        cookie, attrs = browser.jar["__Host-cw_session"]
        assert attrs["path"] == "/" and "secure" in attrs and "domain" not in attrs
        sessions.append(cookie)
    assert sessions[0] != sessions[1]
    assert browser.request("POST", "/auth/logout", headers=CSRF).status_code == 302
    for cookie, valid in zip(sessions, [True, False], strict=True):
        browser_as(gw, cookie)
        assert gw.client.get("/api/me").json()["authenticated"] is valid
    browser_as(gw, None)
    assert gw.sign_in(sub, email="else@outside.example", **VOUCHED).status_code == 403
    assert gw.sign_in(sub, email="dev@work.example", **VOUCHED).status_code == 302
    for cookie in sessions:
        browser_as(gw, cookie)
        assert not gw.client.get("/api/me").json()["authenticated"]


def test_an_account_with_no_admission_record_starts_its_cutoff_at_its_private_sign_in(make_gateway):
    """A private gateway's bearer needs a completed browser sign-in. An account the gateway holds
    no admission record of starts its revocation cutoff at that sign-in, never at 0: one made
    while the gateway was public (its public bearer stays refused), and one whose withdrawal an
    earlier gateway pruned (a bearer from before the withdrawal stays refused after the
    readmission). A bearer issued after the cutoff is admitted."""
    gw = make_gateway()
    sub, claims = new_sub(), {"email": "dev@work.example", **VOUCHED}
    public = gw.bearer(sub, **claims)
    assert mcp_call(gw, public, "initialize").status_code == 200
    assert gw.store.user(sub).email == claims["email"]
    app = create_app(Settings.from_env({**gw.env, **PRIVATE}))
    with TestClient(app, base_url=PUBLIC_ORIGIN) as client:
        private = Gateway(client, app, gw.env, gw.issuer, gw.relay_server)
        denied = private.client.post("/tools/mailbox_list", json={}, headers=public)
        assert (denied.status_code, denied.json()["error"]) == (403, "sign_in_required")
        assert private.sign_in(sub, **claims).status_code == 302
        assert private.store.private_user(sub).admission_cutoff > 0
        assert private.client.post("/tools/mailbox_list", json={}, headers=public).status_code == 401
        past_cutoff(private, sub)
        before = private.bearer(sub, **claims)
        assert private.client.post("/tools/mailbox_list", json={}, headers=before).status_code == 200

        assert private.sign_in(sub, email="dev@outside.example", **VOUCHED).status_code == 403    # withdrawn
        with sqlite3.connect(Path(gw.env["DATA_DIR"]) / "gateway.db") as db:           # an earlier gateway's prune
            db.execute("DELETE FROM private_admissions WHERE sub = ?", (sub,))
        assert private.sign_in(sub, **claims).status_code == 302                        # readmitted
        assert private.store.private_user(sub).admission_cutoff > 0
        refused = private.client.post("/tools/mailbox_list", json={}, headers=before)
        assert refused.status_code == 401, "a bearer from before the withdrawal"
        past_cutoff(private, sub)
        assert private.client.post("/tools/mailbox_list", json={},
                                   headers=private.bearer(sub, **claims)).status_code == 200


def test_retired_signing_key_is_refused_after_jwks_cache_expires(make_gateway, monkeypatch):
    gw = make_gateway(**PRIVATE)
    sub, claims = new_sub(), {"email": "dev@work.example", **VOUCHED}
    assert gw.sign_in(sub, **claims).status_code == 302
    headers = gw.bearer(sub, **claims)
    assert mcp_call(gw, headers, "tools/list").status_code == 200
    monkeypatch.setitem(gw.issuer.jwks, "keys", [k for k in gw.issuer.jwks["keys"] if k["kid"] != "ec-1"])
    monkeypatch.setattr(JWKSetCache, "is_expired", lambda self: True)
    assert mcp_call(gw, headers, "tools/list").status_code == 401


def test_private_login_cannot_finish_after_a_newer_withdrawal(make_gateway, monkeypatch):
    gw = make_gateway(**PRIVATE)
    sub, claims = new_sub(), {"email": "dev@work.example", **VOUCHED}
    provision = gw.provisioner.ensure_user_provisioned
    started, release = threading.Event(), threading.Event()

    def wait_for_withdrawal(*args, **kwargs):
        user = provision(*args, **kwargs)
        started.set()
        assert release.wait(5)
        return user

    monkeypatch.setattr(gw.provisioner, "ensure_user_provisioned", wait_for_withdrawal)
    with TestClient(create_app(gw.settings), base_url=PUBLIC_ORIGIN) as client, ThreadPoolExecutor(1) as pool:
        other = Gateway(client, client.app, gw.env, gw.issuer, gw.relay_server)
        pending = pool.submit(gw.sign_in, sub, **claims)
        try:
            assert started.wait(5)
            assert mcp_call(other, gw.bearer(sub, **claims), "tools/list").status_code == 403
            assert other.sign_in(sub, email="dev@outside.example", **VOUCHED).status_code == 403
        finally:
            release.set()
        assert pending.result().status_code == 403
    assert not gw.client.get("/api/me").json()["authenticated"]
    assert gw.store.user(sub).email is None
    assert mcp_call(gw, gw.bearer(sub, **claims), "tools/list").status_code == 403


def test_unspent_older_browser_flow_cannot_join_a_later_readmission(make_gateway):
    gw = make_gateway(**PRIVATE)
    sub, claims = new_sub(), {"email": "dev@work.example", **VOUCHED}
    old = Browser(gw.client)
    auth = old.request("GET", "/auth/login")
    code, state = gw.issuer.approve(auth.headers["location"], sub=sub, **claims)
    assert gw.sign_in(sub, email="dev@outside.example", **VOUCHED).status_code == 403
    assert gw.sign_in(sub, **claims).status_code == 302
    assert old.request("GET", "/auth/callback?" + urlencode({"code": code, "state": state})).status_code == 403
    assert "__Host-cw_session" not in old.jar


@pytest.mark.parametrize("stage", ["messages", "initial", "cached", "wake"])
def test_withdrawal_during_room_read_withholds_the_payload(make_gateway, monkeypatch, stage):
    gw = make_gateway(**PRIVATE)
    sub = new_sub()
    assert gw.sign_in(sub, email="dev@work.example", **VOUCHED).status_code == 302
    headers = {**CONSOLE, "Cookie": f"__Host-cw_session={gw.client.cookies.get('__Host-cw_session')}"}
    app = create_app(Settings.from_env({**gw.env, "ROOM_STREAM_POLL_SECONDS": "120"}))
    owner = app.state.provisioner
    wait = gw.settings.relay_timeout_s
    started, release = threading.Event(), threading.Event()
    reads = []
    read_room = owner.read_room

    def read(*args):
        data = read_room(*args)
        reads.append(data)
        if stage != "cached" and (stage != "wake" or len(reads) == 2):
            started.set()
            assert release.wait(wait)
        return data

    monkeypatch.setattr(owner, "read_room", read)
    with served(app) as base, httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=wait) as http, ThreadPoolExecutor(1) as pool:
        url = "/api/rooms/main"
        if stage == "cached":
            assert http.get(f"{url}/messages", headers=headers).status_code == 200
            owned_room = owner.owned_room

            def owned(*args):
                result = owned_room(*args)
                started.set()
                assert release.wait(wait)
                return result

            monkeypatch.setattr(owner, "owned_room", owned)

        def listen():
            with http.stream("GET", f"{url}/stream", headers=headers) as response:
                frames = Frames(response)
                if stage == "wake":
                    assert frames.event()[0][0] == "snapshot"
                    assert http.post(f"{url}/messages", json={"body": "wake"}, headers=headers).status_code == 201
                event, body, _ = frames.event()[0]
                assert (event, body["error"]) == ("error", "signed_out")
                assert frames.next() is None

        pending = (pool.submit(http.get, f"{url}/messages", headers=headers) if stage == "messages"
                   else pool.submit(listen))
        try:
            assert started.wait(wait)
            assert gw.sign_in(sub, email="dev@outside.example", **VOUCHED).status_code == 403
        finally:
            release.set()
        response = pending.result()
        if stage == "messages":
            assert (response.status_code, response.json()["error"]) == (401, "signed_out")
        if stage == "cached":
            assert len(reads) == 1


@pytest.mark.parametrize("route,method", [("/mcp", "rpc"), ("/tools/mailbox_list", "tool")])
def test_withdrawal_during_a_bearer_call_withholds_its_result(make_gateway, monkeypatch, route, method):
    gw = make_gateway(**PRIVATE)
    sub, claims = new_sub(), {"email": "dev@work.example", **VOUCHED}
    assert gw.sign_in(sub, **claims).status_code == 302
    headers = gw.bearer(sub, **claims)
    started, release = threading.Event(), threading.Event()
    call = getattr(Bridge, method)

    def delayed(*args, **kwargs):
        data = call(*args, **kwargs)
        started.set()
        assert release.wait(5)
        return data

    monkeypatch.setattr(Bridge, method, delayed)
    with ThreadPoolExecutor(1) as pool:
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"} if method == "rpc" else {}
        pending = pool.submit(gw.client.post, route, headers=headers, json=body)
        try:
            assert started.wait(5)
            assert gw.sign_in(sub, email="dev@outside.example", **VOUCHED).status_code == 403
            assert gw.sign_in(sub, **claims).status_code == 302
        finally:
            release.set()
        result = pending.result()
    assert (result.status_code, result.json()["error"]) == (403, "sign_in_required")


def test_private_mcp_stream_ends_when_admission_is_withdrawn(make_gateway):
    gw = make_gateway(**PRIVATE)
    sub, claims = new_sub(), {"email": "dev@work.example", **VOUCHED}
    assert gw.sign_in(sub, **claims).status_code == 302
    app = create_app(Settings.from_env({**gw.env, "ROOM_STREAM_POLL_SECONDS": "0.1"}))
    with (
        served(app) as base,
        httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=5) as http,
        http.stream("GET", "/mcp", headers={**gw.bearer(sub, **claims), "Accept": "text/event-stream"}) as response,
    ):
        frames = Frames(response)
        assert frames.next()[0] == ":"
        assert gw.sign_in(sub, email="dev@outside.example", **VOUCHED).status_code == 403
        assert frames.next() is None


def test_pre_post_read_cannot_replace_the_newer_cached_journal(make_gateway, monkeypatch):
    gw = make_gateway(**PRIVATE)
    assert gw.sign_in(new_sub(), email="dev@work.example", **VOUCHED).status_code == 302
    headers = {**CONSOLE, "Cookie": f"__Host-cw_session={gw.client.cookies.get('__Host-cw_session')}"}
    app = create_app(gw.settings)
    read_room = app.state.provisioner.read_room
    started, release = threading.Event(), threading.Event()
    reads = []

    def delayed(*args):
        data = read_room(*args)
        reads.append(data)
        if len(reads) == 1:
            started.set()
            assert release.wait(5)
        return data

    monkeypatch.setattr(app.state.provisioner, "read_room", delayed)
    with served(app) as base, httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=5) as http, ThreadPoolExecutor(1) as pool:
        messages = "/api/rooms/main/messages"
        pending = pool.submit(http.get, messages, headers=headers)
        try:
            assert started.wait(5)
            assert http.post(messages, json={"body": "new"}, headers=headers).status_code == 201
            assert http.get(messages, headers=headers).json()["messages"][0]["body"] == "new"
        finally:
            release.set()
        assert pending.result().json()["messages"] == []
        with http.stream("GET", "/api/rooms/main/stream", headers=headers) as response:
            frame = Frames(response).event()[0]
            assert frame[1]["messages"][0]["body"] == "new"
        assert len(reads) == 2, "the newer completed read supplies the initial snapshot"


# ============================================================ joining a room by invite
def mint(gw: Gateway, keeper: str, room: str = "main") -> dict:
    """A real room invite: the keeper signs in and mints one in the console."""
    browser_as(gw, None)
    assert gw.sign_in(keeper).status_code == 302
    minted = gw.post_json("/api/invites", {"room": room})
    assert minted.status_code == 201, minted.text
    return minted.json()


def reencoded(token: str, *, bundle: dict | None = None, extra: dict | None = None, code: str | None = None) -> str:
    """`token` with parts of its declaration or grant replaced, encoded as nostr-mailbox would."""
    held_code, held_bundle, member, held_extra = cli._decode_invite_token(token)
    return cli._encode_invite_token(Trust.from_mapping({**held_bundle, **(bundle or {})}), code or held_code,
                                    member=member, extra={**held_extra, **(extra or {})})


def join(gw: Gateway, body) -> httpx.Response:
    return gw.post_json("/api/rooms/join", body)


def test_a_room_join_redeems_only_a_typed_room_invite_and_spends_nothing_it_refuses(make_gateway):
    """POST /api/rooms/join reads one thing: an nm1_ room invite (or a join link to one) for this
    relay, this campaign and one canonical group, with a well-formed grant. Every other input is
    refused before anything is sent or written, and the real invite stays unspent: after the
    refusals, it still admits the guest, and the room is recorded with the keeper's declaration."""
    gw = make_gateway()
    keeper, guest = new_sub(), new_sub()
    invite = mint(gw, keeper)
    token, group = invite["token"], invite["group_id"]
    browser_as(gw, None)
    assert gw.sign_in(guest).status_code == 302
    _, bundle, _, extra = cli._decode_invite_token(token)
    epoch_only = {k: v for k, v in extra.items() if k not in ("epochs", "current")}
    refused = [
        # Nothing a command line could take for an option, a file, standard input or a JSON form.
        ({"token": "--code-file=/etc/passwd"}, "invalid_token"),
        ({"token": "--code-file"}, "invalid_token"),
        ({"token": "-"}, "invalid_token"),
        ({"token": json.dumps({"token": token})}, "invalid_token"),
        ({"token": "a-bare-relay-code"}, "invalid_token"),
        ({"token": token + " --code-file=/etc/passwd"}, "invalid_token"),
        ({"token": token + "="}, "invalid_token"),
        ({"token": f"{PUBLIC_ORIGIN}/join/#--code-file=/etc/passwd"}, "invalid_token"),
        ({"token": ["nm1_x"]}, "invalid_argument"),
        ({"token": ""}, "invalid_argument"),
        # One JSON object naming the invite, and nothing beside it.
        ({"token": token, "code_file": "/etc/passwd"}, "invalid_argument"),
        ({"token": token, "token_or_url": token}, "invalid_argument"),
        ([token], "invalid_argument"),
        # This relay, this campaign, no blob server of its own.
        ({"token": reencoded(token, bundle={"relay": "wss://elsewhere.example"})}, "foreign_relay"),
        ({"token": reencoded(token, bundle={"blossom": "https://blobs.example"})}, "foreign_relay"),
        ({"token": reencoded(token, bundle={"campaign": "another-campaign"})}, "foreign_campaign"),
        # A room invite that gives the room's keys, under one group id.
        ({"token": cli._encode_invite_token(Trust.from_mapping(bundle), "a-relay-code")}, "not_a_room_invite"),
        ({"token": cli._encode_invite_token(Trust.from_mapping(bundle), "c",
                                            extra={**epoch_only, "role": "write-only"})}, "write_only_invite"),
        ({"token": reencoded(token, bundle={"group": "another-group"})}, "invalid_token"),
        ({"token": reencoded(token, bundle={"campaign_key": "ab" * 32})}, "invalid_token"),
        # A well-formed grant.
        ({"token": reencoded(token, extra={"current": int(extra["current"]) + 1})}, "invalid_token"),
        ({"token": reencoded(token, extra={"owner": extra["owner"].upper()})}, "invalid_token"),
        ({"token": reencoded(token, extra={"group_code": " "})}, "invalid_token"),
        ({"token": reencoded(token, extra={"epochs": {str(extra["current"]): "not-a-key"}})}, "invalid_token"),
    ]
    for body, code in refused:
        answer = join(gw, body)
        assert (answer.status_code, answer.json()["error"]) == (400, code), (body, answer.text)
        assert [r.slug for r in gw.store.rooms(guest)] == ["main"], body
        assert not (gw.provisioner.home_of(guest) / "topics" / f"{group}.toml").exists(), body

    joined = join(gw, {"token": invite["join_url"]})
    assert joined.status_code == 201, joined.text
    room = gw.store.room_by_group(guest, group)
    assert joined.json()["room"]["slug"] == room.slug and room.joined
    # Two accounts of one gateway hold the same group: its keeper and its member.
    assert gw.store.room_by_group(keeper, group).joined is False
    keeper_npub = bech32.encode(bech32.NPUB, bytes.fromhex(gw.store.user(keeper).pubkey))
    declared = Trust.load(gw.provisioner.home_of(guest) / "topics" / f"{group}.toml")
    assert (declared.group, declared.keyring, declared.campaign) == (group, group, gw.settings.campaign)
    assert [bech32.encode(bech32.NPUB, bytes.fromhex(k)) for k in declared.operator_pubkeys] == [keeper_npub]
    assert feed(gw, room.slug).status_code == 200
    assert say(gw, room.slug, {"body": "the guest is in"}).status_code == 201

    # A room the account already keeps is refused before a fresh invite into it is spent: a
    # third account redeems that same invite afterwards.
    again = mint(gw, keeper)
    browser_as(gw, None)
    assert gw.sign_in(guest).status_code == 302
    twice = join(gw, {"token": again["token"]})
    assert (twice.status_code, twice.json()["error"], twice.json()["room"]) == (409, "room_exists", room.slug)
    browser_as(gw, None)
    assert gw.sign_in(new_sub()).status_code == 302
    assert join(gw, {"token": again["token"]}).status_code == 201


def test_the_room_quota_is_checked_before_an_invite_is_spent(make_gateway):
    """A full account is refused before the relay or the room's keeper is asked anything: the
    same invite then admits an account of another gateway with a room to spare."""
    full = make_gateway(MAX_ROOMS_PER_USER="1")
    keeper, guest = new_sub(), new_sub()
    invite = mint(full, keeper)
    browser_as(full, None)
    assert full.sign_in(guest).status_code == 302
    answer = join(full, {"token": invite["token"]})
    assert (answer.status_code, answer.json()["error"], answer.json()["used"]) == (409, "room_limit", 1)
    assert "not used" in answer.json()["message"]
    assert [r.slug for r in full.store.rooms(guest)] == ["main"]
    assert not keyring_path(full.provisioner.home_of(guest), PERSONA, invite["group_id"]).exists()
    roomy = make_gateway()
    assert roomy.sign_in(new_sub()).status_code == 302
    assert join(roomy, {"token": invite["token"]}).status_code == 201


def test_a_joined_room_keeps_its_keepers_declaration_when_its_home_is_rebuilt(make_gateway, tmp_path):
    """With HOMES_DIR on its own (memory-backed) filesystem, a restart finds no home at all. The
    database rebuilds it: a joined room declares the keeper as its operator, as the invite did,
    never the member, so the member's client still honours the keeper's seals; and the room
    reads and posts as before. Nothing of the homes is written under DATA_DIR."""
    homes = tmp_path / "ram-homes"
    gw = make_gateway(HOMES_DIR=str(homes))
    keeper, guest = new_sub(), new_sub()
    invite = mint(gw, keeper)
    browser_as(gw, None)
    assert gw.sign_in(guest).status_code == 302
    session = gw.client.cookies.get("cw_session")
    assert join(gw, {"token": invite["token"]}).status_code == 201
    home = gw.provisioner.home_of(guest)
    assert home.parent == homes and not (Path(gw.env["DATA_DIR"]) / "homes").exists()
    assert stat.S_IMODE(homes.stat().st_mode) == 0o700
    group, keeper_key = invite["group_id"], gw.store.user(keeper).pubkey
    room = gw.store.room_by_group(guest, group)

    shutil.rmtree(homes)                                # the tmpfs after a restart
    with TestClient(create_app(Settings.from_env(gw.env)), base_url=PUBLIC_ORIGIN) as client:
        restarted = Gateway(client, client.app, gw.env, gw.issuer, gw.relay_server)
        browser_as(restarted, session)
        assert feed(restarted, room.slug).status_code == 200
        assert say(restarted, room.slug, {"body": "after the restart"}).status_code == 201
        declared = Trust.load(home / "topics" / f"{group}.toml")
        assert declared.operator_pubkeys == frozenset({keeper_key})
        assert (declared.relay, declared.relay_auth_url) == (gw.settings.relay_internal_url, RELAY_PUBLIC)
        own = Trust.load(home / "topics" / f"{gw.store.room(guest, 'main').group_id}.toml")
        assert own.operator_pubkeys == frozenset({gw.store.user(guest).pubkey}), "a created room: its maker"
        assert keyring_path(home, PERSONA, group).read_text() == gw.store.room_keyring(room)
        assert [m["body"] for m in feed(restarted, room.slug).json()["messages"]] == ["after the restart"]


def test_rooms_written_before_per_owner_groups_are_migrated_in_place(tmp_path):
    """A database whose rooms made group_id unique across all accounts is rebuilt in place:
    every row kept, its keyring still opening, and two accounts may then hold one group, while
    one account still holds a group once. Migrating again changes nothing."""
    key = os.urandom(32)
    sealer, path = Sealer(key), tmp_path / "gateway.db"
    legacy = sqlite3.connect(path)
    legacy.executescript("""
        CREATE TABLE users (sub TEXT PRIMARY KEY, email TEXT, name TEXT, pubkey TEXT NOT NULL UNIQUE,
            encrypted_nsec BLOB NOT NULL, encrypted_campaign_key BLOB NOT NULL, joined_relay_at INTEGER,
            created_at INTEGER NOT NULL, last_login_at INTEGER NOT NULL);
        CREATE TABLE rooms (id INTEGER PRIMARY KEY AUTOINCREMENT, owner_sub TEXT NOT NULL REFERENCES users(sub),
            slug TEXT NOT NULL, group_id TEXT NOT NULL UNIQUE, encrypted_keyring BLOB NOT NULL,
            created_at INTEGER NOT NULL, UNIQUE (owner_sub, slug));""")
    for sub, pubkey in (("keeper", "aa" * 32), ("member", "bb" * 32)):
        legacy.execute("INSERT INTO users VALUES (?, NULL, NULL, ?, x'00', x'00', 1, 1, 1)", (sub, pubkey))
    legacy.execute("INSERT INTO rooms (id, owner_sub, slug, group_id, encrypted_keyring, created_at) "
                   "VALUES (7, 'keeper', 'main', 'main-aaaaaaaaaaaa', ?, 5)",
                   (sealer.seal(b'{"ring": 1}', Sealer.aad("keyring", "keeper", "main-aaaaaaaaaaaa")),))
    legacy.commit()
    legacy.close()

    store = Store(path, sealer)
    for _ in range(2):
        store.migrate()
        (room,) = store.rooms("keeper")
        assert (room.slug, room.group_id, room.created_at, room.joined) == ("main", "main-aaaaaaaaaaaa", 5, False)
        assert store.room_keyring(room) == '{"ring": 1}'
    declaration = {"group": room.group_id, "keyring": room.group_id, "operator_pubkeys": ["npub-of-keeper"]}
    joined = store.insert_room("member", "main-aaaaaaaaaaaa", room.group_id, '{"ring": 2}', 9,
                               declaration=declaration)
    assert joined.joined and store.room_declaration(joined) == declaration and store.room_declaration(room) is None
    assert store.room_keyring(room) == '{"ring": 1}' and store.room_keyring(joined) == '{"ring": 2}'
    with pytest.raises(sqlite3.IntegrityError):
        store.insert_room("member", "again", room.group_id, "{}", 10)
    # A sealed declaration moved to another account's row does not open.
    with sqlite3.connect(path) as db:
        db.execute("UPDATE rooms SET encrypted_declaration = (SELECT encrypted_declaration FROM rooms "
                   "WHERE owner_sub = 'member'), origin = 'joined' WHERE owner_sub = 'keeper'")
    with pytest.raises(SealError):
        store.room_declaration(room)
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT id FROM rooms WHERE owner_sub = 'keeper'").fetchone() == (7,)


def test_a_stale_keyring_written_over_a_rotation_is_never_sealed_and_is_put_back(gateway):
    """A session that loaded a room's ring before a rotation and saved it after (what an
    unserialized key sync would do) rolls the ring back to an epoch a removed member may hold.
    The next step under the account's lock refuses to seal that ring and writes the sealed,
    rotated one back, so the console's next post goes out under the new epoch."""
    keeper = new_sub()
    assert gateway.sign_in(keeper).status_code == 302
    user, room = gateway.store.user(keeper), gateway.store.room(keeper, "main")
    ring = keyring_path(gateway.provisioner.home_of(keeper), PERSONA, room.group_id)
    before = ring.read_text()
    assert sorted(json.loads(before)["epochs"]) == ["1"]
    rotated = tool(gateway, gateway.bearer(keeper), "mailbox_invite", {"target": room.group_id, "history": "from-now"})
    assert not rotated["isError"], rotated
    sealed = gateway.store.room_keyring(room)
    assert sorted(json.loads(sealed)["epochs"]) == ["1", "2"] and ring.read_text() == sealed

    ring.write_text(before)                                 # the stale session's save
    gateway.provisioner.ensure_home(user)
    assert ring.read_text() == sealed == gateway.store.room_keyring(room)
    # A browser read under the lock does the same (its key sync may then add what it fetched).
    ring.write_text(before)
    assert feed(gateway).status_code == 200
    assert ring.read_text() == gateway.store.room_keyring(room)
    assert ring_covers(ring.read_text(), sealed) and not ring_covers(before, ring.read_text())
    assert say(gateway, "main", {"body": "under the new epoch"}).status_code == 201
    assert json.loads(ring.read_text())["current"] == 2


# ============================================================ bearers, sign-out and caps
def test_a_private_gateways_bearer_names_its_mcp_resource_alone_and_when_it_was_issued(make_gateway):
    """RFC 9728 metadata and the browser's own request name PUBLIC_ORIGIN/mcp: on a private
    gateway an access token must name that, and nothing else, and carry `iat`, which its
    revocation cutoff reads. A public gateway still takes the bare origin as well."""
    gw = make_gateway(**PRIVATE)
    verifier, issuer = Verifier(gw.settings), gw.issuer
    assert verifier.access_token(issuer.access_token("someone", aud=[MCP_URL]), base=PUBLIC_ORIGIN).sub == "someone"
    assert verifier.access_token(issuer.access_token("someone", aud=MCP_URL), base=PUBLIC_ORIGIN).issued_at is not None
    for aud in ([PUBLIC_ORIGIN], PUBLIC_ORIGIN, [PUBLIC_ORIGIN, MCP_URL], [MCP_URL, "https://other.example"]):
        with pytest.raises(InvalidAudienceError):
            verifier.access_token(issuer.access_token("someone", aud=aud), base=PUBLIC_ORIGIN)
    now = int(time.time())
    undated = issuer.sign({"iss": issuer.url, "sub": "someone", "aud": [MCP_URL], "exp": now + 60}, key="ec")
    with pytest.raises(MissingRequiredClaimError):
        verifier.access_token(undated, base=PUBLIC_ORIGIN)
    ada = new_sub()
    assert gw.sign_in(ada, email="ada@work.example", **VOUCHED).status_code == 302
    origin_only = {"Authorization": "Bearer " + issuer.access_token(ada, aud=[PUBLIC_ORIGIN], email="ada@work.example",
                                                                    **VOUCHED)}
    assert mcp_call(gw, origin_only, "tools/list").status_code == 401
    public = Settings.from_env({k: v for k, v in gw.env.items() if k not in PRIVATE})
    assert Verifier(public).access_token(issuer.access_token("x", aud=[PUBLIC_ORIGIN]), base=PUBLIC_ORIGIN).sub == "x"


def test_sign_out_is_a_same_origin_post_and_a_get_only_asks(make_gateway):
    """A cross-site page can send a browser to GET /auth/logout with its Lax cookie: that shows
    a page whose button posts the sign-out, and ends nothing. POST from another origin is
    refused; POST from the console ends that browser's session."""
    gw = make_gateway(**PRIVATE)
    browser = Browser(gw.client)
    auth = browser.request("GET", "/auth/login")
    code, state = gw.issuer.approve(auth.headers["location"], sub=new_sub(), email="dev@work.example", **VOUCHED)
    assert browser.request("GET", "/auth/callback?" + urlencode({"code": code, "state": state}),
                           cross_site_navigation=True).status_code == 302
    asked = browser.request("GET", "/auth/logout", cross_site_navigation=True)
    assert asked.status_code == 200 and asked.headers["content-type"].startswith("text/html")
    # Under `no-referrer` a browser posts the page's form with `Origin: null`, which same_site
    # refuses: the page sends its origin to this origin alone. Every other answer sends none.
    # (A real Chromium posting the form is not run here: a coverage hole.)
    assert asked.headers["referrer-policy"] == "same-origin"
    assert gw.client.get("/healthz").headers["referrer-policy"] == "no-referrer"
    assert asked.headers["content-security-policy"].startswith("default-src 'none'")
    assert "form-action 'self'" in asked.headers["content-security-policy"]
    assert '<form method="post" action="/auth/logout">' in asked.text and "<script" not in asked.text
    session = browser.jar["__Host-cw_session"][0]
    browser_as(gw, session)
    assert gw.client.get("/api/me").json()["authenticated"] is True, "visiting the page signs nobody out"
    assert gw.client.post("/auth/logout", headers={"Origin": "https://attacker.example"}).status_code == 403
    assert gw.client.get("/api/me").json()["authenticated"] is True
    assert gw.client.post("/auth/logout", headers={"Origin": PUBLIC_ORIGIN}, follow_redirects=False).status_code == 302
    browser_as(gw, session)
    assert gw.client.get("/api/me").json()["authenticated"] is False


def test_an_account_past_its_room_stream_cap_ends_its_oldest_stream(make_gateway):
    """Over a real uvicorn server: with MAX_ROOM_STREAMS_PER_USER=1, a second stream of the same
    account ends the first, which says why (`stream_replaced`, with the cap) and closes; the
    newest keeps streaming. Another account's streams are its own."""
    gw = make_gateway(MAX_ROOM_STREAMS_PER_USER="1")
    ada, bob = new_sub(), new_sub()
    sessions = {}
    for sub in (ada, bob):
        browser_as(gw, None)
        assert gw.sign_in(sub).status_code == 302
        sessions[sub] = gw.client.cookies.get("cw_session")
    wait = gw.settings.relay_timeout_s
    app = create_app(Settings.from_env({**gw.env, "ROOM_STREAM_POLL_SECONDS": "120",
                                        "ROOM_STREAM_KEEPALIVE_SECONDS": str(4 * wait)}))
    with served(app) as base, httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=wait) as http:
        with room_stream(http, "/api/rooms/main/stream", sessions[ada]) as first, \
                room_stream(http, "/api/rooms/main/stream", sessions[bob]) as other:
            oldest, bobs = Frames(first), Frames(other)
            assert oldest.event()[0][0] == "snapshot" and bobs.event()[0][0] == "snapshot"
            with room_stream(http, "/api/rooms/main/stream", sessions[ada]) as second:
                newest = Frames(second)
                assert newest.event()[0][0] == "snapshot"
                (event, body, _), _ = oldest.event()
                assert (event, body["error"]) == ("error", "stream_replaced")
                assert "1 of 1" in body["message"] and "MAX_ROOM_STREAMS_PER_USER" in body["message"]
                assert oldest.next() is None, "the oldest stream ends"
                assert [len(held) for held in app.state.room_slots.held.values()] == [1, 1]
        until_unwatched(app, "every stream still watches the room")
        assert app.state.room_slots.held == {}


def test_an_account_past_its_mcp_session_cap_loses_its_least_recently_used_session(make_gateway, monkeypatch):
    """With MAX_MCP_SESSIONS_PER_USER=2, a third initialize closes the least recently used of
    the account's sessions (404 afterwards), not the one it just used. A session also ends once
    the newest bearer that used it has expired: a fresh token then finds it gone."""
    gw = make_gateway(MAX_MCP_SESSIONS_PER_USER="2")
    sub = new_sub()
    headers = gw.bearer(sub)

    def opened() -> str:
        answer = mcp_call(gw, headers, "initialize", {"protocolVersion": "2025-06-18"})
        assert answer.status_code == 200, answer.text
        return answer.headers["mcp-session-id"]

    def answers(sid: str) -> int:
        return mcp_call(gw, {**gw.bearer(sub), "Mcp-Session-Id": sid}, "tools/list").status_code

    first, second = opened(), opened()
    assert answers(first) == 200                        # `second` is now the least recently used
    third = opened()
    assert (answers(first), answers(second), answers(third)) == (200, 404, 200)
    gone = mcp_call(gw, {**headers, "Mcp-Session-Id": second}, "tools/list").json()["error"]["message"]
    assert "MAX_MCP_SESSIONS_PER_USER" in gone
    sessions = gw.app.state.sessions
    assert sessions.held(sub) == 2
    later = time.time() + 3600 + 2 * CLOCK_LEEWAY_S        # past the 3600 s bearers that used them
    monkeypatch.setattr(sessions, "clock", lambda: later)
    assert answers(first) == 404 and sessions.held(sub) == 1


def test_an_account_past_its_mcp_session_cap_ends_its_oldest_mcp_stream(make_gateway):
    """Over a real uvicorn server: GET /mcp streams count against the same per-account cap, and
    one more ends the oldest."""
    gw = make_gateway(MAX_MCP_SESSIONS_PER_USER="1")
    headers = {**gw.bearer(new_sub()), "Accept": "text/event-stream"}
    app = create_app(Settings.from_env(gw.env))
    with (
        served(app) as base,
        httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=gw.settings.relay_timeout_s) as http,
        http.stream("GET", "/mcp", headers=headers) as first,
    ):
        oldest = Frames(first)
        assert oldest.next()[0] == ":"
        with http.stream("GET", "/mcp", headers=headers) as second:
            assert Frames(second).next()[0] == ":"
            assert oldest.next() is None, "the oldest GET /mcp stream ends"


def test_only_a_post_that_landed_in_a_room_the_account_keeps_wakes_its_streams(gateway, monkeypatch):
    """A refused or failed post changed nothing: it wakes no stream and drops no cached read,
    whoever names the room. A post that landed wakes the room's streams, over /mcp and /tools
    alike; one into a channel the account keeps no room for wakes none."""
    keeper, stranger = new_sub(), new_sub()
    assert gateway.sign_in(keeper).status_code == 302
    group = gateway.store.room(keeper, "main").group_id
    woken = []
    monkeypatch.setattr(gateway.app.state.room_watch, "wrote", woken.append)
    for headers in (gateway.bearer(stranger), gateway.bearer(keeper)):
        failed = tool(gateway, headers, "mailbox_post", {"channel": group, "body": "x", "files": ["/etc/passwd"]})
        assert failed["isError"]
    assert tool(gateway, gateway.bearer(stranger), "mailbox_post", {"channel": group, "body": "not in"})["isError"]
    refused = gateway.client.post("/tools/mailbox_post", json={"channel": group, "body": "not in"},
                                  headers=gateway.bearer(stranger))
    assert refused.status_code >= 400
    batch = gateway.client.post("/mcp", headers={**gateway.bearer(stranger), "Accept": "application/json"}, json=[
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "mailbox_post", "arguments": {"channel": group, "body": "not in"}}},
        {"jsonrpc": "2.0", "method": "tools/call",
         "params": {"name": "mailbox_post", "arguments": {"channel": group, "body": "a notification"}}}])
    assert batch.status_code == 200 and batch.json()[0]["result"]["isError"]
    assert woken == [], "nothing landed in a room the poster keeps"
    assert not tool(gateway, gateway.bearer(keeper), "mailbox_post", {"channel": group, "body": "landed"})["isError"]
    assert woken == [group]
    landed = gateway.client.post("/tools/mailbox_post", json={"channel": group, "body": "again"},
                                 headers=gateway.bearer(keeper))
    assert landed.status_code == 200, landed.text
    assert woken == [group, group]
    # A retry nostr-mailbox answers `duplicate` posted nothing new: over /mcp, /tools and the
    # console alike, it wakes no stream and drops no cached read. (A retry is the same message
    # from the same client: over /mcp, one session.)
    opened = mcp_call(gateway, gateway.bearer(keeper), "initialize", {"protocolVersion": "2025-06-18"})
    assert opened.status_code == 200, opened.text
    session = {**gateway.bearer(keeper), "Mcp-Session-Id": opened.headers["mcp-session-id"]}
    once = {"channel": group, "body": "once", "request_id": secrets.token_hex(16)}
    assert tool(gateway, session, "mailbox_post", once)["structuredContent"]["status"] == "posted"
    assert woken == [group] * 3
    assert tool(gateway, session, "mailbox_post", once)["structuredContent"]["status"] == "duplicate"
    assert woken == [group] * 3
    action = {**once, "request_id": secrets.token_hex(16)}
    for status, code in (("posted", 200), ("duplicate", 200)):
        answered = gateway.client.post("/tools/mailbox_post", json=action, headers=gateway.bearer(keeper))
        assert (answered.status_code, answered.json()["status"]) == (code, status), answered.text
    assert woken == [group] * 4
    console = {"body": "from the console", "request_id": secrets.token_hex(16)}
    assert say(gateway, "main", console).status_code == 201 and woken == [group] * 5
    again = say(gateway, "main", console)
    assert (again.status_code, again.json()["status"]) == (200, "duplicate")
    assert woken == [group] * 5
    # A post that names the room as a person does (`#main`, `main`), as `bus`, or not at all,
    # lands in #main and wakes it by its group, over /mcp and /tools alike.
    for named in ({"channel": "#main"}, {"channel": "main"}, {"channel": "bus"}, {}):
        said = tool(gateway, gateway.bearer(keeper), "mailbox_post", {**named, "body": f"named {named}"})
        assert (said["isError"], said["structuredContent"]["channel"]) == (False, group), said
    over_tools = gateway.client.post("/tools/mailbox_post", json={"body": "unnamed"}, headers=gateway.bearer(keeper))
    assert (over_tools.status_code, over_tools.json()["channel"]) == (200, group), over_tools.text
    assert woken == [group] * 10


# ================================================================ re-audit regressions
def test_a_batch_inside_a_batch_is_refused_and_runs_no_tool(make_gateway):
    """JSON-RPC 2.0 batches hold requests. A batch inside one would reach nostr-mailbox's own
    dispatcher whole, which runs its tool calls past every check of the bridge: a mailbox_join
    of the CLI's JSON-wrapped invite (which the gateway never redeems), a post outside the
    account's lock. It is answered as an invalid request and runs nothing: the room gets no
    message and the invite stays unspent, while the batch's other requests are answered."""
    gw = make_gateway()
    keeper, guest = new_sub(), new_sub()
    invite = mint(gw, keeper)
    browser_as(gw, None)
    assert gw.sign_in(guest).status_code == 302
    own = gw.store.room(guest, "main").group_id
    nested = [[{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                   "name": "mailbox_join", "arguments": {"token_or_url": json.dumps({"token": invite["token"]})}}},
               {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                   "name": "mailbox_post", "arguments": {"channel": own, "body": "from inside a nested batch"}}}],
              {"jsonrpc": "2.0", "id": 3, "method": "ping"}]
    answer = gw.client.post("/mcp", json=nested, headers={**gw.bearer(guest), "Accept": "application/json"})
    assert answer.status_code == 200, answer.text
    refused, pong = answer.json()
    assert (refused["id"], refused["error"]["code"]) == (None, -32600)
    assert pong == {"jsonrpc": "2.0", "id": 3, "result": {}}
    assert feed(gw).json()["messages"] == [], "the nested post did not run"
    assert gw.store.room_by_group(guest, invite["group_id"]) is None
    assert not (gw.provisioner.home_of(guest) / "topics" / f"{invite['group_id']}.toml").exists()
    browser_as(gw, None)
    assert gw.sign_in(new_sub()).status_code == 302
    assert join(gw, {"token": invite["token"]}).status_code == 201, "the invite was not spent"


def test_a_readmission_long_after_a_withdrawal_still_refuses_the_bearers_from_before_it(make_gateway):
    """A withdrawal's record outlives every sign-in flow that predates it. Its revocation cutoff
    must outlive them too: a readmission after that (here OIDC_STATE_TTL_SECONDS=2, and another
    person's sign-in prunes what has expired) starts from a new cutoff, never from 0, so a bearer
    issued before the withdrawal stays refused while a new one is admitted."""
    ttl = 2.0
    gw = make_gateway(**PRIVATE, OIDC_STATE_TTL_SECONDS=str(ttl))
    sub, claims = new_sub(), {"email": "dev@work.example", **VOUCHED}
    assert gw.sign_in(sub, **claims).status_code == 302
    before = gw.bearer(sub, **claims)
    assert mcp_call(gw, before, "tools/list").status_code == 200
    assert gw.sign_in(sub, email="dev@outside.example", **VOUCHED).status_code == 403    # withdrawn
    time.sleep(ttl + 0.2)                               # every flow from before the withdrawal has expired
    assert gw.sign_in(new_sub(), email="someone@outside.example", **VOUCHED).status_code == 403
    assert gw.sign_in(sub, **claims).status_code == 302                                    # readmitted
    with sqlite3.connect(Path(gw.env["DATA_DIR"]) / "gateway.db") as db:
        (cutoff,) = db.execute("SELECT valid_after FROM private_admissions WHERE sub = ?", (sub,)).fetchone()
    assert cutoff > 0
    assert mcp_call(gw, before, "tools/list").status_code == 401, "a bearer from before the withdrawal"
    time.sleep(math.ceil(cutoff) + CLOCK_LEEWAY_S - time.time())
    assert mcp_call(gw, gw.bearer(sub, **claims), "tools/list").status_code == 200


def test_a_long_poll_that_syncs_keys_across_a_rotation_never_rolls_it_back(gateway, monkeypatch):
    """A long poll runs without the account's lock. Its session loads the room's ring, syncs
    the keys delivered since (here a gift wrap it has not seen) and saves the ring. Forced
    here to save after a rotation wrote the new ring but before the rotation sealed it (the
    real functions, with barriers between them), that save lands in the poll's disposable
    copy of the home, never in the live one: the rotation is sealed, the live ring is the
    sealed one, the next post goes out under the new epoch, and the copy is gone."""
    keeper = new_sub()
    assert gateway.sign_in(keeper).status_code == 302
    user, room = gateway.store.user(keeper), gateway.store.room(keeper, "main")
    live = keyring_path(gateway.provisioner.home_of(keeper), PERSONA, room.group_id)
    bearer, wait = gateway.bearer(keeper), gateway.settings.relay_timeout_s
    with relay_client(gateway.relay_server, bytes.fromhex(gateway.env["GATEWAY_NSEC"])) as relay:
        signer = LocalSigner(bytes.fromhex(gateway.env["GATEWAY_NSEC"]))
        relay.publish(giftwrap.wrap(signer, user.pubkey, 14, [], "not an epoch key", created_at=int(time.time())))
    saving, release, saved = threading.Event(), threading.Event(), threading.Event()
    save, snapshot, counted = KeyRing.save, Provisioner.snapshot, []

    def polls_save(ring):
        if ring.name == room.group_id and not saving.is_set():         # the long poll's key sync
            saving.set()
            assert release.wait(wait)
            save(ring)
            saved.set()
            return
        save(ring)

    def rotations_seal(self, whose):
        if saving.is_set() and not saved.is_set():
            counted.append(whose)
            if len(counted) == 2:                       # the rotation's own, once it wrote the new ring
                release.set()
                assert saved.wait(wait)
        return snapshot(self, whose)

    monkeypatch.setattr(KeyRing, "save", polls_save)
    monkeypatch.setattr(Provisioner, "snapshot", rotations_seal)
    with ThreadPoolExecutor(1) as pool:
        polling = pool.submit(gateway.client.post, "/tools/mailbox_watch", headers=bearer,
                              json={"channel": room.group_id, "wait_seconds": 1})
        assert saving.wait(wait), "the long poll's key sync saved no ring"
        rotated = tool(gateway, bearer, "mailbox_invite", {"target": room.group_id, "history": "from-now"})
        assert not rotated["isError"], rotated
        polled = polling.result()
    assert polled.status_code == 200, polled.text
    sealed = gateway.store.room_keyring(room)
    assert sorted(json.loads(sealed)["epochs"]) == ["1", "2"], "the rotation was rolled back"
    assert live.read_text() == sealed
    assert list((gateway.settings.homes_dir / ".waits").iterdir()) == []
    assert say(gateway, "main", {"body": "under the new epoch"}).status_code == 201
    assert json.loads(live.read_text())["current"] == 2


def _legacy_rooms(db_path: Path) -> None:
    """Rewrite a gateway's rooms table as the first gateway wrote it: group_id unique, no
    declarations, no origin."""
    with sqlite3.connect(db_path) as db:
        db.executescript("""
            CREATE TABLE rooms_legacy (id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_sub TEXT NOT NULL REFERENCES users(sub), slug TEXT NOT NULL, group_id TEXT NOT NULL UNIQUE,
                encrypted_keyring BLOB NOT NULL, created_at INTEGER NOT NULL, UNIQUE (owner_sub, slug));
            INSERT INTO rooms_legacy SELECT id, owner_sub, slug, group_id, encrypted_keyring, created_at FROM rooms;
            DROP TABLE rooms;
            ALTER TABLE rooms_legacy RENAME TO rooms;""")


def test_legacy_joined_rooms_keep_their_keepers_declaration_through_the_migration(make_gateway, tmp_path):
    """A room joined before declarations were kept migrates as `legacy`, never as a room the
    member created. Its declaration is read back from the home that holds it (here the old
    DATA_DIR/homes, after HOMES_DIR moved the homes), sealed, and written into the new home with
    the keeper as operator, and the room reads and posts. A legacy room no home declares is
    left undeclared: nothing names the member its operator. A created room stays the member's."""
    keeper_gw, gw = make_gateway(), make_gateway()
    keeper, guest = new_sub(), new_sub()
    invite = mint(keeper_gw, keeper)
    assert keeper_gw.post_json("/api/rooms", {"slug": "ops"}).status_code == 201
    lost_invite = mint(keeper_gw, keeper, "ops")
    group, lost = invite["group_id"], lost_invite["group_id"]
    keeper_key = keeper_gw.store.user(keeper).pubkey
    assert gw.sign_in(guest).status_code == 302
    session = gw.client.cookies.get("cw_session")
    for token in (invite["token"], lost_invite["token"]):
        assert join(gw, {"token": token}).status_code == 201
    old_home = gw.provisioner.home_of(guest)
    (old_home / "topics" / f"{lost}.toml").unlink()
    _legacy_rooms(Path(gw.env["DATA_DIR"]) / "gateway.db")

    env = {**gw.env, "HOMES_DIR": str(tmp_path / "moved-homes")}
    with TestClient(create_app(Settings.from_env(env)), base_url=PUBLIC_ORIGIN) as client:
        moved = Gateway(client, client.app, env, gw.issuer, gw.relay_server)
        origins = {r.group_id: r.origin for r in moved.store.rooms(guest)}
        own = moved.store.room(guest, "main")
        assert origins == {own.group_id: "created", group: "legacy", lost: "legacy"}
        browser_as(moved, session)
        slug = moved.store.room_by_group(guest, group).slug
        assert feed(moved, slug).status_code == 200
        home = moved.provisioner.home_of(guest)
        assert home.parent == tmp_path / "moved-homes"
        assert Trust.load(home / "topics" / f"{group}.toml").operator_pubkeys == frozenset({keeper_key})
        room = moved.store.room_by_group(guest, group)
        assert room.origin == "joined"
        assert Trust.from_mapping(moved.store.room_declaration(room)).operator_pubkeys == frozenset({keeper_key})
        assert say(moved, slug, {"body": "after the migration"}).status_code == 201
        assert not (home / "topics" / f"{lost}.toml").exists(), "no declaration is invented for it"
        assert moved.store.room_by_group(guest, lost).origin == "legacy"
        assert Trust.load(home / "topics" / f"{own.group_id}.toml").operator_pubkeys == frozenset(
            {moved.store.user(guest).pubkey})


def test_a_room_a_home_holds_but_the_database_does_not_is_recorded_and_counted(make_gateway):
    """Before joins were recorded, an MCP client's mailbox_join (nostr-mailbox's own join, in the
    hosted home) left a room in the home alone: MCP could post there while the gateway counted
    no room and sealed no key. The next time the home is written, the room is recorded with the
    declaration and keyring the home holds, counts against the quota, and the console reads it."""
    keeper_gw, gw = make_gateway(), make_gateway()
    keeper, guest = new_sub(), new_sub()
    invite = mint(keeper_gw, keeper)
    group, keeper_key = invite["group_id"], keeper_gw.store.user(keeper).pubkey
    assert gw.sign_in(guest).status_code == 302
    home = gw.provisioner.home_of(guest)
    token = gw.provisioner.tokens.inbound_token(gw.provisioner.tokens.room_invite(invite["token"]))
    nostr_mailbox_cli(home, "--identity", PERSONA, "join", "--", token)
    assert gw.store.room_by_group(guest, group) is None and (home / "topics" / f"{group}.toml").is_file()
    gw.provisioner.ensure_home(gw.store.user(guest))
    room = gw.store.room_by_group(guest, group)
    assert room is not None and room.origin == "joined" and not room.pending
    assert Trust.from_mapping(gw.store.room_declaration(room)).operator_pubkeys == frozenset({keeper_key})
    assert gw.store.room_keyring(room) == keyring_path(home, PERSONA, group).read_text()
    assert gw.provisioner.quotas(guest).rooms_used == 2
    assert feed(gw, room.slug).status_code == 200


def test_a_join_is_reserved_before_it_runs_and_recorded_however_it_ends(make_gateway, monkeypatch):
    """The room is reserved, counted against the quota, before nostr-mailbox's join runs. A join
    that fails after the room landed in the home (here its keyring backup to the relay) is
    still recorded, with the declaration and keyring the home holds, so MCP never finds a room
    the gateway does not count or seal. A join that left nothing (a spent invite) gives its
    reservation back."""
    keeper_gw, gw = make_gateway(), make_gateway()
    keeper, guest = new_sub(), new_sub()
    invite = mint(keeper_gw, keeper)
    group, keeper_key = invite["group_id"], keeper_gw.store.user(keeper).pubkey
    assert gw.sign_in(guest).status_code == 302
    redeem, backup, during = Provisioner._redeem, keyrings.backup, []

    def redeeming(self, home, room_invite, *, member):
        during.append((self.store.room_by_group(guest, group), self.quotas(guest).rooms_used))
        return redeem(self, home, room_invite, member=member)

    def backup_fails(*args, **kwargs):
        raise RelayError("the relay went away during the keyring backup")

    monkeypatch.setattr(Provisioner, "_redeem", redeeming)
    monkeypatch.setattr(keyrings, "backup", backup_fails)
    failed = join(gw, {"token": invite["token"]})
    monkeypatch.setattr(keyrings, "backup", backup)
    assert (failed.status_code, failed.json()["error"]) == (502, "relay_unavailable"), failed.text
    ((reserved, used),) = during
    assert reserved is not None and reserved.pending and used == 2, "reserved and counted before the join ran"
    room = gw.store.room_by_group(guest, group)
    assert room is not None and room.joined and not room.pending
    assert Trust.from_mapping(gw.store.room_declaration(room)).operator_pubkeys == frozenset({keeper_key})
    assert gw.store.room_keyring(room) == keyring_path(gw.provisioner.home_of(guest), PERSONA, group).read_text()
    assert gw.provisioner.quotas(guest).rooms_used == 2
    assert feed(gw, room.slug).status_code == 200

    other = new_sub()
    browser_as(gw, None)
    assert gw.sign_in(other).status_code == 302
    assert join(gw, {"token": invite["token"]}).status_code >= 400, "a spent invite"
    assert gw.store.room_by_group(other, group) is None and gw.provisioner.quotas(other).rooms_used == 1


def test_no_room_is_named_bus_which_mcp_reads_as_the_campaign_bus(make_gateway):
    """`mailbox_post channel=bus` posts to the account's own campaign, so a room whose group is
    `bus` would be read by the console in one place and written by its composer to another. An
    invite into such a room is refused before anything is spent, from the console and over MCP,
    and no room is created by that name."""
    gw = make_gateway()
    keeper, guest = new_sub(), new_sub()
    invite = mint(gw, keeper)
    browser_as(gw, None)
    assert gw.sign_in(guest).status_code == 302
    bus = reencoded(invite["token"], bundle={"group": "bus", "keyring": "bus"}, extra={"topic": "bus"})
    answer = join(gw, {"token": bus})
    assert (answer.status_code, answer.json()["error"]) == (400, "reserved_room")
    said = tool(gw, gw.bearer(guest), "mailbox_join", {"token_or_url": bus})
    assert said["isError"] and said["structuredContent"]["code"] == "reserved_room"
    made = gw.post_json("/api/rooms", {"slug": "bus"})
    assert (made.status_code, made.json()["error"]) == (400, "reserved_room")
    assert [r.slug for r in gw.store.rooms(guest)] == ["main"]


@pytest.mark.parametrize("route", ["/mcp", "/tools/mailbox_post", "console"])
def test_a_write_queued_behind_the_accounts_lock_does_not_run_after_a_withdrawal(make_gateway, monkeypatch, route):
    """A write is checked when it arrives, then waits for the account's lock. Admission withdrawn
    while it waits (here another change holds the lock) stops it once it gets the lock: nothing
    is posted, and the request is refused, over /mcp, /tools and the console alike."""
    gw = make_gateway(**PRIVATE)
    sub, claims = new_sub(), {"email": "dev@work.example", **VOUCHED}
    assert gw.sign_in(sub, **claims).status_code == 302
    user, room = gw.store.user(sub), gw.store.room(sub, "main")
    headers, wait, body = gw.bearer(sub, **claims), gw.settings.relay_timeout_s, f"queued on {route}"

    def send() -> httpx.Response:
        if route == "/mcp":
            return gw.client.post("/mcp", headers={**headers, "Accept": "application/json"}, json={
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "mailbox_post", "arguments": {"channel": room.group_id, "body": body}}})
        if route == "/tools/mailbox_post":
            return gw.client.post(route, headers=headers, json={"channel": room.group_id, "body": body})
        return say(gw, "main", {"body": body})

    queued, locked = threading.Event(), Provisioner.locked

    def waits_for_the_lock(self, *args, **kwargs):
        queued.set()
        return locked(self, *args, **kwargs)

    pool = ThreadPoolExecutor(1)
    try:
        with gw.provisioner.locked(sub):
            monkeypatch.setattr(Provisioner, "locked", waits_for_the_lock)
            pending = pool.submit(send)
            assert queued.wait(wait), "the write never asked for the lock"
            assert gw.sign_in(sub, email="dev@outside.example", **VOUCHED).status_code == 403   # withdrawn
        answered = pending.result(timeout=wait)
    finally:
        pool.shutdown()
    monkeypatch.setattr(Provisioner, "locked", locked)
    expected = (401, "signed_out") if route == "console" else (403, "sign_in_required")
    assert (answered.status_code, answered.json()["error"]) == expected, answered.text
    assert body not in [m["body"] for m in gw.provisioner.read_room(user, room)["messages"]], "the write ran"


def test_a_room_stream_takes_its_place_before_its_first_read(make_gateway, monkeypatch):
    """With MAX_ROOM_STREAMS_PER_USER=1, a newer stream of the account ends the older one before
    it reads anything: while its first read is still under way (held here), the older stream
    has already been told it was replaced, and the account holds one place."""
    gw = make_gateway(MAX_ROOM_STREAMS_PER_USER="1")
    sub = new_sub()
    assert gw.sign_in(sub).status_code == 302
    session = gw.client.cookies.get("cw_session")
    assert gw.post_json("/api/rooms", {"slug": "side"}).status_code == 201
    wait = gw.settings.relay_timeout_s
    app = create_app(Settings.from_env({**gw.env, "ROOM_STREAM_POLL_SECONDS": "120",
                                        "ROOM_STREAM_KEEPALIVE_SECONDS": str(4 * wait)}))
    reading, release, read = threading.Event(), threading.Event(), Provisioner.read_room

    def held(self, user, room):
        if room.slug == "side":
            reading.set()
            assert release.wait(wait)
        return read(self, user, room)

    monkeypatch.setattr(Provisioner, "read_room", held)

    def newer(base: str):
        with httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=wait) as http, \
                room_stream(http, "/api/rooms/side/stream", session) as stream:
            return Frames(stream).event()[0][0]

    with served(app) as base, httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=wait) as http, ThreadPoolExecutor(1) as pool, \
            room_stream(http, "/api/rooms/main/stream", session) as first:
        oldest = Frames(first)
        assert oldest.event()[0][0] == "snapshot"
        opened = pool.submit(newer, base)
        try:
            assert reading.wait(wait)
            (event, said, _), _ = oldest.event()
            assert (event, said["error"]) == ("error", "stream_replaced")
            assert [len(held) for held in app.state.room_slots.held.values()] == [1]
        finally:
            release.set()
        assert opened.result() == "snapshot"


def test_a_replaced_room_stream_whose_client_reads_nothing_is_cut_off(make_gateway, caplog):
    """A client that stops reading leaves the server's send to it blocked on a full socket,
    holding the frame it was sending and its watch on the room. A newer stream of the account
    that replaces it cannot tell it why; it is cut off instead: its watch and its place go at
    once, and the newest stream keeps streaming.

    The server listens on a Unix socket: its buffers hold a few KiB (macOS: 8 KiB each way,
    net.local.stream.*space) where loopback TCP autotunes to MiBs (net.inet.tcp.auto*bufmax),
    more than a whole room snapshot (FEED_LIMIT_MAX rows of MESSAGE_BODY_MAX_BYTES). The cut-off's
    own log line proves the send was blocked, so the test cannot pass on a socket that never
    filled."""
    gw = make_gateway(MAX_ROOM_STREAMS_PER_USER="1")
    sub = new_sub()
    assert gw.sign_in(sub).status_code == 302
    session = gw.client.cookies.get("cw_session")
    group = gw.store.room(sub, "main").group_id
    filler = "x" * (MESSAGE_BODY_MAX_BYTES - 64)
    for n in range(80):                                 # ~650 KiB of snapshot: past Linux's ~425 KiB
        assert say(gw, "main", {"body": f"{n} {filler}"}).status_code == 201   # AF_UNIX sndbuf + 64 KiB transport
    wait = gw.settings.relay_timeout_s
    app = create_app(Settings.from_env({**gw.env, "ROOM_STREAM_POLL_SECONDS": "120",
                                        "ROOM_STREAM_KEEPALIVE_SECONDS": str(4 * wait)}))
    watch, slots = app.state.room_watch, app.state.room_slots
    caplog.set_level(logging.WARNING, logger="gateway")

    def until(held: int, why: str) -> None:
        deadline = time.monotonic() + wait
        while len(watch.streams.get(group, ())) != held:
            assert time.monotonic() < deadline, why
            time.sleep(0.01)

    with tempfile.TemporaryDirectory(prefix="cw-") as folder:
        path = Path(folder) / "gateway.sock"            # short: sun_path holds ~104 bytes
        with served(app, uds=path) as base, socket.socket(socket.AF_UNIX) as stuck:
            stuck.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            stuck.connect(str(path))
            stuck.sendall((f"GET /api/rooms/main/stream?limit={FEED_LIMIT_MAX} HTTP/1.1\r\nHost: {RELAY_HOST}\r\n"
                           f"Accept: text/event-stream\r\nX-Crosswire-Requested-With: 1\r\n"
                           f"Cookie: cw_session={session}\r\n\r\n").encode())
            stuck.settimeout(wait)
            arrived = b""                               # peeked, never read: the socket stays full
            while b"event: snapshot" not in arrived:
                arrived = stuck.recv(len(arrived) + 1024, socket.MSG_PEEK)
                assert arrived, "the stuck stream ended before its snapshot"
            assert len(watch.streams[group]) == 1
            with httpx.Client(headers=AT_RELAY_HOST, transport=httpx.HTTPTransport(uds=str(path)), base_url=base, timeout=wait) as http, \
                    room_stream(http, f"/api/rooms/main/stream?limit={FEED_LIMIT_MAX}", session) as second:
                newest = Frames(second)
                assert newest.event()[0][0] == "snapshot"
                until(1, "the replaced stream still watches the room while its client reads nothing")
                assert [len(held) for held in slots.held.values()] == [1]
                assert any("was not reading" in r.getMessage() for r in caplog.records), "its send was never blocked"
                said = http.post("/api/rooms/main/messages", json={"body": "after the cut-off"},
                                 headers={**CONSOLE, "Cookie": f"cw_session={session}"})
                assert said.status_code == 201, said.text
                (_, update, _), _ = newest.event()          # rows of one second sort by id: look for it
                assert "after the cut-off" in [m["body"] for m in update["messages"]], "the newest keeps streaming"


def test_an_mcp_session_closes_when_its_bearer_expires_with_nothing_asking_for_it(gateway):
    """An MCP session ends with the newest bearer that used it. An abandoned one does not wait
    for another initialize or a lookup of its id: it is closed when that bearer expires."""
    sub = new_sub()
    assert mcp_call(gateway, gateway.bearer(sub), "tools/list").status_code == 200      # the account exists
    lifetime = 2
    short = {"Authorization": f"Bearer {gateway.issuer.access_token(sub, aud=[MCP_URL], lifetime=lifetime)}"}
    opened = mcp_call(gateway, short, "initialize", {"protocolVersion": "2025-06-18"})
    assert opened.status_code == 200, opened.text
    sessions = gateway.app.state.sessions
    assert sessions.held(sub) == 1
    deadline = time.monotonic() + lifetime + CLOCK_LEEWAY_S + gateway.settings.relay_timeout_s
    while sessions.held(sub):
        assert time.monotonic() < deadline, "an abandoned session outlived its bearer"
        time.sleep(0.05)


# ======================================================= signed corporate invites (f0dad67)
def npub_of(pubkey: str) -> str:
    return bech32.encode(bech32.NPUB, bytes.fromhex(pubkey))


def grant_of(extra: dict) -> dict:
    """A decoded grant as nostr-mailbox encodes one: without what its decoder adds."""
    return {k: v for k, v in extra.items() if k not in ("grant_author", "expires_at")}


def private_sign_in(gw: Gateway, sub: str, email: str) -> str:
    """`sub` signs in to a private gateway with an admitted address: its session cookie."""
    browser_as(gw, None)
    assert gw.sign_in(sub, email=email, **VOUCHED).status_code == 302
    return gw.client.cookies.get("__Host-cw_session")


def epoch_delivery(signer: LocalSigner, recipient: str, ring: dict, epochs: dict[int, str]) -> object:
    """A gift-wrapped delivery of `epochs` of the room `ring` names, as a keeper's key sync
    publishes one (keyring.deliver), written by `signer` whoever it is."""
    body = {"schema": keyrings.SCHEMA, "campaign": ring["campaign"], "topic": ring["name"], "name": ring["name"],
            "epochs": {str(e): key for e, key in epochs.items()}, "current": max(epochs), "mode": "forward_only"}
    return giftwrap.wrap(signer, recipient, int(Kind.EPOCH_KEYS), [["h", ring["name"]], ["t", ring["campaign"]]],
                         json.dumps(body), created_at=int(time.time()))


def test_a_keeper_signed_corporate_invite_round_trips_on_a_private_gateway(make_gateway, relay_server):
    """nostr-mailbox f0dad67's corporate invites, end to end on a private gateway, nothing faked
    but the OpenID provider. The gateway's homes declare require_encryption, so the keeper's
    console mints a grant signed by the keeper's own key: it leaves declaring the public relay
    alone and still verifies, and a laptop whose corporate pin names the keeper as a room
    authority takes it (nostr-mailbox's own `_grant_trust`). A member's home refuses an unsigned
    copy, one the member re-signed as its own inviter, and one edited under the signature,
    spending nothing, then redeems the real grant over the internal dial address with the
    keeper's signature intact. The room it keeps declares require_encryption and the keeper as
    its one operator and one invite authority (never the member, though the member is its home's
    own operator): a later epoch the keeper delivers is taken, a stranger's is not, and the two
    talk under the new epoch."""
    gw = make_gateway(**PRIVATE)
    keeper, member = new_sub(), new_sub()
    keeper_cookie = private_sign_in(gw, keeper, "keeper@work.example")
    keeper_key, group = gw.store.user(keeper).pubkey, gw.store.room(keeper, "main").group_id
    keeper_home = gw.provisioner.home_of(keeper)
    assert Trust.load(keeper_home / "nostr.toml").require_encryption
    assert Trust.load(keeper_home / "topics" / f"{group}.toml").require_encryption
    minted = gw.post_json("/api/invites", {"room": "main", "history": "all"})
    assert minted.status_code == 201, minted.text
    token = minted.json()["token"]
    assert minted.json()["join_url"] == f"{PUBLIC_ORIGIN}/join/#{token}"

    code, bundle, _, extra = cli._decode_invite_token(token)           # checks the signature
    assert extra["grant_author"] == extra["owner"] == keeper_key and type(extra["expires_at"]) is int
    assert (bundle["relay"], bundle["require_encryption"]) == (RELAY_PUBLIC, True)
    assert not {"relay_auth_url", "allow_cleartext"} & set(bundle), "the internal dial address never leaves"
    offered = Trust.from_mapping(bundle)
    laptop = {"schema": "cf.transport/1", "relay": RELAY_PUBLIC, "campaign": gw.settings.campaign,
              "require_encryption": True}
    taken = cli._grant_trust(Trust.from_mapping({**laptop, "operator_pubkeys": [npub_of(keeper_key)]}), offered, extra)
    assert (taken.group, taken.relay, taken.require_encryption) == (group, RELAY_PUBLIC, True)
    stranger = secp256k1.generate_secret()
    with pytest.raises(ProfileError, match="pinned room authority"):
        cli._grant_trust(Trust.from_mapping({**laptop, "operator_pubkeys": [
            npub_of(secp256k1.pubkey_gen(stranger).hex())]}), offered, extra)

    member_cookie = private_sign_in(gw, member, "member@work.example")
    member_key = gw.store.user(member).pubkey
    unsigned = cli._encode_invite_token(Trust.from_mapping({k: v for k, v in bundle.items() if k != "require_encryption"}),
                                        code, extra=grant_of(extra), expires_at=extra["expires_at"])
    resigned = cli._encode_invite_token(offered, code, extra={**grant_of(extra), "owner": member_key},
                                        signer=LocalSigner(gw.store.user_secret(member)), expires_at=extra["expires_at"])
    raw = json.loads(base64.urlsafe_b64decode(token[4:] + "=" * (-len(token[4:]) % 4)))
    edited = "nm1_" + b64url(json.dumps({**raw, "operator_pubkeys": [npub_of(member_key)]}, sort_keys=True,
                                        separators=(",", ":")).encode())
    for forged, why in ((unsigned, "signed_invite_required"), (resigned, "not_room_authority"),
                        (edited, "invalid_token")):
        answer = join(gw, {"token": forged})
        assert (answer.status_code, answer.json()["error"]) == (400, why), answer.text
        assert [r.slug for r in gw.store.rooms(member)] == ["main"] and gw.store.room_by_group(member, group) is None
    said = tool(gw, gw.bearer(member, email="member@work.example", **VOUCHED), "mailbox_join", {"token_or_url": unsigned})
    assert said["isError"] and said["structuredContent"]["code"] == "signed_invite_required"

    joined = join(gw, {"token": token})
    assert joined.status_code == 201, joined.text
    room = gw.store.room_by_group(member, group)
    assert room.joined and not room.pending
    declared = Trust.load(gw.provisioner.home_of(member) / "topics" / f"{group}.toml")
    assert (declared.require_encryption, declared.invite_pubkeys) == (True, frozenset({keeper_key}))
    assert (declared.relay, declared.relay_auth_url) == (gw.settings.relay_internal_url, RELAY_PUBLIC)
    sealed = Trust.from_mapping(gw.store.room_declaration(room))
    assert (sealed.relay, sealed.invite_pubkeys, sealed.require_encryption) == (RELAY_PUBLIC, frozenset({keeper_key}), True)
    assert Trust.load(gw.provisioner.home_of(member) / "nostr.toml").operator_pubkeys == frozenset({member_key})
    for held in (declared, sealed):
        assert (held.operator_pubkeys, held.lead_pubkeys, held.reviewer_pubkeys) == (
            frozenset({keeper_key}), frozenset(), frozenset()), "the member is never the joined room's operator"
    assert say(gw, room.slug, {"body": "the member is in"}).status_code == 201

    # The keeper rotates (over its own MCP: the link it gets is a signed grant too) and delivers
    # epoch 2; a stranger delivers an epoch 3 of its own making. The member's next read takes the
    # keeper's alone, and its next post goes out under epoch 2, which the keeper reads.
    rotated = tool(gw, gw.bearer(keeper, email="keeper@work.example", **VOUCHED), "mailbox_invite",
                   {"target": group, "history": "from-now"})
    assert not rotated["isError"], rotated
    _, link_bundle, _, link_extra = cli._decode_invite_token(cli._token_from_link(rotated["structuredContent"]["join_url"]))
    assert link_extra["grant_author"] == keeper_key and link_bundle["relay"] == RELAY_PUBLIC
    keeper_ring = json.loads(keyring_path(keeper_home, PERSONA, group).read_text())
    assert keeper_ring["current"] == 2
    with relay_client(relay_server, gw.store.user_secret(keeper)) as relay:
        relay.publish(epoch_delivery(LocalSigner(gw.store.user_secret(keeper)), member_key, keeper_ring,
                                     {2: keeper_ring["epochs"]["2"]}))
    gateway_key = bytes.fromhex(gw.env["GATEWAY_NSEC"])
    with relay_client(relay_server, gateway_key) as relay:
        relay.publish(epoch_delivery(LocalSigner(gateway_key), member_key, keeper_ring, {3: os.urandom(32).hex()}))
    browser_as(gw, member_cookie)
    assert feed(gw, room.slug).status_code == 200
    held = json.loads(gw.store.room_keyring(room))
    assert sorted(held["epochs"]) == ["1", "2"] and held["epochs"]["2"] == keeper_ring["epochs"]["2"]
    assert say(gw, room.slug, {"body": "under the keeper's epoch 2"}).status_code == 201
    browser_as(gw, keeper_cookie)
    bodies = [m["body"] for m in feed(gw).json()["messages"]]
    assert "the member is in" in bodies and "under the keeper's epoch 2" in bodies


def test_an_invite_into_a_room_made_here_names_its_keeper_and_a_signed_grant_dials_inside(make_gateway):
    """On a public gateway an invite into a room an account of this gateway created must name
    that account as its inviter, and, unsigned, no other key among the room's operators, leads,
    reviewers or invite authorities (its declaration becomes the joined room's): one whose
    inviter was swapped, or whose rosters name another key, is refused, spending nothing. A
    keeper-signed grant into a room made elsewhere (here on a private gateway of the same relay)
    is redeemed as nostr-mailbox redeems a signed grant: over the internal dial address, the
    signature intact, and the room declaring require_encryption and its signer as its one
    operator and one invite authority. It reads and posts."""
    private, public = make_gateway(**PRIVATE), make_gateway()
    keeper, guest = new_sub(), new_sub()
    invite = mint(public, keeper)
    keeper_key = public.store.user(keeper).pubkey
    browser_as(public, None)
    assert public.sign_in(guest).status_code == 302
    stranger = npub_of(secp256k1.pubkey_gen(secp256k1.generate_secret()).hex())
    swapped = reencoded(invite["token"], extra={"owner": secp256k1.pubkey_gen(secp256k1.generate_secret()).hex()})
    padded = [reencoded(invite["token"], bundle={roster: [npub_of(keeper_key), stranger]})
              for roster in ("operator_pubkeys", "lead_pubkeys", "reviewer_pubkeys", "invite_pubkeys")]
    for forged in (swapped, *padded):
        answer = join(public, {"token": forged})
        assert (answer.status_code, answer.json()["error"]) == (400, "not_room_authority"), answer.text
        assert public.store.room_by_group(guest, invite["group_id"]) is None
    assert join(public, {"token": invite["token"]}).status_code == 201
    joined = Trust.from_mapping(public.store.room_declaration(public.store.room_by_group(guest, invite["group_id"])))
    assert joined.operator_pubkeys == frozenset({keeper_key})

    corporate = new_sub()
    private_sign_in(private, corporate, "lead@work.example")
    minted = private.post_json("/api/invites", {"room": "main"})
    assert minted.status_code == 201, minted.text
    lead_key, group = private.store.user(corporate).pubkey, minted.json()["group_id"]
    browser_as(public, None)
    assert public.sign_in(guest).status_code == 302
    joined = join(public, {"token": minted.json()["join_url"]})
    assert joined.status_code == 201, joined.text
    room = public.store.room_by_group(guest, group)
    declared = Trust.load(public.provisioner.home_of(guest) / "topics" / f"{group}.toml")
    assert (declared.require_encryption, declared.invite_pubkeys) == (True, frozenset({lead_key}))
    assert declared.operator_pubkeys == frozenset({lead_key})
    assert (declared.relay, declared.relay_auth_url) == (public.settings.relay_internal_url, RELAY_PUBLIC)
    assert feed(public, room.slug).status_code == 200
    assert say(public, room.slug, {"body": "a public seat in a signed room"}).status_code == 201


def test_a_signed_invite_that_expires_while_its_join_waits_for_the_lock_is_not_redeemed(make_gateway, monkeypatch):
    """A keeper-signed grant is checked for expiry when it is read, and again under the member's
    lock, right before it is redeemed: one that lapses while its join waits for the lock is
    refused (400 invite_expired), reserves nothing and spends nothing. The same keeper's grant of
    the same codes with a later expiry is then redeemed."""
    gw = make_gateway(**PRIVATE)
    keeper, member = new_sub(), new_sub()
    private_sign_in(gw, keeper, "keeper@work.example")
    minted = gw.post_json("/api/invites", {"room": "main"})
    assert minted.status_code == 201, minted.text
    code, bundle, _, extra = cli._decode_invite_token(minted.json()["token"])
    keeper_signer = LocalSigner(gw.store.user_secret(keeper))
    private_sign_in(gw, member, "member@work.example")
    lifetime, wait = 2, gw.settings.relay_timeout_s
    expires = int(time.time()) + lifetime
    short = cli._encode_invite_token(Trust.from_mapping(bundle), code, extra=grant_of(extra), signer=keeper_signer,
                                     expires_at=expires)
    queued, locked = threading.Event(), Provisioner.locked

    def waits_for_the_lock(self, *args, **kwargs):
        queued.set()
        return locked(self, *args, **kwargs)

    pool = ThreadPoolExecutor(1)
    try:
        with gw.provisioner.locked(member):
            monkeypatch.setattr(Provisioner, "locked", waits_for_the_lock)
            pending = pool.submit(join, gw, {"token": short})
            assert queued.wait(wait), "the join never asked for the lock"
            time.sleep(max(0.0, expires - time.time()) + 0.2)          # the grant lapses meanwhile
        answered = pending.result(timeout=wait)
    finally:
        pool.shutdown()
    monkeypatch.setattr(Provisioner, "locked", locked)
    assert (answered.status_code, answered.json()["error"]) == (400, "invite_expired"), answered.text
    group = extra["topic"]
    assert gw.store.room_by_group(member, group) is None and gw.provisioner.quotas(member).rooms_used == 1
    later = cli._encode_invite_token(Trust.from_mapping(bundle), code, extra=grant_of(extra), signer=keeper_signer,
                                     expires_at=extra["expires_at"])
    joined = join(gw, {"token": later})
    assert joined.status_code == 201, joined.text
    assert gw.store.room_by_group(member, group).joined


def test_outbound_keeps_a_signed_grant_valid_and_never_strips_or_forges_its_signature(make_gateway):
    """A signed grant minted inside (dialing RELAY_INTERNAL_URL) leaves declaring the public relay
    alone, signed again by the key that signed it, with its code, epochs and expiry unchanged. A
    grant that already declares the public relay alone leaves byte for byte, as does every token of
    a gateway whose relay has one URL. The gateway never re-signs another key's grant, never sends
    one on unsigned, and never re-encodes a signed grant on the way in."""
    gw = make_gateway()
    keeper, other = LocalSigner(secp256k1.generate_secret()), LocalSigner(secp256k1.generate_secret())
    group = f"ops-{keeper.pubkey[:12]}"
    trust = Trust.from_mapping({"schema": "cf.transport/1", **gw.settings.dial_declaration, "campaign": gw.settings.campaign,
                                "operator_pubkeys": [npub_of(keeper.pubkey)], "group": group, "keyring": group,
                                "require_encryption": True})
    grant = {"topic": group, "group_code": secrets.token_hex(8), "redeem": secp256k1.generate_secret().hex(),
             "owner": keeper.pubkey, "role": "read-write", "epochs": {"1": os.urandom(32).hex()}, "current": 1}
    expires = int(time.time()) + 3600
    inside = cli._encode_invite_token(trust, "relay-code", extra=grant, signer=keeper, expires_at=expires)
    tokens = gw.provisioner.tokens
    out = tokens.outbound(inside, signer=keeper)
    code, bundle, _, extra = cli._decode_invite_token(out)
    assert (code, extra["grant_author"], extra["expires_at"], grant_of(extra)) == ("relay-code", keeper.pubkey, expires, grant)
    assert bundle["relay"] == RELAY_PUBLIC and not {"relay_auth_url", "allow_cleartext"} & set(bundle)
    assert tokens.outbound(out) == out
    one_url = TokenRewriter(Settings.from_env({k: v for k, v in gw.env.items() if k != "RELAY_INTERNAL_URL"}))
    assert one_url.outbound(out) == out
    for signer in (other, None):
        with pytest.raises(RuntimeError):
            tokens.outbound(inside, signer=signer)
    invite = tokens.room_invite(out)
    assert invite.author == keeper.pubkey
    with pytest.raises(RuntimeError):
        tokens.inbound_token(invite)
    code, dialed, _, decoded = tokens.inbound_grant(invite)
    assert decoded == extra and (dialed["relay"], dialed["relay_auth_url"]) == (gw.settings.relay_internal_url, RELAY_PUBLIC)


# =================================================== legacy rooms, the hosted join policy
def test_topics_a_home_holds_outside_the_hosted_join_policy_are_not_recorded_and_leave_the_live_home(make_gateway):
    """A topic a home holds that the database does not is recorded only within the hosted join
    policy. One declaring another relay, another campaign or a blob server of its own is never
    recorded, and is removed from the live home (keyring or not), where nostr-mailbox's MCP
    would otherwise still read the topic from disk."""
    gw = make_gateway()
    guest = new_sub()
    assert gw.sign_in(guest).status_code == 302
    home, main = gw.provisioner.home_of(guest), gw.store.room(guest, "main").group_id
    held = cli._mapping(Trust.load(home / "topics" / f"{main}.toml"))
    ring = keyring_path(home, PERSONA, main).read_text()
    elsewhere = {k: v for k, v in held.items() if k not in ("relay_auth_url", "allow_cleartext")}
    cases = {"far-away": {**elsewhere, "relay": "wss://elsewhere.example"},
             "other-org": {**held, "campaign": "another-campaign"},
             "own-blobs": {**held, "blossom": "https://blobs.example"},
             "no-ring": {**elsewhere, "relay": "wss://elsewhere.example"}}
    for group, mapping in cases.items():
        cli._write_trust_file(home / "topics" / f"{group}.toml", {**mapping, "group": group, "keyring": group})
        if group != "no-ring":
            path = keyring_path(home, PERSONA, group)
            path.write_text(ring.replace(main, group))
            path.chmod(0o600)
    gw.provisioner.ensure_home(gw.store.user(guest))
    assert [r.group_id for r in gw.store.rooms(guest)] == [main]
    assert sorted(p.stem for p in (home / "topics").glob("*.toml")) == [main]


def test_a_legacy_room_with_no_keeper_declaration_left_is_recovered_by_its_keepers_fresh_invite(make_gateway):
    """An earlier gateway rewrote a legacy joined room's declaration with the member as its
    operator. That copy is never sealed: it is passed over and removed from the live home, and
    with no home declaring the room it is left undeclared. Its keeper's fresh invite is then
    redeemed into it (not refused as a room the account keeps), and the room is recorded with the
    keeper's declaration, counted once, and reads and posts."""
    keeper_gw, gw = make_gateway(), make_gateway()
    keeper, guest = new_sub(), new_sub()
    invite = mint(keeper_gw, keeper)
    group, keeper_key = invite["group_id"], keeper_gw.store.user(keeper).pubkey
    assert gw.sign_in(guest).status_code == 302
    session = gw.client.cookies.get("cw_session")
    assert join(gw, {"token": invite["token"]}).status_code == 201
    home = gw.provisioner.home_of(guest)
    path = home / "topics" / f"{group}.toml"
    cli._write_trust_file(path, {**cli._mapping(Trust.load(path)),
                                 "operator_pubkeys": [npub_of(gw.store.user(guest).pubkey)]})
    _legacy_rooms(Path(gw.env["DATA_DIR"]) / "gateway.db")

    with TestClient(create_app(Settings.from_env(gw.env)), base_url=PUBLIC_ORIGIN) as client:
        restarted = Gateway(client, client.app, gw.env, gw.issuer, gw.relay_server)
        restarted.provisioner.ensure_home(restarted.store.user(guest))
        room = restarted.store.room_by_group(guest, group)
        assert room.origin == "legacy" and restarted.store.room_declaration(room) is None
        assert not path.exists(), "the member-as-operator copy left the live home"
        assert restarted.provisioner.quotas(guest).rooms_used == 2
        fresh = mint(keeper_gw, keeper)
        browser_as(restarted, session)
        answer = join(restarted, {"token": fresh["token"]})
        assert answer.status_code == 201, answer.text
        room = restarted.store.room_by_group(guest, group)
        assert room.origin == "joined" and answer.json()["room"]["slug"] == room.slug
        assert Trust.from_mapping(restarted.store.room_declaration(room)).operator_pubkeys == frozenset({keeper_key})
        assert Trust.load(path).operator_pubkeys == frozenset({keeper_key})
        assert restarted.provisioner.quotas(guest).rooms_used == 2
        assert say(restarted, room.slug, {"body": "recovered"}).status_code == 201
        assert [m["body"] for m in feed(restarted, room.slug).json()["messages"]] == ["recovered"]


def test_a_room_joined_unsigned_before_the_gateway_went_private_is_declared_again_by_its_keepers_grant(make_gateway):
    """A room joined from an unsigned invite while the gateway was public names no invite
    authority once the gateway is private (its homes take a room's keys only from one a
    declaration names). The keeper's signed invite is redeemed into it, not refused as a room
    the account keeps: the room declares require_encryption and the keeper as its one invite
    authority, is counted once, and reads and posts."""
    gw = make_gateway()
    keeper, guest = new_sub(), new_sub()
    browser_as(gw, None)
    assert gw.sign_in(keeper, email="keeper@work.example").status_code == 302
    unsigned = gw.post_json("/api/invites", {"room": "main"}).json()
    browser_as(gw, None)
    assert gw.sign_in(guest, email="guest@work.example").status_code == 302
    assert join(gw, {"token": unsigned["token"]}).status_code == 201
    group, keeper_key = unsigned["group_id"], gw.store.user(keeper).pubkey
    app = create_app(Settings.from_env({**gw.env, **PRIVATE}))
    with TestClient(app, base_url=PUBLIC_ORIGIN) as client:
        private = Gateway(client, app, gw.env, gw.issuer, gw.relay_server)
        private_sign_in(private, keeper, "keeper@work.example")
        signed = private.post_json("/api/invites", {"room": "main"})
        assert signed.status_code == 201, signed.text
        assert cli._decode_invite_token(signed.json()["token"])[3]["grant_author"] == keeper_key
        private_sign_in(private, guest, "guest@work.example")
        room = private.store.room_by_group(guest, group)
        assert not private.store.room_declaration(room).get("require_encryption")
        joined = join(private, {"token": signed.json()["token"]})
        assert joined.status_code == 201, joined.text
        room = private.store.room_by_group(guest, group)
        sealed = Trust.from_mapping(private.store.room_declaration(room))
        assert (sealed.require_encryption, sealed.invite_pubkeys) == (True, frozenset({keeper_key}))
        declared = Trust.load(private.provisioner.home_of(guest) / "topics" / f"{group}.toml")
        assert (declared.require_encryption, declared.invite_pubkeys) == (True, frozenset({keeper_key}))
        assert sealed.operator_pubkeys == declared.operator_pubkeys == frozenset({keeper_key})
        assert private.provisioner.quotas(guest).rooms_used == 2
        assert say(private, room.slug, {"body": "declared again"}).status_code == 201
        private_sign_in(private, keeper, "keeper@work.example")
        third = private.post_json("/api/invites", {"room": "main"}).json()["token"]
        private_sign_in(private, guest, "guest@work.example")
        twice = join(private, {"token": third})
        assert (twice.status_code, twice.json()["error"]) == (409, "room_exists"), "a signed room is not declared twice"


@pytest.mark.parametrize(("private", "sealed"), [(False, "member as operator"), (False, "foreign campaign"),
                                                 (True, "member as operator")])
def test_a_joined_room_an_earlier_gateway_sealed_wrongly_is_declared_again_by_its_keepers_fresh_invite(
        make_gateway, private, sealed):
    """An earlier gateway sealed some joined rooms with a declaration this one does not keep: one
    naming the member itself as the room's one operator (a legacy copy it adopted, or a signed
    join pinned to the home's own operators), or one outside the hosted join policy (another
    campaign here), which this gateway writes into no home. The keeper's fresh invite (signed, on
    a private gateway) is redeemed into such a room, not refused as a room the account keeps: it
    is recorded with the keeper as its operator, counted once, reads and posts, and is not
    declared again by a later invite."""
    gw = make_gateway(**(PRIVATE if private else {}))
    keeper, guest = new_sub(), new_sub()

    def as_(sub: str, name: str) -> None:
        if private:
            private_sign_in(gw, sub, f"{name}@work.example")
        else:
            browser_as(gw, None)
            assert gw.sign_in(sub).status_code == 302

    def invite() -> str:
        as_(keeper, "keeper")
        minted = gw.post_json("/api/invites", {"room": "main"})
        assert minted.status_code == 201, minted.text
        token = minted.json()["token"]
        as_(guest, "guest")
        return token

    assert join(gw, {"token": invite()}).status_code == 201
    group = gw.store.room(keeper, "main").group_id
    keeper_key, guest_key = gw.store.user(keeper).pubkey, gw.store.user(guest).pubkey
    room = gw.store.room_by_group(guest, group)
    held = gw.store.room_declaration(room)
    wrong = ({**held, "operator_pubkeys": [npub_of(guest_key)]} if sealed == "member as operator"
             else {**held, "campaign": "another-campaign"})
    gw.store.redeclare(room, gw.store.room_keyring(room), wrong)          # as the earlier gateway sealed it
    gw.provisioner.ensure_home(gw.store.user(guest))
    path = gw.provisioner.home_of(guest) / "topics" / f"{group}.toml"
    if sealed == "member as operator":
        assert Trust.load(path).operator_pubkeys == frozenset({guest_key})
    else:
        assert not path.exists(), "a declaration outside the policy is written into no home"

    answer = join(gw, {"token": invite()})
    assert answer.status_code == 201, answer.text
    room = gw.store.room_by_group(guest, group)
    recorded = Trust.from_mapping(gw.store.room_declaration(room))
    assert (recorded.operator_pubkeys, recorded.campaign) == (frozenset({keeper_key}), gw.settings.campaign)
    assert Trust.load(path).operator_pubkeys == frozenset({keeper_key})
    assert gw.provisioner.quotas(guest).rooms_used == 2
    assert say(gw, room.slug, {"body": "declared again"}).status_code == 201
    assert "declared again" in [m["body"] for m in feed(gw, room.slug).json()["messages"]]
    twice = join(gw, {"token": invite()})
    assert (twice.status_code, twice.json()["error"]) == (409, "room_exists"), twice.text


def test_a_refused_creation_keeps_its_place_while_the_relay_holds_the_group_its_key_created(gateway, relay_server):
    """nostr-mailbox refuses to create a group the account's key already created on the relay when
    no backup of its ring is readable there (an earlier creation ended between the group and its
    ring). The relay holds that group, created by the account's key, so the reservation stays,
    counted, through that refusal and its retry. A creation the relay refused because another key
    created that group id is given back: the account holds nothing of it.""" 
    sub = new_sub()
    assert gateway.sign_in(sub).status_code == 302
    user = gateway.store.user(sub)
    with relay_client(relay_server, gateway.store.user_secret(sub)) as relay:
        Topic(relay, gateway.provisioner.group_id(user, "orphan")).create()       # no ring, no backup
    gateway_key = bytes.fromhex(gateway.env["GATEWAY_NSEC"])
    with relay_client(relay_server, gateway_key) as relay:
        Topic(relay, gateway.provisioner.group_id(user, "taken")).create()

    taken = gateway.post_json("/api/rooms", {"slug": "taken"})
    assert (taken.status_code, taken.json()["error"]) == (502, "relay_unavailable"), taken.text
    assert "already exists" in taken.json()["message"], "the relay refused the group id another key holds"
    assert gateway.store.room(sub, "taken") is None and gateway.provisioner.quotas(sub).rooms_used == 1
    for attempt in ("first", "retry"):
        refused = gateway.post_json("/api/rooms", {"slug": "orphan"})
        assert (refused.status_code, refused.json()["error"]) == (422, "refused"), (attempt, refused.text)
        assert "no backup" in refused.json()["message"], refused.text
        reserved = gateway.store.room(sub, "orphan")
        assert reserved is not None and reserved.pending, attempt
        assert gateway.provisioner.quotas(sub).rooms_used == 2, attempt


@pytest.mark.parametrize("slug", ["team", "bus"])
def test_a_kept_room_whose_group_is_bus_is_neither_read_nor_written(make_gateway, slug):
    """A room kept from before `bus` was refused (its group is the channel nostr-mailbox's MCP
    reads as the account's campaign bus) is refused by every console route with 409, before
    anything is read, sent or minted: its feed, its stream, its composer and its invites, whether
    it is named otherwise or `bus` itself."""
    gw = make_gateway()
    guest = new_sub()
    assert gw.sign_in(guest).status_code == 302
    ring = gw.store.room_keyring(gw.store.room(guest, "main"))
    gw.store.insert_room(guest, slug, "bus", ring, time.time(), origin="legacy")
    answers = [feed(gw, slug),
               gw.client.get(f"/api/rooms/{slug}/stream", headers={**CONSOLE, "Accept": "text/event-stream"}),
               say(gw, slug, {"body": "to which audience?"}), gw.post_json("/api/invites", {"room": slug})]
    for answer in answers:
        assert (answer.status_code, answer.json()["error"]) == (409, "reserved_room"), answer.text
    assert gw.provisioner.quotas(guest).invites_used == 0


# ======================================================== long polls, bearers, streams
@pytest.mark.parametrize("linked", ["keyring folder", "home"])
def test_a_long_poll_writes_nothing_through_a_linked_home_or_keyring_folder(gateway, tmp_path, linked):
    """A long poll's disposable copy of the home follows and keeps no symbolic link, and the home
    is checked for links before anything is written into it for the poll. A keyring folder, or
    the home itself, linked to a folder elsewhere that lacks the room's keyring would otherwise
    have the sealed ring written into that folder, through the link, before the copy refused it
    (and a linked home would be copied whole). Such a home refuses the poll, loudly, and nothing
    is written where the link points."""
    keeper = new_sub()
    assert gateway.sign_in(keeper).status_code == 302
    home, group = gateway.provisioner.home_of(keeper), gateway.store.room(keeper, "main").group_id
    place = home / "keyrings" / PERSONA if linked == "keyring folder" else home
    outside = tmp_path / "outside"
    place.rename(outside)
    place.symlink_to(outside, target_is_directory=True)
    ring = keyring_path(home, PERSONA, group)               # through the link
    ring.unlink()
    before = sorted(str(p.relative_to(outside)) for p in outside.rglob("*"))
    answer = gateway.client.post("/tools/mailbox_watch", headers=gateway.bearer(keeper),
                                 json={"channel": group, "wait_seconds": 1})
    assert (answer.status_code, answer.json()["code"]) == (500, "unsafe_home"), answer.text
    assert "symbolic link" in answer.json()["error"]
    assert not ring.exists(), "the sealed ring was written through the link"
    assert sorted(str(p.relative_to(outside)) for p in outside.rglob("*")) == before
    assert list((gateway.settings.homes_dir / ".waits").iterdir()) == []


@pytest.mark.parametrize("route", ["/mcp", "/tools/mailbox_post"])
def test_a_public_write_queued_behind_the_lock_does_not_run_after_its_bearer_expires(make_gateway, monkeypatch, route):
    """On a public gateway too, a write that waited for the account's lock acts only if its bearer
    has not expired by then: nothing is posted, and the request is refused (401)."""
    gw = make_gateway()
    sub = new_sub()
    assert gw.sign_in(sub).status_code == 302
    user, room = gw.store.user(sub), gw.store.room(sub, "main")
    lifetime, wait, body = 2, gw.settings.relay_timeout_s, f"queued on {route}"
    headers = {"Authorization": f"Bearer {gw.issuer.access_token(sub, aud=[MCP_URL], lifetime=lifetime)}"}
    expires = time.time() + lifetime

    def send() -> httpx.Response:
        if route == "/mcp":
            return gw.client.post("/mcp", headers={**headers, "Accept": "application/json"}, json={
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "mailbox_post", "arguments": {"channel": room.group_id, "body": body}}})
        return gw.client.post(route, headers=headers, json={"channel": room.group_id, "body": body})

    queued, locked = threading.Event(), Provisioner.locked

    def waits_for_the_lock(self, *args, **kwargs):
        queued.set()
        return locked(self, *args, **kwargs)

    pool = ThreadPoolExecutor(1)
    try:
        with gw.provisioner.locked(sub):
            monkeypatch.setattr(Provisioner, "locked", waits_for_the_lock)
            pending = pool.submit(send)
            assert queued.wait(wait), "the write never asked for the lock"
            time.sleep(max(0.0, expires + CLOCK_LEEWAY_S - time.time()) + 0.2)     # the bearer expires meanwhile
        answered = pending.result(timeout=wait)
    finally:
        pool.shutdown()
    monkeypatch.setattr(Provisioner, "locked", locked)
    assert (answered.status_code, answered.json()["error"]) == (401, "unauthorized"), answered.text
    assert body not in [m["body"] for m in gw.provisioner.read_room(user, room)["messages"]], "the write ran"


@pytest.mark.parametrize("credential", ["bearer", "sign-in"])
def test_first_use_after_the_credential_expired_in_the_lock_queue_provisions_nothing(make_gateway, monkeypatch,
                                                                                      credential):
    """On a public gateway, a subject's first bearer, or its first browser sign-in, makes its
    account (a key, a relay membership and a first room) under the account's lock. One that
    waited for the lock until its bearer or ID token expired makes nothing: it is refused (401)
    and the subject has no account."""
    gw = make_gateway()
    sub = new_sub()
    lifetime, wait = 2, gw.settings.relay_timeout_s
    expires = int(time.time()) + lifetime

    def send() -> httpx.Response:
        if credential == "bearer":
            token = gw.issuer.access_token(sub, aud=[MCP_URL], lifetime=lifetime, email=signup_address(sub),
                                           email_verified=True)
            return gw.client.post("/tools/mailbox_list", headers={"Authorization": f"Bearer {token}"}, json={})
        browser_as(gw, None)
        return gw.sign_in(sub, exp=expires)

    queued, locked = threading.Event(), Provisioner.locked

    def waits_for_the_lock(self, *args, **kwargs):
        queued.set()
        return locked(self, *args, **kwargs)

    pool = ThreadPoolExecutor(1)
    try:
        with gw.provisioner.locked(sub):
            monkeypatch.setattr(Provisioner, "locked", waits_for_the_lock)
            pending = pool.submit(send)
            assert queued.wait(wait), "the first use never asked for the lock"
            time.sleep(max(0.0, expires + CLOCK_LEEWAY_S - time.time()) + 0.2)     # it expires meanwhile
        answered = pending.result(timeout=wait)
    finally:
        pool.shutdown()
    monkeypatch.setattr(Provisioner, "locked", locked)
    assert answered.status_code == 401, answered.text
    assert gw.store.user(sub) is None, "an account was made for an expired credential"


def test_a_public_room_stream_ends_when_its_session_cookie_expires(make_gateway):
    """Over a real uvicorn server, on a public gateway: a room stream checks its session before
    each read, so once its cookie expires (the ID token's exp) it says `signed_out` and ends,
    instead of sending a post that lands after that."""
    gw = make_gateway()
    sub = new_sub()
    assert gw.sign_in(sub).status_code == 302                  # the account exists
    group, wait, poll = gw.store.room(sub, "main").group_id, gw.settings.relay_timeout_s, 0.3
    expires = int(time.time()) + 3
    browser_as(gw, None)
    assert gw.sign_in(sub, exp=expires).status_code == 302
    session = gw.client.cookies.get("cw_session")
    app = create_app(Settings.from_env({**gw.env, "ROOM_STREAM_POLL_SECONDS": str(poll),
                                        "ROOM_STREAM_KEEPALIVE_SECONDS": str(4 * wait)}))
    with served(app) as base, httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=wait) as http, \
            room_stream(http, "/api/rooms/main/stream", session) as stream:
        frames = Frames(stream)
        assert frames.event()[0][0] == "snapshot"
        time.sleep(max(0.0, expires - time.time()) + 0.2)
        posted = gw.client.post("/tools/mailbox_post", headers=gw.bearer(sub),
                                json={"channel": group, "body": "after the cookie expired"})
        assert posted.status_code == 200, posted.text
        (event, body, _), _ = frames.event()
        assert (event, body["error"]) == ("error", "signed_out"), body
        assert frames.next() is None, "the stream ends"
    until_unwatched(app, "an expired stream still watches the room")


def test_a_room_stream_replaced_during_a_later_read_stops_waiting_for_it(make_gateway, monkeypatch):
    """With MAX_ROOM_STREAMS_PER_USER=1, a stream replaced while one of its later reads (one a
    post woke) is still under way (held here) does not wait for that read either: it is told at
    once that it was replaced and ends, and nothing of the read is sent. The newer stream reads
    and sends."""
    gw = make_gateway(MAX_ROOM_STREAMS_PER_USER="1")
    sub = new_sub()
    assert gw.sign_in(sub).status_code == 302
    session = gw.client.cookies.get("cw_session")
    assert gw.post_json("/api/rooms", {"slug": "side"}).status_code == 201
    wait = gw.settings.relay_timeout_s
    app = create_app(Settings.from_env({**gw.env, "ROOM_STREAM_POLL_SECONDS": str(4 * wait),
                                        "ROOM_STREAM_KEEPALIVE_SECONDS": str(4 * wait)}))
    hold, reading, release, read = threading.Event(), threading.Event(), threading.Event(), Provisioner.read_room

    def held(self, user, room):
        if room.slug == "main" and hold.is_set():
            reading.set()
            assert release.wait(wait)
        return read(self, user, room)

    monkeypatch.setattr(Provisioner, "read_room", held)

    def first_event(base: str, slug: str):
        with httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=wait) as http, \
                room_stream(http, f"/api/rooms/{slug}/stream", session) as stream:
            return Frames(stream).event()[0]

    with served(app) as base, httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=wait) as http, ThreadPoolExecutor(1) as pool, \
            room_stream(http, "/api/rooms/main/stream", session) as older:
        frames = Frames(older)
        assert frames.event()[0][0] == "snapshot"
        hold.set()
        try:
            posted = http.post("/api/rooms/main/messages", json={"body": "wakes the older stream"},
                               headers={**CONSOLE, "Cookie": f"cw_session={session}"})
            assert posted.status_code == 201, posted.text
            assert reading.wait(wait), "the stream's next read never began"
            newer = pool.submit(first_event, base, "side")
            (event, said, _), _ = frames.event()
            assert not release.is_set(), "it waited for the held read"
            assert (event, said["error"]) == ("error", "stream_replaced")
            assert frames.next() is None, "the replaced stream ends"
            assert newer.result(timeout=wait)[0] == "snapshot"
        finally:
            release.set()


def test_a_room_stream_replaced_during_its_first_read_stops_waiting_for_it(make_gateway, monkeypatch):
    """With MAX_ROOM_STREAMS_PER_USER=1, a stream replaced while its first read is still under
    way (held here) does not wait for that read: it is told at once that it was replaced, and its
    watch on the room and its place are gone before anything of the read is rendered or sent."""
    gw = make_gateway(MAX_ROOM_STREAMS_PER_USER="1")
    sub = new_sub()
    assert gw.sign_in(sub).status_code == 302
    session = gw.client.cookies.get("cw_session")
    assert gw.post_json("/api/rooms", {"slug": "side"}).status_code == 201
    side = gw.store.room(sub, "side").group_id
    wait = gw.settings.relay_timeout_s
    app = create_app(Settings.from_env({**gw.env, "ROOM_STREAM_POLL_SECONDS": "120",
                                        "ROOM_STREAM_KEEPALIVE_SECONDS": str(4 * wait)}))
    reading, release, read = threading.Event(), threading.Event(), Provisioner.read_room

    def held(self, user, room):
        if room.slug == "side":
            reading.set()
            assert release.wait(wait)
        return read(self, user, room)

    monkeypatch.setattr(Provisioner, "read_room", held)

    def first_event(base: str, slug: str):
        with httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=wait) as http, \
                room_stream(http, f"/api/rooms/{slug}/stream", session) as stream:
            return Frames(stream).event()[0]

    with served(app) as base, ThreadPoolExecutor(1) as pool:
        held_back = pool.submit(first_event, base, "side")
        try:
            assert reading.wait(wait), "the first read never began"
            assert first_event(base, "main")[0] == "snapshot"
            event, said, _ = held_back.result(timeout=wait)
            assert not release.is_set(), "it waited for the held read"
            assert (event, said["error"]) == ("error", "stream_replaced")
            assert side not in app.state.room_watch.streams
        finally:
            release.set()


# ======================================================= interrupted creations and joins
def test_an_interrupted_room_creation_is_resumed_by_creating_it_again(gateway, monkeypatch):
    """`topic create` that saved the room's keyring and then failed (its backup to the relay) leaves
    the room reserved and counted. Creating it again resumes that reservation instead of answering
    that the room exists: the room lands, counted once."""
    sub = new_sub()
    assert gateway.sign_in(sub).status_code == 302
    backup = keyrings.backup

    def backup_fails(*args, **kwargs):
        raise RelayError("the relay went away during the keyring backup")

    monkeypatch.setattr(keyrings, "backup", backup_fails)
    failed = gateway.post_json("/api/rooms", {"slug": "side"})
    monkeypatch.setattr(keyrings, "backup", backup)
    assert (failed.status_code, failed.json()["error"]) == (502, "relay_unavailable"), failed.text
    reserved = gateway.store.room(sub, "side")
    assert reserved.pending and gateway.provisioner.quotas(sub).rooms_used == 2
    again = gateway.post_json("/api/rooms", {"slug": "side"})
    assert again.status_code == 201, again.text
    assert not gateway.store.room(sub, "side").pending and gateway.provisioner.quotas(sub).rooms_used == 2
    assert say(gateway, "side", {"body": "resumed"}).status_code == 201


def test_a_join_whose_outcome_is_unknown_keeps_its_reservation_until_a_join_resumes_it(make_gateway, monkeypatch):
    """A join that fails after the relay admitted the account and before the home held anything
    of the room (here the declaration's write fails) keeps its reservation, counted: the account
    holds that membership. A relay that does not answer is the same, since it may have admitted
    the account, and so is a retry refused before anything was sent, which says nothing of the
    earlier join. The keeper's next invite resumes the reservation and the room lands, counted once."""
    keeper_gw, gw = make_gateway(), make_gateway()
    keeper, guest = new_sub(), new_sub()
    invite = mint(keeper_gw, keeper)
    group = invite["group_id"]
    assert gw.sign_in(guest).status_code == 302
    write = cli._write_trust_file

    def disk_full(path, mapping):
        if Path(path).stem == group:
            raise OSError(28, "No space left on device", str(path))
        return write(path, mapping)

    monkeypatch.setattr(cli, "_write_trust_file", disk_full)
    with pytest.raises(OSError):
        join(gw, {"token": invite["token"]})
    monkeypatch.setattr(cli, "_write_trust_file", write)
    reserved = gw.store.room_by_group(guest, group)
    assert reserved is not None and reserved.pending and gw.provisioner.quotas(guest).rooms_used == 2

    redeem = Provisioner._redeem

    def no_answer(self, home, room_invite, *, member):
        raise RelayTimeout("the relay did not answer the join in time")

    monkeypatch.setattr(Provisioner, "_redeem", no_answer)
    timed_out = join(gw, {"token": mint(keeper_gw, keeper)["token"]})
    assert timed_out.status_code == 502 and gw.store.room_by_group(guest, group).pending

    def refused(self, home, room_invite, *, member):
        raise ProfileError("this invite was refused before anything was sent")

    # A retry that is refused before the relay admitted anything says nothing of the earlier
    # join, which may hold the membership: the reservation stays.
    monkeypatch.setattr(Provisioner, "_redeem", refused)
    turned_down = join(gw, {"token": mint(keeper_gw, keeper)["token"]})
    monkeypatch.setattr(Provisioner, "_redeem", redeem)
    assert turned_down.status_code == 422, turned_down.text
    assert gw.store.room_by_group(guest, group).pending and gw.provisioner.quotas(guest).rooms_used == 2
    browser_as(gw, None)
    assert gw.sign_in(guest).status_code == 302          # writing the home again settles nothing it cannot know
    assert gw.store.room_by_group(guest, group).pending and gw.provisioner.quotas(guest).rooms_used == 2
    joined = join(gw, {"token": mint(keeper_gw, keeper)["token"]})
    assert joined.status_code == 201, joined.text
    assert not gw.store.room_by_group(guest, group).pending and gw.provisioner.quotas(guest).rooms_used == 2


def test_a_private_gateway_admits_signed_invites_only_from_configured_trusted_room_authorities(make_gateway):
    """TRUSTED_ROOM_AUTHORITIES lets a private gateway accept keeper-signed grants for external
    rooms created by listed keepers (e.g., an operator's CLI-created rooms), pinning that keeper
    as the room's sole operator and invite authority with require_encryption=True, while still
    refusing unlisted external keepers and blank/malformed config values."""
    trusted_origin, rogue_origin = make_gateway(**PRIVATE), make_gateway(**PRIVATE)
    trusted_keeper, rogue_keeper = new_sub(), new_sub()
    private_sign_in(trusted_origin, trusted_keeper, "keeper@work.example")
    private_sign_in(rogue_origin, rogue_keeper, "rogue@work.example")
    trusted_key = trusted_origin.store.user(trusted_keeper).pubkey

    # Config parsing fails closed on blank or malformed TRUSTED_ROOM_AUTHORITIES.
    base_env = {
        "PUBLIC_ORIGIN": "https://wire.example",
        "RELAY_PUBLIC_URL": RELAY_PUBLIC,
        "OIDC_ISSUER": "https://id.example",
        "OIDC_CLIENT_ID": "cid",
        "OIDC_CLIENT_SECRET": "csecret",
        "SESSION_SECRET": "s" * 32,
        "KEY_ENCRYPTION_KEY": "a" * 64,
        "GATEWAY_NSEC": "b" * 64,
        "ALLOWED_EMAIL_DOMAINS": "work.example",
    }
    assert Settings.from_env(base_env).trusted_room_authorities == frozenset()
    assert Settings.from_env({**base_env, "TRUSTED_ROOM_AUTHORITIES": npub_of(trusted_key)}).trusted_room_authorities == frozenset({trusted_key})
    for bad in ("", "   ", "npub1notvalid", "zzzz"):
        with pytest.raises(ConfigError, match="TRUSTED_ROOM_AUTHORITIES"):
            Settings.from_env({**base_env, "TRUSTED_ROOM_AUTHORITIES": bad})

    gw = make_gateway(**PRIVATE, TRUSTED_ROOM_AUTHORITIES=npub_of(trusted_key))
    member = new_sub()
    private_sign_in(gw, member, "member@work.example")

    rogue_invite = rogue_origin.post_json("/api/invites", {"room": "main"}).json()
    refused = join(gw, {"token": rogue_invite["join_url"]})
    assert (refused.status_code, refused.json()["error"]) == (400, "unknown_room_authority"), refused.text

    trusted_invite = trusted_origin.post_json("/api/invites", {"room": "main"}).json()
    joined = join(gw, {"token": trusted_invite["join_url"]})
    assert joined.status_code == 201, joined.text
    room = gw.store.room_by_group(member, trusted_invite["group_id"])
    declared = Trust.load(gw.provisioner.home_of(member) / "topics" / f"{room.group_id}.toml")
    assert (declared.require_encryption, declared.operator_pubkeys, declared.invite_pubkeys) == (
        True, frozenset({trusted_key}), frozenset({trusted_key})
    )
    assert feed(gw, room.slug).status_code == 200
    assert say(gw, room.slug, {"body": "via trusted external authority"}).status_code == 201


# ================================================================ room access (who is in a room)
def access(gw: Gateway, slug: str = "main", *, sync: bool = False) -> httpx.Response:
    """GET /access; `sync`: as the console asks when a person opens the room's members (the
    keeper's duty first, and never a kept copy)."""
    return gw.client.get(f"/api/rooms/{slug}/access", headers=CONSOLE, params={"sync": "1"} if sync else None)


def set_role(gw: Gateway, body, slug: str = "main") -> httpx.Response:
    return gw.post_json(f"/api/rooms/{slug}/members/role", body)


def unsay(gw: Gateway, path: str) -> httpx.Response:
    return gw.client.request("DELETE", path, headers=CONSOLE)


def keeper_registry(gw: Gateway, sub: str, group: str) -> dict:
    return json.loads(keyring_path(gw.provisioner.home_of(sub), PERSONA, group).read_text())["registry"]


@pytest.mark.parametrize("private", [False, True], ids=["public", "private"])
def test_a_keeper_admits_reroles_uninvites_and_removes_members_from_the_console(make_gateway, relay_server, tmp_path,
                                                                                 private):
    """The room ACL end to end, nothing faked but the OpenID provider: the keeper mints an invite
    for one email address in a role and a history; another account is refused it before anything
    reaches the relay, over the console and over MCP alike (a tool error, not a refused
    credential); the named account redeems it, is recorded in that role, and is admitted by the
    keeper's home at once, with no sync (the ncli relay keeps no record of a join that spent a
    code, so the keeper's own reconcile would never see one). The keeper lists both; a member
    reads the same list but no invite or request, and may change nothing. The keeper changes the
    member's role, cancels a console invite and one an MCP client minted (both refused here
    afterwards; a CLI that redeems the second anyway, past this gateway, is listed unconfirmed
    with no role, and the keeper removes it), declines one join request and approves another,
    and removes the member, which rotates the room. Another account's email and name are said
    only on a private gateway."""
    gw = make_gateway(**(PRIVATE if private else {}))
    keeper, carol, bob = new_sub(), new_sub(), new_sub()
    people = {keeper: ("keeper@work.example", "Kim"), carol: ("carol@work.example", "Carol"),
              bob: ("bob@work.example", "Bob")}

    def enter(sub: str) -> None:
        browser_as(gw, None)
        email, name = people[sub]
        assert gw.sign_in(sub, email=email, name=name, **(VOUCHED if private else {})).status_code == 302

    def bearer(sub: str) -> dict:
        return gw.bearer(sub, email=people[sub][0], **VOUCHED) if private else gw.bearer(sub)

    for sub in (bob, carol, keeper):
        enter(sub)
    keeper_key, carol_key = gw.store.user(keeper).pubkey, gw.store.user(carol).pubkey
    group = gw.store.room(keeper, "main").group_id

    # Terms are checked before anything is minted, and a refusal spends no invite.
    for body, field in (({"room": "main", "role": "admin"}, "role"),
                        ({"room": "main", "role": "write-only", "history": "all"}, "history"),
                        ({"room": "main", "role": "write-only", "target_email": "carol@work.example"}, "target_email"),
                        ({"room": "main", "history": "yesterday"}, "history"),
                        ({"room": "main", "target_email": "not an address"}, "target_email")):
        refused = gw.post_json("/api/invites", body)
        assert (refused.status_code, refused.json()["error"], refused.json()["field"]) == (
            400, "invalid_argument", field), refused.text
    unknown = gw.post_json("/api/invites", {"room": "main", "email": "carol@work.example"})
    assert (unknown.status_code, unknown.json()["error"]) == (400, "unknown_argument")
    targeted = gw.post_json("/api/invites", {"room": "main", "role": "read-only", "history": "all",
                                             "target_email": " Carol@Work.example "})
    assert targeted.status_code == 201, targeted.text
    targeted = targeted.json()
    assert (targeted["role"], targeted["history"], targeted["target_email"], targeted["epochs_in_token"]) == (
        "read-only", "all", "carol@work.example", [1])
    assert gw.client.get("/api/me").json()["quotas"]["invites_today"]["used"] == 1
    assert gw.store.invite(targeted["id"])["target_email"] == "carol@work.example"

    # Another account is refused it before the relay sees anything, and holds no room for it.
    enter(bob)
    mismatch = join(gw, {"token": targeted["token"]})
    assert (mismatch.status_code, mismatch.json()["error"]) == (403, "invite_email_mismatch"), mismatch.text
    assert "carol" not in mismatch.text.lower(), "the address an invite is for is not said"
    over_mcp = tool(gw, bearer(bob), "mailbox_join", {"token_or_url": targeted["join_url"]})
    assert over_mcp["isError"] and over_mcp["structuredContent"]["code"] == "invite_email_mismatch"
    assert [r.slug for r in gw.store.rooms(bob)] == ["main"] and gw.store.room_by_group(bob, group) is None

    # The account it names redeems it, in the role it gives.
    enter(carol)
    assert join(gw, {"token": targeted["join_url"]}).status_code == 201
    assert gw.store.invite(targeted["id"])["redeemed_at"] is not None
    carol_room = gw.store.room_by_group(carol, group)
    (listed,) = [r for r in gw.client.get("/api/me").json()["rooms"] if r["group_id"] == group]
    assert listed == {"slug": carol_room.slug, "group_id": group, "created_at": listed["created_at"],
                      "keeper": False, "role": "read-only", "epoch": 1, "held_epochs": [1]}

    # The keeper's read admits the redemption, and lists keeper and member.
    enter(keeper)
    seen = access(gw)
    assert seen.status_code == 200, seen.text
    seen = seen.json()
    assert (seen["room"], seen["group_id"], seen["keeper"], seen["role"], seen["epoch"]) == (
        "main", group, True, "read-write", 1)
    assert (seen["invites"], seen["requests"]) == ([], [])
    assert seen["members"] == [
        {"pubkey": keeper_key, "npub": npub_of(keeper_key), "hosted": True, "email": "keeper@work.example",
         "name": "Kim", "role": "read-write", "keeper": True, "self": True, "confirmed": True},
        {"pubkey": carol_key, "npub": npub_of(carol_key), "hosted": True,
         "email": "carol@work.example" if private else None, "name": "Carol" if private else None,
         "role": "read-only", "keeper": False, "self": False, "confirmed": True}]
    assert keeper_registry(gw, keeper, group)["invites"][targeted["id"]]["redeemed_by"] == carol_key
    assert keeper_registry(gw, keeper, group)["members"][carol_key]["history"] == "all"

    # A member reads who is in the room, and changes nothing.
    enter(carol)
    theirs = access(gw, carol_room.slug).json()
    assert (theirs["keeper"], theirs["role"], theirs["invites"], theirs["requests"]) == (False, "read-only", [], [])
    assert [(m["pubkey"], m["self"], m["email"]) for m in theirs["members"]] == [
        (keeper_key, False, "keeper@work.example" if private else None), (carol_key, True, "carol@work.example")]
    for answer in (set_role(gw, {"pubkey": keeper_key, "role": "read-only"}, carol_room.slug),
                   unsay(gw, f"/api/rooms/{carol_room.slug}/members/{keeper_key}"),
                   unsay(gw, f"/api/rooms/{carol_room.slug}/invites/{targeted['id']}"),
                   gw.post_json(f"/api/rooms/{carol_room.slug}/requests/{'ab' * 32}/decline", {}),
                   gw.post_json("/api/invites", {"room": carol_room.slug})):
        assert (answer.status_code, answer.json()["error"]) == (403, "not_keeper"), answer.text

    # The keeper changes the member's role: it reads every epoch already, so nothing rotates.
    enter(keeper)
    made = set_role(gw, {"pubkey": npub_of(carol_key), "role": "read-write"})
    assert made.status_code == 200, made.text
    assert {k: made.json()[k] for k in ("pubkey", "role", "was", "approved", "changed", "history", "epoch")} == {
        "pubkey": carol_key, "role": "read-write", "was": "read-only", "approved": False, "changed": True,
        "history": "all", "epoch": 1}
    assert gw.store.room_by_group(carol, group).role == "read-write"
    assert set_role(gw, {"pubkey": carol_key, "role": "read-write"}).json()["changed"] is False
    for body, status, code in (({"pubkey": keeper_key, "role": "read-only"}, 400, "own_role"),
                               ({"pubkey": "ab" * 32, "role": "read-only"}, 404, "unknown_member"),
                               ({"pubkey": "carol", "role": "read-only"}, 400, "invalid_argument"),
                               ({"pubkey": carol_key, "role": "owner"}, 400, "invalid_argument"),
                               ({"pubkey": carol_key}, 400, "invalid_argument")):
        answer = set_role(gw, body)
        assert (answer.status_code, answer.json()["error"]) == (status, code), (body, answer.text)

    # Two open invites, one from the console (from now on: the room rotates to epoch 2) and one
    # an MCP client minted; the keeper reads both, with the terms each was minted under.
    bearer_link = gw.post_json("/api/invites", {"room": "main"}).json()
    assert (bearer_link["epochs_in_token"], bearer_link["target_email"]) == ([2], None)
    minted_over_mcp = tool(gw, bearer(keeper), "mailbox_invite", {"target": "#main"})
    assert not minted_over_mcp["isError"], minted_over_mcp
    mcp_link = minted_over_mcp["structuredContent"]["join_url"]
    _, _, _, mcp_extra = cli._decode_invite_token(cli._token_from_link(mcp_link))
    mcp_id = keyrings.code_digest(mcp_extra["group_code"])
    browser_as(gw, None)
    enter(keeper)
    shown = {i["id"]: i for i in access(gw).json()["invites"]}
    assert set(shown) == {bearer_link["id"], mcp_id}
    assert {k: shown[bearer_link["id"]][k] for k in ("target_email", "role", "history", "expires_at")} == {
        "target_email": None, "role": "read-write", "history": "from-now", "expires_at": bearer_link["expires_at"]}
    assert (shown[mcp_id]["target_email"], shown[mcp_id]["role"], shown[mcp_id]["history"]) == (None, "read-write", "all")

    # Cancelled, both leave the list and are refused here; cancelling again answers the same.
    for invite_id in (bearer_link["id"], mcp_id):
        for _ in range(2):
            gone = unsay(gw, f"/api/rooms/main/invites/{invite_id}")
            assert (gone.status_code, gone.json()["cancelled"]) == (200, True), gone.text
    assert access(gw).json()["invites"] == []
    assert gw.store.invite(bearer_link["id"])["cancelled_at"] is not None
    assert "redeem_key" not in keeper_registry(gw, keeper, group)["invites"][mcp_id]
    assert unsay(gw, f"/api/rooms/main/invites/{'cd' * 32}").status_code == 404
    redeemed = unsay(gw, f"/api/rooms/main/invites/{targeted['id']}")
    assert (redeemed.status_code, redeemed.json()["error"]) == (409, "invite_redeemed")
    enter(bob)
    for link in (bearer_link["join_url"], mcp_link):
        late = join(gw, {"token": link})
        assert (late.status_code, late.json()["error"]) == (410, "invite_cancelled"), late.text
    assert gw.store.room_by_group(bob, group) is None
    if not private:
        # A CLI redeems the cancelled MCP invite anyway, past this gateway: the relay seats it, the
        # keeper never admitted it, so it is listed unconfirmed with no role (and handed no later
        # epoch), and the keeper removes it.
        newcomer = tmp_path / "newcomer"
        newcomer.mkdir(mode=0o700)
        (newcomer / "topics").mkdir(mode=0o700)
        forwarded_declaration(newcomer, group, [npub_of(keeper_key)], relay_server.url)
        nostr_mailbox_cli(newcomer, "join", mcp_link)
        (identity_file,) = (newcomer / "identities").glob("*.json")
        stray = json.loads(identity_file.read_text())["pubkey"]
        enter(keeper)
        (listed_stray,) = [m for m in access(gw).json()["members"] if m["pubkey"] == stray]
        assert (listed_stray["role"], listed_stray["confirmed"], listed_stray["hosted"]) == (None, False, False)
        assert unsay(gw, f"/api/rooms/main/members/{stray}").status_code == 200
        assert stray not in {m["pubkey"] for m in access(gw, sync=True).json()["members"]}
        # This relay keeps a join request that spent a group code (the ncli relay drops it), so the
        # keeper's own reconcile, which `topic revoke` runs first, read the CLI's request too, and
        # refused it: the cancelled invite's redeem key is gone, so nothing vouches for its proof.
        assert stray in keeper_registry(gw, keeper, group)["refused"].values()

    # Join requests: the keeper declines one, with NIP-29's deletion (9005) of the request, and
    # admits another in a role (from now on).
    asking = []
    for reason in ("please let me in", "me too"):
        secret = secp256k1.generate_secret()
        relay_server.add_member(secp256k1.pubkey_gen(secret).hex())
        with relay_client(relay_server, secret) as relay:
            Topic(relay, group).join(reason=reason)
        asking.append(secp256k1.pubkey_gen(secret).hex())
    enter(keeper)
    before = access(gw, sync=True).json()
    waiting = {r["pubkey"]: r for r in before["requests"]}   # one second orders them by id
    assert {pubkey: (r["reason"], r["hosted"], r["email"]) for pubkey, r in waiting.items()} == {
        asking[0]: ("please let me in", False, None), asking[1]: ("me too", False, None)}
    unwanted = waiting[asking[0]]["id"]
    assert gw.post_json(f"/api/rooms/main/requests/{'ef' * 32}/decline", {}).status_code == 404
    assert gw.post_json(f"/api/rooms/main/requests/{unwanted}/decline", {"why": "no"}).status_code == 400
    declined = gw.post_json(f"/api/rooms/main/requests/{unwanted}/decline", {})
    assert declined.status_code == 200, declined.text
    assert declined.json() == {"room": "main", "group_id": group, "request_id": unwanted, "pubkey": asking[0],
                               "npub": npub_of(asking[0]), "declined": True}
    assert [r["pubkey"] for r in access(gw).json()["requests"]] == [asking[1]]
    again = gw.post_json(f"/api/rooms/main/requests/{unwanted}/decline", {})
    assert (again.status_code, again.json()["error"]) == (404, "unknown_request"), again.text
    # On the relay, as the keeper reads it: the keeper's 9005 names the request, the relay took
    # the request itself down, and its own member list (39002) does not hold the declined key.
    with relay_client(relay_server, gw.store.user_secret(keeper)) as relay:
        (deletion,) = relay.query({"kinds": [DELETE_EVENT], "#h": [group]})
        assert (deletion.pubkey, deletion.values("e")) == (keeper_key, [unwanted])
        assert unwanted not in {e.id for e in relay.query({"kinds": [JOIN_REQUEST], "#h": [group]})}
        listed = relay.query({"kinds": [GROUP_MEMBERS], "#d": [group], "authors": [relay_server.pubkey]})
        assert asking[0] not in max(listed, key=lambda e: (e.created_at, e.id)).values("p")
    admitted = set_role(gw, {"pubkey": asking[1], "role": "read-only"})
    assert admitted.status_code == 200, admitted.text
    assert {k: admitted.json()[k] for k in ("approved", "history", "epoch")} == {
        "approved": True, "history": "from-now", "epoch": before["epoch"] + 1}
    after = access(gw).json()
    assert after["requests"] == []
    assert {m["pubkey"]: m["role"] for m in after["members"]} == {
        keeper_key: "read-write", carol_key: "read-write", asking[1]: "read-only"}

    # Removing a member rotates the room past it; the keeper does not remove itself.
    own = unsay(gw, f"/api/rooms/main/members/{keeper_key}")
    assert (own.status_code, own.json()["error"]) == (400, "own_key")
    removed = unsay(gw, f"/api/rooms/main/members/{npub_of(carol_key)}")
    assert removed.status_code == 200, removed.text
    assert (removed.json()["revoked"], removed.json()["rotated_to"]) == (True, before["epoch"] + 2)
    assert carol_key not in {m["pubkey"] for m in access(gw).json()["members"]}
    assert unsay(gw, f"/api/rooms/main/members/{carol_key}").status_code == 404
    (mine,) = [r for r in gw.client.get("/api/me").json()["rooms"] if r["slug"] == "main"]
    assert (mine["keeper"], mine["epoch"]) == (True, before["epoch"] + 2)
    assert mine["held_epochs"] == list(range(1, before["epoch"] + 3))
    enter(carol)
    shut = access(gw, carol_room.slug)
    assert (shut.status_code, shut.json()["error"]) == (403, "not_a_member"), shut.text


@pytest.mark.parametrize("relay_server", [NcliRefusals, LoopbackRelay], indirect=True)
def test_a_member_its_keeper_removes_is_told_not_a_member_by_the_feed_its_stream_and_the_composer(make_gateway):
    """Over a real uvicorn server, nothing faked but the OpenID provider: a member reads the room it
    joined from its keeper's console invite and follows it on the room's stream, beside the keeper's
    own stream. The keeper removes it in the console. Whether the relay refuses reads explicitly
    or filters them and lists only current members, the gateway reports the removal for what it
    is, never as an outage: the member's open stream, woken by the removal itself (poll and
    keepalive both outlast the test), sends `event: error` `not_a_member` and ends; a fresh GET
    /messages, a fresh stream and a post are each 403 `not_a_member`, the stream's before it
    opens. The keeper's stream goes on, and shows the keeper's next post."""
    gw = make_gateway()
    keeper, carol = new_sub(), new_sub()
    invite = mint(gw, keeper)
    keeper_session = gw.client.cookies.get("cw_session")
    browser_as(gw, None)
    assert gw.sign_in(carol).status_code == 302
    carol_session = gw.client.cookies.get("cw_session")
    assert join(gw, {"token": invite["join_url"]}).status_code == 201
    group = gw.store.room(keeper, "main").group_id
    slug, carol_key = gw.store.room_by_group(carol, group).slug, gw.store.user(carol).pubkey
    wait = gw.settings.relay_timeout_s
    app = create_app(Settings.from_env({**gw.env, "ROOM_STREAM_POLL_SECONDS": str(4 * wait),
                                        "ROOM_STREAM_KEEPALIVE_SECONDS": str(4 * wait)}))

    def signed(session: str) -> dict:
        return {**CONSOLE, "Cookie": f"cw_session={session}"}

    with served(app) as base, httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=wait) as http:
        assert http.post("/api/rooms/main/messages", json={"body": "before"},
                         headers=signed(keeper_session)).status_code == 201
        read = http.get(f"/api/rooms/{slug}/messages", headers=signed(carol_session))
        assert [m["body"] for m in read.json()["messages"]] == ["before"], read.text
        with room_stream(http, f"/api/rooms/{slug}/stream", carol_session) as theirs, \
                room_stream(http, "/api/rooms/main/stream", keeper_session) as own:
            member, kept = Frames(theirs), Frames(own)
            assert member.event()[0][0] == kept.event()[0][0] == "snapshot"
            removed = http.request("DELETE", f"/api/rooms/main/members/{carol_key}", headers=signed(keeper_session))
            assert removed.status_code == 200, removed.text
            (event, said, _), _ = member.event()
            assert (event, said["error"], said["room"]) == ("error", "not_a_member", slug), said
            assert member.next() is None, "the member's stream ends"
            assert http.post("/api/rooms/main/messages", json={"body": "after"},
                             headers=signed(keeper_session)).status_code == 201
            (event, body, _), _ = kept.event()
            assert (event, {m["body"] for m in body["messages"]}) == ("snapshot", {"before", "after"})
        for answer in (http.get(f"/api/rooms/{slug}/messages", headers=signed(carol_session)),
                       http.get(f"/api/rooms/{slug}/access", headers=signed(carol_session)),
                       http.get(f"/api/rooms/{slug}/stream", headers=signed(carol_session)),
                       http.post(f"/api/rooms/{slug}/messages", json={"body": "still here?"},
                                 headers=signed(carol_session))):
            assert answer.headers["content-type"] == "application/json", answer.request.url
            assert (answer.status_code, answer.json()["error"], answer.json()["room"]) == (
                403, "not_a_member", slug), (answer.request.method, answer.request.url, answer.text)
        until_unwatched(app, "the streams still watch the room after their clients went")


def test_a_rooms_access_list_is_read_once_for_requests_together_and_kept_until_the_room_changes(
        make_gateway, monkeypatch):
    """GET /access over a real uvicorn server. Requests of one account that come while its read is
    under way (held here) share it, and one that comes soon after is answered from it: three
    requests, one read of the relay. A plain read never runs the keeper's `topic sync`; `?sync=1`
    runs it, is never answered from what is kept, and keeps what it read. A change of the room
    through the gateway (an invite minted in the console, or over MCP) drops what is kept, so the
    next read shows it. `?sync=` takes 1 or 0."""
    gw = make_gateway()
    keeper = new_sub()
    assert gw.sign_in(keeper).status_code == 302
    group = gw.store.room(keeper, "main").group_id
    session, wait = gw.client.cookies.get("cw_session"), gw.settings.relay_timeout_s
    app = create_app(Settings.from_env(gw.env))
    reads, synced, held, release = [], [], threading.Event(), threading.Event()
    room_access, run_cli = Provisioner.room_access, Provisioner._cli

    def counted(self, user, room, *, sync=False, authorize=None):
        reads.append(sync)
        if len(reads) == 1:
            held.set()
            assert release.wait(wait)
        return room_access(self, user, room, sync=sync, authorize=authorize)

    def cli(self, home, *argv):
        if argv[:2] == ("topic", "sync"):
            synced.append(argv[2])
        return run_cli(self, home, *argv)

    monkeypatch.setattr(Provisioner, "room_access", counted)
    monkeypatch.setattr(Provisioner, "_cli", cli)
    headers = {**CONSOLE, "Cookie": f"cw_session={session}"}
    with served(app) as base, httpx.Client(headers=AT_RELAY_HOST, base_url=base, timeout=wait) as http, ThreadPoolExecutor(2) as pool:
        def read(**params) -> dict:
            got = http.get("/api/rooms/main/access", headers=headers, params=params)
            assert got.status_code == 200, got.text
            return got.json()

        first = pool.submit(read)
        assert held.wait(wait), "the first read never began"
        second = pool.submit(read)
        release.set()
        lists = [first.result(timeout=wait), second.result(timeout=wait), read()]
        assert lists[0] == lists[1] == lists[2] and lists[0]["keeper"] and lists[0]["invites"] == []
        assert (reads, synced) == ([False], []), "three requests, one read, and no sync"

        assert read(sync="1")["invites"] == []
        assert (reads, synced) == ([False, True], [group]), "?sync=1 reads again, and syncs"
        read(sync="0")
        assert reads == [False, True], "what the sync read is kept"

        minted = http.post("/api/invites", json={"room": "main"}, headers=headers)
        assert minted.status_code == 201, minted.text
        assert [i["id"] for i in read()["invites"]] == [minted.json()["id"]]
        assert reads == [False, True, False], "a change drops what is kept"
        over_mcp = http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "mailbox_invite", "arguments": {"target": "#main"}}},
            headers={**gw.bearer(keeper), "Accept": "application/json, text/event-stream"})
        assert over_mcp.status_code == 200 and not over_mcp.json()["result"]["isError"], over_mcp.text
        assert len(read()["invites"]) == 2 and reads == [False, True, False, False]
        assert synced == [group], "only the read asked to sync ran topic sync"

        for wrong in ("2", "true", "yes", ""):
            refused = http.get("/api/rooms/main/access", headers=headers, params={"sync": wrong})
            assert (refused.status_code, refused.json()["error"], refused.json()["field"]) == (
                400, "invalid_argument", "sync"), wrong


def test_hosted_mcp_names_the_accounts_rooms_and_keeps_its_legacy_bus_out_of_sight(make_gateway):
    """An account that keeps rooms is served them as its MCP channels: mailbox_list leaves out
    `bus` and defaults to #main; a channel left out or named `bus` is #main, and a room's name
    (`ops`, `#ops`) is its group, over /mcp and /tools alike; tools/list says so without changing
    nostr-mailbox's own catalog. An account with no room is served as nostr-mailbox serves a home."""
    gw = make_gateway()
    sub = new_sub()
    assert gw.sign_in(sub).status_code == 302
    assert gw.post_json("/api/rooms", {"slug": "ops"}).status_code == 201
    main, ops = gw.store.room(sub, "main").group_id, gw.store.room(sub, "ops").group_id
    headers = gw.bearer(sub)

    offered = {t["name"]: t["inputSchema"] for t in mcp_call(gw, headers, "tools/list").json()["result"]["tools"]}
    assert offered["mailbox_post"]["required"] == ["body"] and "required" not in offered["mailbox_invite"]
    assert "#main" in offered["mailbox_watch"]["properties"]["channel"]["description"]
    assert "#main" in offered["mailbox_invite"]["properties"]["target"]["description"]
    pristine = {t["name"]: t["inputSchema"] for t in mcp.tools(local_files=False, persona=False)}
    assert "channel" in pristine["mailbox_post"]["required"] and pristine["mailbox_invite"]["required"] == ["target"]

    listed = tool(gw, headers, "mailbox_list")["structuredContent"]
    assert (listed["default_channel"], listed["default_room"]) == (main, "main")
    assert {row["id"]: row.get("room") for row in listed["channels"]} == {main: "main", ops: "ops"}
    assert gw.client.post("/tools/mailbox_list", json={}, headers=headers).json()["default_channel"] == main

    assert tool(gw, headers, "mailbox_post", {"channel": "#ops", "body": "in ops"})["structuredContent"]["channel"] == ops
    assert tool(gw, headers, "mailbox_post", {"body": "in main"})["structuredContent"]["channel"] == main
    for named, group, body in (({"channel": "ops"}, ops, "in ops"), ({}, main, "in main"),
                               ({"channel": "bus"}, main, "in main"), ({"channel": main}, main, "in main")):
        read = tool(gw, headers, "mailbox_history", {**named, "headers_only": False})["structuredContent"]
        assert (read["channel"], [m["body"] for m in read["messages"]]) == (group, [body]), named
    assert tool(gw, headers, "mailbox_watch", {})["structuredContent"]["channel"] == main
    over_tools = gw.client.post("/tools/mailbox_history", json={"channel": "#ops", "headers_only": False},
                                headers=headers)
    assert [m["body"] for m in over_tools.json()["messages"]] == ["in ops"]
    unknown = tool(gw, headers, "mailbox_history", {"channel": "#nowhere"})
    assert unknown["isError"] and (unknown["structuredContent"]["code"], unknown["structuredContent"]["field"]) == (
        "unknown_channel", "channel")
    refused = gw.client.post("/tools/mailbox_history", json={"channel": "#nowhere"}, headers=headers)
    assert (refused.status_code, refused.json()["code"]) == (422, "unknown_channel")
    invited = tool(gw, headers, "mailbox_invite", {"target": "ops"})["structuredContent"]
    assert cli._decode_invite_token(cli._token_from_link(invited["join_url"]))[3]["topic"] == ops

    roomless = make_gateway(MAX_ROOMS_PER_USER="0")
    other = new_sub()
    assert roomless.sign_in(other).status_code == 302 and roomless.store.rooms(other) == []
    bare = tool(roomless, roomless.bearer(other), "mailbox_list")["structuredContent"]
    assert bare["default_channel"] == "bus" and "default_room" not in bare
    kept = {t["name"]: t["inputSchema"] for t in mcp_call(roomless, roomless.bearer(other), "tools/list").json()[
        "result"]["tools"]}
    assert "channel" in kept["mailbox_post"]["required"]


def test_invite_terms_and_room_roles_are_added_to_a_database_written_before_them(tmp_path):
    """A database whose invites table predates invite terms, and whose rooms predate roles,
    gains the columns in place: every row kept with NULL in them, and new rows take them, held
    to the roles and histories nostr-mailbox names. Migrating again changes nothing."""
    key = os.urandom(32)
    sealer, path = Sealer(key), tmp_path / "gateway.db"
    before = sqlite3.connect(path)
    before.executescript("""
        CREATE TABLE users (sub TEXT PRIMARY KEY, email TEXT, name TEXT, pubkey TEXT NOT NULL UNIQUE,
            encrypted_nsec BLOB NOT NULL, encrypted_campaign_key BLOB NOT NULL, joined_relay_at INTEGER,
            created_at INTEGER NOT NULL, last_login_at INTEGER NOT NULL);
        CREATE TABLE rooms (id INTEGER PRIMARY KEY AUTOINCREMENT, owner_sub TEXT NOT NULL REFERENCES users(sub),
            slug TEXT NOT NULL, group_id TEXT NOT NULL, encrypted_keyring BLOB, created_at INTEGER NOT NULL,
            encrypted_declaration BLOB,
            origin TEXT NOT NULL CHECK (origin IN ('created', 'joined', 'legacy')),
            state TEXT NOT NULL DEFAULT 'ready' CHECK (state IN ('pending', 'ready')),
            UNIQUE (owner_sub, slug), UNIQUE (owner_sub, group_id));
        CREATE TABLE invites (id TEXT PRIMARY KEY, owner_sub TEXT NOT NULL REFERENCES users(sub),
            room_slug TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);""")
    before.execute("INSERT INTO users VALUES ('keeper', NULL, NULL, ?, x'00', x'00', 1, 1, 1)", ("aa" * 32,))
    before.execute("INSERT INTO rooms (owner_sub, slug, group_id, encrypted_keyring, created_at, origin) "
                   "VALUES ('keeper', 'main', 'main-aaaaaaaaaaaa', ?, 5, 'created')",
                   (sealer.seal(b'{"ring": 1}', Sealer.aad("keyring", "keeper", "main-aaaaaaaaaaaa")),))
    before.execute("INSERT INTO invites VALUES (?, 'keeper', 'main', 6, 9)", ("11" * 32,))
    before.commit()
    before.close()

    store = Store(path, sealer)
    for _ in range(2):
        store.migrate()
        (room,) = store.rooms("keeper")
        assert (room.slug, room.role) == ("main", None) and store.room_keyring(room) == '{"ring": 1}'
        old = store.invite("11" * 32)
        assert (old["room_slug"], old["created_at"], old["expires_at"]) == ("main", 6, 9)
        assert (old["role"], old["history"], old["target_email"], old["redeemed_at"], old["cancelled_at"]) == (
            None, None, None, None, None)
    store.insert_invite("22" * 32, "keeper", "main", 7, 10, role="read-only", history="from-now",
                        target_email="carol@work.example")
    store.redeem_invite("22" * 32, 8)
    store.redeem_invite("22" * 32, 99)
    store.cancel_invite("11" * 32, 8)
    assert dict(store.invite("22" * 32)) | {"cancelled_at": None} == {
        "id": "22" * 32, "owner_sub": "keeper", "room_slug": "main", "created_at": 7, "expires_at": 10,
        "role": "read-only", "history": "from-now", "target_email": "carol@work.example", "redeemed_at": 8,
        "cancelled_at": None}
    assert store.invite("11" * 32)["cancelled_at"] == 8
    assert [row["id"] for row in store.room_invites("keeper", "main")] == ["11" * 32, "22" * 32]
    for role, history in (("admin", None), (None, "yesterday")):
        with pytest.raises(sqlite3.IntegrityError):
            store.insert_invite(secrets.token_hex(32), "keeper", "main", 7, 10, role=role, history=history)
    store.set_room_role("keeper", "main-aaaaaaaaaaaa", "read-only")
    assert store.rooms("keeper")[0].role is None, "a room its account created keeps no role: it is the keeper's"


# ========================================================== origins, company origins, the edge
# A company's origin under the example tenant domain, Crosswire under its /wire path, and the
# canonical NIP-42 URL its relay knows itself by. The Console of that origin signs principals with
# CONSOLE_KEY. ACME is the environment of that company's gateway: private, admitting the company's
# own domain, taking the Console's principal.
TENANT_DOMAIN = "app.example.com"
TENANT_HOST = f"acme.{TENANT_DOMAIN}"
TENANT_ORIGIN = f"https://{TENANT_HOST}"
WIRE = "/wire"
TENANT_BASE = f"{TENANT_ORIGIN}{WIRE}"
TENANT_RELAY = f"wss://{TENANT_HOST}{WIRE}"
TENANT_MCP = f"{TENANT_BASE}/mcp"
CONSOLE_KEY = Ed25519PrivateKey.generate()


def ed25519_hex(key) -> str:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


ACME = {"TENANT_DOMAIN": TENANT_DOMAIN, "PUBLIC_ORIGIN": TENANT_ORIGIN, "PUBLIC_PATH": WIRE,
        "RELAY_PUBLIC_URL": TENANT_RELAY, "ALLOWED_EMAIL_DOMAINS": "acme.example",
        "CONSOLE_PRINCIPAL_KEYS": ed25519_hex(CONSOLE_KEY), "CONSOLE_PRINCIPAL_ISSUER": TENANT_ORIGIN}
MCP_ACCEPT = {"Accept": "application/json, text/event-stream"}
INITIALIZE = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}


def principal(account_id, email: str | None = "ada@acme.example", *, key=CONSOLE_KEY, **claims) -> dict:
    """The headers of a hosted page's gateway call: the Console's principal for `account_id`, as
    gateway/principal.py states it, and the console's request header."""
    now = int(time.time())
    body = {"iss": TENANT_ORIGIN, "aud": TENANT_BASE, "iat": now, "exp": now + 300, "account_id": account_id,
            "email": email, "email_verified": True, "tenant_id": 12, "container_id": "ctr-acme", **claims}
    token = jwt.encode({k: v for k, v in body.items() if v is not None}, key, algorithm="EdDSA")
    return {"Authorization": f"Bearer {token}", **CSRF}


@pytest.fixture(scope="session")
def tenant_relay():
    """A second relay, switched as `relay_server` is, that knows itself by the company's own
    Crosswire URL, path and all, as ncli does with NCLI_NIP11_URL=wss://<company>.<domain>/wire
    behind an edge that strips /wire."""
    with NcliRefusals(public_url=TENANT_RELAY, member_claims=True) as relay:
        yield relay


@pytest.fixture
def tenant_client(issuer, monkeypatch):
    """The gateway's provider client, registered for the company's /wire resource as well as the
    shared origin's: each base a gateway serves is an audience of its client."""
    monkeypatch.setattr(issuer, "client_audiences", [*issuer.client_audiences, TENANT_BASE, TENANT_MCP])
    return issuer

def test_a_request_naming_a_host_the_gateway_does_not_serve_is_421_before_any_route(gateway):
    """Host (HTTP/2's :authority) must name the one origin the gateway serves, or the request is
    421 Misdirected Request and no route runs: no cookie is set and nothing is provisioned. The
    kubelet's /healthz probe, which names the pod's address, is the one route answered anyway."""
    elsewhere = f"https://globex-wire.{TENANT_DOMAIN}"
    for method, path in (("GET", "/api/me"), ("GET", "/auth/login"), ("GET", "/auth/callback"),
                         ("POST", "/auth/logout"), ("POST", "/api/rooms"), ("POST", "/mcp"), ("OPTIONS", "/mcp"),
                         ("GET", "/.well-known/oauth-protected-resource/mcp"), ("GET", "/openapi.json"),
                         ("POST", "/tools/mailbox_list"), ("GET", "/no-such-route")):
        answer = gateway.client.request(method, f"{elsewhere}{path}", headers={**CSRF, "Origin": elsewhere})
        assert (answer.status_code, answer.json()["error"]) == (421, "misdirected_request"), (method, path)
        assert "set-cookie" not in answer.headers and answer.headers["cache-control"] == "no-store"
    # A browser's MCP client can read the refusal: CORS stamps it as it stamps every /mcp answer.
    assert gateway.client.post(f"{elsewhere}/mcp").headers["access-control-allow-origin"] == "*"
    assert gateway.client.get("http://10.0.0.7:8080/healthz").json() == {"ok": True}
    # Host as RFC 9110 writes it, in any case and with the default port or without; nothing else.
    for host, answered in (("RELAY.Example.COM", True), (f"{RELAY_HOST}:443", True), (f"{RELAY_HOST}:8443", False),
                         (f"{RELAY_HOST}.", False), (f"user@{RELAY_HOST}", False), (f"{RELAY_HOST}:https", False),
                         (f"{RELAY_HOST}/api", False), (f"evil.example, {RELAY_HOST}", False)):
        assert gateway.client.get("/api/me", headers={"Host": host}).status_code == (200 if answered else 421), host
    # Two Host headers name no one origin, whichever comes first.
    for hosts in ((RELAY_HOST, TENANT_HOST), (TENANT_HOST, RELAY_HOST)):
        assert gateway.client.get("/api/me", headers=[("Host", h) for h in hosts]).status_code == 421, hosts
    # On a real socket, uvicorn hands over the Host the client sent: its loopback address is no
    # host this gateway serves.
    with served(create_app(Settings.from_env(gateway.env))) as base, httpx.Client(base_url=base, timeout=5) as http:
        assert http.get("/api/me").status_code == 421
        assert http.get("/api/me", headers=AT_RELAY_HOST).json()["authenticated"] is False
        assert http.get("/healthz").status_code == 200


def test_a_company_gateway_lives_under_a_path_of_its_origin_and_names_its_canonical_nip42_url(tmp_path, issuer):
    """TENANT_DOMAIN makes the gateway one company's: PUBLIC_ORIGIN is the company's own origin, the
    gateway lives under PUBLIC_PATH there (the root and its browser session are the Console's), its
    browsers sign in with the Console's principal, RELAY_PUBLIC_URL is exactly that origin under the
    same path (the URL its relay takes NIP-42 proofs for, written canonically), it admits only listed
    people, and no legacy origin is another company's. Anything else stops the process with a message
    naming what is wrong; so does the retired TENANT_WIRE_DOMAIN."""
    env = gateway_env(tmp_path, "ws://127.0.0.1:1", issuer, secp256k1.generate_secret(), **ACME)
    settings = Settings.from_env(env)
    assert (settings.company, settings.origins, settings.relay_public_url) == ("acme", (TENANT_ORIGIN,), TENANT_RELAY)
    assert (settings.public_base, settings.mcp_url, settings.served_origins[0].path) == (TENANT_BASE, TENANT_MCP, WIRE)
    moving = Settings.from_env({**env, "LEGACY_PUBLIC_ORIGINS": PUBLIC_ORIGIN})
    assert [(o.url, o.path) for o in moving.served_origins] == [(TENANT_ORIGIN, WIRE), (PUBLIC_ORIGIN, "")]
    plain = gateway_env(tmp_path, "ws://127.0.0.1:1", issuer, secp256k1.generate_secret())
    assert (Settings.from_env(plain).company, Settings.from_env(plain).public_path) == (None, "")
    canonical = f"RELAY_PUBLIC_URL must be written in its canonical form, {TENANT_RELAY!r}"
    on_path = f"RELAY_PUBLIC_URL must be {TENANT_RELAY} on this company gateway"
    origin = f"PUBLIC_ORIGIN must be https://<company>.{TENANT_DOMAIN}"
    for change, said in (
            ({"RELAY_PUBLIC_URL": f"{TENANT_RELAY}/"}, canonical),
            ({"RELAY_PUBLIC_URL": f"wss://ACME.{TENANT_DOMAIN}{WIRE}"}, canonical),
            ({"RELAY_PUBLIC_URL": f"wss://{TENANT_HOST}:443{WIRE}"}, canonical),
            ({"RELAY_PUBLIC_URL": f"wss://{TENANT_HOST}"}, on_path),
            ({"RELAY_PUBLIC_URL": f"wss://globex.{TENANT_DOMAIN}{WIRE}"}, on_path),
            ({"RELAY_PUBLIC_URL": f"{TENANT_RELAY}/x"}, on_path),
            ({"RELAY_PUBLIC_URL": f"{TENANT_RELAY}?q=1"}, "RELAY_PUBLIC_URL"),
            ({"PUBLIC_ORIGIN": f"https://ops.{TENANT_HOST}", "RELAY_PUBLIC_URL": f"wss://ops.{TENANT_HOST}{WIRE}"}, origin),
            ({"PUBLIC_ORIGIN": f"{TENANT_ORIGIN}:8443"}, origin),
            ({"PUBLIC_ORIGIN": f"https://Acme.{TENANT_DOMAIN}"}, origin),
            ({"PUBLIC_ORIGIN": PUBLIC_ORIGIN, "RELAY_PUBLIC_URL": f"{RELAY_PUBLIC}{WIRE}"}, origin),
            ({"PUBLIC_PATH": None}, "lives under a path of the company's origin"),
            ({"PUBLIC_PATH": "/wire/"}, "PUBLIC_PATH must be a path such as /wire"),
            ({"PUBLIC_PATH": "wire"}, "PUBLIC_PATH must be a path such as /wire"),
            ({"PUBLIC_PATH": "/wire/../kb"}, "PUBLIC_PATH must be a path such as /wire"),
            ({"PUBLIC_PATH": "/wire//x"}, "PUBLIC_PATH must be a path such as /wire"),
            ({"ALLOWED_EMAIL_DOMAINS": None}, "a company gateway (TENANT_DOMAIN) must be private"),
            ({"CONSOLE_PRINCIPAL_KEYS": None}, "set CONSOLE_PRINCIPAL_KEYS too"),
            ({"CONSOLE_PRINCIPAL_KEYS": None, "CONSOLE_PRINCIPAL_ISSUER": None},
             "puts this gateway under another application's origin"),
            ({"CONSOLE_PRINCIPAL_KEYS": "npub1notakey"}, "is not an Ed25519 public key as 64 hex characters"),
            ({"TENANT_WIRE_DOMAIN": TENANT_DOMAIN}, "TENANT_WIRE_DOMAIN is retired"),
            ({"LEGACY_PUBLIC_ORIGINS": f"https://globex.{TENANT_DOMAIN}"}, f"is under {TENANT_DOMAIN}"),
            ({"LEGACY_PUBLIC_ORIGINS": f"{TENANT_ORIGIN}:443"}, f"names the host and port of {TENANT_ORIGIN}"),
            ({"TENANT_DOMAIN": " "}, "TENANT_DOMAIN is set but empty"),
            ({"TENANT_DOMAIN": "localhost"}, "TENANT_DOMAIN: 'localhost'")):
        changed = {k: v for k, v in {**env, **change}.items() if v is not None}
        with pytest.raises(ConfigError) as refused:
            Settings.from_env(changed)
        assert said in str(refused.value), (change, str(refused.value))
    # A principal needs an origin whose root is someone else's; a path needs a private gateway.
    for change, said in (({"CONSOLE_PRINCIPAL_KEYS": ACME["CONSOLE_PRINCIPAL_KEYS"],
                           "CONSOLE_PRINCIPAL_ISSUER": PUBLIC_ORIGIN}, "set PUBLIC_PATH (e.g. /wire)"),
                         ({"PUBLIC_PATH": WIRE, "CONSOLE_PRINCIPAL_KEYS": ACME["CONSOLE_PRINCIPAL_KEYS"],
                           "CONSOLE_PRINCIPAL_ISSUER": PUBLIC_ORIGIN}, "a gateway under PUBLIC_PATH must be private"),
                         ({"RELAY_PUBLIC_URL": f"{RELAY_PUBLIC}/"}, f"its canonical form, {RELAY_PUBLIC!r}")):
        with pytest.raises(ConfigError) as refused:
            Settings.from_env({**plain, **change})
        assert said in str(refused.value), (change, str(refused.value))


def test_on_its_company_origin_the_gateway_answers_only_under_its_path(make_gateway, tenant_relay):
    """On the company origin every route is under /wire, matched by whole segments; the root and
    every other path are the Console's (404 here, if a proxy ever sends one). The RFC 9728 metadata
    of `<origin>/wire/mcp` is at `/.well-known/oauth-protected-resource/wire/mcp`, as RFC 9728 §3.1
    inserts it, and every 401 from /wire/mcp points there. The gateway's own sign-in and cookies do
    not exist there: the Console's principal is the browser's credential."""
    gw = make_gateway(relay=tenant_relay, base_url=TENANT_ORIGIN, **ACME)
    client = gw.client
    for path in ("/api/me", "/wirex/api/me", "/mcp", "/.well-known/oauth-protected-resource/mcp", "/",
                 "/WIRE/api/me", "/kb/wire/api/me"):
        answer = client.get(path)
        assert (answer.status_code, answer.json()["error"]) == (404, "not_found"), path
    me = client.get(f"{WIRE}/api/me").json()
    assert me == {"enabled": True, "authenticated": False, "principal": True, "relay_url": TENANT_RELAY,
                  "mcp_url": TENANT_MCP, "signups": "open"}
    for method, path in (("GET", "/auth/callback"), ("GET", "/auth/logout"), ("POST", "/auth/logout")):
        answer = client.request(method, f"{WIRE}{path}", headers={**CSRF, "Origin": TENANT_ORIGIN})
        assert (answer.status_code, answer.json()["error"]) == (404, "not_found"), path
        assert "set-cookie" not in answer.headers
    # A browser sent to the gateway's own sign-in there is sent on to the hosted page, whose sign-in is
    # the Console's: nothing is started, no state is kept and no cookie is set.
    login = client.get(f"{WIRE}/auth/login", follow_redirects=False)
    assert (login.status_code, login.headers["location"]) == (303, f"{TENANT_BASE}/")
    assert "set-cookie" not in login.headers and login.headers["cache-control"] == "no-store"
    metadata = client.get(f"/.well-known/oauth-protected-resource{WIRE}/mcp")
    assert metadata.json()["resource"] == TENANT_MCP and metadata.headers["access-control-allow-origin"] == "*"
    assert client.get(f"{WIRE}/openapi.json").json()["servers"] == [{"url": TENANT_BASE}]
    unsigned = client.post(f"{WIRE}/mcp", json=INITIALIZE, headers=MCP_ACCEPT)
    assert unsigned.status_code == 401 and unsigned.headers["access-control-allow-origin"] == "*"
    assert unsigned.headers["www-authenticate"].startswith(
        f'Bearer resource_metadata="{TENANT_ORIGIN}/.well-known/oauth-protected-resource{WIRE}/mcp"')
    assert client.options(f"{WIRE}/mcp").status_code == 204
    assert client.get("/healthz").json() == {"ok": True}


def test_a_console_principal_signs_a_browser_in_and_keys_its_account_on_the_account_id(make_gateway, tenant_relay):
    """The hosted page's only credential on the company origin is the Console's principal, sent as a
    bearer: an EdDSA JWT from CONSOLE_PRINCIPAL_KEYS, for this gateway's base alone, naming the
    Console account. The first one makes the account (`console:<account_id>`, its relay key, its room);
    the account id is one id whether the Console writes it as a number or a string. A principal that
    does not hold is 401 principal_invalid, so the page asks the Console again; an address the
    allowlists refuse is 403 and withdraws the account's admission until a principal brings an
    admitted one. No cookie is set or read."""
    gw = make_gateway(relay=tenant_relay, base_url=TENANT_ORIGIN, **ACME)
    client, store = gw.client, gw.app.state.store
    me = client.get(f"{WIRE}/api/me", headers=principal("42", name="Ada"))
    assert me.status_code == 200, me.text
    body = me.json()
    assert (body["authenticated"], body["principal"], body["user"]["email"], [r["slug"] for r in body["rooms"]]) == (
        True, True, "ada@acme.example", ["main"])
    assert "logout_url" not in body and "set-cookie" not in me.headers
    assert store.account_sub("42") == "console:42" and store.user("console:42").account_id == "42"
    same = client.get(f"{WIRE}/api/me", headers=principal(42)).json()
    assert same["user"]["npub"] == body["user"]["npub"], "the integer 42 and the string '42' are one account"
    made = client.post(f"{WIRE}/api/rooms", json={"slug": "ops"}, headers={**principal("42"), "Origin": TENANT_ORIGIN})
    assert made.status_code == 201, made.text
    # What the account hands out names the relay under its path: the join link opens the hosted page
    # at /wire/join/, and the token declares the canonical NIP-42 URL.
    minted = client.post(f"{WIRE}/api/invites", json={"room": "ops"}, headers={**principal("42"), "Origin": TENANT_ORIGIN})
    assert minted.status_code == 201, minted.text
    link = minted.json()["join_url"]
    assert link.startswith(f"{TENANT_BASE}/join/#nm1_"), link
    _, bundle, _, _ = cli._decode_invite_token(link.split("#", 1)[1])
    assert (bundle.get("relay_auth_url") or bundle["relay"]) == TENANT_RELAY
    cross = client.post(f"{WIRE}/api/rooms", json={"slug": "x"}, headers={**principal("42"), "Origin": "https://evil.example"})
    assert (cross.status_code, cross.json()["error"]) == (403, "cross_site")
    stranger = Ed25519PrivateKey.generate()
    hs256 = "Bearer " + jwt.encode({"iss": TENANT_ORIGIN, "aud": TENANT_BASE, "account_id": "42"},
                                   "a-shared-secret-long-enough-for-hs256-use", algorithm="HS256")
    for headers in (principal("42", key=stranger), principal("42", aud=TENANT_ORIGIN),
                    principal("42", aud=f"{TENANT_ORIGIN}/studio"), principal("42", aud=[TENANT_BASE, TENANT_MCP]),
                    principal("42", iss="https://globex.app.example.com"), principal("42", exp=int(time.time()) - 5),
                    principal(None), principal(True), principal(4.2), principal("42", container_id=None),
                    {"Authorization": hs256, **CSRF}, {"Authorization": "Bearer not-a-jwt", **CSRF}):
        refused = client.get(f"{WIRE}/api/me", headers=headers)
        assert (refused.status_code, refused.json()["error"]) == (401, "principal_invalid"), (headers, refused.text)
        rooms = client.get(f"{WIRE}/api/rooms/main/messages", headers=headers)
        assert rooms.status_code == 401, rooms.text
    # The allowlists hold for a principal as for a sign-in.
    unverified = client.get(f"{WIRE}/api/me", headers=principal("42", email_verified=None))
    assert (unverified.status_code, unverified.json()["error"]) == (403, "email_unverified")
    assert store.private_user("console:42") is None, "a refused address withdraws the account's admission"
    assert client.get(f"{WIRE}/api/me", headers=principal("42")).json()["authenticated"] is True
    elsewhere = client.get(f"{WIRE}/api/me", headers=principal("43", "mallory@work.example"))
    assert (elsewhere.status_code, elsewhere.json()["error"]) == (403, "not_admitted")
    assert store.account_sub("43") is None, "a refused principal makes no account"
    # A cookie is no credential here, whatever it holds.
    assert client.get(f"{WIRE}/api/me", headers={"Cookie": "__Host-cw_session=x; cw_session=y"}).json()[
        "authenticated"] is False


def test_the_first_principal_takes_over_a_provider_made_account_and_its_bearers_carry_on(
        make_gateway, tenant_relay, tenant_client):
    """Accounts a provider sign-in made (keyed on the provider's `sub`) carry on when the Console's
    principal arrives: the first principal for a Console account takes over the one such account
    with its admitted address, keys, rooms and all, and the MCP bearers that account's clients hold
    keep working, at the shared origin and at the company's /wire alike. Two such accounts with one
    address are the operator's to link (409 account_ambiguous until `gateway.migrate link-account`)."""
    gw = make_gateway(relay=tenant_relay, base_url=TENANT_ORIGIN, LEGACY_PUBLIC_ORIGINS=PUBLIC_ORIGIN, **ACME)
    client, issuer, store = gw.client, tenant_client, gw.app.state.store
    ada = new_sub()
    assert gw.sign_in(ada, email="ada@acme.example", at=PUBLIC_ORIGIN, **VOUCHED).status_code == 302
    shared = client.get(f"{PUBLIC_ORIGIN}/api/me").json()
    assert client.post(f"{PUBLIC_ORIGIN}/api/rooms", json={"slug": "ops"},
                       headers={**CSRF, "Origin": PUBLIC_ORIGIN}).status_code == 201

    def bearer(sub: str, aud: str, email: str = "ada@acme.example") -> dict:
        return {"Authorization": "Bearer " + issuer.access_token(sub, aud=[aud], email=email, **VOUCHED), **MCP_ACCEPT}

    for at, aud in ((PUBLIC_ORIGIN, f"{PUBLIC_ORIGIN}/mcp"), (TENANT_BASE, TENANT_MCP)):
        opened = client.post(f"{at}/mcp", json=INITIALIZE, headers=bearer(ada, aud))
        assert opened.status_code == 200, (at, opened.text)
    taken = client.get(f"{WIRE}/api/me", headers=principal("7"))
    assert taken.status_code == 200, taken.text
    assert taken.json()["user"]["npub"] == shared["user"]["npub"], "the same account, key and all"
    assert [r["slug"] for r in taken.json()["rooms"]] == ["main", "ops"]
    assert store.user(ada).account_id == "7" and store.account_sub("7") == ada
    for at, aud in ((PUBLIC_ORIGIN, f"{PUBLIC_ORIGIN}/mcp"), (TENANT_BASE, TENANT_MCP)):
        opened = client.post(f"{at}/mcp", json=INITIALIZE, headers=bearer(ada, aud))
        assert opened.status_code == 200, ("bearers issued before the takeover carry on", at, opened.text)
    # Two accounts a provider made with one address: which is this person's is the operator's call.
    first, second = new_sub(), new_sub()
    for sub in (first, second):
        assert gw.sign_in(sub, email="bob@acme.example", at=PUBLIC_ORIGIN, **VOUCHED).status_code == 302
    ambiguous = client.get(f"{WIRE}/api/me", headers=principal("8", "bob@acme.example"))
    assert (ambiguous.status_code, ambiguous.json()["error"]) == (409, "account_ambiguous")
    assert migrate.link_account(store, second, "8") == {"linked": {"sub": second, "account_id": "8"}}
    with pytest.raises(migrate.MigrationError):
        migrate.link_account(store, first, "8")
    linked = client.get(f"{WIRE}/api/me", headers=principal("8", "bob@acme.example"))
    assert linked.status_code == 200 and store.account_sub("8") == second
    listed = {row["sub"]: row for row in migrate.accounts(store)["accounts"]}
    assert (listed[ada]["account_id"], listed[second]["account_id"], listed[first]["account_id"]) == ("7", "8", None)


def linked_to(store, account_id: str) -> list[str]:
    """The provider subjects linked to the Console account `account_id`."""
    [links] = [row["links"] for row in migrate.accounts(store)["accounts"] if row["account_id"] == account_id]
    return [link.partition(" ")[2] for link in links]


def test_a_provider_bearer_reaches_a_principal_made_account_only_once_a_principal_links_its_identity(
        make_gateway, tenant_relay, tenant_client):
    """An MCP client signs in with the provider, whose `sub` the Console's account does not carry. A
    bearer never links itself, however its address matches: the account's own principal says which
    provider identities are its, and that list decides from then on. An identity it no longer lists,
    or one an earlier gateway linked by address alone, stops reaching the account."""
    gw = make_gateway(relay=tenant_relay, base_url=TENANT_ORIGIN, **ACME)
    client, issuer, store = gw.client, tenant_client, gw.app.state.store

    def me(account: str, email: str, *subjects: str, iss: str = issuer.url, **claims):
        if subjects:
            claims["identities"] = [{"issuer": iss, "subject": subject} for subject in subjects]
        return client.get(f"{WIRE}/api/me", headers=principal(account, email, **claims))

    def bearer(sub: str, *, aud: str = TENANT_MCP, email: str = "carol@acme.example") -> dict:
        return {"Authorization": "Bearer " + issuer.access_token(sub, aud=[aud], email=email, **VOUCHED), **MCP_ACCEPT}

    def opened(sub: str, **kwargs) -> tuple[int, str | None]:
        answer = client.post(f"{WIRE}/mcp", json=INITIALIZE, headers=bearer(sub, **kwargs))
        return answer.status_code, answer.json().get("error")

    carol, mallory = new_sub(), new_sub()
    assert me("9", "carol@acme.example").status_code == 200
    unlinked = (403, "sign_in_required")
    assert opened(mallory) == unlinked and opened(carol) == unlinked, "a verified, matching address links nobody"
    assert me("9", "carol@acme.example", carol, iss="https://elsewhere.example").status_code == 200
    assert opened(carol) == unlinked and linked_to(store, "9") == [], "another provider's subject is another person"
    assert me("9", "carol@acme.example", carol).status_code == 200
    assert opened(carol) == (200, None) and opened(mallory) == unlinked
    listed = client.post(f"{WIRE}/tools/mailbox_list", json={}, headers=bearer(carol))
    assert listed.status_code == 200, listed.text
    assert opened(carol, email="else@acme.example") == unlinked, "the address must still be the account's"
    assert me("9", "carol@acme.example").status_code == 200
    assert linked_to(store, "9") == [carol], "a principal that says nothing of identities changes none"
    for refused in (bearer("console:9"), bearer(carol, aud=f"{TENANT_ORIGIN}/mcp"), bearer(carol, aud=TENANT_BASE)):
        answer = client.post(f"{WIRE}/mcp", json=INITIALIZE, headers=refused)
        assert answer.status_code == 401, answer.text
    # A link made by address before this rule, to the wrong person, goes with the account's next principal.
    with store._db(write=True) as db:
        db.execute("UPDATE oidc_links SET subject = ? WHERE subject = ?", (mallory, carol))
    assert opened(mallory) == (200, None)
    assert me("9", "carol@acme.example", carol).status_code == 200
    assert opened(mallory) == unlinked and opened(carol) == (200, None)
    # An identity belongs to one account: the Console moved it, or took it away.
    assert me("10", "dan@acme.example", carol).status_code == 200
    assert linked_to(store, "9") == [] and linked_to(store, "10") == [carol]
    assert me("10", "dan@acme.example", identities=[]).status_code == 200
    assert linked_to(store, "10") == [] and opened(carol, email="dan@acme.example") == unlinked
    for malformed in (None, "x", [carol], [{"issuer": issuer.url}], [{"issuer": issuer.url, "subject": 7}],
                      [{"issuer": issuer.url, "subject": ""}], {"issuer": issuer.url, "subject": carol}):
        now = int(time.time())
        token = jwt.encode({"iss": TENANT_ORIGIN, "aud": TENANT_BASE, "iat": now, "exp": now + 300, "account_id": "9",
                            "email": "carol@acme.example", "email_verified": True, "tenant_id": 12,
                            "container_id": "ctr-acme", "identities": malformed}, CONSOLE_KEY, algorithm="EdDSA")
        answer = client.get(f"{WIRE}/api/me", headers={"Authorization": f"Bearer {token}", **CSRF})
        assert (answer.status_code, answer.json()["error"]) == (401, "principal_invalid"), malformed


# ============================================================== what a client's token was granted
def test_each_tool_needs_the_scope_its_token_was_granted_and_a_batch_is_refused_whole(gateway):
    """crosswire.read, crosswire.post and crosswire.invite: a token runs the tools of the scopes it
    carries, in Hydra's `scp` list or RFC 9068's `scope` text, and any other is 403
    insufficient_scope naming what to ask for. A batch with one such call runs nothing."""
    sub = new_sub()

    def granted(*scopes: str, **claims) -> dict:
        return gateway.bearer(sub, **{"scp": ["openid", "email", *scopes], **claims})

    def call(headers: dict, name: str, arguments: dict):
        return gateway.client.post(f"/tools/{name}", json=arguments, headers=headers)

    everything = granted(*TOOL_SCOPES)
    assert call(everything, "mailbox_post", {"channel": "main", "body": "the first"}).status_code == 200
    calls = {"mailbox_list": ({}, SCOPE_READ), "mailbox_history": ({"channel": "main"}, SCOPE_READ),
             "mailbox_watch": ({"channel": "main"}, SCOPE_READ), "mailbox_post": ({"channel": "main", "body": "x"}, SCOPE_POST),
             "mailbox_ack": ({"channel": "main", "id": "ab" * 32, "note": "said aloud"}, SCOPE_POST),
             "mailbox_board": ({"channel": "main", "action": "handoff_send", "params": {}}, SCOPE_POST),
             "mailbox_invite": ({"target": "main"}, SCOPE_INVITE), "mailbox_join": ({"token_or_url": "nm1_x"}, SCOPE_INVITE),
             "mailbox_revoke": ({"channel": "main", "member": "npub1x"}, SCOPE_INVITE)}
    assert set(calls) == set(mcp.HANDLERS)
    metadata = f'Bearer resource_metadata="{PUBLIC_ORIGIN}/.well-known/oauth-protected-resource/mcp"'
    for held in TOOL_SCOPES:
        for name, (arguments, needed) in calls.items():
            answers = (call(granted(held), name, arguments),
                       mcp_call(gateway, granted(held), "tools/call", {"name": name, "arguments": arguments}))
            for answer in answers:
                if needed == held:
                    assert answer.status_code != 403, (held, name, answer.text)
                    continue
                assert (answer.status_code, answer.json()["error"], answer.json()["scope"]) == (
                    403, "insufficient_scope", needed), (held, name, answer.text)
                asked = " ".join(scope for scope in SCOPES_SUPPORTED if scope not in TOOL_SCOPES or scope in (held, needed))
                assert answer.headers["www-authenticate"] == f'{metadata}, error="insufficient_scope", scope="{asked}"'
    # The board is read or written by its action.
    assert BOARD_READS < set(mcp.BOARD)
    for action in mcp.BOARD:
        writes = call(granted(SCOPE_READ), "mailbox_board", {"channel": "main", "action": action, "params": {}})
        assert (writes.status_code == 403) is (action not in BOARD_READS), (action, writes.text)
    for odd in ({"action": "no_such_action"}, {"action": ["route_list"]}, {}):
        assert call(granted(SCOPE_READ), "mailbox_board", odd).status_code == 403, odd

    def bodies() -> list[str]:
        read = call(everything, "mailbox_history", {"channel": "main", "headers_only": False}).json()
        return [message["body"] for message in read["messages"]]

    before = bodies()
    assert "the first" in before
    post = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "mailbox_post", "arguments": {"channel": "main", "body": "from a batch"}}}
    invite = {**post, "id": 3, "params": {"name": "mailbox_invite", "arguments": {"target": "main"}}}
    refused = gateway.client.post("/mcp", json=[post, invite], headers={**granted(SCOPE_POST), **MCP_ACCEPT})
    assert (refused.status_code, refused.json()["scope"]) == (403, SCOPE_INVITE)
    assert bodies() == before, "the call it was granted did not run either"
    # What runs no tool needs no scope, so a client can connect, see every tool and ask for more.
    bare = granted()
    assert mcp_call(gateway, bare, "initialize", {"protocolVersion": "2025-06-18"}).status_code == 200
    assert {t["name"] for t in mcp_call(gateway, bare, "tools/list").json()["result"]["tools"]} == set(mcp.HANDLERS)
    assert call(bare, "mailbox_list", {}).status_code == 403
    # RFC 9068's text form, alone or beside the list; a claim of another shape is no token.
    assert call(granted(scp=None, scope=f"openid {SCOPE_READ}"), "mailbox_list", {}).status_code == 200
    assert call(granted(scp=None, scope="openid crosswire.reader"), "mailbox_list", {}).status_code == 403
    for shape in ({"scp": {SCOPE_READ: True}}, {"scp": [SCOPE_READ, 7]}, {"scope": 7}):
        assert call(granted(**shape), "mailbox_list", {}).status_code == 401, shape


def test_only_a_listed_client_still_runs_tools_without_a_tool_scope(make_gateway, tmp_path, issuer):
    """LEGACY_UNSCOPED_CLIENTS, for the move to tool scopes: a listed client whose token carries none
    keeps every tool. Once its token carries one, it is held to what it carries."""
    gw = make_gateway(LEGACY_UNSCOPED_CLIENTS="first-party, another-one")

    def status(client: str, *scopes: str, name: str = "mailbox_invite") -> int:
        headers = gw.bearer(sub, client_id=client, scp=["openid", *scopes])
        return gw.client.post(f"/tools/{name}", json={"target": "main"} if name == "mailbox_invite" else {},
                              headers=headers).status_code

    sub = new_sub()
    assert status("first-party") == 200 and status("dcr-client") == 403
    assert status("first-party", SCOPE_READ) == 403 and status("first-party", SCOPE_READ, name="mailbox_list") == 200
    env = gateway_env(tmp_path, "ws://127.0.0.1:1", issuer, secp256k1.generate_secret())
    assert Settings.from_env(env).legacy_unscoped_clients == frozenset()
    with pytest.raises(ConfigError, match="LEGACY_UNSCOPED_CLIENTS is set but lists nothing"):
        Settings.from_env({**env, "LEGACY_UNSCOPED_CLIENTS": " , "})


# ========================================================= membership, as the Console says it now
class Console:
    """A stand-in for the Console's membership route, a real HTTP server on loopback: it checks the
    gateway's service token and answers for the accounts in `members`."""

    def __init__(self, token_file: Path):
        self.members, self.asked, self.down, self.token_file = set(), [], None, token_file
        console = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                question = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                console.asked.append(question)
                status, body = 200, {"member": question["account_id"] in console.members}
                if self.headers.get("Authorization") != f"Bearer {console.token_file.read_text().strip()}":
                    status, body = 401, {"error": "unauthenticated"}
                if console.down is not None:
                    status, body = console.down
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/api/v1/crosswire/membership"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def console(tmp_path):
    token_file = tmp_path / "console-token"
    token_file.write_text("service-token-1\n")
    running = Console(token_file)
    yield running
    running.server.shutdown()
    running.server.server_close()


@pytest.fixture
def company(make_gateway, tenant_relay, tenant_client, console):
    """A company gateway behind its edge that asks `console` who is a member: the gateway, with a
    clock for the Console's answers that a test can move (`gw.ahead`)."""
    edge = Ed25519PrivateKey.generate()
    gw = make_gateway(relay=tenant_relay, base_url=TENANT_ORIGIN, INGRESS_ATTESTATION_KEYS=ed25519_hex(edge),
                      TENANT_ACCESS_POLICY="sso", TENANT_CONTAINER_ID="ctr-acme", CONSOLE_MEMBERSHIP_URL=console.url,
                      CONSOLE_MEMBERSHIP_TOKEN_FILE=str(console.token_file), **ACME)

    def stamp(request) -> None:
        now = int(time.time())
        request.headers[ATTESTATION_HEADER] = jwt.encode(
            {"aud": TENANT_ORIGIN, "host": TENANT_HOST, "iat": now, "exp": now + ATTESTATION_MAX_S, "tenant_id": 12,
             "container_id": "ctr-acme", "transport": "public", "policy_version": 3}, edge, algorithm="EdDSA")

    gw.client.event_hooks = {"request": [stamp]}
    gw.ahead = 0.0
    gw.app.state.membership.clock = lambda: time.monotonic() + gw.ahead
    return gw


def connect(gw: Gateway, account: str, email: str, sub: str) -> dict:
    """The person signs in to the hosted page, and their MCP client with the provider: its headers."""
    me = gw.client.get(f"{WIRE}/api/me", headers=principal(
        account, email, identities=[{"issuer": gw.issuer.url, "subject": sub}]))
    assert me.status_code == 200, me.text
    return refreshed(gw, email, sub)


def refreshed(gw: Gateway, email: str, sub: str) -> dict:
    return {"Authorization": "Bearer " + gw.issuer.access_token(sub, aud=[TENANT_MCP], email=email, **VOUCHED), **MCP_ACCEPT}


def past_withdrawal(gw: Gateway, sub: str) -> None:
    """Wait until what is signed now is newer than `sub`'s withdrawal, whichever clock is ahead."""
    with gw.store._db() as db:
        [at] = db.execute("SELECT withdrawn_at FROM private_admissions WHERE sub = ?", (sub,)).fetchone()
    time.sleep(max(0.0, math.ceil(at) + 2 * CLOCK_LEEWAY_S - time.time()))


def test_a_removed_member_stops_within_the_revocation_limit_and_a_silent_console_refuses_past_it(company, console):
    """With CONSOLE_MEMBERSHIP_URL set, a bearer acts only while the Console said, at most
    REVOCATION_LIMIT_S ago, that its person is a member. A no withdraws the account, so no refreshed
    token brings it back. No answer carries on to the limit, then refuses, and withdraws nothing."""
    gw, ada, bob = company, new_sub(), new_sub()
    console.members |= {"1", "2"}
    headers, other = connect(gw, "1", "ada@acme.example", ada), connect(gw, "2", "bob@acme.example", bob)

    def lists(with_headers: dict) -> tuple[int, str | None]:
        answer = gw.client.post(f"{WIRE}/tools/mailbox_list", json={}, headers=with_headers)
        return answer.status_code, answer.json().get("error")

    assert console.asked == [], "a page's principal is the Console's own word already"
    assert lists(headers) == (200, None) and lists(headers) == (200, None)
    assert console.asked == [{"container_id": "ctr-acme", "issuer": gw.issuer.url, "subject": ada, "account_id": "1"}]
    assert lists(other) == (200, None) and len(console.asked) == 2
    # The token file is read each time: the kubelet's next token is the one sent.
    console.token_file.write_text("service-token-2\n")
    gw.ahead = REVOCATION_LIMIT_S - 1
    assert lists(headers) == (200, None) and len(console.asked) == 2, "still within the limit"
    gw.ahead = REVOCATION_LIMIT_S
    assert lists(headers) == (200, None) and len(console.asked) == 3, "past it the Console is asked again"
    # The Console stops answering: nothing changes until its last answer runs out.
    for down in ((503, {}), (200, {}), (200, {"member": "true"}), (200, ["member"]), (302, {"member": True})):
        console.down = down
        gw.ahead = 2 * REVOCATION_LIMIT_S - 1
        assert lists(headers) == (200, None), down
        gw.ahead = 2 * REVOCATION_LIMIT_S + 1
        assert lists(headers) == (503, "membership_unavailable"), down
        assert gw.client.post(f"{WIRE}/mcp", json=INITIALIZE, headers=headers).status_code == 503
    console.server.server_close()           # and is gone altogether
    assert lists(headers) == (503, "membership_unavailable")
    assert gw.store.private_user("console:1") is not None, "an outage withdraws nobody"


def test_a_removed_member_is_withdrawn_for_good_when_the_console_says_no(company, console):
    gw, ada, bob = company, new_sub(), new_sub()
    console.members |= {"1", "2"}
    headers, other = connect(gw, "1", "ada@acme.example", ada), connect(gw, "2", "bob@acme.example", bob)
    opened = gw.client.post(f"{WIRE}/mcp", json=INITIALIZE, headers=headers)
    assert opened.status_code == 200, opened.text
    session = gw.app.state.sessions.get(opened.headers["mcp-session-id"], "console:1",
                                        revision=gw.store.private_user("console:1").admission_revision)
    still_valid = principal("1", "ada@acme.example")
    console.members.remove("1")
    gw.ahead = REVOCATION_LIMIT_S

    def lists(with_headers: dict) -> tuple[int, str | None]:
        answer = gw.client.post(f"{WIRE}/tools/mailbox_list", json={}, headers=with_headers)
        return answer.status_code, answer.json().get("error")

    assert lists(headers) == (403, "not_a_member") and lists(other) == (200, None)
    assert session.closed.is_set(), "its open MCP session closed with it"
    asked = len(console.asked)
    assert lists(headers) == (403, "sign_in_required") and lists(refreshed(gw, "ada@acme.example", ada)) == (
        403, "sign_in_required"), "a refreshed token is no admission"
    assert len(console.asked) == asked, "a withdrawn account is not asked about"
    page = gw.client.get(f"{WIRE}/api/me", headers=still_valid)
    assert (page.status_code, page.json()["error"]) == (401, "principal_invalid"), "nor is a principal from before"
    # A member again: the Console signs a new principal, and the client gets a new token.
    console.members.add("1")
    past_withdrawal(gw, "console:1")
    assert gw.client.get(f"{WIRE}/api/me", headers=principal("1", "ada@acme.example")).status_code == 200
    assert lists(headers)[0] == 401, "the token from before the removal stays refused"
    past_cutoff(gw, "console:1")
    assert lists(refreshed(gw, "ada@acme.example", ada)) == (200, None)


def test_the_console_withdraws_an_account_at_once_with_a_signed_withdrawal(company, console):
    """POST <base>/api/membership/withdraw with the Console's signed word: the account's admission,
    sessions, streams and principals end at once, within the time its last yes still had. A principal
    withdraws nobody, and a withdrawal signs nobody in."""
    gw, ada = company, new_sub()
    console.members.add("1")
    headers = connect(gw, "1", "ada@acme.example", ada)
    route = f"{WIRE}/api/membership/withdraw"

    def withdraw(account: str = "1", *, key=CONSOLE_KEY, **claims):
        now = int(time.time())
        token = jwt.encode({"iss": TENANT_ORIGIN, "aud": f"{TENANT_ORIGIN}{route}", "iat": now, "exp": now + 60,
                            "account_id": account, "tenant_id": 12, "container_id": "ctr-acme", **claims}, key,
                           algorithm="EdDSA")
        return token, gw.client.post(route, headers={"Authorization": f"Bearer {token}"})

    for change in ({"key": Ed25519PrivateKey.generate()}, {"aud": TENANT_BASE}, {"container_id": "ctr-globex"},
                   {"exp": int(time.time()) + REVOCATION_LIMIT_S + 60}, {"iss": "https://globex.example"},
                   {"identities": "everyone"}):
        _, refused = withdraw(**change)
        assert (refused.status_code, refused.json()["error"]) == (401, "withdrawal_invalid"), (change, refused.text)
    for credential in (principal("1"), {}, headers):
        assert gw.client.post(route, headers=credential).status_code == 401
    assert gw.client.post(f"{WIRE}/tools/mailbox_list", json={}, headers=headers).status_code == 200

    opened = gw.client.post(f"{WIRE}/mcp", json=INITIALIZE, headers=headers)
    session = gw.app.state.sessions.get(opened.headers["mcp-session-id"], "console:1",
                                        revision=gw.store.private_user("console:1").admission_revision)
    page = principal("1", "ada@acme.example")
    token, done = withdraw()
    assert (done.status_code, done.json()) == (200, {"withdrawn": True}), done.text
    assert session.closed.is_set() and gw.app.state.sessions.held("console:1") == 0
    answer = gw.client.post(f"{WIRE}/tools/mailbox_list", json={}, headers=headers)
    assert (answer.status_code, answer.json()["error"]) == (403, "sign_in_required"), "the Console's last yes is void"
    for credential in (page, {"Authorization": f"Bearer {token}", **CSRF}):
        assert gw.client.get(f"{WIRE}/api/me", headers=credential).status_code == 401
    # So does one that was already past its check when the withdrawal landed.
    assert gw.store.admit_principal("console:1", "ada@acme.example", "r2", fresh=False, now=time.time(),
                                    issued_from=int(time.time()) - CLOCK_LEEWAY_S) is None
    assert gw.store.private_user("console:1") is None
    # An account the gateway never made: a principal signed before its withdrawal makes none.
    early = principal("77", "eve@acme.example")
    assert withdraw("77")[1].status_code == 200
    assert gw.client.get(f"{WIRE}/api/me", headers=early).status_code == 401
    assert gw.store.user("console:77") is None
    # An account a provider sign-in made, which no principal has named, is reached by its identity.
    made = new_sub()
    gw.provisioner.ensure_user_provisioned(made, "fay@acme.example", None)
    gw.store.begin_admission(made, "fay@acme.example", "r1", time.time(), time.time(), 60)
    past = time.time()
    assert gw.store.finish_admission(made, "r1", "fay@acme.example", None, "s1", int(past) + 60, past)
    assert withdraw("78", identities=[{"issuer": gw.issuer.url, "subject": made}])[1].status_code == 200
    assert gw.store.private_user(made) is None


def test_membership_is_configured_whole_or_not_at_all(make_gateway, tmp_path, issuer, console):
    """Without CONSOLE_MEMBERSHIP_URL a gateway asks nobody, and its bearers work as they did. With it,
    it needs its own identity, the company it asks about and a private gateway, or it does not start."""
    alone = make_gateway(**PRIVATE)
    ada = new_sub()
    assert alone.app.state.membership is None
    assert alone.sign_in(ada, email="ada@work.example", **VOUCHED).status_code == 302
    listed = alone.client.post("/tools/mailbox_list", json={},
                               headers=alone.bearer(ada, email="ada@work.example", **VOUCHED))
    assert listed.status_code == 200, listed.text
    nowhere = alone.client.post("/api/membership/withdraw", headers=principal("1"))
    assert (nowhere.status_code, nowhere.json()["error"]) == (404, "not_found")
    asking = {"CONSOLE_MEMBERSHIP_URL": console.url, "CONSOLE_MEMBERSHIP_TOKEN_FILE": str(console.token_file),
              "INGRESS_ATTESTATION_KEYS": ed25519_hex(CONSOLE_KEY), "TENANT_ACCESS_POLICY": "sso",
              "TENANT_CONTAINER_ID": "ctr-acme"}
    env = gateway_env(tmp_path, "ws://127.0.0.1:1", issuer, secp256k1.generate_secret(), **ACME)
    policy = Settings.from_env({**env, **asking}).membership
    assert (policy.url, policy.token_file, policy.container_id) == (console.url, console.token_file, "ctr-acme")
    (tmp_path / "blank").write_text(" \n")
    edge = ("INGRESS_ATTESTATION_KEYS", "TENANT_ACCESS_POLICY", "TENANT_CONTAINER_ID")
    for change, said in (
            ({"CONSOLE_MEMBERSHIP_TOKEN_FILE": None}, "set CONSOLE_MEMBERSHIP_TOKEN_FILE too"),
            ({"CONSOLE_MEMBERSHIP_URL": " "}, "set CONSOLE_MEMBERSHIP_URL too"),
            ({"CONSOLE_MEMBERSHIP_URL": "http://console.example/membership"}, "must be https:// beyond loopback"),
            ({"CONSOLE_MEMBERSHIP_URL": "https://u:p@console.example/m"}, "must be an origin alone"),
            ({"CONSOLE_MEMBERSHIP_URL": "https://console.example/m?for=all"}, "no query or fragment"),
            ({"CONSOLE_MEMBERSHIP_TOKEN_FILE": "console-token"}, "must be an absolute path"),
            ({"CONSOLE_MEMBERSHIP_TOKEN_FILE": str(tmp_path / "absent")}, "cannot read"),
            ({"CONSOLE_MEMBERSHIP_TOKEN_FILE": str(tmp_path / "blank")}, "is empty"),
            (dict.fromkeys(edge), "set TENANT_CONTAINER_ID")):
        changed = {k: v for k, v in {**env, **asking, **change}.items() if v is not None}
        with pytest.raises(ConfigError) as refused:
            Settings.from_env(changed)
        assert said in str(refused.value), (change, str(refused.value))
    public = gateway_env(tmp_path, "ws://127.0.0.1:1", issuer, secp256k1.generate_secret(), **asking)
    with pytest.raises(ConfigError, match="this gateway is public"):
        Settings.from_env(public)


def test_move_relay_moves_sealed_keyrings_and_declarations_and_retires_old_invites(make_gateway, monkeypatch, capsys):
    """`python -m gateway.migrate move-relay` moves a stopped gateway's database onto the relay URL
    its environment's RELAY_PUBLIC_URL names: every sealed keyring and joined room's declaration,
    resealed for the row it belongs to; idempotent; all or nothing; with --dry-run, nothing. Invites
    minted for the old URL are listed and cancelled, so the gateway stops redeeming them."""
    gw = make_gateway()
    keeper, member = new_sub(), new_sub()
    for sub, email in ((keeper, "keeper@work.example"), (member, "member@work.example")):
        assert gw.sign_in(sub, email=email).status_code == 302
    gw.client.cookies.clear()
    assert gw.sign_in(keeper, email="keeper@work.example").status_code == 302
    minted = gw.post_json("/api/invites", {"room": "main"})
    assert minted.status_code == 201, minted.text
    store = gw.app.state.store
    moved_env = {**gw.env, "RELAY_PUBLIC_URL": f"{RELAY_PUBLIC}{WIRE}"}
    for name, value in moved_env.items():
        monkeypatch.setenv(name, value)

    def rings() -> dict:
        return {(room.owner_sub, room.group_id): json.loads(store.room_keyring(room))["relay"]
                for sub in (keeper, member) for room in store.rooms(sub)}

    before = rings()
    assert set(before.values()) == {RELAY_PUBLIC}
    assert migrate.main(["move-relay", "--from", RELAY_PUBLIC, "--dry-run"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert (plan["applied"], plan["moved"], len(plan["open_invites"])) == (False, len(before), 1)
    assert rings() == before, "a dry run writes nothing"
    assert migrate.main(["move-relay", "--from", f"{RELAY_PUBLIC}/"]) == 0
    done = json.loads(capsys.readouterr().out)
    assert (done["from"], done["to"], done["moved"]) == (RELAY_PUBLIC, f"{RELAY_PUBLIC}{WIRE}", len(before))
    assert set(rings().values()) == {f"{RELAY_PUBLIC}{WIRE}"} and set(rings()) == set(before)
    assert done["open_invites"][0]["cancelled"] is True
    assert store.invite(minted.json()["id"])["cancelled_at"] is not None
    assert migrate.main(["move-relay", "--from", RELAY_PUBLIC]) == 0
    assert json.loads(capsys.readouterr().out)["moved"] == 0, "a second run changes nothing"
    # A value on a third relay stops the run before anything is written; so does a --from that is
    # already RELAY_PUBLIC_URL.
    monkeypatch.setenv("RELAY_PUBLIC_URL", "wss://relay.example.org")
    assert migrate.main(["move-relay", "--from", RELAY_PUBLIC]) == 2
    assert "neither" in capsys.readouterr().err and set(rings().values()) == {f"{RELAY_PUBLIC}{WIRE}"}
    assert migrate.main(["move-relay", "--from", "wss://relay.example.org"]) == 2
    assert "already names" in capsys.readouterr().err

def test_behind_a_tenant_edge_every_request_carries_an_attestation_its_policy_admits(make_gateway, tmp_path, issuer):
    """INGRESS_ATTESTATION_KEYS, TENANT_ACCESS_POLICY and TENANT_CONTAINER_ID: every request but
    /healthz carries one X-Ingress-Attestation, an EdDSA JWT the edge signed, naming this request's
    origin, this gateway's container and a transport the company's policy admits; or it is 403
    before any route runs. Here the edge's keys are real Ed25519 keys, one retiring and one new."""
    retiring, edge, stranger = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()

    def hexkey(key) -> str:
        return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    def stamp(key=edge, **claims) -> str:
        now = int(time.time())
        body = {"aud": PUBLIC_ORIGIN, "host": RELAY_HOST, "iat": now, "exp": now + ATTESTATION_MAX_S,
                "tenant_id": "tenant-1", "container_id": "ctr-acme", "transport": "tailscale", "policy_version": 7,
                **claims}
        return jwt.encode({k: v for k, v in body.items() if v is not None}, key, algorithm="EdDSA")

    edge_env = {"INGRESS_ATTESTATION_KEYS": f"{hexkey(retiring)}, {hexkey(edge)}", "TENANT_ACCESS_POLICY": "private",
                "TENANT_CONTAINER_ID": "ctr-acme"}
    gw = make_gateway(**edge_env)

    def me(*stamps: str):
        return gw.client.get("/api/me", headers=[(ATTESTATION_HEADER, s) for s in stamps])

    assert gw.client.get("/healthz").json() == {"ok": True}
    for stamps, code in (
            ((), "ingress_unattested"),
            ((stamp(), stamp()), "ingress_unattested"),
            ((stamp(key=stranger),), "ingress_unattested"),
            ((stamp(aud=TENANT_ORIGIN),), "ingress_unattested"),
            ((stamp(aud=[PUBLIC_ORIGIN, TENANT_ORIGIN]),), "ingress_unattested"),
            ((stamp(exp=int(time.time()) - 5),), "ingress_unattested"),
            ((stamp(exp=None),), "ingress_unattested"),
            ((stamp(exp=int(time.time()) + 60),), "ingress_unattested"),        # longer than one request
            ((stamp(host=None),), "ingress_unattested"),
            ((stamp(host=TENANT_HOST),), "ingress_unattested"),
            ((stamp(host=f"{RELAY_HOST}:443"),), "ingress_unattested"),
            ((stamp(tenant_id=None),), "ingress_unattested"),
            ((stamp(policy_version=None),), "ingress_unattested"),
            ((stamp(transport=None),), "ingress_unattested"),
            ((jwt.encode({"aud": PUBLIC_ORIGIN}, "not-the-edge-key-but-long-enough-for-hs256", algorithm="HS256"),),
             "ingress_unattested"),
            (("not a jwt",), "ingress_unattested"),
            ((stamp(container_id="ctr-globex"),), "wrong_container"),
            ((stamp(transport="public"),), "transport_not_permitted"),
            ((stamp(transport="network"),), "transport_not_permitted"),
            ((stamp(transport="carrier-pigeon"),), "transport_not_permitted")):
        answer = me(*stamps)
        assert (answer.status_code, answer.json()["error"]) == (403, code), (stamps, answer.text)
    assert me(stamp()).status_code == 200 and me(stamp(key=retiring, transport="privatelink")).status_code == 200
    # The host is checked first: an attested request for a host the gateway does not serve is 421.
    assert gw.client.get(f"{TENANT_ORIGIN}/api/me", headers={ATTESTATION_HEADER: stamp()}).status_code == 421
    # A whole sign-in and a room, through the edge.
    gw.client.event_hooks = {"request": [lambda request: request.headers.setdefault(ATTESTATION_HEADER, stamp())]}
    ada = new_sub()
    assert gw.sign_in(ada, email="ada@work.example").status_code == 302
    assert [r["slug"] for r in gw.client.get("/api/me").json()["rooms"]] == ["main"]
    # Ids are compared as text: the edge signs one attestation for the Console, which reads integers,
    # and for this gateway. Anything but a non-empty string or an integer is no id.
    numbered = IngressPolicy(keys=(edge.public_key(),), policy="sso", container_id="12")
    for container in (12, "12"):
        claims = numbered.verify(stamp(container_id=container, tenant_id=3), origin=PUBLIC_ORIGIN, leeway=CLOCK_LEEWAY_S,
                                 host=RELAY_HOST)
        assert (claims["container_id"], claims["tenant_id"], claims["policy_version"]) == ("12", "3", "7")
    for change, code in (({"container_id": True}, "ingress_unattested"), ({"container_id": 12.0}, "ingress_unattested"),
                         ({"container_id": " 12"}, "ingress_unattested"), ({"tenant_id": [3]}, "ingress_unattested"),
                         ({"policy_version": {"v": 7}}, "ingress_unattested"), ({"policy_version": ""}, "ingress_unattested"),
                         ({"policy_version": -1}, "ingress_unattested"), ({"policy_version": "v8"}, "ingress_unattested"),
                         ({"container_id": "012"}, "wrong_container"), ({"host": "globex.example"}, "ingress_unattested")):
        with pytest.raises(Refused) as refused:
            numbered.verify(stamp(**{"container_id": 12, **change}), origin=PUBLIC_ORIGIN, leeway=CLOCK_LEEWAY_S,
                            host=RELAY_HOST)
        assert refused.value.code == code, change
    # The policy version never goes back: an edge still enforcing the one from before a change is
    # refused from the first attestation under the new one on, even one whose transport was refused.
    tightened = IngressPolicy(keys=(edge.public_key(),), policy="private", container_id="ctr-acme")

    def under(version, **claims) -> str | None:
        try:
            tightened.verify(stamp(policy_version=version, **claims), origin=PUBLIC_ORIGIN, leeway=CLOCK_LEEWAY_S,
                             host=RELAY_HOST)
        except Refused as refused:
            return refused.code
        return None
    assert [under(7), under(7), under("9"), under(8), under(9)] == [None, None, None, "ingress_unattested", None]
    assert under(12, container_id="ctr-globex") == "wrong_container" and under(9) is None, "another company's says nothing"
    assert under(10, transport="public") == "transport_not_permitted" and under(9) == "ingress_unattested"
    assert me(stamp(policy_version=8)).status_code == 200 and me(stamp(policy_version=7)).status_code == 403
    gw.app.state.settings.ingress.highest.value = 0                 # what a restart forgets
    assert me(" " + stamp(transport="private") + " ").status_code == 200, "the Console's name for a private transport"
    # What each policy admits, as the architecture states it.
    admitted = {"sso": {"public", "network", "private", "privatelink", "tailscale"},
                "sso+network": {"network", "private", "privatelink", "tailscale"},
                "private": {"private", "privatelink", "tailscale"}}
    assert set(POLICIES) == set(admitted) and TRANSPORTS == admitted["sso"]
    for policy, transports in admitted.items():
        checker = IngressPolicy(keys=(edge.public_key(),), policy=policy, container_id="ctr-acme")
        for transport in TRANSPORTS:
            token = stamp(transport=transport)
            if transport in transports:
                assert checker.verify(token, origin=PUBLIC_ORIGIN, leeway=CLOCK_LEEWAY_S,
                                      host=RELAY_HOST)["transport"] == transport
            else:
                with pytest.raises(Refused) as refused:
                    checker.verify(token, origin=PUBLIC_ORIGIN, leeway=CLOCK_LEEWAY_S, host=RELAY_HOST)
                assert refused.value.code == "transport_not_permitted", (policy, transport)
    # All three or none; each read strictly.
    env = gateway_env(tmp_path, "ws://127.0.0.1:1", issuer, secp256k1.generate_secret())
    for change, said in (
            ({"TENANT_ACCESS_POLICY": None}, "set TENANT_ACCESS_POLICY too"),
            ({"TENANT_CONTAINER_ID": " "}, "set TENANT_CONTAINER_ID too"),
            ({"TENANT_ACCESS_POLICY": "vpn"}, "TENANT_ACCESS_POLICY must be one of sso, sso+network, private"),
            ({"INGRESS_ATTESTATION_KEYS": "npub1notahexkey"}, "is not an Ed25519 public key as 64 hex characters"),
            ({"INGRESS_ATTESTATION_KEYS": " , "}, "INGRESS_ATTESTATION_KEYS is set but lists nothing")):
        changed = {k: v for k, v in {**env, **edge_env, **change}.items() if v is not None}
        with pytest.raises(ConfigError) as refused:
            Settings.from_env(changed)
        assert said in str(refused.value), (change, str(refused.value))
    assert Settings.from_env(env).ingress is None


# ======================================================== the hosted page, served by the gateway
HOSTED_PATHS = (WIRE, f"{WIRE}/", f"{WIRE}/join", f"{WIRE}/join/")


def test_a_spoke_gateway_serves_the_hosted_page_itself_under_its_path(make_gateway, tenant_relay):
    """SERVE_HOSTED_CONSOLE=true: at /wire, /wire/, /wire/join and /wire/join/ (GET and HEAD) the
    gateway answers the hosted page, the one hydrate.py renders for a relay under /wire whose
    principal comes from /api/v1/auth/principal, byte for byte, under a policy that admits its own
    inline script and style by SHA-256 and nothing else, with the headers the console's nginx sends.
    Nothing else of the gateway moves, and on a legacy origin, served at its root, there is no page."""
    gw = make_gateway(relay=tenant_relay, base_url=TENANT_ORIGIN, SERVE_HOSTED_CONSOLE="true",
                      LEGACY_PUBLIC_ORIGINS=PUBLIC_ORIGIN, **ACME)
    client = gw.client
    pages = {}
    for path in HOSTED_PATHS:
        answer = client.get(path, follow_redirects=False)
        assert answer.status_code == 200, (path, answer.text)
        assert answer.headers["content-type"] == "text/html; charset=utf-8"
        assert {name: answer.headers[name] for name in ("cache-control", "referrer-policy", "x-content-type-options",
                                                         "x-frame-options")} == {
            "cache-control": "no-cache", "referrer-policy": "no-referrer", "x-content-type-options": "nosniff",
            "x-frame-options": "DENY"}
        assert "set-cookie" not in answer.headers
        pages[path] = (answer.content, answer.headers["content-security-policy"])
        head = client.head(path, follow_redirects=False)
        assert (head.status_code, head.content, head.headers["content-security-policy"]) == (
            200, b"", pages[path][1]), path
    assert len(set(pages.values())) == 1, "one page under one policy at every path"
    body, policy = pages[WIRE]
    page = body.decode("utf-8")
    # The policy admits exactly the page's own inline script and style, as a browser hashes them.
    script = re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)
    style = re.search(r"<style>(.*?)</style>", page, re.DOTALL).group(1)
    assert page.count("<script") == 1 and page.count("<style") == 1
    assert policy.split("; ") == [
        "default-src 'none'", f"script-src {hydrate._sha256_source(script)}", f"style-src {hydrate._sha256_source(style)}",
        "img-src 'self' data:", "connect-src 'self'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'"]
    assert (f'data-base="{WIRE}"' in page and f'data-relay="{TENANT_RELAY}"' in page
            and 'data-principal="/api/v1/auth/principal"' in page and "raw-keys" not in page)
    # hydrate.py's hosted page for the same relay and principal URL is this page, under this policy.
    console = {"title": "", "landing": "relay", "request_access_url": "", "extra_script": {},
               "principal_url": "/api/v1/auth/principal"}
    parts = hydrate.console_parts(hosted=True)
    assert body == hydrate.console_html(parts, console, "any relay name", base=WIRE, relay=TENANT_RELAY).encode()
    assert policy == hydrate.console_policy(parts, console, hosted=True)
    # Nothing beside those four paths, and the rest of the gateway as it was.
    for path in (f"{WIRE}/joinx", f"{WIRE}/join/x", f"{WIRE}x", "/", "/join"):
        assert client.get(path, follow_redirects=False).status_code == 404, path
    assert client.post(f"{WIRE}/", headers={**CSRF, "Origin": TENANT_ORIGIN}).status_code == 405
    assert client.get(f"{WIRE}/api/me").json()["principal"] is True
    assert client.get(f"{WIRE}/api/me", headers=principal("42")).json()["authenticated"] is True
    # A legacy origin is served at its root, where a principal has no audience: no hosted page there.
    for path in ("/", "/join", "/join/"):
        legacy = client.get(f"{PUBLIC_ORIGIN}{path}", follow_redirects=False)
        assert (legacy.status_code, legacy.json()["error"]) == (404, "not_found"), path
    # Off by default: the same gateway without it serves no page.
    plain = make_gateway(relay=tenant_relay, base_url=TENANT_ORIGIN, **ACME)
    for path in HOSTED_PATHS:
        answer = plain.client.get(path)
        assert answer.status_code == 404 and "content-security-policy" not in answer.headers, path


def test_serving_the_hosted_page_is_read_strictly_and_needs_its_path_and_templates(tmp_path, issuer):
    env = gateway_env(tmp_path, "ws://127.0.0.1:1", issuer, secp256k1.generate_secret(), **ACME)
    assert Settings.from_env(env).serve_hosted_console is False
    assert Settings.from_env({**env, "SERVE_HOSTED_CONSOLE": "false"}).serve_hosted_console is False
    assert Settings.from_env({**env, "SERVE_HOSTED_CONSOLE": "True"}).serve_hosted_console is True
    plain = gateway_env(tmp_path, "ws://127.0.0.1:1", issuer, secp256k1.generate_secret())
    for changed, said in (({**env, "SERVE_HOSTED_CONSOLE": "yes"}, "SERVE_HOSTED_CONSOLE must be true or false"),
                          ({**plain, "SERVE_HOSTED_CONSOLE": "true"}, "set PUBLIC_PATH (e.g. /wire)")):
        with pytest.raises(ConfigError) as refused:
            Settings.from_env(changed)
        assert said in str(refused.value), (changed.get("SERVE_HOSTED_CONSOLE"), str(refused.value))
    # The page is assembled at start, so a template that is missing stops the process there.
    with pytest.raises(hosted_console.ConsoleError, match="body.html is missing|style.css is missing"):
        hosted_console.hosted_page(WIRE, TENANT_RELAY, directory=tmp_path)


# ============================================================== Ed25519 public keys from a file
def pem(key) -> str:
    return key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()


def test_the_consoles_and_the_edges_keys_may_come_from_files_of_hex_or_pem_keys(make_gateway, tenant_relay, tmp_path,
                                                                                  issuer):
    """CONSOLE_PRINCIPAL_KEYS_FILE and INGRESS_ATTESTATION_KEYS_FILE name a file (a mounted Secret or
    ConfigMap) of Ed25519 public keys, PEM or 64 hex, in any mix, taken instead of the inline keys
    or beside them. A file that holds anything else stops the process, naming what it holds."""
    rotating, inline, edge = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    console_keys = tmp_path / "console-keys"
    console_keys.write_text(f"{pem(CONSOLE_KEY)}\n{ed25519_hex(rotating)},\n")
    edge_keys = tmp_path / "edge-keys"
    edge_keys.write_text(pem(edge))
    from_files = {k: v for k, v in ACME.items() if k != "CONSOLE_PRINCIPAL_KEYS"}
    gw = make_gateway(relay=tenant_relay, base_url=TENANT_ORIGIN, CONSOLE_PRINCIPAL_KEYS_FILE=str(console_keys),
                      INGRESS_ATTESTATION_KEYS_FILE=str(edge_keys), TENANT_ACCESS_POLICY="private",
                      TENANT_CONTAINER_ID="ctr-acme", **from_files)

    def attested(key=edge) -> dict:
        now = int(time.time())
        return {ATTESTATION_HEADER: jwt.encode({"aud": TENANT_ORIGIN, "host": TENANT_HOST, "iat": now,
                                                "exp": now + ATTESTATION_MAX_S, "tenant_id": 12,
                                                "container_id": "ctr-acme", "transport": "private",
                                                "policy_version": 1}, key, algorithm="EdDSA")}

    me = gw.client.get(f"{WIRE}/api/me", headers={**principal("42"), **attested()})
    assert me.status_code == 200 and me.json()["authenticated"] is True, me.text
    assert gw.client.get(f"{WIRE}/api/me", headers={**principal("42", key=rotating), **attested()}).status_code == 200
    stranger = Ed25519PrivateKey.generate()
    refused = gw.client.get(f"{WIRE}/api/me", headers={**principal("42", key=stranger), **attested()})
    assert (refused.status_code, refused.json()["error"]) == (401, "principal_invalid")
    unattested = gw.client.get(f"{WIRE}/api/me", headers={**principal("42"), **attested(stranger)})
    assert (unattested.status_code, unattested.json()["error"]) == (403, "ingress_unattested")

    # Beside the inline keys, the file adds to them; a blank inline value counts as unset.
    env = gateway_env(tmp_path, "ws://127.0.0.1:1", issuer, secp256k1.generate_secret(), **ACME)
    both = Settings.from_env({**env, "CONSOLE_PRINCIPAL_KEYS": f"{ed25519_hex(inline)} {ed25519_hex(CONSOLE_KEY)}",
                              "CONSOLE_PRINCIPAL_KEYS_FILE": str(console_keys)})
    assert {key.public_bytes_raw() for key in both.principal.keys} == {
        bytes.fromhex(ed25519_hex(k)) for k in (inline, CONSOLE_KEY, rotating)} and len(both.principal.keys) == 3
    blank = Settings.from_env({**env, "CONSOLE_PRINCIPAL_KEYS": " ", "CONSOLE_PRINCIPAL_KEYS_FILE": str(console_keys)})
    assert len(blank.principal.keys) == 2

    def written(name: str, text: str) -> str:
        (tmp_path / name).write_text(text)
        return str(tmp_path / name)

    private = CONSOLE_KEY.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    rsa_public = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    file_env = {**from_files, **{k: v for k, v in env.items() if k not in ACME}}
    for change, said in (
            ({"CONSOLE_PRINCIPAL_KEYS_FILE": written("private", private)},
             "holds a PEM PRIVATE KEY, not a public key: list the public key alone"),
            ({"CONSOLE_PRINCIPAL_KEYS_FILE": written("rsa", rsa_public)}, "holds a public key that is not Ed25519"),
            ({"CONSOLE_PRINCIPAL_KEYS_FILE": written("empty", "\n")}, "lists no key"),
            ({"CONSOLE_PRINCIPAL_KEYS_FILE": written("word", f"{ed25519_hex(inline)} npub1notakey")},
             "'npub1notakey', which is neither an Ed25519 public key as 64 hex characters nor a PEM public key"),
            ({"CONSOLE_PRINCIPAL_KEYS_FILE": written("torn", pem(CONSOLE_KEY)[:-30])}, "which is neither"),
            ({"CONSOLE_PRINCIPAL_KEYS_FILE": str(tmp_path / "absent")}, "CONSOLE_PRINCIPAL_KEYS_FILE: cannot read"),
            ({"CONSOLE_PRINCIPAL_KEYS_FILE": "console-keys"}, "must be the absolute path of a file"),
            ({"CONSOLE_PRINCIPAL_KEYS_FILE": str(console_keys), "CONSOLE_PRINCIPAL_ISSUER": None},
             "set CONSOLE_PRINCIPAL_ISSUER too"),
            ({"CONSOLE_PRINCIPAL_ISSUER": TENANT_ORIGIN}, "set CONSOLE_PRINCIPAL_KEYS too"),
            ({"CONSOLE_PRINCIPAL_KEYS_FILE": str(console_keys), "INGRESS_ATTESTATION_KEYS_FILE": str(edge_keys)},
             "set TENANT_ACCESS_POLICY, TENANT_CONTAINER_ID too"),
            ({"CONSOLE_PRINCIPAL_KEYS_FILE": str(console_keys), "INGRESS_ATTESTATION_KEYS_FILE": written("edge-rsa", rsa_public),
              "TENANT_ACCESS_POLICY": "private", "TENANT_CONTAINER_ID": "ctr-acme"},
             "INGRESS_ATTESTATION_KEYS_FILE: ")):
        changed = {k: v for k, v in {**file_env, **change}.items() if v is not None}
        with pytest.raises(ConfigError) as refused:
            Settings.from_env(changed)
        assert said in str(refused.value), (change, str(refused.value))


# ============================================================================ Thisbit host identity
# A Thisbit site as the gateway is told it: the site's identity secret (made here, never written down),
# its publishable key and its id. THISBIT is the pair that turns GET /api/thisbit-identity on.
THISBIT_SECRET = "is_" + secrets.token_urlsafe(32)
THISBIT_SITE_KEY = "pk_" + "relaytest" + "01"
THISBIT_SITE_ID = "6f1c2a52-6d0e-4b8a-9f3e-0c8d2b7a4e15"
THISBIT = {"THISBIT_IDENTITY_SECRET": THISBIT_SECRET, "THISBIT_SITE_KEY": THISBIT_SITE_KEY}
IDENTITY = "/api/thisbit-identity"


def thisbit_claims(answer: httpx.Response) -> dict:
    """The assertion of a 200 answer, read as Thisbit's app/host_identity.py `verify` reads one: a
    JSON {identity}, signed HS256 (the one algorithm it takes) under the site's secret, `exp` and
    `sub` required. `aud` is compared by each witness, as `verify` compares it with the site's id."""
    assert answer.status_code == 200, answer.text
    assert set(answer.json()) == {"identity"}
    token = answer.json()["identity"]
    assert jwt.get_unverified_header(token)["alg"] == "HS256"
    return jwt.decode(token, THISBIT_SECRET, algorithms=["HS256"],
                      options={"require": ["exp", "sub", "iat"], "verify_aud": False})


def test_thisbit_identity_is_configured_whole_or_not_at_all(tmp_path, issuer):
    """THISBIT_IDENTITY_SECRET and THISBIT_SITE_KEY turn the route on together, THISBIT_SITE_ID
    beside them; one without the other, a key that is not a publishable one, or an id that is not a
    UUID stops the process naming the variable. The secret never shows in the settings' repr."""
    base = gateway_env(tmp_path, "ws://127.0.0.1:1", issuer, secp256k1.generate_secret())
    assert Settings.from_env(base).thisbit is None
    on = Settings.from_env({**base, **THISBIT})
    assert (on.thisbit.site_key, on.thisbit.site_id) == (THISBIT_SITE_KEY, None)
    assert THISBIT_SECRET not in repr(on.thisbit) and THISBIT_SECRET not in repr(on)
    # Thisbit compares `aud` with str(site.id): the id is kept in that one lowercase form.
    named = Settings.from_env({**base, **THISBIT, "THISBIT_SITE_ID": THISBIT_SITE_ID.upper()})
    assert named.thisbit.site_id == THISBIT_SITE_ID
    for change, said in (
            ({"THISBIT_IDENTITY_SECRET": None}, "set THISBIT_IDENTITY_SECRET too"),
            ({"THISBIT_SITE_KEY": None}, "set THISBIT_SITE_KEY too"),
            ({"THISBIT_SITE_KEY": "  "}, "set THISBIT_SITE_KEY too"),
            ({"THISBIT_IDENTITY_SECRET": ""}, "set THISBIT_IDENTITY_SECRET too"),
            ({"THISBIT_SITE_KEY": THISBIT_SITE_ID}, "THISBIT_SITE_KEY must be the site's publishable key"),
            ({"THISBIT_SITE_KEY": "pk_two words"}, "THISBIT_SITE_KEY must be the site's publishable key"),
            ({"THISBIT_SITE_ID": THISBIT_SITE_KEY}, "THISBIT_SITE_ID must be the site's id, a UUID"),
            ({"THISBIT_IDENTITY_SECRET": "is_\u00e9t\u00e9"}, "THISBIT_IDENTITY_SECRET must be the site's identity secret"),
            ({"THISBIT_IDENTITY_SECRET": None, "THISBIT_SITE_KEY": None, "THISBIT_SITE_ID": THISBIT_SITE_ID},
             "THISBIT_SITE_ID is set, but THISBIT_IDENTITY_SECRET and THISBIT_SITE_KEY are not")):
        changed = {k: v for k, v in {**base, **THISBIT, **change}.items() if v is not None}
        with pytest.raises(ConfigError) as refused:
            Settings.from_env(changed)
        assert said in str(refused.value), (change, str(refused.value))


def test_a_signed_in_browser_gets_a_short_lived_thisbit_identity_for_its_own_account(make_gateway):
    """GET /api/thisbit-identity answers the Thisbit widget's own same-origin GET (no console header,
    no Origin) for the browser's signed-in account: `sub` its public address (never the provider's
    subject), `name` its display name trimmed (else its email), no `email` where the address is only
    the provider's word, no `aud` unless THISBIT_SITE_ID names the site. It lives ASSERTION_LIFETIME_S
    and never past the session that vouched for it, is never cached or embedded elsewhere, and a
    request a browser marks as from another site is refused. Signed out it is 401, and an account
    Thisbit would refuse (no name it can show) is 422; with the route off it is 404."""
    gw = make_gateway(**THISBIT)
    client = gw.client
    signed_out = client.get(IDENTITY)
    assert (signed_out.status_code, signed_out.json()["error"]) == (401, "signed_out")
    sub = new_sub()
    assert gw.sign_in(sub, email="ada@example.com", name="  Ada Lovelace ").status_code == 302
    me = client.get("/api/me").json()
    before = int(time.time())
    answer = client.get(IDENTITY)
    claims, after = thisbit_claims(answer), int(time.time())
    assert answer.headers["cache-control"] == "no-store"
    assert answer.headers["cross-origin-resource-policy"] == "same-origin"
    assert (claims["sub"], claims["name"]) == (me["user"]["npub"], "Ada Lovelace")
    assert sub not in answer.text, "the provider's subject stays inside the gateway"
    assert "email" not in claims, "a public gateway's address is the provider's word alone: never signed"
    assert "aud" not in claims
    assert before <= claims["iat"] <= after and claims["exp"] - claims["iat"] == ASSERTION_LIFETIME_S
    for site, status in (("same-origin", 200), ("none", 200), ("same-site", 403), ("cross-site", 403)):
        marked = client.get(IDENTITY, headers={"Sec-Fetch-Site": site})
        assert marked.status_code == status, (site, marked.text)
        if status == 403:
            assert marked.json()["error"] == "cross_site"
    # A session that ends sooner than ASSERTION_LIFETIME_S ends its identity with it.
    soon = int(time.time()) + 120
    browser_as(gw, None)
    assert gw.sign_in(new_sub(), email="grace@example.com", name=None, exp=soon).status_code == 302
    claims = thisbit_claims(client.get(IDENTITY))
    assert (claims["exp"], claims["name"]) == (soon, "grace@example.com"), "no name: the email is shown"
    # No name Thisbit can show (1 character, or one with an invisible format character) and no email:
    # an account from before every sign-in carried a verified address.
    for name in ("X", "Ada\u200b Lovelace"):
        browser_as(gw, None)
        legacy = new_sub()
        assert gw.sign_in(legacy, name=name).status_code == 302
        with contextlib.closing(sqlite3.connect(gw.store.path)) as db, db:
            db.execute("UPDATE users SET email = NULL WHERE sub = ?", (legacy,))
        refused = client.get(IDENTITY)
        assert (refused.status_code, refused.json()["error"]) == (422, "identity_refused"), name
    browser_as(gw, None)
    assert client.get(IDENTITY).status_code == 401
    # Off: a gateway without the pair signs nobody, signed in or not.
    off = make_gateway()
    assert off.sign_in(new_sub(), email="ada@example.com", name="Ada").status_code == 302
    assert (off.client.get(IDENTITY).status_code, off.client.get(IDENTITY).json()["error"]) == (404, "not_found")


def test_a_private_gateway_signs_its_admitted_address_for_the_site_its_id_names(make_gateway):
    """On a private gateway the account's address is one the provider verified and the allowlists
    admitted: it is signed as `email`, lower-cased, which Thisbit matches to a workspace member;
    THISBIT_SITE_ID is `aud`. An address under a special-use domain, which Thisbit's address check
    refuses, is left out so the person still joins as their `sub`. A session whose admission was
    withdrawn gets no identity."""
    gw = make_gateway(**PRIVATE, **THISBIT, THISBIT_SITE_ID=THISBIT_SITE_ID)
    sub = new_sub()
    session = private_sign_in(gw, sub, "ada@work.example")
    claims = thisbit_claims(gw.client.get(IDENTITY))
    me = gw.client.get("/api/me").json()
    assert (claims["sub"], claims["email"], claims["name"], claims["aud"]) == (
        me["user"]["npub"], "ada@work.example", "ada@work.example", THISBIT_SITE_ID)
    # The same subject refused at a later sign-in (an address the lists do not admit) loses its
    # admission, and with it every session it held: the old cookie vouches for nobody.
    browser_as(gw, None)
    assert gw.sign_in(sub, email="mallory@elsewhere.example", **VOUCHED).status_code == 403
    browser_as(gw, session)
    assert gw.client.get(IDENTITY).status_code == 401
    special = make_gateway(ALLOWED_EMAIL_DOMAINS="corp.test", **THISBIT)
    private_sign_in(special, new_sub(), "lin@corp.test")
    claims = thisbit_claims(special.client.get(IDENTITY))
    assert "email" not in claims and claims["name"] == "lin@corp.test"


def test_on_the_company_origin_the_identity_follows_the_principal_and_redirects_stay_under_wire(
        make_gateway, tenant_relay):
    """Under /wire the browser's credential is the Console's principal, so the identity is signed
    for the account a principal names, and never past its `exp`. A widget's own GET there carries
    no bearer (and the edge strips cookies toward the gateway): 401, which is why a hosted page
    names its Console's identity route instead (relay.toml.example). Every redirect the gateway makes
    from a /wire request stays under /wire, trailing slash or not: `/wire/api/me/` is
    `/wire/api/me`, never the Console's `/api/me`, and `/wire/auth/login/` reaches the hosted page."""
    gw = make_gateway(relay=tenant_relay, base_url=TENANT_ORIGIN, **ACME, **THISBIT)
    client = gw.client
    widget = client.get(f"{WIRE}{IDENTITY}", headers={"Cookie": "__Host-cw_session=x"})
    assert (widget.status_code, widget.json()["error"]) == (401, "signed_out")
    held = principal("42", name="Ada")
    me = client.get(f"{WIRE}/api/me", headers=held).json()
    claims = thisbit_claims(client.get(f"{WIRE}{IDENTITY}", headers=held))
    assert (claims["sub"], claims["name"], claims["email"]) == (me["user"]["npub"], "Ada", "ada@acme.example")
    issued = jwt.decode(held["Authorization"].split(" ", 1)[1], options={"verify_signature": False})
    assert claims["exp"] == min(claims["iat"] + ASSERTION_LIFETIME_S, issued["exp"])
    stale = client.get(f"{WIRE}{IDENTITY}", headers=principal("42", exp=int(time.time()) - 5))
    assert (stale.status_code, stale.json()["error"]) == (401, "signed_out")
    for asked, location in ((f"{WIRE}/api/me/", f"{TENANT_BASE}/api/me"),
                            (f"{WIRE}{IDENTITY}/", f"{TENANT_BASE}{IDENTITY}"),
                            (f"{WIRE}/auth/login/", f"{TENANT_BASE}/auth/login"),
                            (f"{WIRE}/auth/login", f"{TENANT_BASE}/")):
        answer = client.get(asked, headers=held, follow_redirects=False)
        assert answer.headers.get("location") == location, (asked, answer.status_code, answer.headers)
        assert answer.status_code in (303, 307) and "set-cookie" not in answer.headers
    followed = client.get(f"{WIRE}/api/me/", headers=held)
    assert followed.status_code == 200 and followed.json()["user"]["npub"] == me["user"]["npub"]
    # The gateway itself is no page at /wire or /wire/: the edge serves the hosted page there.
    for path in (WIRE, f"{WIRE}/"):
        assert client.get(path, follow_redirects=False).status_code == 404, path


def _reference_thisbit_verify(assertion: str, *, site_id: str, require_aud: bool) -> dict:
    """Standalone HS256 JWT check matching Thisbit's `app/host_identity.py:verify`, used when
    `THISBIT_SRC` is not checked out (e.g. public CI with zero-skip enforcement)."""
    try:
        claims = jwt.decode(assertion, THISBIT_SECRET, algorithms=["HS256"],
                            options={"verify_aud": False, "require": ["sub", "name", "exp", "iat"]})
    except jwt.InvalidTokenError as exc:
        return {"refused": str(exc)}
    aud = claims.get("aud")
    if aud is not None and aud != site_id:
        return {"refused": "the signed identity is for a different site"}
    if require_aud and aud != site_id:
        return {"refused": "missing aud"}
    return {"subject": claims["sub"], "name": claims["name"], "email": claims.get("email"),
            "expires_at": int(claims["exp"])}


def thisbit_verify(assertion: str, *, site_id: str, require_aud: bool) -> dict:
    """Thisbit's own `verify` (app/host_identity.py), run in a Thisbit checkout's interpreter when
    THISBIT_SRC is set; otherwise falls back to the standalone reference verifier so public CI
    exercises the full contract without skipping."""
    src = os.environ.get("THISBIT_SRC")
    if not src:
        return _reference_thisbit_verify(assertion, site_id=site_id, require_aud=require_aud)
    python = os.environ.get("THISBIT_PYTHON") or str(Path(src) / ".venv" / "bin" / "python")
    program = (
        "import json, sys, uuid\n"
        "from app.host_identity import HostIdentityError, verify\n"
        "asked = json.load(sys.stdin)\n"
        "try:\n"
        "    user = verify(asked['assertion'], asked['secret'], site_id=uuid.UUID(asked['site_id']),\n"
        "                  require_aud=asked['require_aud'])\n"
        "except HostIdentityError as exc:\n"
        "    print(json.dumps({'refused': str(exc)}))\n"
        "else:\n"
        "    print(json.dumps({'subject': user.subject, 'name': user.name, 'email': user.email,\n"
        "                      'expires_at': int(user.expires_at.timestamp())}))\n")
    done = subprocess.run([python, "-c", program], cwd=src, capture_output=True, text=True, check=False,
                          input=json.dumps({"assertion": assertion, "secret": THISBIT_SECRET, "site_id": site_id,
                                            "require_aud": require_aud}))
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_thisbit_admits_the_identities_this_gateway_signs(make_gateway):
    """The real-contract witness: Thisbit's own `verify` admits what the gateway signs, as the
    person the gateway named. With THISBIT_SITE_ID it holds on an identity_only site (`aud`
    required) and is refused for another site; without it, an ordinary site admits it."""
    gw = make_gateway(**PRIVATE, **THISBIT, THISBIT_SITE_ID=THISBIT_SITE_ID)
    private_sign_in(gw, new_sub(), "ada@work.example")
    signed = gw.client.get(IDENTITY).json()["identity"]
    claims = thisbit_claims(gw.client.get(IDENTITY))
    admitted = thisbit_verify(signed, site_id=THISBIT_SITE_ID, require_aud=True)
    me = gw.client.get("/api/me").json()
    assert admitted == {"subject": me["user"]["npub"], "name": "ada@work.example", "email": "ada@work.example",
                        "expires_at": admitted["expires_at"]}
    assert abs(admitted["expires_at"] - claims["exp"]) <= 1
    elsewhere = thisbit_verify(signed, site_id="00000000-0000-4000-8000-000000000000", require_aud=False)
    assert elsewhere == {"refused": "the signed identity is for a different site"}
    plain = make_gateway(**THISBIT)
    assert plain.sign_in(new_sub(), email="ada@example.com", name="Ada").status_code == 302
    ordinary = thisbit_verify(plain.client.get(IDENTITY).json()["identity"], site_id=THISBIT_SITE_ID,
                              require_aud=False)
    assert (ordinary.get("name"), ordinary.get("email")) == ("Ada", None), ordinary
    assert "refused" in thisbit_verify(plain.client.get(IDENTITY).json()["identity"], site_id=THISBIT_SITE_ID,
                                       require_aud=True), "an identity_only site needs THISBIT_SITE_ID"



# ================================================================ who gets an account at all
def raw_sign_in(gw: Gateway, sub: str, **claims):
    """A browser sign-in whose ID token says exactly `claims` and nothing more: no address or
    verification the test did not name (`Gateway.sign_in` vouches for one on a public gateway)."""
    browser_as(gw, None)
    login = gw.client.get("/auth/login", follow_redirects=False)
    code, state = gw.issuer.approve(login.headers["location"], sub=sub, **claims)
    return gw.client.get("/auth/callback", params={"code": code, "state": state}, follow_redirects=False)


def test_a_public_relay_gives_an_account_to_a_verified_address_and_to_nothing_less(make_gateway):
    """A public gateway lists nobody, and still admits only a person its provider vouches for by
    a mailbox: `email_verified` must be the JSON value true, on the browser's door and on a
    bearer's first use alike. Every refusal comes before anything is made: no key, no daily
    signup, no session. The relay has two signups a day and the refusals run first, so the two
    admitted afterwards prove none was taken."""
    gw = make_gateway(MAX_DAILY_SIGNUPS="2")
    unverified, missing, unreadable = "has not verified yours", "carried no email address", "so it is not admitted"
    refused = [
        ({"email": "mallory@example.com"}, unverified, "email_unverified"),
        ({"email": "mallory@example.com", "email_verified": False}, unverified, "email_unverified"),
        ({"email": "mallory@example.com", "email_verified": "true"}, unverified, "email_unverified"),
        ({"email": "mallory@example.com", "email_verified": 1}, unverified, "email_unverified"),
        ({"email_verified": True}, missing, "email_missing"),
        ({"email": "mallory@example.com@evil.test", "email_verified": True}, unreadable, "email_malformed"),
        ({"email": "mallory@localhost", "email_verified": True}, unreadable, "email_malformed"),
    ]
    for claims, says, code in refused:
        sub = new_sub()
        page = raw_sign_in(gw, sub, **claims)
        assert page.status_code == 403 and says in page.text, (claims, page.text)
        assert "gives accounts to verified email addresses" in page.text and "private" not in page.text
        assert "cw_session=" not in page.headers.get("set-cookie", "").replace('cw_session="";', "")
        token = gw.issuer.access_token(sub, aud=[MCP_URL], **claims)
        first_use = mcp_call(gw, {"Authorization": f"Bearer {token}"}, "initialize", {"protocolVersion": "2025-06-18"})
        assert (first_use.status_code, first_use.json()["error"]) == (403, code), (claims, first_use.text)
        assert f"{PUBLIC_ORIGIN}/auth/login" in first_use.json()["message"]
        assert gw.store.user(sub) is None, claims
    ada, grace = new_sub(), new_sub()
    assert raw_sign_in(gw, ada, email="Ada@Example.com", email_verified=True).status_code == 302
    by_bearer = gw.issuer.access_token(grace, aud=[MCP_URL], ext={"email": "grace@example.com", "email_verified": True})
    assert mcp_call(gw, {"Authorization": f"Bearer {by_bearer}"}, "initialize",
                    {"protocolVersion": "2025-06-18"}).status_code == 200
    assert gw.store.user(ada).email == "Ada@Example.com" and gw.store.user(grace).email == "grace@example.com"
    # A verified flag in one set of claims never vouches for an address in the other.
    split = gw.issuer.access_token(new_sub(), aud=[MCP_URL], email="eve@example.com", ext={"email_verified": True})
    assert mcp_call(gw, {"Authorization": f"Bearer {split}"}, "initialize",
                    {"protocolVersion": "2025-06-18"}).json()["error"] == "email_unverified"

    # An account that exists is reached by a bearer whatever address it carries: a token of a
    # narrow scope names none. A browser sign-in the provider no longer vouches for is refused,
    # and the session the browser held goes with it.
    bare = gw.issuer.access_token(ada, aud=[MCP_URL])
    assert mcp_call(gw, {"Authorization": f"Bearer {bare}"}, "tools/list").status_code == 200
    assert gw.sign_in(ada).status_code == 302 and gw.client.get("/api/me").json()["authenticated"]
    session = gw.client.cookies.get("cw_session")
    login = gw.client.get("/auth/login", follow_redirects=False)
    code, state = gw.issuer.approve(login.headers["location"], sub=ada, email="ada@example.com", email_verified=False)
    lapsed = gw.client.get("/auth/callback", params={"code": code, "state": state}, follow_redirects=False)
    assert lapsed.status_code == 403 and unverified in lapsed.text
    assert session and gw.client.cookies.get("cw_session") is None, "the refused sign-in clears the session cookie"


def test_closed_signups_make_no_account_and_leave_every_account_that_exists(make_gateway, tmp_path, issuer):
    """SIGNUPS=closed is the operator's switch for new accounts: nobody gets one, at the browser's
    door or a bearer's, and the page and the console's signed-out panel say so. An account made
    before signs in, reads and posts as it did."""
    gw = make_gateway()
    ada = new_sub()
    assert gw.sign_in(ada, name="Ada").status_code == 302
    assert gw.client.get("/api/me").json()["authenticated"]
    with pytest.raises(ConfigError, match="SIGNUPS must be open or closed"):
        Settings.from_env({**gw.env, "SIGNUPS": "paused"})
    app = create_app(Settings.from_env({**gw.env, "SIGNUPS": "closed"}))
    with TestClient(app, base_url=PUBLIC_ORIGIN) as client:
        closed = Gateway(client, app, gw.env, gw.issuer, gw.relay_server)
        assert not closed.settings.signups_open
        assert client.get("/api/me").json()["signups"] == "closed"
        late = new_sub()
        page = closed.sign_in(late)
        assert page.status_code == 403 and "New accounts are closed on this relay" in page.text
        assert "cw_session" not in page.headers.get("set-cookie", "")
        by_bearer = mcp_call(closed, closed.bearer(late), "initialize", {"protocolVersion": "2025-06-18"})
        assert (by_bearer.status_code, by_bearer.json()["error"]) == (403, "signups_closed")
        assert closed.store.user(late) is None
        assert closed.sign_in(ada).status_code == 302
        assert client.get("/api/me").json()["user"]["name"] == "Ada"
        assert say(closed, "main", {"body": "still here"}).status_code == 201
        assert mcp_call(closed, closed.bearer(ada), "tools/list").status_code == 200


def test_a_suspended_account_is_refused_at_every_door_until_its_operator_lifts_it(make_gateway, monkeypatch, capsys):
    """`python -m gateway.migrate suspend` beside a serving gateway: the account's next request is
    refused at each door (its browser session, a new sign-in, its bearer, a tool call of an MCP
    session it already holds), and nothing of it is deleted. `unsuspend` gives all of it back."""
    gw = make_gateway()
    ada, grace = new_sub(), new_sub()
    assert gw.sign_in(grace, email="grace@example.com").status_code == 302
    browser_as(gw, None)
    assert gw.sign_in(ada, email="ada@example.com").status_code == 302
    assert say(gw, "main", {"body": "before"}).status_code == 201
    bearer = gw.bearer(ada)
    opened = mcp_call(gw, bearer, "initialize", {"protocolVersion": "2025-06-18"})
    held = {**bearer, "Mcp-Session-Id": opened.headers["mcp-session-id"]}
    assert not tool(gw, held, "mailbox_list")["isError"]
    for name, value in gw.env.items():
        monkeypatch.setenv(name, value)

    assert migrate.main(["suspend", "--email", "ADA@example.com"]) == 0
    [done] = json.loads(capsys.readouterr().out)["suspended"]
    assert (done["sub"], done["email"]) == (ada, "ada@example.com") and done["npub"].startswith("npub1")
    assert gw.store.user(ada).suspended_at == done["suspended_at"]
    assert not gw.client.get("/api/me").json()["authenticated"], "the session it held no longer holds"
    assert say(gw, "main", {"body": "after"}).status_code == 401
    page = gw.sign_in(ada, email="ada@example.com")
    assert page.status_code == 403 and "This account is suspended on this relay" in page.text
    for answer in (mcp_call(gw, bearer, "tools/list"), mcp_call(gw, held, "tools/call", {"name": "mailbox_list"}),
                   gw.client.post("/tools/mailbox_list", json={}, headers=bearer)):
        assert (answer.status_code, answer.json()["error"]) == (403, "account_suspended"), answer.text
    # Another account is untouched, and the listing says who is suspended.
    assert mcp_call(gw, gw.bearer(grace), "tools/list").status_code == 200
    assert migrate.main(["accounts"]) == 0
    listed = {row["sub"]: row["suspended_at"] for row in json.loads(capsys.readouterr().out)["accounts"]}
    assert listed == {grace: None, ada: done["suspended_at"]}
    assert migrate.main(["suspend", "--sub", "nobody"]) == 2 and "no account row" in capsys.readouterr().err

    assert migrate.main(["unsuspend", "--sub", ada]) == 0
    assert json.loads(capsys.readouterr().out)["unsuspended"][0]["suspended_at"] is None
    assert not tool(gw, held, "mailbox_list")["isError"], "its open MCP session carries on"
    assert gw.sign_in(ada, email="ada@example.com").status_code == 302
    read = gw.client.get("/api/rooms/main/messages", headers=CONSOLE).json()
    assert [m["body"] for m in read["messages"]] == ["before"], "its room and what it wrote are as they were"


def test_one_network_address_makes_only_so_many_accounts_a_day(make_gateway):
    """MAX_SIGNUPS_PER_IP_DAY, through a real uvicorn server, which takes X-Forwarded-For from the
    proxies FORWARDED_ALLOW_IPS trusts (loopback, here): an IPv4 address is one source and an IPv6
    /64 is one source, each counted apart; a source past its limit makes no account, while the
    accounts it made carry on; and what is kept is a keyed digest, never an address."""
    gw = make_gateway(MAX_SIGNUPS_PER_IP_DAY="2")
    # A request that names no client address makes no account while the limit is set (the test
    # client's own peer is the word "testclient"): refused loudly, not counted as nobody.
    unknown = new_sub()
    page = gw.sign_in(unknown)
    assert page.status_code == 500 and "could not tell which one this sign-in came from" in page.text
    assert gw.store.user(unknown) is None
    first_use = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}
    with served(gw.app) as base, httpx.Client(headers=AT_RELAY_HOST, base_url=base,
                                              timeout=gw.settings.relay_timeout_s) as http:
        def arrive(sub: str, address: str) -> httpx.Response:
            return http.post("/mcp", json=first_use, headers={**gw.bearer(sub), "X-Forwarded-For": address,
                                                              "Accept": "application/json"})

        home, office = "203.0.113.7", "2001:db8:1:2::"
        made = [new_sub() for _ in range(5)]
        assert [arrive(sub, address).status_code for sub, address in zip(
            made, (home, home, f"{office}5", f"{office}ffff:1", "::ffff:203.0.113.8"), strict=True)] == [200] * 5
        third = new_sub()
        refused = arrive(third, home)
        assert (refused.status_code, refused.json()["error"]) == (429, "signup_source_limit"), refused.text
        assert (refused.json()["limit"], refused.json()["used"]) == (2, 2) and "100%" in refused.json()["message"]
        assert refused.json()["resets_at"] == day_start(time.time()) + DAY_S
        # Another host of the same IPv6 /64 is the same source; the next /64 is another.
        assert arrive(new_sub(), f"{office}dead:beef").json()["error"] == "signup_source_limit"
        assert arrive(new_sub(), "2001:db8:1:3::5").status_code == 200
        # An IPv4-mapped address is its IPv4 address: 203.0.113.8 has made one, and makes one more.
        assert arrive(new_sub(), "203.0.113.8").status_code == 200
        assert arrive(new_sub(), "203.0.113.8").json()["error"] == "signup_source_limit"
        assert gw.store.user(third) is None
        assert arrive(made[0], home).status_code == 200, "an account that exists is not a signup"
    raw = b"".join(path.read_bytes() for path in Path(gw.env["DATA_DIR"]).glob("gateway.db*"))
    assert b"203.0.113" not in raw and b"2001:db8" not in raw, "no address is kept"
    with sqlite3.connect(gw.store.path) as db:
        assert sorted(count for (count,) in db.execute("SELECT signups FROM signup_sources")) == [1, 2, 2, 2]


def test_the_per_address_count_and_the_account_are_one_transaction(tmp_path):
    store = Store(tmp_path / "gateway.db", Sealer(os.urandom(32)))
    store.migrate()
    now = time.time()

    def signup(sub: str, source: str | None, limit: int | None, *, at: float = now):
        secret = secp256k1.generate_secret()
        return store.insert_user(sub, None, None, secret=secret, pubkey=secp256k1.pubkey_gen(secret).hex(),
                                 campaign_key="ab" * 32, now=at, daily_limit=100, source=source, source_limit=limit)

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = [f.exception() for f in [pool.submit(signup, f"s{i}", "home", 3) for i in range(8)]]
    assert sum(1 for outcome in outcomes if outcome is None) == 3, "exactly the limit, however many arrive at once"
    assert {type(outcome) for outcome in outcomes if outcome is not None} == {QuotaExceeded}
    assert store.signups_from("home", now) == 3
    with pytest.raises(ValueError, match="needs the address"):
        signup("nowhere", None, 3)
    # No limit: nothing is counted or kept. Tomorrow the count starts again, and yesterday's is gone.
    signup("uncounted", "home", None)
    assert store.signups_from("home", now) == 3
    signup("tomorrow", "home", 3, at=now + DAY_S)
    with sqlite3.connect(store.path) as db:
        assert db.execute("SELECT day, signups FROM signup_sources").fetchall() == [(day_start(now + DAY_S), 1)]
    with pytest.raises(ApiError, match="New accounts are closed") as closed:
        store.insert_user("late", None, None, secret=b"\x01" * 32, pubkey="cd" * 32, campaign_key="ab" * 32, now=now,
                          daily_limit=100, signups_open=False)
    assert (closed.value.code, closed.value.status) == ("signups_closed", 403)


# ================================================================ one invite quota, every way to mint
def test_console_and_mcp_invites_count_against_one_daily_quota(make_gateway):
    """MAX_INVITES_PER_USER_DAY is one quota: an invite an MCP client mints with mailbox_invite
    counts beside the console's, whichever comes first, over /mcp and over /tools. A mint past it
    is refused before nostr-mailbox mints anything (the room does not rotate), and an invite an
    MCP client minted is listed and cancelled by the console like its own."""
    gw = make_gateway(MAX_INVITES_PER_USER_DAY="3")
    sub = new_sub()
    assert gw.sign_in(sub).status_code == 302
    headers = gw.bearer(sub)
    group = f"main-{gw.store.user(sub).pubkey[:12]}"

    def used() -> int:
        return gw.client.get("/api/me").json()["quotas"]["invites_today"]["used"]

    assert gw.post_json("/api/invites", {"room": "main"}).status_code == 201
    by_mcp = tool(gw, headers, "mailbox_invite", {"target": "main", "history": "from-now"})
    assert not by_mcp["isError"] and used() == 2, by_mcp
    by_action = gw.client.post("/tools/mailbox_invite", json={"target": group}, headers=headers)
    assert by_action.status_code == 200 and used() == 3, by_action.text
    epoch = gw.client.get("/api/me").json()["rooms"][0]["epoch"]

    over = tool(gw, headers, "mailbox_invite", {"target": "main", "history": "from-now"})
    assert over["isError"] and over["structuredContent"]["code"] == "invite_limit", over
    assert (over["structuredContent"]["limit"], over["structuredContent"]["used"]) == (3, 3)
    assert "console and connected apps together" in over["structuredContent"]["hint"]
    action = gw.client.post("/tools/mailbox_invite", json={"target": group}, headers=headers)
    assert (action.status_code, action.json()["code"]) == (429, "invite_limit"), action.text
    console = gw.post_json("/api/invites", {"room": "main"})
    assert (console.status_code, console.json()["error"]) == (429, "invite_limit")
    assert used() == 3 and gw.client.get("/api/me").json()["rooms"][0]["epoch"] == epoch, "nothing was minted"

    # The console's keeper sees all three open, the MCP client's among them, and cancels one of those.
    _, _, _, extra = cli._decode_invite_token(cli._token_from_link(by_mcp["structuredContent"]["join_url"]))
    minted_by_mcp = keyrings.code_digest(extra["group_code"])
    access = gw.client.get("/api/rooms/main/access", headers=CONSOLE).json()
    assert len(access["invites"]) == 3 and minted_by_mcp in {invite["id"] for invite in access["invites"]}
    row = gw.store.invite(minted_by_mcp)
    assert (row["owner_sub"], row["room_slug"], row["role"], row["history"]) == (sub, "main", "read-write", "from-now")
    cancelled = gw.client.delete(f"/api/rooms/main/invites/{minted_by_mcp}", headers=CONSOLE)
    assert cancelled.status_code == 200, cancelled.text
    guest = new_sub()
    guest_headers = gw.bearer(guest)
    assert mcp_call(gw, guest_headers, "initialize", {"protocolVersion": "2025-06-18"}).status_code == 200
    spent = tool(gw, guest_headers, "mailbox_join", {"token_or_url": by_mcp["structuredContent"]["join_url"]})
    assert spent["isError"] and spent["structuredContent"]["code"] == "invite_cancelled", spent
    assert used() == 3, "a cancelled invite was still minted today"


# ================================================================ the hosted roster
def hosted_roster(gw: Gateway) -> list[str] | None:
    """The gateway's hosted roster as the relay holds it, read by the gateway's own key."""
    signer = gw.provisioner.gateway_signer
    with gw.provisioner._client(signer) as relay:
        held = relay.query({"kinds": [roster.KIND], "authors": [signer.pubkey], "#d": [roster.D_TAG]})
    if not held:
        return None
    newest = max(held, key=lambda event: (event.created_at, event.id))
    body = json.loads(newest.content)
    assert body.keys() == {"v", "keys"} and body["v"] == roster.VERSION and body["keys"] == sorted(body["keys"])
    return body["keys"]


def test_only_a_private_gateway_publishes_a_hosted_roster(tmp_path, issuer):
    env = gateway_env(tmp_path, "ws://127.0.0.1:1", issuer, secp256k1.generate_secret())
    assert not Settings.from_env(env).publish_hosted_roster
    with pytest.raises(ConfigError, match="HOSTED_KEY_ROSTER=true vouches .* this gateway is public"):
        Settings.from_env({**env, "HOSTED_KEY_ROSTER": "true"})
    with pytest.raises(ConfigError, match="HOSTED_KEY_ROSTER must be true or false"):
        Settings.from_env({**env, **PRIVATE, "HOSTED_KEY_ROSTER": "yes"})
    assert Settings.from_env({**env, **PRIVATE, "HOSTED_KEY_ROSTER": "true"}).publish_hosted_roster


def test_the_hosted_roster_lists_each_account_before_its_key_is_enrolled_and_until_its_admission_ends(
        make_gateway, relay_server, monkeypatch):
    """HOSTED_KEY_ROSTER=true, for a relay whose reconciler evicts every key nobody vouches for: the
    gateway's key signs which keys are its accounts in good standing. A new account's key is on the
    relay's copy before the relay enrolls it; a withdrawal takes it off, and forgets the relay
    membership, so the account enrolls again when it is admitted again (here after the relay evicted
    it, as the reconciler does); a suspension takes it off too. A roster that cannot be published
    enrolls nothing."""
    gw = make_gateway(**PRIVATE, HOSTED_KEY_ROSTER="true")

    def published(keys: list[str]) -> None:
        deadline = time.monotonic() + gw.settings.relay_timeout_s
        while hosted_roster(gw) != sorted(keys):
            assert time.monotonic() < deadline, (hosted_roster(gw), sorted(keys))
            time.sleep(0.05)

    published([])                                       # the gateway's start says so, with no account yet
    enroll, listed_at_enrollment = Provisioner._enroll, []

    def enrolls(self, signer):
        listed_at_enrollment.append(signer.pubkey in (hosted_roster(gw) or []))
        return enroll(self, signer)

    monkeypatch.setattr(Provisioner, "_enroll", enrolls)
    ada, grace = new_sub(), new_sub()
    private_sign_in(gw, ada, "ada@work.example")
    private_sign_in(gw, grace, "grace@work.example")
    ada_key, grace_key = gw.store.user(ada).pubkey, gw.store.user(grace).pubkey
    assert listed_at_enrollment == [True, True], "each key was on the relay's roster before the relay enrolled it"
    published([ada_key, grace_key])

    # Ada's provider now vouches for an address this relay does not admit: her admission ends.
    browser_as(gw, None)
    assert gw.sign_in(ada, email="ada@elsewhere.example", **VOUCHED).status_code == 403
    published([grace_key])
    assert gw.store.user(ada).joined_relay_at is None, "her relay membership is unknown from now on"
    relay_server.remove_member(ada_key)                 # what the relay's reconciler does next
    # Admitted again, she is listed, then enrolled again, and reads her room.
    private_sign_in(gw, ada, "ada@work.example")
    assert listed_at_enrollment == [True, True, True] and ada_key in relay_server.members
    published([ada_key, grace_key])
    assert gw.client.get("/api/rooms/main/messages", headers=CONSOLE).status_code == 200

    # A suspension by the operator's tool takes the key off the roster itself.
    for name, value in gw.env.items():
        monkeypatch.setenv(name, value)
    assert migrate.main(["suspend", "--sub", grace]) == 0
    assert hosted_roster(gw) == [ada_key]
    assert migrate.main(["unsuspend", "--sub", grace]) == 0
    assert hosted_roster(gw) == sorted([ada_key, grace_key])

    # The relay refuses the roster (the gateway's key is no member any more): nobody new is enrolled.
    relay_server.remove_member(gw.provisioner.gateway_signer.pubkey)
    late = new_sub()
    browser_as(gw, None)
    refused = gw.sign_in(late, email="late@work.example", **VOUCHED)
    assert refused.status_code == 502, refused.text
    assert listed_at_enrollment == [True, True, True], "no enrollment was tried"
    assert gw.store.user(late).joined_relay_at is None
    relay_server.add_member(gw.provisioner.gateway_signer.pubkey)


def test_a_roster_one_event_cannot_carry_is_refused_with_how_full_it_is(tmp_path, relay_server):
    """The roster is one event. The same set is not written twice, a changed one is stamped after
    the one the relay holds, and one past what nostr-mailbox's relay client reads back in one
    message is refused before it is sent, saying how full it is: the relay keeps the last one."""
    store = Store(tmp_path / "gateway.db", Sealer(os.urandom(32)))
    store.migrate()
    signer = LocalSigner(secp256k1.generate_secret())
    relay_server.add_member(signer.pubkey)
    published = roster.HostedRoster(store, signer,
                                    lambda key: RelayClient(relay_server.url, key, auth_url=RELAY_PUBLIC))

    def accounts(count: int) -> list[str]:
        """Account rows up to `count`, for keys nobody holds: what the roster's query reads."""
        keys = [hashlib.sha256(f"account {index}".encode()).hexdigest() for index in range(count)]
        with contextlib.closing(sqlite3.connect(store.path)) as db, db:
            have = db.execute("SELECT count(*) FROM users").fetchone()[0]
            db.executemany("INSERT INTO users (sub, pubkey, encrypted_nsec, encrypted_campaign_key, created_at, "
                           "last_login_at) VALUES (?, ?, x'00', x'00', 0, 0)",
                           [(f"sub-{index}", keys[index]) for index in range(have, count)])
        return sorted(keys)

    def held() -> tuple[int, list[str]]:
        with RelayClient(relay_server.url, signer, auth_url=RELAY_PUBLIC) as relay:
            events = relay.query({"kinds": [roster.KIND], "authors": [signer.pubkey], "#d": [roster.D_TAG]})
        newest = max(events, key=lambda event: (event.created_at, event.id))
        return newest.created_at, json.loads(newest.content)["keys"]

    two = accounts(2)
    first = published.publish()
    assert (first["published"], first["keys"]) == (True, 2) and first["bytes"] < first["cap"]
    stamped, listed = held()
    assert listed == two
    assert published.publish() == {**first, "published": False}, "the same roster is not written twice"
    three = accounts(3)
    assert published.publish()["keys"] == 3
    later, listed = held()
    assert later > stamped and listed == three, "stamped after the one the relay held, within the same second too"
    # One key is 64 characters of the content, so this many cannot fit whatever else the event holds.
    too_many = first["cap"] // 64 + 1
    accounts(too_many)
    with pytest.raises(ApiError, match=rf"would list {too_many} keys in [0-9,]+ bytes, 1[0-9]{{2}}% of the") as full:
        published.publish()
    assert (full.value.code, full.value.status) == ("hosted_roster_full", 503)
    assert held() == (later, three), "the relay keeps the last roster that fit"
