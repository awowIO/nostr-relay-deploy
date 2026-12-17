"""The reconciler, against what it meets in a data plane.

Real in these tests:
  - the relay: nostr-mailbox's LoopbackRelay on loopback sockets (NIP-42, NIP-43, NIP-29 groups,
    NIP-59 gift wraps) and, when a Docker daemon answers, the pinned ncli release itself, whose
    admin CLI the reconciler runs (`ncli relay members …`, `ncli relay invites …`);
  - nostr-mailbox: the keeper's `topic create`, `topic approve` and `topic revoke` inside the
    reconciler, and each member's own CLI (`topic sync`, `post`, `read`), so an admission is
    witnessed by a member that reads the room and a removal by one that no longer can;
  - the signatures: Ed25519 over the canonical payload, and an owner's BIP-340 approval;
  - the HTTP between the reconciler and everything it dials out to, and its state file.

Stand-ins, each a real HTTP server on loopback: the control plane (it signs with a test key and
checks the bearer), Azure's instance metadata service and Entra's token endpoint. On the
loopback relay the admin CLI is a stand-in too (`LoopbackAdmin`); what ncli answers is
witnessed against the image.

Not covered: a real control plane, a real Entra tenant or VM identity, the reconciler's own
image, and a live AKS pod or Azure VM.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import http.server
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import tomllib
import urllib.parse
from pathlib import Path

import hydrate
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from nostr_mailbox import bech32, cli, origin, secp256k1
from nostr_mailbox.event import unsigned, verify_event
from nostr_mailbox.identity import LocalSigner, create_identity
from nostr_mailbox.loopback import LoopbackRelay
from nostr_mailbox.profile import Trust
from nostr_mailbox.relay import RelayClient, RelayRejected, fetch_info

from gateway import roster as gateway_roster
from gateway.store import Sealer, Store
from reconciler import __main__ as entry
from reconciler import config, contract
from reconciler import relay as reconciler_relay
from reconciler.azure import TokenError, TokenSource
from reconciler.contract import ContractError
from reconciler.control import ControlError, ControlPlane
from reconciler.engine import Reconciler, grants
from reconciler.relay import AdminError, Keeper, NcliAdmin
from reconciler.state import State, StateError

REPO = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
RELAY_HOST = "relay.example.com"
RELAY_PUBLIC = f"wss://{RELAY_HOST}"
TENANT = "11111111-2222-3333-4444-555555555555"
RELAY_ID = "relay-example"
AUDIENCE = "api://crosswire-control"
CLIENT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
CAMPAIGN = "crosswire"
# The control plane's test key: the Ed25519 key whose seed is the SHA-256 of this line. The
# golden fixture is signed with it, and the control plane's own tests can make it the same way.
TEST_SEED = hashlib.sha256(b"crosswire.control/v1 test vector").digest()
CONTROL_KEY = Ed25519PrivateKey.from_private_bytes(TEST_SEED)
CONTROL_PUBLIC = contract.public_key_hex(CONTROL_KEY)
NCLI_DIGEST = hydrate.NCLI_IMAGE.rpartition("@")[2]
RECONCILER_IMAGE = "registry.example.com/crosswire-reconciler@sha256:" + "5e" * 32
RECONCILER_DIGEST = RECONCILER_IMAGE.rpartition("@")[2]


@pytest.fixture(autouse=True)
def custody(tmp_path, monkeypatch):
    """Test homes keep their keys in plaintext 0600 files, never in this machine's Keychain,
    and nothing of the shell this suite runs in (a harness's session, another campaign's
    declaration) reaches nostr-mailbox."""
    for name in ("NOSTR_MAILBOX_TRUST", "NOSTR_MAILBOX_IDENTITY", "NOSTR_MAILBOX_SEAT", "NOSTR_MAILBOX_HOME",
                 "CROSSWIRE_SESSION_ID", *origin.ENVIRONMENT):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CROSSWIRE_SECRET_STORE", "plaintext")
    monkeypatch.setenv("CROSSWIRE_KEYCHAIN", str(tmp_path / ".absent.keychain-db"))
    monkeypatch.setenv("CONTEXTFEED_STATE_DIR", str(tmp_path / ".no-contextfeed"))


# ================================================================ what the reconciler dials
class Plane:
    """One loopback HTTP server standing in for the three things the reconciler dials out to:
    the control plane's two routes, Azure's instance metadata service and Entra's token
    endpoint. It checks what a real one checks: the bearer, the Metadata header, the client
    assertion."""

    def __init__(self):
        self.envelope: bytes | None = None
        self.down = self.receipts_down = False
        self.receipts: list[dict] = []
        self.bearer = "token-1"
        self.lifetime = 3600
        self.asked: list[dict] = []             # every token request, as it was understood
        self.federated: str | None = None       # the client assertion Entra expects
        self.refuse_tokens = False
        plane = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):       # quiet
                pass

            def _answer(self, status: int, body: bytes = b""):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _authorized(self) -> bool:
                return self.headers.get("Authorization") == f"Bearer {plane.bearer}"

            def do_GET(self):
                url = urllib.parse.urlsplit(self.path)
                if url.path == "/metadata/identity/oauth2/token":
                    query = dict(urllib.parse.parse_qsl(url.query))
                    plane.asked.append({"via": "imds", "metadata": self.headers.get("Metadata"), **query})
                    if plane.refuse_tokens or self.headers.get("Metadata") != "true":
                        return self._answer(400, b'{"error":"invalid_request"}')
                    return self._answer(200, json.dumps({
                        "access_token": plane.bearer, "expires_on": str(int(time.time()) + plane.lifetime),
                        "resource": query.get("resource"), "token_type": "Bearer"}).encode())
                if url.path == f"/api/v1/crosswire/relays/{RELAY_ID}/desired-state":
                    if not self._authorized():
                        return self._answer(401)
                    if plane.down or plane.envelope is None:
                        return self._answer(503)
                    return self._answer(200, plane.envelope)
                return self._answer(404)

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                if self.path == f"/{TENANT}/oauth2/v2.0/token":
                    form = dict(urllib.parse.parse_qsl(body.decode()))
                    plane.asked.append({"via": "entra", **form})
                    if plane.refuse_tokens or form.get("client_assertion") != plane.federated:
                        return self._answer(401, b'{"error":"invalid_client"}')
                    return self._answer(200, json.dumps({"access_token": plane.bearer, "expires_in": plane.lifetime,
                                                         "token_type": "Bearer"}).encode())
                if self.path == f"/api/v1/crosswire/relays/{RELAY_ID}/receipts":
                    if not self._authorized():
                        return self._answer(401)
                    if plane.receipts_down:
                        return self._answer(503)
                    receipt = contract.check_receipt(contract.loads(body))
                    assert body == contract.canonical(receipt), "a receipt is sent as its canonical bytes"
                    plane.receipts.append(receipt)
                    return self._answer(204)
                return self._answer(404)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def publish(self, payload: dict, key: Ed25519PrivateKey = CONTROL_KEY) -> None:
        self.envelope = json.dumps(contract.sign(payload, key)).encode()


@pytest.fixture
def plane():
    plane = Plane()
    yield plane
    plane.close()


def environment(plane: Plane, tmp_path: Path, relay_url: str, **changes: str) -> dict[str, str]:
    """The reconciler's environment as the deployment templates write it, pointed at the stand-ins."""
    return {
        "CONTROL_URL": plane.url, "CONTROL_KEYS": CONTROL_PUBLIC, "CONTROL_AUDIENCE": AUDIENCE,
        "TENANT_ID": TENANT, "RELAY_ID": RELAY_ID, "AZURE_IDENTITY": "imds", "AZURE_CLIENT_ID": CLIENT_ID,
        "IMDS_ENDPOINT": plane.url, "RELAY_PUBLIC_URL": RELAY_PUBLIC, "RELAY_DIAL_URL": relay_url,
        "KEEPER_KEY": secp256k1.generate_secret().hex(), "NCLI_NIP11_PRIVKEY": "ab" * 32, "CAMPAIGN": CAMPAIGN,
        "POLL_SECONDS": "5", "RELAY_LIMIT_WINDOW_SECONDS": str(hydrate.LIMIT_WINDOW_SECONDS),
        "STATE_DIR": str(tmp_path / "state"), "KEEPER_HOME": str(tmp_path / "keeper-home"),
        "RELEASE_NCLI_IMAGE": hydrate.NCLI_IMAGE, "RELEASE_RECONCILER_IMAGE": RECONCILER_IMAGE, **changes}


def desired(generation: int, members=(), rooms=(), *, now: float | None = None, lifetime: int = 600,
            release: dict | None = None, **changes) -> dict:
    """A desired-state payload as the control plane writes one."""
    issued = int(time.time() if now is None else now)
    return {"schema": contract.SCHEMA, "kind": contract.DESIRED_STATE, "tenant_id": TENANT, "relay_id": RELAY_ID,
            "generation": generation, "issued_at": issued, "expires_at": issued + lifetime,
            "release": release or {"images": {"ncli": NCLI_DIGEST, "reconciler": RECONCILER_DIGEST},
                                   "ncli_version": "loopback",
                                   "gates": {"auth_required": True, "membership_required": True}},
            "members": [m.pubkey if isinstance(m, Member) else m for m in members], "rooms": list(rooms), **changes}


def room(room_id: str, roles: dict, *, admission: str = "standard", history: str = "from-now", owners=(),
         approvals=()) -> dict:
    return {"id": room_id, "admission": admission, "history": history,
            "members": [{"pubkey": member.pubkey, "role": role} for member, role in roles.items()],
            "owners": [owner.pubkey for owner in owners], "approvals": list(approvals)}


# ==================================================================== members of the relay
class Member:
    """One person's own nostr-mailbox home: a key, the relay's declaration, and nostr-mailbox's
    CLI run in it. What it can read is what the reconciler really gave it."""

    def __init__(self, base: Path, name: str, relay_url: str, keeper_pubkey: str):
        self.name, self.home, self.relay_url = name, base / name, relay_url
        self.home.mkdir(mode=0o700)
        self.identity = create_identity("me", base=self.home)
        self.pubkey = self.identity.pubkey
        cli._write_trust_file(self.home / "nostr.toml", {
            "schema": "cf.transport/1", "relay": relay_url, "relay_auth_url": RELAY_PUBLIC, "campaign": CAMPAIGN,
            "operator_pubkeys": [bech32.npub(keeper_pubkey)]})

    def __hash__(self) -> int:
        return hash(self.pubkey)

    def __eq__(self, other) -> bool:
        return isinstance(other, Member) and other.pubkey == self.pubkey

    def __repr__(self) -> str:
        return f"Member({self.name})"

    def run(self, *argv: str) -> tuple[int, dict | None, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main(["--home", str(self.home), "--identity", "me", *argv])
        return status, (json.loads(out.getvalue()) if status == 0 and out.getvalue().strip() else None), err.getvalue()

    def ok(self, *argv: str) -> dict:
        status, said, err = self.run(*argv)
        assert status == 0, f"{self.name}: nostr-mailbox {' '.join(argv)}\n{err}"
        return said

    def epochs(self, room_id: str) -> list[int]:
        """The room's epochs this member holds once it has fetched what the keeper sent it.
        The room's declaration is what `topic request-join` writes on a member's machine."""
        path = self.home / cli.TOPICS / f"{room_id}.toml"
        if not path.exists():
            cli._write_trust_file(path, cli._mapping(cli._as_topic(Trust.load(self.home / "nostr.toml"), room_id)))
        [report] = self.ok("topic", "sync", room_id)["topics"]
        return report["held_epochs"]

    def signer(self) -> LocalSigner:
        return self.identity.signer(timeout_s=10)

    def approval(self, room_id: str, candidate: Member, role: str, *, at: int | None = None) -> dict:
        """This member's signed word that `candidate` may hold `role` in `room_id`: a NIP-29
        put-user, as an owner's client signs it."""
        template = unsigned(contract.PUT_USER, [["h", room_id], ["p", candidate.pubkey, contract.ROLE_TAGS[role]]],
                            "", int(time.time()) if at is None else at)
        return self.signer().sign_event(template).to_dict()


class LoopbackAdmin:
    """What `ncli relay members …` and `ncli relay invites …` do, on the loopback relay. A
    stand-in: what ncli itself answers is witnessed against the image below. The loopback relay
    has no roles of its own, so a role here is a label that grants nothing."""

    def __init__(self, relay: LoopbackRelay):
        self.relay = relay
        self.fail: str | None = None
        self.roles: dict[str, frozenset[str]] = {}

    def _check(self) -> None:
        if self.fail:
            raise AdminError(self.fail)

    def member_roles(self) -> dict[str, frozenset[str]]:
        self._check()
        return {key: self.roles.get(key, frozenset()) for key in self.relay.members}

    def add(self, pubkey: str, roles=()) -> None:
        """As ncli's does: the key's roles are `roles` afterwards, whatever it held before."""
        self._check()
        self.relay.add_member(pubkey)
        self.roles[pubkey] = frozenset(roles)

    def remove(self, pubkey: str) -> None:
        self._check()
        self.relay.remove_member(pubkey)
        self.roles.pop(pubkey, None)

    def open_invites(self, now: int) -> list[str]:
        self._check()
        return [code for code, uses in self.relay._invites.items() if uses > 0]

    def revoke_invite(self, code: str) -> None:
        self._check()
        del self.relay._invites[code]


class World:
    """A data plane: a relay, the reconciler beside it, and the people on it."""

    def __init__(self, plane: Plane, tmp_path: Path, relay_url: str, admin, **changes: str):
        self.plane, self.tmp, self.relay_url, self.admin = plane, tmp_path, relay_url, admin
        self.env = environment(plane, tmp_path, relay_url, **changes)
        self.settings = config.load(self.env)
        self.ahead = 0                          # how far this reconciler's clock runs ahead of the wall's
        self.clock = lambda: time.time() + self.ahead
        self.reconciler = self.build()
        self.keeper = self.reconciler.keeper
        self.generation = 0
        (tmp_path / "people").mkdir(exist_ok=True)

    def build(self) -> Reconciler:
        return Reconciler(self.settings, control=ControlPlane(self.settings, TokenSource(self.settings)),
                          admin=self.admin, keeper=Keeper(self.settings), clock=lambda: self.clock())

    def member(self, name: str) -> Member:
        return Member(self.tmp / "people", name, self.relay_url, self.keeper.pubkey)

    def apply(self, members=(), rooms=(), **changes) -> dict:
        """The next generation of the desired state, published and reconciled once."""
        self.generation += 1
        self.plane.publish(desired(self.generation, members, rooms, **changes))
        return self.run()

    def run(self) -> dict | None:
        return self.reconciler.run_once()

    def state(self) -> State:
        return State.load(self.settings.state_dir)


class HostedGateway:
    """The gateway's side of the hosted roster, as the gateway runs it: its own store (a SQLite
    file), its accounts' relay keys, and gateway/roster.py's publisher signing as GATEWAY_NSEC on
    the relay. What the reconciler reads is what the gateway really wrote. `enrolled`: its key
    is on the relay already, as an operator's `ncli relay members add` put it there; False is a
    relay nobody enrolled it on, where the reconciler's first pass does."""

    def __init__(self, tmp_path: Path, relay: LoopbackRelay, *, enrolled: bool = True):
        self.relay = relay
        self.signer = LocalSigner(secp256k1.generate_secret())
        self.pubkey = self.signer.pubkey
        if enrolled:
            relay.add_member(self.pubkey)
        self.store = Store(tmp_path / "gateway" / "gateway.db", Sealer(os.urandom(32)))
        self.store.migrate()
        self.roster = gateway_roster.HostedRoster(
            self.store, self.signer, lambda key: RelayClient(relay.url, key, timeout_s=10, auth_url=RELAY_PUBLIC))

    def account(self, sub: str) -> str:
        """A new account, as a sign-in makes one: its key listed first, then enrolled on the relay
        as gateway/provisioning.py enrolls it: the gateway's own key mints a single-use invite
        (NIP-43), and the account's key redeems it."""
        secret = secp256k1.generate_secret()
        user = self.store.insert_user(sub, f"{sub}@acme.example", None, secret=secret,
                                      pubkey=secp256k1.pubkey_gen(secret).hex(), campaign_key="ab" * 32,
                                      now=time.time(), daily_limit=1000)
        self.roster.publish()
        code = self.mint()
        with RelayClient(self.relay.url, LocalSigner(secret), timeout_s=10, auth_url=RELAY_PUBLIC) as client:
            client.join(code)
        self.store.mark_joined(sub, time.time())
        return user.pubkey

    def mint(self) -> str:
        """A single-use invite code, minted over the WebSocket by the gateway's own key."""
        with RelayClient(self.relay.url, self.signer, timeout_s=10, auth_url=RELAY_PUBLIC) as client:
            return client.request_invite(relay_pubkey=fetch_info(self.relay.url).self_pubkey)["code"]

    def withdraw(self, sub: str) -> None:
        """The account's admission ends, as the Console's withdrawal ends it."""
        now = time.time()
        self.store.begin_admission(sub, None, f"withdrawn-{sub}", now, now, 600.0, by_console=True)
        self.store.forget_membership(sub)
        self.roster.publish()


class BudgetedRelay(LoopbackRelay):
    """The loopback relay with ncli's per-key read budget (relay.yaml `limits.reads`), as far as
    the reconciler meets it: once `reads_left` subscriptions are spent, the next is refused in
    ncli's own words (witnessed against the image below). None is no budget at all."""
    reads_left: int | None = None

    def _req(self, connection, sub_id, filters):
        if self.reads_left is not None:
            if self.reads_left <= 0:
                connection.send(["CLOSED", sub_id, "rate-limited: too many requests, slow down"])
                return
            self.reads_left -= 1
        super()._req(connection, sub_id, filters)


@pytest.fixture
def relay():
    with BudgetedRelay(public_url=RELAY_PUBLIC, member_claims=True) as running:
        yield running


@pytest.fixture
def world(plane, tmp_path, relay):
    return World(plane, tmp_path, relay.url, LoopbackAdmin(relay))


def actions(receipt: dict) -> list[tuple]:
    return [(record["action"], record.get("room"), record.get("pubkey"), record.get("role")) for record in receipt["audit"]]


def codes(receipt: dict) -> list[str]:
    return [record["code"] for record in receipt["errors"]]


# ============================================================================== the contract
def test_the_canonical_form_is_sorted_keys_no_whitespace_and_utf8():
    document = {"b": [True, 2, "é ünïcode"], "a": {"z": "", "y": -1}}
    assert contract.canonical(document) == '{"a":{"y":-1,"z":""},"b":[true,2,"é ünïcode"]}'.encode()
    # Key order and whitespace on the wire change nothing: the signed bytes are made again here.
    assert contract.canonical(contract.loads('{ "b":[true, 2,"\\u00e9 ünïcode"],\n "a":{"y":-1,"z":""} }')) == \
        contract.canonical(document)


@pytest.mark.parametrize("document, why", [
    ({"a": 1.5}, "float"), ({"a": None}, "null"), ({"a": "line\nbreak"}, "control"), ({"a": 2**53}, "beyond"),
    ({"a": "\ud800"}, "Unicode"), ({1: "a"}, "key"), ({"a": (1, 2)}, "tuple"),
])
def test_the_canonical_form_takes_only_what_every_json_library_writes_alike(document, why):
    with pytest.raises(ContractError, match=why) as refused:
        contract.canonical(document)
    assert refused.value.code == "malformed"


@pytest.mark.parametrize("text, why", [
    ('{"a": 1, "a": 2}', "twice"), ('{"a": 1.0}', "float"), ('{"a": NaN}', "float"), ("[1]", "object"),
    ("{", "not JSON"), (b"\xff\xfe", "not JSON"),
])
def test_a_document_is_read_strictly(text, why):
    with pytest.raises(ContractError, match=why):
        contract.loads(text)


def test_the_golden_desired_state_verifies_under_the_documented_test_key():
    """The fixture is the contract's test vector: one signed desired state, byte for byte. The
    control plane's implementation must produce and verify the same bytes."""
    vector = json.loads((FIXTURES / "desired-state.v1.json").read_text())
    assert vector["public_key"] == CONTROL_PUBLIC == vector["envelope"]["signature"]["public_key"]
    payload = contract.verify(vector["envelope"], frozenset({CONTROL_PUBLIC}))
    signed = contract.canonical(payload)
    assert signed.decode() == vector["canonical_payload"], "the exact bytes the signature is over"
    assert hashlib.sha256(signed).hexdigest() == vector["canonical_payload_sha256"]
    assert CONTROL_KEY.sign(signed).hex() == vector["envelope"]["signature"]["value"], "Ed25519 is deterministic"
    state = contract.parse_desired_state(payload)
    assert (state.generation, state.relay_id, state.tenant_id) == (7, RELAY_ID, TENANT)
    assert [(r.id, r.admission, r.history) for r in state.rooms] == [("eng", "standard", "from-now"),
                                                                     ("sec-incidents", "sealed", "from-now")]
    assert state.release.images == {"ncli": "sha256:" + "4c" * 32, "gateway": "sha256:" + "6a" * 32,
                                    "reconciler": "sha256:" + "5e" * 32}
    [approval] = state.rooms[1].approvals
    assert verify_event(approval).pubkey == state.rooms[1].owners[0], "an owner's approval, signed with BIP-340"
    receipt = contract.check_receipt(vector["receipt"])
    assert contract.canonical(receipt).decode() == vector["canonical_receipt"]


def test_a_signature_holds_only_for_a_pinned_key_and_the_payload_it_was_made_over():
    payload = desired(1)
    envelope = contract.sign(payload, CONTROL_KEY)
    pinned = frozenset({CONTROL_PUBLIC})
    assert contract.verify(json.loads(json.dumps(envelope)), pinned) == payload

    other = Ed25519PrivateKey.generate()
    with pytest.raises(ContractError) as refused:
        contract.verify(contract.sign(payload, other), pinned)
    assert refused.value.code == "unpinned_key"
    # Two keys pinned while the control plane rotates: either signs.
    assert contract.verify(contract.sign(payload, other), pinned | {contract.public_key_hex(other)}) == payload

    for change in ({"generation": 2}, {"members": ["ab" * 32]}, {"expires_at": payload["expires_at"] + 1}):
        with pytest.raises(ContractError) as refused:
            contract.verify({**envelope, "payload": {**payload, **change}}, pinned)
        assert refused.value.code == "bad_signature"
    # A signature by the pinned key's name, made with another key.
    forged = {**envelope, "signature": {**contract.sign(payload, other)["signature"], "public_key": CONTROL_PUBLIC}}
    with pytest.raises(ContractError) as refused:
        contract.verify(forged, pinned)
    assert refused.value.code == "bad_signature"
    for broken in ({**envelope, "extra": 1}, {"payload": payload},
                   {**envelope, "signature": {**envelope["signature"], "alg": "ES256"}},
                   {**envelope, "signature": {**envelope["signature"], "value": "00"}}):
        with pytest.raises(ContractError):
            contract.verify(broken, pinned)


def _with(payload: dict, path: str, value) -> dict:
    """`payload` with the value at `path` (dots and list indexes) replaced, or removed for ...."""
    changed = json.loads(json.dumps(payload))
    at, *rest = path.split(".")
    node = changed
    for step in [at, *rest][:-1]:
        node = node[int(step)] if step.isdigit() else node[step]
    last = [at, *rest][-1]
    if value is ...:
        del node[last]
    else:
        node[int(last) if last.isdigit() else last] = value
    return changed


KEY_A, KEY_B = "0a" * 32, "0b" * 32
FULL = desired(3, [KEY_A, KEY_B], [
    {"id": "eng", "admission": "standard", "history": "from-now",
     "members": [{"pubkey": KEY_A, "role": "read-write"}], "owners": [], "approvals": []},
    {"id": "sec", "admission": "sealed", "history": "all",
     "members": [{"pubkey": KEY_A, "role": "read-write"}, {"pubkey": KEY_B, "role": "read-only"}],
     "owners": [KEY_A], "approvals": []}])


@pytest.mark.parametrize("path, value", [
    ("schema", "crosswire.control/v2"), ("kind", "receipt"), ("command", "rm -rf /"), ("tenant_id", "not-a-uuid"),
    ("relay_id", "../other"), ("generation", 0), ("generation", "3"), ("generation", True), ("expires_at", 1),
    ("issued_at", ...), ("members", [KEY_A, KEY_A]), ("members", ["npub1" + "q" * 58]), ("members", [KEY_A.upper()]),
    # A release names images by digest alone: no tag, no registry, no address to fetch from.
    ("release.images.ncli", "ghcr.io/ohstr/ncli:0.8.0-rc.54"),
    ("release.images.ncli", "ghcr.io/ohstr/ncli@sha256:" + "0" * 64),
    ("release.images.ncli", ...), ("release.images.sidecar", "sha256:" + "0" * 64),
    ("release.gates.auth_required", "true"), ("release.gates.invite_max_uses", True), ("release.url", "https://x"),
    ("release.ncli_version", ""),
    ("rooms.0.id", "bus"), ("rooms.0.id", "Eng"), ("rooms.1.id", "eng"), ("rooms.0.admission", "open"),
    ("rooms.0.history", "none"), ("rooms.0.members.0.role", "admin"), ("rooms.0.members.0.pubkey", "0c" * 32),
    ("rooms.0.script", "x"), ("rooms.0.owners", [KEY_A]), ("rooms.1.owners", ["0c" * 32]),
    ("rooms.1.members.1", {"pubkey": KEY_A, "role": "read-only"}),
    ("rooms.1.approvals", [{"kind": 9000}]),
])
def test_the_desired_state_is_a_closed_vocabulary(path, value):
    contract.parse_desired_state(FULL)                          # the document itself is one
    with pytest.raises(ContractError):
        contract.parse_desired_state(_with(FULL, path, value))


def test_a_document_is_admitted_for_its_relay_in_its_time_and_in_order():
    now = FULL["issued_at"] + 10
    state = contract.parse_desired_state(FULL)
    here = {"tenant_id": TENANT, "relay_id": RELAY_ID, "now": now}
    contract.admit(state, **here, last_generation=0, last_content_sha256=None)
    contract.admit(state, **here, last_generation=2, last_content_sha256="other")

    def refusal(**changes) -> str:
        with pytest.raises(ContractError) as refused:
            contract.admit(state, **{**here, "last_generation": 0, "last_content_sha256": None, **changes})
        return refused.value.code

    assert refusal(tenant_id="99999999-2222-3333-4444-555555555555") == "wrong_tenant"
    assert refusal(relay_id="another-relay") == "wrong_relay"
    assert refusal(now=FULL["expires_at"]) == "expired"
    assert refusal(last_generation=4) == "stale_generation"
    # The last generation again is the same document, with a fresh expiry at most.
    again = contract.parse_desired_state({**FULL, "issued_at": now, "expires_at": now + 600})
    assert again.content_sha256 == state.content_sha256
    contract.admit(again, **here, last_generation=3, last_content_sha256=state.content_sha256)
    rewritten = contract.parse_desired_state({**FULL, "members": [KEY_A, KEY_B, "0c" * 32]})
    with pytest.raises(ContractError) as refused:
        contract.admit(rewritten, **here, last_generation=3, last_content_sha256=state.content_sha256)
    assert refused.value.code == "generation_reused"


def test_a_receipt_holds_identifiers_counts_and_state_in_a_closed_vocabulary():
    receipt = {"schema": contract.SCHEMA, "kind": contract.RECEIPT, "tenant_id": TENANT, "relay_id": RELAY_ID,
               "sequence": 1, "generation": 3, "status": "applied", "sent_at": 1_800_000_000, "refusal": {},
               "observed": {}, "errors": [],
               "audit": [{"action": "room.remove", "room": "eng", "pubkey": KEY_A, "epoch": 4,
                          "ordered_at": 1_800_000_000, "applied_at": 1_800_000_001}]}
    assert contract.check_receipt(receipt) is receipt
    for change in ({"status": "ok"}, {"note": "free text"}, {"refusal": {"code": "expired"}},
                   {"status": "refused"}, {"status": "refused", "refusal": {"code": "because"}},
                   {"audit": [{"action": "shell.exec", "ordered_at": 1, "applied_at": 1}]},
                   {"audit": [{**receipt["audit"][0], "event": {"content": "a message"}}]},
                   {"errors": [{"code": "keeper_failed", "message": "ws://10.0.0.5:5500 refused"}]},
                   {"observed": {"logs": ["line"]}}, {"sent_at": 1.5}):
        with pytest.raises(ContractError):
            contract.check_receipt({**receipt, **change})


# ============================================================================== settings
def test_the_settings_name_everything_that_is_missing_or_malformed(plane, tmp_path):
    env = environment(plane, tmp_path, "ws://127.0.0.1:5500")
    settings = config.load(env)
    assert settings.desired_state_url == f"{plane.url}/api/v1/crosswire/relays/{RELAY_ID}/desired-state"
    assert settings.receipts_url == f"{plane.url}/api/v1/crosswire/relays/{RELAY_ID}/receipts"
    assert settings.running_images == {"ncli": NCLI_DIGEST, "reconciler": RECONCILER_DIGEST}

    broken = {**env, "CONTROL_URL": "http://control.example.com", "CONTROL_KEYS": "abc",
              "RELEASE_NCLI_IMAGE": "ghcr.io/ohstr/ncli:0.8.0-rc.54", "RELAY_DIAL_URL": "ws://relay.internal:5500",
              "POLL_SECONDS": "soon", "AZURE_IDENTITY": "secret"}
    del broken["KEEPER_KEY"], broken["NCLI_NIP11_PRIVKEY"], broken["TENANT_ID"]
    with pytest.raises(config.ConfigError) as refused:
        config.load(broken)
    said = str(refused.value)
    for named in ("CONTROL_URL", "CONTROL_KEYS", "RELEASE_NCLI_IMAGE must be an image pinned by digest",
                  "RELAY_DIAL_URL is cleartext", "POLL_SECONDS", "AZURE_IDENTITY", "KEEPER_KEY is not set",
                  "NCLI_NIP11_PRIVKEY is not set", "TENANT_ID is not set"):
        assert named in said, named
    with pytest.raises(config.ConfigError, match="AZURE_FEDERATED_TOKEN_FILE is not set"):
        config.load({**env, "AZURE_IDENTITY": "workload"})
    # Who stays on the relay: a gateway that runs here must be named, or it would be evicted.
    assert (settings.gateway_pubkey, settings.gateway_role, settings.relay_allowlist) == (None, None, frozenset())
    ours = {**env, "RELEASE_GATEWAY_IMAGE": RECONCILER_IMAGE}
    with pytest.raises(config.ConfigError, match="GATEWAY_PUBKEY is not set, and RELEASE_GATEWAY_IMAGE"):
        config.load(ours)
    key = secp256k1.pubkey_gen(secp256k1.generate_secret()).hex()
    assert config.load({**ours, "GATEWAY_PUBKEY": key}).gateway_pubkey == key
    for invalid in (", ,", f"{key} {'ab' * 32}", f"{key},{key}", f"{key[:32]} {key[32:]}"):
        with pytest.raises(config.ConfigError, match="GATEWAY_PUBKEY must be one key"):
            config.load({**ours, "GATEWAY_PUBKEY": invalid, "GATEWAY_ROLE": "minter"})
    # The relay role the gateway's key is enrolled in, where relay.yaml defines one; none without the key.
    assert config.load({**ours, "GATEWAY_PUBKEY": key, "GATEWAY_ROLE": "minter"}).gateway_role == "minter"
    with pytest.raises(config.ConfigError, match="GATEWAY_ROLE is set and GATEWAY_PUBKEY is not"):
        config.load({**env, "GATEWAY_ROLE": "minter"})
    for role in ("--admin-url=http://elsewhere", "minter owner", "minter,owner"):
        with pytest.raises(config.ConfigError, match="GATEWAY_ROLE must be one role id"):
            config.load({**ours, "GATEWAY_PUBKEY": key, "GATEWAY_ROLE": role})
    pasted = bech32.encode(bech32.NSEC, secp256k1.generate_secret())
    with pytest.raises(config.ConfigError, match="GATEWAY_PUBKEY must be one key") as refused:
        config.load({**env, "GATEWAY_PUBKEY": pasted})
    assert pasted not in str(refused.value)
    with pytest.raises(config.ConfigError, match="RELAY_ALLOWLIST must list public keys") as refused:
        config.load({**env, "RELAY_ALLOWLIST": pasted})
    assert pasted not in str(refused.value), "a secret key pasted by mistake is not repeated"


# ========================================================================== azure identity
def test_a_vm_asks_its_metadata_service_once_per_token_lifetime(plane, tmp_path):
    clock = [time.time()]
    tokens = TokenSource(config.load(environment(plane, tmp_path, "ws://127.0.0.1:5500")), clock=lambda: clock[0])
    assert tokens.token() == "token-1" and tokens.token() == "token-1"
    assert plane.asked == [{"via": "imds", "metadata": "true", "api-version": "2018-02-01", "resource": AUDIENCE,
                            "client_id": CLIENT_ID}], "asked once, as the user-assigned identity"
    plane.bearer = "token-2"
    assert tokens.token() == "token-1", "held until it expires"
    clock[0] += plane.lifetime + 1
    assert tokens.token() == "token-2" and len(plane.asked) == 2

    plane.refuse_tokens = True
    tokens.forget()
    with pytest.raises(TokenError, match="HTTP 400"):
        tokens.token()
    # A VM with one identity names no client id.
    one = TokenSource(config.load(environment(plane, tmp_path, "ws://127.0.0.1:5500", AZURE_CLIENT_ID="")))
    plane.refuse_tokens = False
    one.token()
    assert "client_id" not in plane.asked[-1]


def test_a_pod_exchanges_its_service_account_token_at_entra(plane, tmp_path):
    token_file = tmp_path / "azure-identity-token"
    token_file.write_text("projected.service-account.jwt\n")
    plane.federated = "projected.service-account.jwt"
    env = environment(plane, tmp_path, "ws://127.0.0.1:5500", AZURE_IDENTITY="workload",
                      AZURE_FEDERATED_TOKEN_FILE=str(token_file), AZURE_AUTHORITY_HOST=plane.url + "/")
    clock = [time.time()]
    tokens = TokenSource(config.load(env), clock=lambda: clock[0])
    assert tokens.token() == "token-1" and tokens.token() == "token-1"
    assert plane.asked == [{
        "via": "entra", "grant_type": "client_credentials", "client_id": CLIENT_ID, "scope": f"{AUDIENCE}/.default",
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": "projected.service-account.jwt"}]
    # The kubelet rotates the projected token: the next exchange reads the file again.
    token_file.write_text("rotated.service-account.jwt")
    plane.federated = "rotated.service-account.jwt"
    clock[0] += plane.lifetime
    assert tokens.token() == "token-1" and plane.asked[-1]["client_assertion"] == "rotated.service-account.jwt"
    plane.federated = "another.pod's.jwt"
    tokens.forget()
    with pytest.raises(TokenError, match="HTTP 401"):
        tokens.token()
    token_file.unlink()
    with pytest.raises(TokenError, match="cannot read the federated token"):
        tokens.token()


def service_account_token(audience=AUDIENCE, *, expires_at: float, name: str = "nostr-relay-reconciler") -> str:
    """A projected service account token as the kubelet writes one: a JWT whose signature is the
    control plane's to check against the cluster's OIDC issuer. The reconciler only reads it."""
    def part(value) -> str:
        raw = value if isinstance(value, bytes) else json.dumps(value).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    claims = {"aud": [audience] if isinstance(audience, str) else audience, "exp": int(expires_at),
              "iat": int(expires_at) - 3600, "iss": "https://k3s.example.com",
              "sub": f"system:serviceaccount:crosswire:{name}"}
    return ".".join((part({"alg": "RS256", "kid": "k3s"}), part(claims), part(os.urandom(64))))


def test_token_file_mode_needs_no_azure_identity_and_says_what_is_missing(plane, tmp_path):
    token_file = tmp_path / "token"
    env = environment(plane, tmp_path, "ws://127.0.0.1:5500", IDENTITY_MODE="token_file", TOKEN_FILE=str(token_file))
    del env["AZURE_IDENTITY"], env["AZURE_CLIENT_ID"]
    settings = config.load(env)
    assert (settings.identity, settings.token_file, settings.client_id, settings.federated_token_file,
            settings.authority_host) == ("token_file", token_file, "", None, "")
    # The tenant is still the contract's: every document is checked against it and every receipt names it.
    assert settings.tenant_id == TENANT
    # IDENTITY_MODE names the Azure modes too; AZURE_IDENTITY, the older name, only those.
    assert config.load({**env, "IDENTITY_MODE": "imds"}).identity == "imds"
    for change, said in (({"TOKEN_FILE": ""}, "TOKEN_FILE is not set"),
                         ({"TOKEN_FILE": "token"}, "TOKEN_FILE must be an absolute path"),
                         ({"IDENTITY_MODE": ""}, "IDENTITY_MODE is not set"),
                         ({"IDENTITY_MODE": "kubelet"}, "IDENTITY_MODE must be one of workload, imds, token_file"),
                         ({"AZURE_IDENTITY": "imds"}, "IDENTITY_MODE ('token_file') and AZURE_IDENTITY ('imds') disagree"),
                         ({"IDENTITY_MODE": "", "AZURE_IDENTITY": "token_file"}, "token_file is no Azure identity")):
        with pytest.raises(config.ConfigError, match=re.escape(said)):
            config.load({**env, **change})
    assert config.load({**env, "AZURE_IDENTITY": "token_file"}).identity == "token_file", "set both, they agree"


def test_a_pod_presents_its_projected_service_account_token_as_it_is(plane, tmp_path):
    """IDENTITY_MODE=token_file: the bearer is the token the kubelet keeps at TOKEN_FILE, read again
    once the control plane refuses the one held (the kubelet rotated it) or once it expires. A
    token for another audience, an expired one or no JWT at all never leaves the process."""
    token_file = tmp_path / "token"
    env = environment(plane, tmp_path, "ws://127.0.0.1:5500", IDENTITY_MODE="token_file", TOKEN_FILE=str(token_file),
                      AZURE_IDENTITY="", AZURE_CLIENT_ID="")
    clock = [time.time()]
    settings = config.load(env)
    tokens = TokenSource(settings, clock=lambda: clock[0])
    control = ControlPlane(settings, tokens)
    first = service_account_token(expires_at=clock[0] + 3600)
    token_file.write_text(first + "\n")
    plane.bearer = first
    plane.publish(desired(1))
    assert control.desired_state() == plane.envelope and tokens.token() == first
    # The kubelet rotates the file. The token held still serves until the control plane refuses it;
    # then the file is read again.
    rotated = service_account_token(expires_at=clock[0] + 7200)
    token_file.write_text(rotated)
    assert tokens.token() == first, "held until refused or expired"
    plane.bearer = rotated
    with pytest.raises(ControlError, match="HTTP 401"):
        control.desired_state()
    assert control.desired_state() == plane.envelope and tokens.token() == rotated
    # Past its exp it is read again without being refused first.
    later = service_account_token(expires_at=clock[0] + 10800)
    token_file.write_text(later)
    clock[0] += 7200
    assert tokens.token() == later
    assert plane.asked == [], "no Azure identity endpoint was asked"

    for written, said in ((service_account_token("https://kubernetes.default.svc", expires_at=clock[0] + 600),
                           "is for ['https://kubernetes.default.svc'], not api://crosswire-control"),
                          (service_account_token([], expires_at=clock[0] + 600), "is for no audience"),
                          (service_account_token(expires_at=clock[0] - 1), "expired at"),
                          ("not-a-jwt", "is not a JWT"), ("a.!!!.c", "is not a JWT"), ("", "is empty")):
        token_file.write_text(written)
        tokens.forget()
        with pytest.raises(TokenError, match=re.escape(said)):
            control.desired_state()
    token_file.unlink()
    with pytest.raises(TokenError, match="cannot read the service account token"):
        tokens.token()


def test_a_k3s_spoke_reconciles_with_its_service_account_token(plane, tmp_path, relay):
    """A whole pass in token_file mode: the desired state is fetched and the receipt delivered with
    the projected token as the bearer, and nothing Azure is configured or asked."""
    token_file = tmp_path / "token"
    token_file.write_text(service_account_token(expires_at=time.time() + 3600))
    plane.bearer = token_file.read_text()
    world = World(plane, tmp_path, relay.url, LoopbackAdmin(relay), IDENTITY_MODE="token_file",
                  TOKEN_FILE=str(token_file), AZURE_IDENTITY="", AZURE_CLIENT_ID="")
    alice = world.member("alice")
    receipt = world.apply([alice], [room("eng", {alice: "read-write"})])
    assert receipt["status"] == "applied" and receipt["tenant_id"] == TENANT
    assert plane.receipts == [receipt] and plane.asked == []
    assert world.keeper.roles("eng") == {alice.pubkey: "read-write"}


def test_the_control_plane_is_asked_as_the_managed_identity(plane, tmp_path):
    settings = config.load(environment(plane, tmp_path, "ws://127.0.0.1:5500"))
    control = ControlPlane(settings, TokenSource(settings))
    plane.publish(desired(1))
    assert control.desired_state() == plane.envelope
    # A token the control plane no longer takes is dropped, and the identity is asked again.
    plane.bearer = "token-2"
    with pytest.raises(ControlError, match="HTTP 401"):
        control.desired_state()
    assert control.desired_state() == plane.envelope and len(plane.asked) == 2
    plane.down = True
    with pytest.raises(ControlError, match="HTTP 503"):
        control.desired_state()
    plane.close()
    with pytest.raises(ControlError, match="cannot reach the control plane"):
        control.desired_state()


# ===================================================================== reconciling a relay
def test_the_first_pass_enrolls_the_directory_and_admits_each_key_in_its_role(world, relay):
    alice, bob, carol = world.member("alice"), world.member("bob"), world.member("carol")
    receipt = world.apply([alice, bob, carol], [room("eng", {alice: "read-write", bob: "read-only", carol: "write-only"})])

    assert receipt["status"] == "applied" and receipt["errors"] == [] and receipt["generation"] == 1
    assert world.plane.receipts == [receipt], "the receipt reached the control plane, as the managed identity"
    keeper = world.keeper.pubkey
    assert actions(receipt) == [
        ("relay.enroll", None, keeper, None), ("room.create", "eng", None, None),
        *sorted(("relay.enroll", None, m.pubkey, None) for m in (alice, bob, carol)),
        *sorted([("room.admit", "eng", alice.pubkey, "read-write"), ("room.admit", "eng", bob.pubkey, "read-only"),
                 ("room.admit", "eng", carol.pubkey, "write-only")], key=lambda record: record[2])]
    issued = json.loads(world.plane.envelope)["payload"]["issued_at"]
    assert all(record["ordered_at"] == issued <= record["applied_at"] for record in receipt["audit"])
    assert relay.members == {keeper, alice.pubkey, bob.pubkey, carol.pubkey}
    assert world.keeper.roles("eng") == {alice.pubkey: "read-write", bob.pubkey: "read-only",
                                         carol.pubkey: "write-only"}

    # What the members' own clients hold: a reader is given the room from now on, a writer no key.
    epoch = world.keeper.epoch("eng")
    assert alice.epochs("eng") and bob.epochs("eng")
    assert epoch in alice.epochs("eng") and epoch in bob.epochs("eng") and 1 not in bob.epochs("eng")
    assert carol.epochs("eng") == [], "a write-only member is given no epoch key"
    posted = alice.ok("--topic", "eng", "post", "bus", "the directory put us here")
    read = bob.ok("--topic", "eng", "read", "bus")
    assert [m["body"] for m in read["messages"]] == ["the directory put us here"], (posted, read)

    observed = receipt["observed"]
    assert observed["members"] == {"enrolled": 4, "managed": 3, "hosted": 0}
    assert observed["rooms"] == [{"id": "eng", "admission": "standard", "epoch": epoch, "members": 3, "pending": 0,
                                  "owners": 0}]
    assert observed["unlisted_rooms"] == 0 and observed["store"]["total_bytes"] >= observed["store"]["used_bytes"] > 0
    # Identifiers, counts and state: no key, no event, no address, no log line.
    said = json.dumps(receipt)
    for secret in (world.env["KEEPER_KEY"], world.relay_url, "the directory put us here", "127.0.0.1"):
        assert secret not in said

    # The same document again changes nothing, and still reports.
    again = world.run()
    assert again["audit"] == [] and again["status"] == "applied" and again["sequence"] == receipt["sequence"] + 1
    assert world.keeper.epoch("eng") == epoch, "nothing rotated"


def test_a_key_that_leaves_a_room_is_revoked_at_once_and_the_room_rotates(world, relay):
    alice, bob = world.member("alice"), world.member("bob")
    world.apply([alice, bob], [room("eng", {alice: "read-write", bob: "read-write"})])
    before = world.keeper.epoch("eng")
    assert before in bob.epochs("eng") and before in alice.epochs("eng")
    alice.ok("--topic", "eng", "post", "bus", "while bob was here")

    receipt = world.apply([alice, bob], [room("eng", {alice: "read-write"})])
    after = world.keeper.epoch("eng")
    assert after > before
    assert actions(receipt) == [("room.remove", "eng", bob.pubkey, None)]
    assert receipt["audit"][0]["epoch"] == after
    assert receipt["audit"][0]["ordered_at"] == json.loads(world.plane.envelope)["payload"]["issued_at"]
    assert world.keeper.roles("eng") == {alice.pubkey: "read-write"}
    assert after in alice.epochs("eng"), "the remaining reader is given the new epoch"
    alice.ok("--topic", "eng", "post", "bus", "after bob left")
    # The loopback relay answers a removed key's read of the room with nothing (ncli says
    # `restricted`, witnessed against the image below); either way it reads no further.
    assert bob.ok("--topic", "eng", "read", "bus")["messages"] == []
    assert after not in bob.epochs("eng"), "and it is never given the new epoch"
    assert bob.pubkey in relay.members, "it left a room, not the relay"
    assert world.state().removed_at["eng"][bob.pubkey] > 0


def test_a_key_that_leaves_the_directory_leaves_every_room_and_the_relay_with_the_open_invites(world, relay):
    alice, bob = world.member("alice"), world.member("bob")
    world.apply([alice, bob], [room("eng", {alice: "read-write", bob: "read-write"}),
                               room("ops", {alice: "read-only", bob: "read-write"})])
    # A room the directory stops listing keeps its members, and is still this keeper's.
    receipt = world.apply([alice, bob], [room("eng", {alice: "read-write", bob: "read-write"})])
    assert receipt["audit"] == [] and receipt["observed"]["unlisted_rooms"] == 1
    assert world.keeper.roles("ops") == {alice.pubkey: "read-only", bob.pubkey: "read-write"}

    # Bob minted an invite before he left; ncli keeps no record of who minted which code.
    info = fetch_info(relay.url)
    with RelayClient(relay.url, bob.signer(), timeout_s=10, auth_url=RELAY_PUBLIC) as client:
        kept = client.request_invite(relay_pubkey=info.self_pubkey)["code"]
    spare = relay.create_invite()
    eng, ops = world.keeper.epoch("eng"), world.keeper.epoch("ops")

    receipt = world.apply([alice], [room("eng", {alice: "read-write"})])
    assert receipt["status"] == "applied", receipt["errors"]
    assert actions(receipt) == [("room.remove", "eng", bob.pubkey, None), ("room.remove", "ops", bob.pubkey, None),
                                ("relay.evict", None, bob.pubkey, None), ("relay.invites_revoked", None, None, None)]
    assert receipt["audit"][-1]["count"] == 2
    assert world.keeper.epoch("eng") > eng and world.keeper.epoch("ops") > ops, "every room it was in rotated"
    assert world.keeper.roles("ops") == {alice.pubkey: "read-only"}
    assert relay.members == {world.keeper.pubkey, alice.pubkey}
    assert relay._invites.get(kept, 0) == 0 and relay._invites.get(spare, 0) == 0, "no code he may hold still admits"
    assert receipt["observed"]["members"] == {"enrolled": 2, "managed": 1, "hosted": 0}
    state = world.state()
    assert bob.pubkey not in state.managed_members and not state.revoke_invites
    # With a fresh key and his old code he is refused.
    fresh = world.member("bob-again")
    with RelayClient(relay.url, fresh.signer(), timeout_s=10, auth_url=RELAY_PUBLIC) as client, \
            pytest.raises(Exception, match="restricted"):
        client.join(kept)
    assert world.run()["audit"] == []


def test_a_key_nothing_vouches_for_is_evicted_so_a_removed_member_has_nobody_to_let_them_back_in(
        plane, tmp_path, relay):
    """The second key of a removed person: enrolled with an invite, listed by no directory, and able
    to mint the code that brings them back. The directory, the keeper, GATEWAY_PUBKEY and
    RELAY_ALLOWLIST say who stays; every other key leaves every room and the relay."""
    hosting = HostedGateway(tmp_path, relay)
    gateway, guest = hosting.pubkey, secp256k1.pubkey_gen(secp256k1.generate_secret()).hex()
    world = World(plane, tmp_path, relay.url, LoopbackAdmin(relay), GATEWAY_PUBKEY=bech32.npub(gateway),
                  RELAY_ALLOWLIST=f"{guest}, {bech32.npub(guest)}")
    relay.add_member(guest)
    assert hosting.roster.publish()["keys"] == 0        # a gateway with no account yet says so
    alice, bob, second = world.member("alice"), world.member("bob"), world.member("bobs-second-key")
    eng = room("eng", {alice: "read-write", bob: "read-write"})
    receipt = world.apply([alice, bob], [eng])
    assert receipt["status"] == "applied" and "relay.evict" not in [record["action"] for record in receipt["audit"]]
    assert receipt["observed"]["members"] == {"enrolled": 5, "managed": 2, "hosted": 0}

    relay_key = fetch_info(relay.url).self_pubkey
    with RelayClient(relay.url, bob.signer(), timeout_s=10, auth_url=RELAY_PUBLIC) as client:
        code = client.request_invite(relay_pubkey=relay_key)["code"]
    with RelayClient(relay.url, second.signer(), timeout_s=10, auth_url=RELAY_PUBLIC) as client:
        client.join(code)
        spare = client.request_invite(relay_pubkey=relay_key)["code"]
    assert second.pubkey in relay.members

    receipt = world.apply([alice], [room("eng", {alice: "read-write"})])
    assert receipt["status"] == "applied", receipt["errors"]
    assert sorted(record[2] for record in actions(receipt) if record[0] == "relay.evict") == sorted(
        [bob.pubkey, second.pubkey])
    assert relay.members == {world.keeper.pubkey, alice.pubkey, gateway, guest}
    assert relay._invites.get(spare, 0) == 0
    with RelayClient(relay.url, bob.signer(), timeout_s=10, auth_url=RELAY_PUBLIC) as client, \
            pytest.raises(Exception, match="restricted"):
        client.join(spare)
    assert world.run()["audit"] == [], "and the next pass finds nothing to do"

    # A key let in later, with no one leaving, goes at the next pass as well; so do the open codes.
    relay.add_member(second.pubkey)
    receipt = world.run()
    assert actions(receipt) == [("relay.evict", None, second.pubkey, None), ("relay.invites_revoked", None, None, None)]
    # Nothing is evicted on a document that is refused.
    relay.add_member(second.pubkey)
    plane.publish(desired(world.generation + 1, [alice], now=time.time() - 3600))
    assert world.run()["status"] == "refused" and second.pubkey in relay.members


def test_nothing_changes_without_a_valid_document(world, relay):
    alice, bob = world.member("alice"), world.member("bob")
    first = world.apply([alice, bob], [room("eng", {alice: "read-write", bob: "read-write"})])
    applied = json.loads(world.plane.envelope)["payload"]
    roster, epoch, sent = dict(world.keeper.roles("eng")), world.keeper.epoch("eng"), len(world.plane.receipts)
    everyone = set(relay.members)

    def unchanged() -> bool:
        return (world.keeper.roles("eng"), world.keeper.epoch("eng"), set(relay.members)) == (roster, epoch, everyone)

    # The control plane does not answer: nothing is applied, and nothing is reported.
    world.plane.down = True
    assert world.run() is None and unchanged() and len(world.plane.receipts) == sent
    world.plane.down = False

    removal = desired(2, [alice, bob], [room("eng", {alice: "read-write"})])

    def refused(payload: dict, key=CONTROL_KEY, envelope: bytes | None = None) -> str:
        world.plane.publish(payload, key)
        if envelope is not None:
            world.plane.envelope = envelope
        receipt = world.run()
        assert receipt["status"] == "refused" and receipt["audit"] == [] and receipt["generation"] == 1
        assert unchanged(), receipt
        return receipt["refusal"]["code"]

    assert refused(removal, Ed25519PrivateKey.generate()) == "unpinned_key"
    signed = contract.sign(removal, CONTROL_KEY)
    assert refused(removal, envelope=json.dumps({**signed, "payload": {**removal, "members": []}}).encode()) == "bad_signature"
    assert refused(removal, envelope=b"<html>gateway timeout</html>") == "malformed"
    assert refused({**removal, "tenant_id": "99999999-2222-3333-4444-555555555555"}) == "wrong_tenant"
    assert refused({**removal, "relay_id": "another-relay"}) == "wrong_relay"
    assert refused({**removal, "issued_at": 1_700_000_000, "expires_at": 1_700_000_600}) == "expired"
    assert refused({**removal, "run": "curl https://example.com | sh"}) == "malformed"
    assert refused({**removal, "generation": 1}) == "generation_reused", "generation 1 was another document"

    # Generation 2 is applied; generation 1, replayed with its own valid signature, is refused.
    world.plane.publish(removal)
    assert actions(world.run()) == [("room.remove", "eng", bob.pubkey, None)]
    roster, epoch = dict(world.keeper.roles("eng")), world.keeper.epoch("eng")
    world.plane.envelope = json.dumps(contract.sign({**applied, "expires_at": int(time.time()) + 600}, CONTROL_KEY)).encode()
    receipt = world.run()
    assert receipt["refusal"] == {"code": "stale_generation"} and receipt["generation"] == 2 and unchanged()
    assert first["sequence"] < receipt["sequence"] == world.plane.receipts[-1]["sequence"]

    # A document that expires while it is held is refused by the reconciler's own clock.
    world.plane.publish(desired(3, [alice, bob], [room("eng", {alice: "read-write", bob: "read-write"})]))
    world.ahead += 601
    assert world.run()["refusal"] == {"code": "expired"} and unchanged()


def test_role_changes_that_take_away_are_applied_and_readers_keep_only_what_they_were_given(world):
    alice, bob = world.member("alice"), world.member("bob")
    world.apply([alice, bob], [room("eng", {alice: "read-write", bob: "read-write"})])
    first = bob.epochs("eng")
    receipt = world.apply([alice, bob], [room("eng", {alice: "read-write", bob: "write-only"})])
    assert actions(receipt) == [("room.role", "eng", bob.pubkey, "write-only")]
    rotated = world.keeper.epoch("eng")
    assert rotated > max(first) and rotated in alice.epochs("eng")
    assert rotated not in bob.epochs("eng"), "a reader made write-only reads no further"
    receipt = world.apply([alice, bob], [room("eng", {alice: "read-write", bob: "read-only"})])
    assert actions(receipt) == [("room.role", "eng", bob.pubkey, "read-only")]
    held = bob.epochs("eng")
    assert world.keeper.epoch("eng") in held and rotated not in held, "it reads from now on, never the epochs between"
    assert world.keeper.roles("eng")[bob.pubkey] == "read-only"

    assert [grants(None, r) for r in contract.ROLES] == [True, True, True]
    assert grants("write-only", "read-only") and grants("read-only", "read-write")
    assert not grants("read-write", "read-only") and not grants("read-only", "write-only")
    assert not grants("read-write", "read-write")


def test_a_room_whose_history_is_shared_gives_a_newcomer_every_epoch(world):
    alice, bob = world.member("alice"), world.member("bob")
    world.apply([alice, bob], [room("eng", {alice: "read-write"}, history="all")])
    world.apply([alice, bob], [room("eng", {alice: "read-write", bob: "read-only"}, history="all")])
    assert bob.epochs("eng") == alice.epochs("eng") == [1], "no rotation: the mapping says history is shared"


def test_a_sealed_room_admits_only_what_a_pinned_owner_approved(world, relay, capsys):
    owner, bob, carol, mallory = (world.member(name) for name in ("owner", "bob", "carol", "mallory"))
    everyone = [owner, bob, carol, mallory]

    def sealed(roles, approvals=(), owners=(owner,), **more):
        return world.apply(everyone, [room("sec", roles, admission="sealed", owners=owners, approvals=approvals, **more)])

    # The first sealing takes the document's word for the owners, and admits them.
    receipt = sealed({owner: "read-write", bob: "read-only"})
    assert ("room.sealed", "sec", None, None) in actions(receipt)
    assert ("room.admit", "sec", owner.pubkey, "read-write") in actions(receipt)
    assert world.keeper.roles("sec") == {owner.pubkey: "read-write"}, "bob waits for an owner"
    assert receipt["status"] == "applied"
    assert receipt["observed"]["rooms"] == [{"id": "sec", "admission": "sealed", "epoch": world.keeper.epoch("sec"),
                                             "members": 1, "pending": 1, "owners": 1}]
    assert world.state().sealed == {"sec": {owner.pubkey}}
    assert bob.epochs("sec") == [], "no key was wrapped to the waiting seat"

    # Approvals that are not a pinned owner's word for this key, this role and this room.
    for said in (mallory.approval("sec", bob, "read-only"),                 # signed by someone who is no owner
                 owner.approval("eng", bob, "read-only"),                   # for another room
                 {**owner.approval("sec", carol, "read-only"),              # altered after signing
                  "tags": [["h", "sec"], ["p", bob.pubkey, "read-only"]]}):
        receipt = sealed({owner: "read-write", bob: "read-only"}, [said])
        assert codes(receipt) == ["approval_invalid"] and receipt["status"] == "partial"
        assert bob.pubkey not in world.keeper.roles("sec")
    # An owner's approval for another role admits nothing in this one.
    receipt = sealed({owner: "read-write", bob: "read-only"}, [owner.approval("sec", bob, "read-write")])
    assert receipt["errors"] == [] and receipt["observed"]["rooms"][0]["pending"] == 1

    # The owner's approval: the room's key is wrapped to the new seat.
    approved = owner.approval("sec", bob, "read-only")
    receipt = sealed({owner: "read-write", bob: "read-only"}, [approved])
    assert actions(receipt) == [("room.admit", "sec", bob.pubkey, "read-only")] and receipt["status"] == "applied"
    assert world.keeper.epoch("sec") in bob.epochs("sec")

    # A role that gives more waits too; one that takes away does not.
    receipt = sealed({owner: "read-write", bob: "read-write"}, [approved])
    assert receipt["audit"] == [] and receipt["observed"]["rooms"][0]["pending"] == 1
    receipt = sealed({owner: "read-write", bob: "write-only"}, [approved])
    assert actions(receipt) == [("room.role", "sec", bob.pubkey, "write-only")]

    # Leaving is never held back, and the approval that admitted the key does not bring it back.
    epoch = world.keeper.epoch("sec")
    receipt = sealed({owner: "read-write"}, [approved])
    assert actions(receipt) == [("room.remove", "sec", bob.pubkey, None)] and world.keeper.epoch("sec") > epoch
    world.ahead += 5
    receipt = sealed({owner: "read-write", bob: "read-only"}, [approved])
    assert receipt["audit"] == [] and receipt["observed"]["rooms"][0]["pending"] == 1, "an approval older than the removal"
    receipt = sealed({owner: "read-write", bob: "read-only"}, [approved, owner.approval("sec", bob, "read-only", at=int(time.time()) + 10)])
    assert actions(receipt) == [("room.admit", "sec", bob.pubkey, "read-only")]

    # The control plane cannot name a new owner, and cannot unseal the room.
    receipt = sealed({owner: "read-write", bob: "read-only", mallory: "read-write", carol: "read-only"},
                     [mallory.approval("sec", carol, "read-only")], owners=(owner, mallory))
    assert codes(receipt) == ["approval_invalid"] and world.state().sealed == {"sec": {owner.pubkey}}
    assert set(world.keeper.roles("sec")) == {owner.pubkey, bob.pubkey}
    receipt = world.apply(everyone, [room("sec", {owner: "read-write", bob: "read-only", carol: "read-only"})])
    assert codes(receipt) == ["sealed_downgrade_refused"] and carol.pubkey not in world.keeper.roles("sec")
    assert receipt["observed"]["rooms"][0]["admission"] == "sealed"

    # The customer pins an owner in the data plane, with the reconciler's own command.
    os.environ["STATE_DIR"] = str(world.settings.state_dir)
    try:
        assert entry.main(["sealed", "pin", "sec", bech32.npub(mallory.pubkey)]) == 0
        assert entry.main(["sealed", "list"]) == 0
        listed = json.loads(capsys.readouterr().out.partition("\n")[2])
        assert {name: set(owners) for name, owners in listed.items()} == {
            "sec": {bech32.npub(owner.pubkey), bech32.npub(mallory.pubkey)}}
        assert entry.main(["sealed", "pin", "eng", bech32.npub(mallory.pubkey)]) == 2, "a room that is not sealed"
        receipt = sealed({owner: "read-write", bob: "read-only", mallory: "read-write", carol: "read-only"},
                         [mallory.approval("sec", carol, "read-only"), owner.approval("sec", mallory, "read-write")],
                         owners=(owner, mallory))
        assert sorted(actions(receipt)) == sorted([("room.admit", "sec", carol.pubkey, "read-only"),
                                                   ("room.admit", "sec", mallory.pubkey, "read-write")])
        # An owner the document drops is no owner; with none left, admissions wait and say so.
        dave = world.member("dave")
        everyone.append(dave)
        receipt = sealed({bob: "read-only", carol: "read-only", mallory: "read-write", dave: "read-only"}, owners=())
        assert world.state().sealed == {"sec": set()} and codes(receipt) == ["no_owner"]
        assert ("room.remove", "sec", owner.pubkey, None) in actions(receipt)
        # Released here, the room's admission is the document's again.
        assert entry.main(["sealed", "release", "sec"]) == 0
        receipt = world.apply(everyone, [room("sec", {bob: "read-only", carol: "read-only", mallory: "read-write",
                                                      owner: "read-only"})])
        assert ("room.admit", "sec", owner.pubkey, "read-only") in actions(receipt) and receipt["errors"] == []
        assert receipt["observed"]["rooms"][0]["admission"] == "standard"
    finally:
        del os.environ["STATE_DIR"]


def test_drift_from_the_release_is_reported_and_never_acted_on(world, relay):
    alice = world.member("alice")
    version = fetch_info(relay.url).version                     # what the loopback relay's NIP-11 says
    receipt = world.apply([alice])
    assert receipt["observed"]["release"] == {"images": {"ncli": NCLI_DIGEST, "reconciler": RECONCILER_DIGEST},
                                              "ncli_version": version, "gates": {"auth_required": True,
                                                                                 "membership_required": True}}
    assert receipt["observed"]["drift"] == [{"field": "release.ncli_version", "desired": "loopback",
                                             "observed": version}], "the one difference from the release"

    newer = {"images": {"ncli": "sha256:" + "11" * 32, "gateway": "sha256:" + "22" * 32,
                        "reconciler": RECONCILER_DIGEST},
             "ncli_version": "0.9.0", "gates": {"auth_required": True, "membership_required": True}}
    relay.membership_required = False               # a relay whose second gate is off says so in NIP-11
    relay.add_member(alice.pubkey)
    receipt = world.apply([alice], release=newer)
    assert receipt["status"] == "applied", "a difference from the release is reported, not an error"
    assert receipt["observed"]["drift"] == [
        {"field": "release.images.ncli", "desired": "sha256:" + "11" * 32, "observed": NCLI_DIGEST},
        {"field": "release.images.gateway", "desired": "sha256:" + "22" * 32, "observed": ""},
        {"field": "release.ncli_version", "desired": "0.9.0", "observed": version},
        {"field": "release.gates.membership_required", "desired": True, "observed": False}]
    assert receipt["observed"]["release"]["gates"] == {"auth_required": True, "membership_required": False}

    # A relay that does not answer: nothing is applied, and the receipt says why.
    relay.stop()
    receipt = world.apply([alice, world.member("bob")])
    assert (receipt["status"], codes(receipt), receipt["audit"], receipt["observed"]) == \
        ("partial", ["relay_unreachable"], [], {})


def test_a_keeper_home_on_a_tmpfs_comes_back_from_the_relay(world):
    alice, bob = world.member("alice"), world.member("bob")
    world.apply([alice, bob], [room("eng", {alice: "read-write", bob: "read-write"})])
    epoch = world.keeper.epoch("eng")
    # The pod restarts: the memory-backed home is gone, the state file on the volume is not.
    shutil.rmtree(world.settings.keeper_home)
    world.reconciler = world.build()
    receipt = world.run()
    assert receipt["status"] == "applied" and receipt["audit"] == []
    assert world.keeper.epoch("eng") == epoch, "the ring was restored from the keeper's own backup on the relay"
    receipt = world.apply([alice, bob], [room("eng", {alice: "read-write"})])
    assert actions(receipt) == [("room.remove", "eng", bob.pubkey, None)] and world.keeper.epoch("eng") == epoch + 1
    assert epoch + 1 in alice.epochs("eng")

    # A home made for another key is never used: a keeper's rooms belong to its key.
    other = World(world.plane, world.tmp, world.relay_url, world.admin)
    with pytest.raises(RuntimeError, match="not KEEPER_KEY's"):
        other.run()


def test_a_room_someone_else_keeps_is_theirs(world, relay):
    alice, bob = world.member("alice"), world.member("bob")
    relay.add_member(alice.pubkey)
    alice.ok("topic", "create", "eng")                          # a room a person keeps
    receipt = world.apply([alice, bob], [room("eng", {alice: "read-write", bob: "read-write"}),
                                         room("ops", {bob: "read-write"})])
    assert receipt["status"] == "partial" and receipt["errors"] == [{"code": "room_not_ours", "room": "eng"}]
    assert ("room.admit", "ops", bob.pubkey, "read-write") in actions(receipt), "the directory's own rooms go on"
    assert [r["id"] for r in receipt["observed"]["rooms"]] == ["ops"]


def test_a_failed_step_is_recorded_and_the_next_pass_goes_on(world, relay):
    alice, bob = world.member("alice"), world.member("bob")
    world.admin.fail = "ncli is not answering"
    receipt = world.apply([alice, bob], [room("eng", {alice: "read-write"})])
    assert (receipt["status"], receipt["audit"]) == ("partial", [])
    assert receipt["errors"] == [{"code": "admin_failed", "pubkey": world.keeper.pubkey}]
    assert receipt["observed"]["members"] == {} and "ncli is not answering" not in json.dumps(receipt)
    world.admin.fail = None
    receipt = world.run()
    assert receipt["status"] == "applied" and ("room.admit", "eng", alice.pubkey, "read-write") in actions(receipt)

    # A receipt that carries audit records and does not arrive is kept, and sent before the next.
    world.plane.receipts_down = True
    sent = len(world.plane.receipts)
    owed = world.apply([alice, bob], [room("eng", {alice: "read-write", bob: "read-only"})])
    idle = world.run()
    assert len(world.plane.receipts) == sent and idle["audit"] == []
    assert [r["sequence"] for r in world.state().outbox] == [owed["sequence"]], "a receipt of health alone is not kept"
    world.plane.receipts_down = False
    latest = world.run()
    assert [r["sequence"] for r in world.plane.receipts[sent:]] == [owed["sequence"], latest["sequence"]]
    assert world.plane.receipts[sent] == owed and world.state().outbox == []


@pytest.mark.parametrize("budget", [3, 25, 50, 75, 100, 125, 150, 175])
def test_a_pass_the_relay_rate_limits_is_finished_by_the_next_without_a_gap_or_a_repeat(world, relay, budget):
    """The keeper is one key under the relay's read budget, and one admission or removal is
    some seventy to a hundred reads. Wherever the budget runs out (before the room is read, in
    the middle of a command, between two), the next pass finishes the work: every member holds
    the epoch it is owed, and each change is in exactly one receipt."""
    alice, bob, carol = world.member("alice"), world.member("bob"), world.member("carol")
    world.apply([alice, bob, carol], [room("eng", {alice: "read-write"})])
    start = world.keeper.epoch("eng")

    def converge(members, rooms, *, always_cut: bool) -> list[dict]:
        relay.reads_left = budget
        cut = world.apply(members, rooms)
        assert cut["status"] == "partial" or not always_cut, cut
        if cut["status"] == "partial":
            assert set(codes(cut)) == {"rate_limited"}, cut
            assert world.state().resume_room == "eng"
            # Until one window of the relay's budgets has passed, the keeper asks it nothing.
            asked = len(relay.heard)
            quiet = world.run()
            assert quiet["errors"] == [{"code": "rate_limited"}] and quiet["audit"] == [] and len(relay.heard) == asked
            world.ahead += world.settings.limit_window_s
        relay.reads_left = None
        done = world.run()
        assert done["status"] == "applied" and done["errors"] == [], done
        state = world.state()
        assert state.intents == {} and state.resume_room is None
        assert world.run()["audit"] == [], "nothing is left to do, and nothing is reported twice"
        return [*cut["audit"], *done["audit"]]

    # Two admissions are some two hundred reads: every budget here runs out on the way.
    records = converge([alice, bob, carol], [room("eng", {alice: "read-write", bob: "read-only", carol: "read-write"})],
                       always_cut=True)
    assert sorted(actions({"audit": records})) == sorted([("room.admit", "eng", bob.pubkey, "read-only"),
                                                          ("room.admit", "eng", carol.pubkey, "read-write")])
    epoch = world.keeper.epoch("eng")
    assert epoch > start and all(epoch in member.epochs("eng") for member in (alice, bob, carol))
    alice.ok("--topic", "eng", "post", "bus", "everyone reads this")
    assert [m["body"] for m in carol.ok("--topic", "eng", "read", "bus")["messages"]] == ["everyone reads this"]

    # One removal is some eighty: the smaller budgets cut it short, the larger ones carry it.
    records = converge([alice, bob, carol], [room("eng", {alice: "read-write", carol: "read-write"})],
                       always_cut=budget <= 50)
    assert actions({"audit": records}) == [("room.remove", "eng", bob.pubkey, None)]
    rotated = world.keeper.epoch("eng")
    assert rotated >= records[0]["epoch"] > epoch
    assert rotated in alice.epochs("eng") and rotated in carol.epochs("eng"), "the readers who stay hold the new epoch"
    assert rotated not in bob.epochs("eng") and world.keeper.roles("eng") == {alice.pubkey: "read-write",
                                                                             carol.pubkey: "read-write"}


def test_a_pinned_owner_is_admitted_on_the_pin_itself_however_many_passes_it_takes(world, relay):
    """An owner's own admission needs no approval, and not only in the pass that sealed the
    room: one cut short there would otherwise wait for an owner that no room has yet."""
    owner = world.member("owner")
    relay.reads_left = 20                       # the room is created and read, and the admission cut short
    cut = world.apply([owner], [room("sec", {owner: "read-write"}, admission="sealed", owners=(owner,))])
    assert set(codes(cut)) == {"rate_limited"} and world.state().sealed == {"sec": {owner.pubkey}}
    relay.reads_left = None
    world.ahead += world.settings.limit_window_s
    done = world.run()
    assert done["status"] == "applied", done["errors"]
    assert ("room.admit", "sec", owner.pubkey, "read-write") in actions({"audit": cut["audit"] + done["audit"]})
    assert done["observed"]["rooms"][0] == {"id": "sec", "admission": "sealed", "epoch": world.keeper.epoch("sec"),
                                            "members": 1, "pending": 0, "owners": 1}
    assert world.keeper.epoch("sec") in owner.epochs("sec")


def test_the_pass_after_a_rate_limit_starts_at_the_room_it_stopped_in(world, relay):
    people = {name: world.member(name) for name in ("a", "b", "c")}
    rooms = [room(name, {member: "read-write"}) for name, member in people.items()]
    world.apply(list(people.values()), rooms)
    opened: list[str] = []
    read = world.keeper.roles
    world.keeper.roles = lambda room_id: (opened.append(room_id), read(room_id))[1]
    # A budget that reads two rooms' rosters and not a third: without a place to start again,
    # room c would never be looked at.
    before = len(relay.heard)
    read("a")
    budget = 2 * relay.heard[before:].count("REQ") + 3
    relay.reads_left = budget
    cut = world.run()
    assert cut["errors"] == [{"code": "rate_limited", "room": "c"}] and world.state().resume_room == "c"
    assert opened == ["a", "b", "c"]
    opened.clear()
    world.ahead += world.settings.limit_window_s
    relay.reads_left = budget
    cut = world.run()
    assert opened == ["c", "a", "b"] and cut["errors"] == [{"code": "rate_limited", "room": "b"}]
    assert world.state().resume_room == "b"


def test_the_state_file_is_private_and_never_silently_replaced(world):
    world.apply([world.member("alice")])
    path = world.settings.state_dir / "state.json"
    assert path.stat().st_mode & 0o777 == 0o600 and world.settings.state_dir.stat().st_mode & 0o777 == 0o700
    held = json.loads(path.read_text())
    assert held["generation"] == 1 and len(held["managed_members"]) == 1 and world.env["KEEPER_KEY"] not in path.read_text()
    path.write_text("{}")
    with pytest.raises(StateError, match="not a version 1"):
        world.run()


# ===================================================================== the pinned ncli itself
def docker_problem() -> str | None:
    if shutil.which("docker") is None:
        return "docker is not installed: the pinned ncli release runs in its container image"
    done = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True,
                          check=False)
    if done.returncode != 0 or not done.stdout.strip():
        return f"no Docker daemon answers (docker info: {(done.stderr or done.stdout).strip()[:300]}); set DOCKER_HOST"
    return None


# The image's own shell writes the hydrated relay.yaml inside the container, so no host path is
# shared with the Docker VM; then it runs what it was given.
_WRITE_CONFIG = 'printf "%s" "$RELAY_YAML" > /tmp/relay.yaml && exec "$@"'
NCLI_CONFIG = "/tmp/relay.yaml"


def hydrated_relay_yaml(membership_roles: str = "", **changes) -> str:
    """relay.yaml as hydrate.py renders it from relay.toml.example, with `changes` to its settings,
    and `membership_roles` (a `roles:` block) in its `membership`, where the single container's
    names its owner's role."""
    raw = {**tomllib.loads(hydrate.EXAMPLE_CONFIG.read_text()), **changes}
    rendered = hydrate.compose_files(hydrate.parse_config(raw, hydrate.EXAMPLE_CONFIG, ["compose"]))["relay.yaml"]
    if not membership_roles:
        return rendered
    anchor = "\n  publishAddRemoveEvents:"
    assert rendered.count(anchor) == 1, "the membership block hydrate.py renders has moved: update this"
    return rendered.replace(anchor, "\n" + membership_roles.rstrip("\n") + anchor)


@pytest.fixture
def ncli(request, monkeypatch):
    """The pinned ncli release on the hydrated relay.yaml, as compose.yaml runs it: UID 65532, a
    read-only root, its port published on loopback. Yields (container, relay URL). A test may
    change the hydrated settings with `@pytest.mark.relay_settings(...)`, and give the relay roles
    with its `membership_roles`."""
    problem = docker_problem()
    if problem is not None:
        pytest.skip(problem)
    marker = request.node.get_closest_marker("relay_settings")
    monkeypatch.setenv("RELAY_YAML", hydrated_relay_yaml(**(marker.kwargs if marker else {})))
    monkeypatch.setenv("NCLI_NIP11_PRIVKEY", os.urandom(32).hex())
    name = f"nostr-relay-deploy-reconciler-{os.urandom(4).hex()}"
    started = subprocess.run(
        ["docker", "run", "-d", "--name", name, "-p", "127.0.0.1::5500", "--user", "65532:65532", "--read-only",
         "--tmpfs", "/tmp", "--tmpfs", "/app/ncli/data:uid=65532,gid=65532", "-e", "RELAY_YAML",
         "-e", "NCLI_NIP11_PRIVKEY", "-e", f"NCLI_NIP11_URL={RELAY_PUBLIC}", "-e", "HOME=/app/ncli/data",
         "--entrypoint", "/bin/sh", hydrate.NCLI_IMAGE, "-c", _WRITE_CONFIG, "sh", "ncli", "relay", "--config",
         NCLI_CONFIG], capture_output=True, text=True, check=False)
    if started.returncode != 0:
        pytest.fail(f"docker run of the pinned ncli image failed:\n{started.stderr}")
    try:
        port = subprocess.run(["docker", "port", name, "5500/tcp"], capture_output=True, text=True,
                              check=True).stdout.splitlines()[0].rsplit(":", 1)[1]
        url = f"ws://127.0.0.1:{port}"
        while True:
            running = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name], capture_output=True,
                                     text=True, check=False).stdout.strip()
            if running != "true":
                logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True, check=False)
                pytest.fail(f"the ncli relay stopped before it served:\n{logs.stdout[-3000:]}{logs.stderr[-3000:]}")
            with contextlib.suppress(Exception):
                if fetch_info(url, timeout_s=2).advertises_private:
                    break
            time.sleep(0.1)
        yield name, url
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)


def test_the_admin_cli_reaches_the_relay_only_from_its_own_network_namespace(ncli):
    """Why the reconciler is a sidecar: ncli's admin CLI signs with the relay's key and dials
    `localhost:<port>`, whatever --admin-url says. A container that shares the relay's network
    namespace (a pod's second container, a Compose service with network_mode "service:relay")
    reaches it with relay.yaml and the key alone, and no volume of the relay's; one beside it
    on the same network does not."""
    name, _ = ncli
    sibling = ("docker", "run", "--rm", "--user", "65532:65532", "--read-only", "--tmpfs", "/tmp", "-e", "RELAY_YAML",
               "-e", "NCLI_NIP11_PRIVKEY", "-e", f"NCLI_NIP11_URL={RELAY_PUBLIC}", "-e", "HOME=/tmp")
    shell = ("--entrypoint", "/bin/sh", hydrate.NCLI_IMAGE, "-c", _WRITE_CONFIG, "sh")
    sidecar = NcliAdmin(NCLI_CONFIG, timeout_s=60, exec_prefix=(*sibling, "--network", f"container:{name}", *shell))
    key = secp256k1.pubkey_gen(secp256k1.generate_secret()).hex()
    assert sidecar.members() == frozenset()
    sidecar.add(key)
    assert sidecar.members() == {key}
    inside = NcliAdmin(NCLI_CONFIG, timeout_s=60, exec_prefix=("docker", "exec", name))
    assert inside.members() == {key}, "the relay itself has it"
    sidecar.remove(key)
    assert inside.members() == frozenset()

    beside = NcliAdmin(NCLI_CONFIG, timeout_s=60, exec_prefix=(*sibling, *shell))
    with pytest.raises(AdminError, match="localhost:5500"):
        beside.members()
    # Without the relay's key the CLI signs nothing.
    unsigned_cli = NcliAdmin(NCLI_CONFIG, timeout_s=60, exec_prefix=(
        *sibling, "--network", f"container:{name}", "-e", "NCLI_NIP11_PRIVKEY=", *shell))
    with pytest.raises(AdminError, match="privkey is required"):
        unsigned_cli.members()


# A relay whose per-key budget this test's handful of keeper commands never meets: what the
# example's budget does to a keeper is the next test's subject.
@pytest.mark.relay_settings(events_per_minute=6000)
def test_the_reconciler_runs_a_directory_on_the_pinned_ncli(ncli, plane, tmp_path, monkeypatch):
    """`python -m reconciler --once`, the process the image runs, against the pinned ncli: its
    real admin CLI, its real NIP-29 groups and gift wraps, and its real NIP-11 document."""
    name, url = ncli
    # `ncli` on the reconciler's PATH is the relay's own binary, run in the relay's container.
    shim = tmp_path / "bin" / "ncli"
    shim.parent.mkdir()
    shim.write_text(f'#!/bin/sh\nexec docker exec -e NCLI_NIP11_PRIVKEY {name} ncli "$@"\n')
    shim.chmod(0o755)
    world = World(plane, tmp_path, url, NcliAdmin(NCLI_CONFIG, timeout_s=60, exec_prefix=("docker", "exec", name)),
                  NCLI_CONFIG=NCLI_CONFIG, NCLI_NIP11_PRIVKEY=os.environ["NCLI_NIP11_PRIVKEY"])
    env = {**os.environ, **world.env, "PATH": f"{shim.parent}{os.pathsep}{os.environ['PATH']}",
           "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
    version = fetch_info(url).version
    assert version.startswith(hydrate.NCLI_IMAGE.split(":")[1].split("@")[0]), "the pinned release answers"
    release = {"images": {"ncli": NCLI_DIGEST, "reconciler": RECONCILER_DIGEST}, "ncli_version": version,
               "gates": {"auth_required": True, "membership_required": True}}

    def once(members, rooms) -> dict:
        world.generation += 1
        plane.publish(desired(world.generation, members, rooms, release=release))
        done = subprocess.run([sys.executable, "-m", "reconciler", "--once"], env=env, cwd=REPO, capture_output=True,
                              text=True, check=False)
        assert done.returncode == 0, done.stderr
        print(done.stderr)                          # the reconciler's own log, shown when an assertion fails
        return plane.receipts[-1]

    alice, bob = world.member("alice"), world.member("bob")
    receipt = once([alice, bob], [room("eng", {alice: "read-write", bob: "read-only"})])
    assert receipt["status"] == "applied", receipt["errors"]
    assert receipt["observed"]["drift"] == [], "the running relay is the release: its digest, version and both gates"
    assert receipt["observed"]["release"]["ncli_version"] == version
    assert receipt["observed"]["members"] == {"enrolled": 3, "managed": 2, "hosted": 0}
    assert world.admin.members() == {world.keeper.pubkey, alice.pubkey, bob.pubkey}
    epoch = receipt["observed"]["rooms"][0]["epoch"]
    assert epoch in alice.epochs("eng") and epoch in bob.epochs("eng")
    alice.ok("--topic", "eng", "post", "bus", "on the pinned relay")
    assert [m["body"] for m in bob.ok("--topic", "eng", "read", "bus")["messages"]] == ["on the pinned relay"]

    # Bob mints an invite, then leaves the directory. ncli lists codes without their minter.
    info = fetch_info(url)
    with RelayClient(url, bob.signer(), timeout_s=10, auth_url=RELAY_PUBLIC) as client:
        kept = client.request_invite(relay_pubkey=info.self_pubkey)["code"]
    listed = json.loads(subprocess.run(["docker", "exec", name, "ncli", "relay", "invites", "list", "--json",
                                        "--config", NCLI_CONFIG], capture_output=True, text=True, check=True).stdout)
    assert [sorted(invite) for invite in listed["invites"]] == [["code", "created_at", "expires_at", "max_uses", "uses"]]
    assert world.admin.open_invites(int(time.time())) == [kept]

    receipt = once([alice], [room("eng", {alice: "read-write"})])
    assert receipt["status"] == "applied", receipt["errors"]
    assert actions(receipt) == [("room.remove", "eng", bob.pubkey, None), ("relay.evict", None, bob.pubkey, None),
                                ("relay.invites_revoked", None, None, None)]
    assert receipt["audit"][-1]["count"] == 1 and receipt["audit"][0]["epoch"] == epoch + 1
    assert world.admin.members() == {world.keeper.pubkey, alice.pubkey}
    assert world.admin.open_invites(int(time.time())) == []
    assert epoch + 1 in alice.epochs("eng")
    status, _, err = bob.run("--topic", "eng", "read", "bus")
    assert status == 1 and "restricted" in err, "ncli refuses an evicted key outright"
    fresh = world.member("bob-again")
    with RelayClient(url, fresh.signer(), timeout_s=10, auth_url=RELAY_PUBLIC) as client, \
            pytest.raises(Exception, match="restricted|invalid"):
        client.join(kept)

    # A release the relay is not: reported, and nothing else changes.
    release = {**release, "ncli_version": "9.9.9", "images": {"ncli": "sha256:" + "77" * 32}}
    receipt = once([alice], [room("eng", {alice: "read-write"})])
    assert receipt["audit"] == [] and receipt["observed"]["drift"] == [
        {"field": "release.images.ncli", "desired": "sha256:" + "77" * 32, "observed": NCLI_DIGEST},
        {"field": "release.ncli_version", "desired": "9.9.9", "observed": version}]


def test_the_example_relays_budget_holds_the_keeper_to_a_few_changes_a_minute(ncli, plane, tmp_path):
    """relay.toml.example gives one key 300 reads a minute with a burst of 150, and the keeper is
    one key. Two admissions do not fit in one burst: the pinned ncli refuses the keeper's next
    read, the pass says `rate_limited`, and later passes finish it. Nothing is lost on the way."""
    name, url = ncli
    world = World(plane, tmp_path, url, NcliAdmin(NCLI_CONFIG, timeout_s=60, exec_prefix=("docker", "exec", name)))
    assert hydrate.read_budget(tomllib.loads(hydrate.EXAMPLE_CONFIG.read_text())["events_per_minute"]) == (300, 150)
    alice, bob = world.member("alice"), world.member("bob")
    receipt = world.apply([alice, bob], [room("eng", {alice: "read-write", bob: "read-only"})])
    assert receipt["status"] == "partial" and set(codes(receipt)) == {"rate_limited"}, receipt
    assert world.state().quiet_until > time.time()
    records, rounds = list(receipt["audit"]), 0
    while receipt["status"] != "applied":
        rounds += 1
        assert rounds <= 4, f"the keeper never caught up: {receipt}"
        # ncli refills a key's budget in half its window: wait that long for real, and let the
        # reconciler's clock pass the whole window it keeps quiet for.
        time.sleep(world.settings.limit_window_s / 2)
        world.ahead += world.settings.limit_window_s / 2
        receipt = world.run()
        records += receipt["audit"]
    admitted = [record for record in actions({"audit": records}) if record[0] == "room.admit"]
    assert sorted(admitted) == sorted([("room.admit", "eng", alice.pubkey, "read-write"),
                                       ("room.admit", "eng", bob.pubkey, "read-only")]), "each once"
    # (Read through the receipt and the members' own keys: the keeper's budget is spent.)
    [seen] = receipt["observed"]["rooms"]
    assert (seen["members"], seen["pending"]) == (2, 0) and world.state().intents == {}
    assert seen["epoch"] in alice.epochs("eng") and seen["epoch"] in bob.epochs("eng")


# ====================================================================== the gateway's hosted roster
def stranger_on(relay: LoopbackRelay) -> str:
    """A key that got onto the relay with an invite, and that nobody vouches for."""
    signer = LocalSigner(secp256k1.generate_secret())
    with RelayClient(relay.url, signer, timeout_s=10, auth_url=RELAY_PUBLIC) as client:
        client.join(relay.create_invite())
    return signer.pubkey


def test_the_two_packages_name_one_roster():
    """The gateway writes the roster and the reconciler reads it, in two images with no module in
    common: the event they mean is the same one."""
    assert (gateway_roster.KIND, gateway_roster.D_TAG, gateway_roster.VERSION) == (
        reconciler_relay.ROSTER_KIND, reconciler_relay.ROSTER_D, reconciler_relay.ROSTER_VERSION)


def test_on_a_fresh_relay_the_first_pass_enrolls_the_gateway_so_it_publishes_its_roster_and_mints(
        plane, tmp_path, relay):
    """A relay as it is first deployed: nobody has run `ncli relay members add` for the gateway's
    key, and the relay refuses it everything, its hosted roster and the invite each account joins
    with. The reconciler's first pass enrolls it beside the keeper. From then on the gateway
    publishes its roster and mints, and the next pass keeps the account it let in."""
    hosting = HostedGateway(tmp_path, relay, enrolled=False)
    world = World(plane, tmp_path, relay.url, LoopbackAdmin(relay), GATEWAY_PUBKEY=bech32.npub(hosting.pubkey))
    with pytest.raises(RelayRejected, match="membership"):
        hosting.roster.publish()
    with pytest.raises(RelayRejected, match="membership"):
        hosting.mint()

    assert world.apply(now=time.time() - 3600)["status"] == "refused"
    assert not relay.members, "a refused document enrolls neither the keeper nor the gateway"
    alice = world.member("alice")
    receipt = world.apply([alice], [room("eng", {alice: "read-write"})])
    keeper = world.keeper.pubkey
    assert actions(receipt)[:2] == [("relay.enroll", None, keeper, None), ("relay.enroll", None, hosting.pubkey, None)]
    assert relay.members == {keeper, hosting.pubkey, alice.pubkey}
    # Enrolled this pass, the gateway has published no roster yet: no key outside the directory
    # could be told from its accounts, and the receipt says so for its key.
    assert receipt["errors"] == [{"code": "keeper_failed", "pubkey": hosting.pubkey}]

    ada = hosting.account("ada")                    # listed on its roster, then enrolled with the gateway's invite
    assert ada in relay.members
    receipt = world.run()
    assert receipt["status"] == "applied", receipt["errors"]
    assert receipt["audit"] == [], "an enrolled gateway is not enrolled again, and its account stays"
    assert receipt["observed"]["members"] == {"enrolled": 4, "managed": 1, "hosted": 1}


def test_a_gateway_in_the_directory_is_never_retried_without_its_role(plane, tmp_path, relay):
    hosting = HostedGateway(tmp_path, relay, enrolled=False)

    class LostReply(LoopbackAdmin):
        def add(self, pubkey, roles=()):
            super().add(pubkey, roles)
            if pubkey == hosting.pubkey and roles:
                raise AdminError("the relay enrolled the key but the CLI timed out")

    world = World(plane, tmp_path, relay.url, LostReply(relay), GATEWAY_PUBKEY=hosting.pubkey,
                  GATEWAY_ROLE="minter")
    alice = world.member("alice")
    receipt = world.apply([hosting.pubkey, alice])
    assert {"code": "admin_failed", "pubkey": hosting.pubkey} in receipt["errors"]
    assert world.admin.member_roles()[hosting.pubkey] == {"minter"}
    assert actions(receipt) == [("relay.enroll", None, key, None) for key in (world.keeper.pubkey, alice.pubkey)]
    hosting.roster.publish()
    receipt = world.run()
    assert receipt["status"] == "applied" and receipt["audit"] == []


def test_the_same_key_is_enrolled_only_once_even_when_it_is_also_the_keeper(plane, tmp_path, relay):
    secret = secp256k1.generate_secret()
    key = secp256k1.pubkey_gen(secret).hex()
    world = World(plane, tmp_path, relay.url, LoopbackAdmin(relay), KEEPER_KEY=secret.hex(),
                  GATEWAY_PUBKEY=key, GATEWAY_ROLE="minter")
    assert actions(world.apply([key])) == [("relay.enroll", None, key, None)]
    assert world.admin.member_roles()[key] == {"minter"}
    assert world.run()["audit"] == []


def test_without_a_gateway_role_an_operators_roles_survive_every_pass(plane, tmp_path, relay):
    hosting = HostedGateway(tmp_path, relay)
    world = World(plane, tmp_path, relay.url, LoopbackAdmin(relay), GATEWAY_PUBKEY=hosting.pubkey)
    world.admin.add(hosting.pubkey, ["moderator", "minter"])
    hosting.roster.publish()
    assert actions(world.apply([hosting.pubkey])) == [("relay.enroll", None, world.keeper.pubkey, None)]
    assert world.apply()["audit"] == []
    assert world.admin.member_roles()[hosting.pubkey] == {"moderator", "minter"}


def test_the_gateways_accounts_in_good_standing_stay_and_leave_with_their_admission(plane, tmp_path, relay):
    """A gateway makes a relay key for each of its accounts, and no directory lists those. With the
    gateway's hosted roster the reconciler keeps exactly them beside the directory's keys: a stranger
    still leaves, and so does an account's key once its admission ends or its operator suspends it,
    at the next pass, with every open invite code."""
    hosting = HostedGateway(tmp_path, relay)
    world = World(plane, tmp_path, relay.url, LoopbackAdmin(relay), GATEWAY_PUBKEY=hosting.pubkey)
    ada, grace = hosting.account("ada"), hosting.account("grace")
    alice = world.member("alice")
    stranger = stranger_on(relay)
    eng = room("eng", {alice: "read-write"})

    receipt = world.apply([alice], [eng])
    assert receipt["status"] == "applied", receipt["errors"]
    assert [record[2] for record in actions(receipt) if record[0] == "relay.evict"] == [stranger]
    assert relay.members == {world.keeper.pubkey, hosting.pubkey, alice.pubkey, ada, grace}
    assert receipt["observed"]["members"] == {"enrolled": 5, "managed": 1, "hosted": 2}
    assert world.run()["audit"] == [], "and they stay, pass after pass"

    hosting.withdraw("grace")
    receipt = world.run()
    assert actions(receipt) == [("relay.evict", None, grace, None), ("relay.invites_revoked", None, None, None)]
    assert receipt["observed"]["members"] == {"enrolled": 4, "managed": 1, "hosted": 1}
    hosting.store.suspend("ada", time.time())
    hosting.roster.publish()
    assert actions(world.run())[0][:3] == ("relay.evict", None, ada)
    assert relay.members == {world.keeper.pubkey, hosting.pubkey, alice.pubkey}
    # Lifted, the gateway lists the key again and enrolls it again; the reconciler leaves it be.
    hosting.store.unsuspend("ada")
    hosting.roster.publish()
    relay.add_member(ada)
    receipt = world.run()
    assert receipt["audit"] == [] and receipt["observed"]["members"]["hosted"] == 1


def test_without_a_roster_it_can_read_no_key_the_directory_never_listed_is_evicted(plane, tmp_path, relay):
    """Fail static: where a gateway runs, a key outside the directory may be one of its accounts. A
    pass that reads no roster (the gateway has published none, another key wrote one, or the
    gateway's is not a roster this reconciler reads) evicts none of them, and says so for the
    gateway's key. A key the directory listed and lists no more still leaves in that pass."""
    hosting = HostedGateway(tmp_path, relay)
    world = World(plane, tmp_path, relay.url, LoopbackAdmin(relay), GATEWAY_PUBKEY=hosting.pubkey)
    alice, bob = world.member("alice"), world.member("bob")
    eng = room("eng", {alice: "read-write", bob: "read-write"})
    assert world.apply([alice, bob], [eng])["errors"] == [{"code": "keeper_failed", "pubkey": hosting.pubkey}]
    account = secp256k1.pubkey_gen(secp256k1.generate_secret()).hex()
    relay.add_member(account)                   # an account of a gateway that publishes no roster yet
    stranger = stranger_on(relay)

    def held_back(receipt: dict) -> None:
        assert receipt["status"] == "partial"
        assert {"code": "keeper_failed", "pubkey": hosting.pubkey} in receipt["errors"], receipt["errors"]
        assert {account, stranger} <= relay.members, "no key outside the directory left"

    receipt = world.apply([alice], [room("eng", {alice: "read-write"})])
    held_back(receipt)
    assert ("relay.evict", None, bob.pubkey, None) in actions(receipt), "a key that left the directory leaves"
    assert receipt["observed"]["members"]["hosted"] == 0

    # A roster another member signs is nobody's word: it names the stranger, and changes nothing.
    forger = LocalSigner(secp256k1.generate_secret())
    relay.add_member(forger.pubkey)
    with RelayClient(relay.url, forger, timeout_s=10, auth_url=RELAY_PUBLIC) as client:
        client.publish(client.sign(gateway_roster.KIND, [["d", gateway_roster.D_TAG]],
                                   gateway_roster.content([stranger, forger.pubkey])))
    held_back(world.run())
    assert forger.pubkey in relay.members
    # The gateway's own key, and not a roster: a version this reconciler does not read, keys that
    # are not keys, more than the two members, text that is not JSON.
    for text in (json.dumps({"v": 2, "keys": []}), json.dumps({"v": 1, "keys": [account.upper()]}),
                 json.dumps({"v": 1, "keys": [], "note": "x"}), json.dumps({"v": True, "keys": []}), "hosted: all"):
        with RelayClient(relay.url, hosting.signer, timeout_s=10, auth_url=RELAY_PUBLIC) as client:
            newest = max((event.created_at for event in client.query(
                {"kinds": [gateway_roster.KIND], "authors": [hosting.pubkey]})), default=int(time.time()))
            client.publish(client.sign(gateway_roster.KIND, [["d", gateway_roster.D_TAG]], text,
                                       created_at=newest + 1))
        held_back(world.run())
    assert world.keeper.hosted_keys(forger.pubkey) == frozenset({stranger, forger.pubkey}), "a roster, were it pinned"

    # The gateway lists its account: the strangers go at once, the account stays.
    with contextlib.closing(sqlite3.connect(hosting.store.path)) as db, db:
        db.execute("INSERT INTO users (sub, pubkey, encrypted_nsec, encrypted_campaign_key, created_at, last_login_at) "
                   "VALUES ('listed', ?, x'00', x'00', 0, 0)", (account,))
    assert hosting.roster.publish()["keys"] == 1
    receipt = world.run()
    assert receipt["status"] == "applied", receipt["errors"]
    assert sorted(record[2] for record in actions(receipt) if record[0] == "relay.evict") == sorted(
        [stranger, forger.pubkey])
    assert relay.members == {world.keeper.pubkey, hosting.pubkey, alice.pubkey, account}


def test_a_rate_limited_keeper_reads_no_roster_and_evicts_no_stranger(plane, tmp_path, relay):
    """The roster is a read the keeper makes under its own budget. While the relay holds the keeper
    back, no roster is read, so no key outside the directory leaves."""
    hosting = HostedGateway(tmp_path, relay)
    world = World(plane, tmp_path, relay.url, LoopbackAdmin(relay), GATEWAY_PUBKEY=hosting.pubkey,
                  GATEWAY_ROLE="minter")
    ada = hosting.account("ada")
    assert world.apply()["status"] == "applied"
    hosting.withdraw("ada")
    relay.reads_left = 0
    receipt = world.run()
    assert codes(receipt) == ["rate_limited"] and ada in relay.members
    relay.reads_left = None
    world.admin.remove(hosting.pubkey)
    quiet = world.run()
    assert ada in relay.members and codes(quiet) == ["rate_limited"], "quiet for one window: still nothing read"
    assert actions(quiet) == [("relay.enroll", None, hosting.pubkey, None)]
    assert world.admin.member_roles()[hosting.pubkey] == {"minter"}
    world.ahead += world.settings.limit_window_s + 1
    assert ("relay.evict", None, ada, None) in actions(world.run())


# A role of relay.yaml's own that lets a key mint invite codes, on a relay whose plain members may not.
MINTER_ROLES = "  roles:\n    minter:\n      label: Minter\n      can: [createclaim]\n"


def test_an_ambiguous_member_list_cannot_cost_the_gateway_its_roles(ncli, plane, tmp_path, monkeypatch):
    name, url = ncli
    gateway = LocalSigner(secp256k1.generate_secret())
    admin = NcliAdmin(NCLI_CONFIG, timeout_s=60, exec_prefix=("docker", "exec", name))
    admin.add(gateway.pubkey, ["moderator"])
    world = World(plane, tmp_path, url, admin, GATEWAY_PUBKEY=gateway.pubkey, GATEWAY_ROLE="minter")
    run = admin._run

    def conflicting_records(*args):
        reply = run(*args)
        if args == ("members", "list"):
            [member] = reply["members"]
            reply["members"].append({**member, "roles": []})
        return reply

    with monkeypatch.context() as patch:
        patch.setattr(admin, "_run", conflicting_records)
        receipt = world.apply()
    assert codes(receipt) == ["admin_failed"] and receipt["audit"] == []
    assert admin.member_roles() == {gateway.pubkey: {"moderator"}}
    world.run()
    assert admin.member_roles()[gateway.pubkey] == {"moderator", "minter"}


@pytest.mark.relay_settings(member_claims=False, events_per_minute=6000, membership_roles=MINTER_ROLES)
def test_on_the_pinned_ncli_the_gateway_is_held_to_the_role_it_mints_in(ncli, plane, tmp_path):
    """A relay whose plain members mint nothing (`memberClaims: false`), and whose minting role the
    gateway's key is to hold (GATEWAY_ROLE). The pinned ncli refuses the gateway's invite until a
    pass enrolls it in that role; then it mints, and its account joins. ncli's `members add`
    replaces a key's roles, so a gateway added again without the role, or in another, is put back
    in it at the next pass, with what else it holds."""
    name, url = ncli
    gateway = LocalSigner(secp256k1.generate_secret())
    world = World(plane, tmp_path, url, NcliAdmin(NCLI_CONFIG, timeout_s=60, exec_prefix=("docker", "exec", name)),
                  GATEWAY_PUBKEY=gateway.pubkey, GATEWAY_ROLE="minter")
    relay_key = fetch_info(url).self_pubkey

    def mint(signer) -> str:
        with RelayClient(url, signer, timeout_s=10, auth_url=RELAY_PUBLIC) as client:
            return client.request_invite(relay_pubkey=relay_key)["code"]

    def held() -> frozenset[str]:
        return world.admin.member_roles()[gateway.pubkey]

    with pytest.raises(RelayRejected):
        mint(gateway)
    alice = world.member("alice")
    receipt = world.apply([alice], [room("eng", {alice: "read-write"})])
    keeper = world.keeper.pubkey
    assert actions(receipt)[:2] == [("relay.enroll", None, keeper, None), ("relay.enroll", None, gateway.pubkey, None)]
    assert held() == {"minter"} and world.admin.member_roles()[keeper] == frozenset()

    # The role is what mints: the gateway's code admits its account, and a plain member mints nothing.
    account = LocalSigner(secp256k1.generate_secret())
    with RelayClient(url, account, timeout_s=10, auth_url=RELAY_PUBLIC) as client:
        client.join(mint(gateway))
    with pytest.raises(RelayRejected, match="restricted"):
        mint(alice.signer())
    with RelayClient(url, gateway, timeout_s=10, auth_url=RELAY_PUBLIC) as client:
        client.publish(client.sign(gateway_roster.KIND, [["d", gateway_roster.D_TAG]],
                                   gateway_roster.content([account.pubkey])))
    receipt = world.run()
    assert receipt["status"] == "applied" and receipt["audit"] == [], receipt
    assert receipt["observed"]["members"] == {"enrolled": 4, "managed": 1, "hosted": 1}

    # Added again by hand without the role, then in another one.
    world.admin.add(gateway.pubkey)
    assert held() == frozenset()
    with pytest.raises(RelayRejected, match="restricted"):
        mint(gateway)
    assert actions(world.run()) == [("relay.enroll", None, gateway.pubkey, None)] and held() == {"minter"}
    world.admin.add(gateway.pubkey, ["moderator"])
    assert actions(world.run()) == [("relay.enroll", None, gateway.pubkey, None)]
    assert held() == {"minter", "moderator"}
    assert mint(gateway) and world.run()["audit"] == []
