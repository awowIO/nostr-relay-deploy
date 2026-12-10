"""crosswire.control/v1: the two documents that cross between the control plane and a data plane.

A **desired state** is pulled. It arrives in an envelope the control plane signs:

    {"payload": {...}, "signature": {"alg": "Ed25519", "public_key": "<64 hex>", "value": "<128 hex>"}}

The signature is Ed25519 over the canonical bytes of `payload` (`canonical`): its JSON with
object keys sorted, no whitespace, and every character written as itself in UTF-8. A payload
holds objects, arrays, strings, booleans and integers only: no float, no null, no control
character, no duplicate key, so every JSON library writes the same bytes. The data plane pins
the public keys it accepts (`verify`).

A **receipt** is pushed. It is the same kind of JSON, sent as its canonical bytes, and is
authenticated by the managed identity's bearer token, not by a signature.

The desired state is a closed vocabulary (`parse_desired_state`): an unknown key, a missing key
or a value outside what is listed here refuses the whole document. It holds no command, no
script and no address, and names an image by digest alone.

Needs `cryptography` and nothing else, so the control plane's tests can import it as it is.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SCHEMA = "crosswire.control/v1"
DESIRED_STATE = "desired-state"
RECEIPT = "receipt"
ALGORITHM = "Ed25519"

# The largest integer every JSON reader keeps exact (IEEE 754 doubles, as JavaScript reads them).
MAX_INTEGER = 2**53 - 1

ROLES = ("read-write", "read-only", "write-only")        # nostr-mailbox's three roles
ADMISSIONS = ("standard", "sealed")
HISTORIES = ("from-now", "all")                           # what a newly admitted reader is given
IMAGES = ("ncli", "gateway", "reconciler")                # the components a release pins
GATES = ("auth_required", "membership_required")          # the gates NIP-11 shows
# NIP-29 put-user, the event a sealed room's owner signs to approve one admission, and the tag
# nostr-mailbox writes for each role in it.
PUT_USER = 9000
ROLE_TAGS = {"read-write": "member", "read-only": "read-only", "write-only": "write-only"}
RESERVED_ROOMS = ("bus", "inbox")                         # nostr-mailbox's own journals

RECEIPT_STATUSES = ("applied", "partial", "refused")
# Why a document was refused before anything was applied.
REFUSALS = ("malformed", "unsupported_schema", "bad_signature", "unpinned_key", "wrong_tenant", "wrong_relay",
            "stale_generation", "generation_reused", "expired")
# What a receipt's audit records say happened. A sealed room's admission that waits for an owner
# changed nothing and is no record: it is counted in that room's `pending`.
ACTIONS = ("relay.enroll", "relay.evict", "relay.invites_revoked", "room.create", "room.admit", "room.role",
           "room.remove", "room.sealed")
# What a receipt's error records name. The words of a failure stay in the data plane's own log.
# `rate_limited` is the relay holding the keeper's key to its per-key budget: the pass stopped
# there, and the next one goes on.
ERRORS = ("relay_unreachable", "admin_failed", "keeper_failed", "rate_limited", "room_not_ours", "approval_invalid",
          "sealed_downgrade_refused", "no_owner")

_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX128 = re.compile(r"[0-9a-f]{128}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_RELAY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_ROOM_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")       # nostr-mailbox's topic id
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,127}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class ContractError(Exception):
    """A document that is not crosswire.control/v1. `code` is one of REFUSALS."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _malformed(message: str) -> ContractError:
    return ContractError("malformed", message)


# ============================================================================ canonical JSON
def _check_value(value: Any, where: str) -> None:
    """Only what `canonical` writes the same in every JSON library."""
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        if abs(value) > MAX_INTEGER:
            raise _malformed(f"{where} is an integer beyond ±{MAX_INTEGER}, which not every reader keeps exact")
        return
    if isinstance(value, str):
        if _CONTROL.search(value):
            raise _malformed(f"{where} holds a control character")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise _malformed(f"{where} is not valid Unicode (a lone surrogate)") from exc
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _check_value(item, f"{where}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise _malformed(f"{where} has a key that is not a string")
            _check_value(key, f"a key of {where}")
            _check_value(item, f"{where}.{key}")
        return
    raise _malformed(f"{where} is {type(value).__name__}: a document holds objects, arrays, strings, booleans "
                     "and integers only (no float, no null)")


def canonical(document: dict) -> bytes:
    """The bytes a signature is made over, and the bytes a receipt is sent as."""
    if not isinstance(document, dict):
        raise _malformed("a document is a JSON object")
    _check_value(document, "the document")
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _malformed(f"the key {key!r} appears twice in one object")
        seen[key] = value
    return seen


def _refuse_number(text: str):
    raise _malformed(f"{text!r} is not an integer: a document holds no float, NaN or Infinity")


def loads(data: bytes | str) -> dict:
    """One JSON object, read strictly: UTF-8, no duplicate key, no float, no NaN."""
    try:
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        document = json.loads(text, object_pairs_hook=_no_duplicates, parse_float=_refuse_number,
                              parse_constant=_refuse_number)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _malformed(f"not JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise _malformed("a document is a JSON object")
    return document


# ================================================================================= envelope
def public_key_hex(private: Ed25519PrivateKey) -> str:
    from cryptography.hazmat.primitives import serialization
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def sign(payload: dict, private: Ed25519PrivateKey) -> dict:
    """The envelope of `payload`, signed. The control plane's half; here for its tests and ours."""
    return {"payload": payload, "signature": {"alg": ALGORITHM, "public_key": public_key_hex(private),
                                              "value": private.sign(canonical(payload)).hex()}}


def _exact(value: Any, keys: tuple[str, ...], where: str) -> dict:
    if not isinstance(value, dict):
        raise _malformed(f"{where} must be an object")
    unknown, missing = sorted(value.keys() - set(keys)), [key for key in keys if key not in value]
    if unknown or missing:
        raise _malformed(f"{where} must have exactly the keys {', '.join(keys)}"
                         + (f"; unknown: {', '.join(unknown)}" if unknown else "")
                         + (f"; missing: {', '.join(missing)}" if missing else ""))
    return value


def verify(envelope: dict, pinned_keys: frozenset[str]) -> dict:
    """The payload of `envelope`, once its signature holds under one of `pinned_keys` (each 64
    hex: a raw Ed25519 public key). Nothing of the payload is read before that."""
    _exact(envelope, ("payload", "signature"), "the envelope")
    signature = _exact(envelope["signature"], ("alg", "public_key", "value"), "signature")
    if signature["alg"] != ALGORITHM:
        raise ContractError("bad_signature", f"signature.alg is {signature['alg']!r}, not {ALGORITHM}")
    key, value = signature["public_key"], signature["value"]
    if not isinstance(key, str) or not _HEX64.fullmatch(key):
        raise ContractError("bad_signature", "signature.public_key must be 64 lowercase hex characters")
    if not isinstance(value, str) or not _HEX128.fullmatch(value):
        raise ContractError("bad_signature", "signature.value must be 128 lowercase hex characters")
    if key not in pinned_keys:
        raise ContractError("unpinned_key", f"the document is signed by {key[:16]}…, which is not a pinned "
                                            "control-plane key")
    payload = envelope["payload"]
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(value), canonical(payload))
    except InvalidSignature as exc:
        raise ContractError("bad_signature", "the signature does not hold over the canonical payload") from exc
    return payload


# ============================================================================ desired state
@dataclass(frozen=True)
class Release:
    images: dict[str, str]              # component -> "sha256:<64 hex>"
    ncli_version: str                   # the relay's NIP-11 `version`, as that release answers it
    gates: dict[str, bool]


@dataclass(frozen=True)
class RoomMember:
    pubkey: str
    role: str


@dataclass(frozen=True)
class Room:
    id: str
    admission: str
    history: str
    members: tuple[RoomMember, ...]
    owners: tuple[str, ...]
    approvals: tuple[dict, ...]         # NIP-01 events, their signatures not yet checked

    @property
    def roles(self) -> dict[str, str]:
        return {member.pubkey: member.role for member in self.members}


@dataclass(frozen=True)
class DesiredState:
    tenant_id: str
    relay_id: str
    generation: int
    issued_at: int
    expires_at: int
    release: Release
    members: tuple[str, ...]
    rooms: tuple[Room, ...]
    content_sha256: str                 # of everything but issued_at and expires_at


def _text(value: Any, pattern: re.Pattern[str], where: str, what: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise _malformed(f"{where} must be {what}, got {value!r}")
    return value


def _integer(value: Any, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise _malformed(f"{where} must be a positive integer, got {value!r}")
    return value


def _choice(value: Any, choices: tuple[str, ...], where: str) -> str:
    if value not in choices:
        raise _malformed(f"{where} must be one of {', '.join(choices)}, got {value!r}")
    return value


def _array(value: Any, where: str) -> list:
    if not isinstance(value, list):
        raise _malformed(f"{where} must be an array")
    return value


def _pubkeys(value: Any, where: str) -> tuple[str, ...]:
    keys = [_text(item, _HEX64, f"{where}[{index}]", "a public key of 64 lowercase hex characters")
            for index, item in enumerate(_array(value, where))]
    if len(set(keys)) != len(keys):
        raise _malformed(f"{where} lists a key twice")
    return tuple(keys)


def _release(value: Any) -> Release:
    raw = _exact(value, ("images", "ncli_version", "gates"), "release")
    images = raw["images"]
    if not isinstance(images, dict) or images.keys() - set(IMAGES) or "ncli" not in images:
        raise _malformed(f"release.images names the components {', '.join(IMAGES)} (ncli always), each by digest")
    for name, digest in images.items():
        _text(digest, _DIGEST, f"release.images.{name}", "a digest, sha256:<64 lowercase hex>, and nothing else")
    gates = _exact(raw["gates"], GATES, "release.gates")
    for name, state in gates.items():
        if not isinstance(state, bool):
            raise _malformed(f"release.gates.{name} must be true or false")
    return Release(images=dict(images), gates=dict(gates),
                   ncli_version=_text(raw["ncli_version"], _VERSION, "release.ncli_version", "a version string"))


def _approval(value: Any, where: str) -> dict:
    """The shape of one approval: a NIP-01 event. Whether it approves anything, and whether its
    signature holds, is decided where the room's owners are known."""
    raw = _exact(value, ("id", "pubkey", "created_at", "kind", "tags", "content", "sig"), where)
    _text(raw["id"], _HEX64, f"{where}.id", "64 lowercase hex characters")
    _text(raw["pubkey"], _HEX64, f"{where}.pubkey", "64 lowercase hex characters")
    _text(raw["sig"], _HEX128, f"{where}.sig", "128 lowercase hex characters")
    _integer(raw["created_at"], f"{where}.created_at")
    if raw["kind"] != PUT_USER or isinstance(raw["kind"], bool):
        raise _malformed(f"{where}.kind must be {PUT_USER} (NIP-29 put-user)")
    if raw["content"] != "":
        raise _malformed(f"{where}.content must be empty")
    tags = raw["tags"]
    if not (isinstance(tags, list) and all(isinstance(tag, list) and all(isinstance(part, str) for part in tag)
                                           for tag in tags)):
        raise _malformed(f"{where}.tags must be arrays of strings")
    return raw


def _room(value: Any, where: str, relay_members: frozenset[str]) -> Room:
    raw = _exact(value, ("id", "admission", "history", "members", "owners", "approvals"), where)
    room_id = _text(raw["id"], _ROOM_ID, f"{where}.id", "a room id of a-z, 0-9, '_' and '-' (at most 64)")
    if room_id in RESERVED_ROOMS:
        raise _malformed(f"{where}.id is {room_id!r}, one of nostr-mailbox's own journals")
    admission = _choice(raw["admission"], ADMISSIONS, f"{where}.admission")
    members = []
    for index, item in enumerate(_array(raw["members"], f"{where}.members")):
        entry = _exact(item, ("pubkey", "role"), f"{where}.members[{index}]")
        members.append(RoomMember(
            pubkey=_text(entry["pubkey"], _HEX64, f"{where}.members[{index}].pubkey", "64 lowercase hex characters"),
            role=_choice(entry["role"], ROLES, f"{where}.members[{index}].role")))
    keys = [member.pubkey for member in members]
    if len(set(keys)) != len(keys):
        raise _malformed(f"{where}.members lists a key twice")
    strangers = sorted(set(keys) - relay_members)
    if strangers:
        raise _malformed(f"{where}.members names {strangers[0][:16]}…, which `members` does not: a key in a room "
                         "is a member of the relay")
    owners = _pubkeys(raw["owners"], f"{where}.owners")
    approvals = tuple(_approval(item, f"{where}.approvals[{index}]")
                      for index, item in enumerate(_array(raw["approvals"], f"{where}.approvals")))
    if admission == "standard" and (owners or approvals):
        raise _malformed(f"{where} is a standard room: its owners and approvals must be empty")
    if set(owners) - set(keys):
        raise _malformed(f"{where}.owners names a key that is not in {where}.members")
    return Room(id=room_id, admission=admission, history=_choice(raw["history"], HISTORIES, f"{where}.history"),
                members=tuple(members), owners=owners, approvals=approvals)


_DESIRED_KEYS = ("schema", "kind", "tenant_id", "relay_id", "generation", "issued_at", "expires_at", "release",
                 "members", "rooms")


def parse_desired_state(payload: dict) -> DesiredState:
    """`payload` as a desired state, or ContractError. Call it on what `verify` returned."""
    if not isinstance(payload, dict):
        raise _malformed("the payload must be an object")
    if payload.get("schema") != SCHEMA:
        raise ContractError("unsupported_schema", f"schema is {payload.get('schema')!r}, not {SCHEMA}")
    raw = _exact(payload, _DESIRED_KEYS, "the payload")
    if raw["kind"] != DESIRED_STATE:
        raise _malformed(f"kind is {raw['kind']!r}, not {DESIRED_STATE}")
    issued, expires = _integer(raw["issued_at"], "issued_at"), _integer(raw["expires_at"], "expires_at")
    if expires <= issued:
        raise _malformed("expires_at must be after issued_at")
    members = _pubkeys(raw["members"], "members")
    rooms = tuple(_room(item, f"rooms[{index}]", frozenset(members))
                  for index, item in enumerate(_array(raw["rooms"], "rooms")))
    ids = [room.id for room in rooms]
    if len(set(ids)) != len(ids):
        raise _malformed("rooms names a room twice")
    content = {key: value for key, value in raw.items() if key not in ("issued_at", "expires_at")}
    return DesiredState(
        tenant_id=_text(raw["tenant_id"], _UUID, "tenant_id", "a tenant id: a lowercase UUID"),
        relay_id=_text(raw["relay_id"], _RELAY_ID, "relay_id", "a relay id of letters, digits, '.', '_' and '-'"),
        generation=_integer(raw["generation"], "generation"), issued_at=issued, expires_at=expires,
        release=_release(raw["release"]), members=members, rooms=rooms,
        content_sha256=hashlib.sha256(canonical(content)).hexdigest())


def admit(state: DesiredState, *, tenant_id: str, relay_id: str, now: int, last_generation: int,
          last_content_sha256: str | None) -> None:
    """The checks between a verified document and its application: it is for this tenant and
    relay, it has not expired, and its generation is not older than the last one applied. The
    last generation again is the same document again (a fresh expiry aside), never another."""
    if state.tenant_id != tenant_id:
        raise ContractError("wrong_tenant", f"the document is for tenant {state.tenant_id}, not {tenant_id}")
    if state.relay_id != relay_id:
        raise ContractError("wrong_relay", f"the document is for relay {state.relay_id!r}, not {relay_id!r}")
    if now >= state.expires_at:
        raise ContractError("expired", f"the document expired at {state.expires_at}; it is {now}")
    if state.generation < last_generation:
        raise ContractError("stale_generation", f"generation {state.generation} is older than {last_generation}, "
                                                "the last one applied")
    if state.generation == last_generation and state.content_sha256 != last_content_sha256:
        raise ContractError("generation_reused", f"generation {state.generation} was applied with other content: a "
                                                 "changed document takes a new generation")


# ================================================================================== receipt
_RECEIPT_KEYS = ("schema", "kind", "tenant_id", "relay_id", "sequence", "generation", "status", "sent_at",
                 "refusal", "observed", "audit", "errors")
_OBSERVED_KEYS = ("release", "drift", "members", "rooms", "unlisted_rooms", "store")
_AUDIT_OPTIONAL = ("room", "pubkey", "role", "epoch", "count")
_ERROR_OPTIONAL = ("room", "pubkey")


def check_receipt(receipt: dict) -> dict:
    """`receipt`, once it is a crosswire.control/v1 receipt: identifiers, counts and state, in
    the closed vocabulary above. ContractError otherwise. The reconciler runs every receipt
    through this before it leaves, and the control plane can hold what it receives to it."""
    canonical(receipt)
    raw = _exact(receipt, _RECEIPT_KEYS, "the receipt")
    if raw["schema"] != SCHEMA or raw["kind"] != RECEIPT:
        raise _malformed(f"a receipt says schema {SCHEMA} and kind {RECEIPT}")
    _text(raw["tenant_id"], _UUID, "tenant_id", "a lowercase UUID")
    _text(raw["relay_id"], _RELAY_ID, "relay_id", "a relay id")
    _integer(raw["sequence"], "sequence")
    _integer(raw["sent_at"], "sent_at")
    if isinstance(raw["generation"], bool) or not isinstance(raw["generation"], int) or raw["generation"] < 0:
        raise _malformed("generation must be the last generation applied, or 0 for none")
    _choice(raw["status"], RECEIPT_STATUSES, "status")
    refusal = raw["refusal"]
    if (raw["status"] == "refused") != bool(refusal) or not isinstance(refusal, dict):
        raise _malformed("refusal is {} unless status is refused, and then says why")
    if refusal:
        _choice(_exact(refusal, ("code",), "refusal")["code"], REFUSALS, "refusal.code")
    observed = raw["observed"]
    if observed:
        _exact(observed, _OBSERVED_KEYS, "observed")
    elif not isinstance(observed, dict):
        raise _malformed("observed must be an object")
    for index, record in enumerate(_array(raw["audit"], "audit")):
        where = f"audit[{index}]"
        if not isinstance(record, dict) or record.keys() - {"action", "ordered_at", "applied_at", *_AUDIT_OPTIONAL}:
            raise _malformed(f"{where} holds action, ordered_at, applied_at and, where they apply, "
                             f"{', '.join(_AUDIT_OPTIONAL)}")
        _choice(record.get("action"), ACTIONS, f"{where}.action")
        _integer(record.get("ordered_at"), f"{where}.ordered_at")
        _integer(record.get("applied_at"), f"{where}.applied_at")
    for index, record in enumerate(_array(raw["errors"], "errors")):
        where = f"errors[{index}]"
        if not isinstance(record, dict) or record.keys() - {"code", *_ERROR_OPTIONAL}:
            raise _malformed(f"{where} holds code and, where they apply, {', '.join(_ERROR_OPTIONAL)}")
        _choice(record.get("code"), ERRORS, f"{where}.code")
    return receipt
