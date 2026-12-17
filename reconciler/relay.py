"""The data plane's own tools, as the reconciler drives them. Nothing here is a second
implementation: a person with the same access would run the same commands.

- `NcliAdmin`: the relay administrator's commands, `ncli relay members …` and `ncli relay
  invites …`. ncli's CLI signs each request with the relay's own key (NCLI_NIP11_PRIVKEY) and
  sends it to the running relay at `localhost:<port>` and nowhere else, so the reconciler runs
  in the relay's network namespace: a sidecar of its pod, or a Compose service with
  `network_mode: "service:relay"`. It needs none of the relay's files but relay.yaml.
- `Keeper`: the directory keeper, one nostr-mailbox home whose key creates the directory's
  rooms and so keeps them. Admissions, role changes and removals are nostr-mailbox's `topic
  approve` and `topic revoke`, run in this process as its CLI runs them. The home is written
  from KEEPER_KEY at start and may sit on a memory-backed tmpfs: a room's keyring comes back
  from the backup its keeper addresses to itself on the relay (`topic create` restores it).
- `Keeper.hosted_keys`: the gateway's hosted roster, read from the relay: the keys of the
  gateway's own accounts in good standing, in one event the gateway's key signs (kind 30078, `d`
  "crosswire/hosted-keys", content {"v": 1, "keys": [...]}; gateway/roster.py writes it). It is
  taken from GATEWAY_PUBKEY alone, the newest one the relay holds, and read strictly: one that
  is not exactly that shape is RosterError, never a shorter list.
- `relay_info`: the relay's NIP-11 document, read where the reconciler dials it.
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import subprocess
from collections.abc import Iterable
from pathlib import Path

from nostr_mailbox import bech32, cli, identity, secp256k1
from nostr_mailbox._files import make_private_dirs, write_private
from nostr_mailbox.errors import NostrError
from nostr_mailbox.groups import Topic
from nostr_mailbox.identity import load_identity
from nostr_mailbox.keyring import KeyRing
from nostr_mailbox.profile import Trust
from nostr_mailbox.relay import DEFAULT_WAIT_S, RelayClient, RelayInfo, fetch_info

from .config import Settings

log = logging.getLogger("reconciler")
PERSONA = "keeper"
# The gateway's hosted roster (gateway/roster.py, which a test holds to these): an addressable
# NIP-78 event of the gateway's own key.
ROSTER_KIND = 30078
ROSTER_D = "crosswire/hosted-keys"
ROSTER_VERSION = 1
_HEX64 = re.compile(r"[0-9a-f]{64}")


class RosterError(NostrError):
    """The gateway's hosted roster on the relay is not one this reconciler reads."""


class AdminError(Exception):
    """The relay's admin CLI failed. The message carries what it said."""


class NcliAdmin:
    def __init__(self, config: str, *, timeout_s: float, exec_prefix: tuple[str, ...] = ()):
        self.config, self.timeout_s, self.exec_prefix = config, timeout_s, tuple(exec_prefix)

    def _run(self, *args: str):
        argv = [*self.exec_prefix, "ncli", "relay", *args, "--json", "--config", self.config]
        # The last argument of `invites revoke` is a bearer code: never in a log or an error.
        shown = " ".join(argv[:len(self.exec_prefix) + 4])
        try:
            done = subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout_s, check=False)
        except subprocess.TimeoutExpired as exc:
            raise AdminError(f"`{shown} …` gave no answer in {self.timeout_s}s") from exc
        except OSError as exc:
            raise AdminError(f"`{shown} …` could not run: {exc}") from exc
        if done.returncode != 0:
            said = (done.stderr.strip().splitlines() or [""])[-1]
            raise AdminError(f"`{shown} …` exited {done.returncode}: {said}")
        try:
            return json.loads(done.stdout)
        except json.JSONDecodeError as exc:
            raise AdminError(f"`{shown} …` did not print JSON: {exc}") from exc

    def member_roles(self) -> dict[str, frozenset[str]]:
        """Every key on the relay, with the roles its record holds (ncli leaves `roles` out of a
        record that holds none)."""
        listed = self._run("members", "list")
        records = listed.get("members") if isinstance(listed, dict) else None
        if not isinstance(records, list):
            raise AdminError("`ncli relay members list --json` printed no member list")
        held = {}
        for member in records:
            pubkey = member.get("pubkey") if isinstance(member, dict) else None
            if not isinstance(pubkey, str) or not _HEX64.fullmatch(pubkey) or pubkey in held:
                # Picking one of two records can discard roles when we write the member back.
                raise AdminError("`ncli relay members list --json` gave an invalid or repeated member key")
            roles = member.get("roles", [])
            if not isinstance(roles, list) or not all(isinstance(r, str) and r and "\0" not in r for r in roles):
                raise AdminError(f"`ncli relay members list --json` gave {pubkey[:12]}… invalid roles")
            held[pubkey] = frozenset(roles)
        return held

    def members(self) -> frozenset[str]:
        return frozenset(self.member_roles())

    def add(self, pubkey: str, roles: Iterable[str] = ()) -> None:
        """`ncli relay members add`: enroll `pubkey` in `roles`. For a key already enrolled, ncli
        replaces the roles its record holds with `roles`: name every role it is to keep."""
        wanted = sorted(set(roles))
        record = self._run("members", "add", pubkey, *(f"--role={role}" for role in wanted))
        held = record.get("roles", []) if isinstance(record, dict) else None
        if (not isinstance(record, dict) or record.get("pubkey") != pubkey or not isinstance(held, list)
                or not all(isinstance(role, str) for role in held) or not set(wanted) <= set(held)):
            raise AdminError(f"`ncli relay members add` did not enroll {pubkey[:12]}… in roles {wanted}: it answered "
                             f"{json.dumps(record, sort_keys=True)}")

    def remove(self, pubkey: str) -> None:
        self._run("members", "remove", pubkey)

    def open_invites(self, now: int) -> list[str]:
        """The codes that still admit: unspent and unexpired. ncli records no minter with a
        code, so nothing here can say whose they are."""
        listed = self._run("invites", "list")
        try:
            return [invite["code"] for invite in listed["invites"]
                    if invite["uses"] < invite["max_uses"] and invite["expires_at"] > now]
        except (KeyError, TypeError) as exc:
            raise AdminError(f"`ncli relay invites list --json` printed no invite list: {exc!r}") from exc

    def revoke_invite(self, code: str) -> None:
        self._run("invites", "revoke", code)


class _Parser(argparse.ArgumentParser):
    """nostr-mailbox's parser, raising instead of exiting: the reconciler builds every command
    line itself, so a refusal is a bug here, and it must not end the process."""

    def error(self, message: str):
        raise RuntimeError(f"nostr-mailbox refused the reconciler's own command line: {message}")


def secret_bytes(key: str) -> bytes:
    return bech32.decode(bech32.NSEC, key) if key.startswith("nsec1") else bytes.fromhex(key)


class Keeper:
    def __init__(self, settings: Settings):
        self.settings, self.home = settings, settings.keeper_home
        self.timeout_s = settings.relay_timeout_s or DEFAULT_WAIT_S
        self._secret = secret_bytes(settings.keeper_key)
        self.pubkey = secp256k1.pubkey_gen(self._secret).hex()

    def __repr__(self) -> str:                      # never the key
        return f"Keeper({self.pubkey[:12]}…, home={str(self.home)!r})"

    @property
    def declaration(self) -> Path:
        return self.home / "nostr.toml"

    def prepare(self) -> None:
        """Write the home: the keeper's key as nostr-mailbox keeps one, and the declaration of
        this relay. A home that holds another key is left alone, and nothing runs in it."""
        make_private_dirs(self.home)
        path = self.home / "identities" / f"{PERSONA}.json"
        if not path.exists():
            body = {"schema": identity.SCHEMA, "name": PERSONA, "pubkey": self.pubkey,
                    "npub": bech32.npub(self.pubkey),
                    "signer": {"type": "local", "nsec": bech32.encode(bech32.NSEC, self._secret)}}
            write_private(path, json.dumps(body, indent=2) + "\n", exclusive=True)
        held = load_identity(PERSONA, base=self.home)
        if held.pubkey != self.pubkey:
            raise RuntimeError(f"{path} holds key {held.pubkey[:12]}…, not KEEPER_KEY's {self.pubkey[:12]}…; "
                               "nothing was done with either. A keeper's rooms belong to its key: point "
                               "KEEPER_HOME at an empty directory, or restore the key this home was made for")
        public, dial = self.settings.relay_public_url, self.settings.relay_dial_url
        lines = ['schema = "cf.transport/1"', f"relay = {json.dumps(dial)}", f"campaign = {json.dumps(self.settings.campaign)}",
                 f"operator_pubkeys = {json.dumps([bech32.npub(self.pubkey)])}"]
        if public != dial:
            lines.append(f"relay_auth_url = {json.dumps(public)}")
        text = "\n".join(lines) + "\n"
        if not self.declaration.is_file() or self.declaration.read_text(encoding="utf-8") != text:
            write_private(self.declaration, text)
        Trust.load(self.declaration)                # nostr-mailbox reads it, or says why not

    def _cli(self, *argv: str) -> dict:
        """One nostr-mailbox command in the keeper's home, in this process."""
        args = cli.build_parser(parser_class=_Parser).parse_args(
            ["--home", str(self.home), "--identity", PERSONA, "--trust", str(self.declaration),
             "--timeout-seconds", str(self.timeout_s), *argv])
        cli._from_environment(args)
        return args.func(args)

    def _trust(self, room: str) -> Trust:
        return Trust.load(self.home / cli.TOPICS / f"{room}.toml")

    def ensure_room(self, room: str) -> dict:
        """`topic create`: the NIP-29 group with this key as its admin and keeper, or, for a
        group this key already created, its keyring restored from the relay."""
        return self._cli("topic", "create", room)

    def roles(self, room: str) -> dict[str, str]:
        """Who the room's admins say belongs, and as what, read from the relay. The keeper
        itself is left out: it is no member of the directory."""
        trust = self._trust(room)
        signer = load_identity(PERSONA, base=self.home).signer(timeout_s=self.timeout_s)
        with RelayClient(trust.relay, signer, timeout_s=self.timeout_s, allow_cleartext=trust.allow_cleartext,
                         auth_url=trust.relay_auth_url) as client:
            roles = Topic(client, room, operators=trust.operator_pubkeys).roles()
        roles.pop(self.pubkey, None)
        return roles

    def hosted_keys(self, gateway: str) -> frozenset[str] | None:
        """The keys the gateway `gateway` (its public key, 64 hex) lists as its own accounts in
        good standing: its newest hosted roster on the relay, whose signature and author the
        relay client has checked. None when the relay holds none: that gateway has published no
        roster (it runs without HOSTED_KEY_ROSTER=true, or has not started). RosterError for one
        that is not a roster of this version."""
        trust = Trust.load(self.declaration)
        signer = load_identity(PERSONA, base=self.home).signer(timeout_s=self.timeout_s)
        with RelayClient(trust.relay, signer, timeout_s=self.timeout_s, allow_cleartext=trust.allow_cleartext,
                         auth_url=trust.relay_auth_url) as client:
            held = client.query({"kinds": [ROSTER_KIND], "authors": [gateway], "#d": [ROSTER_D]})
        rosters = [event for event in held
                   if event.pubkey == gateway and event.kind == ROSTER_KIND and event.values("d") == [ROSTER_D]]
        if not rosters:
            return None
        # The newest; of two stamped the same second, the one NIP-01 has a relay keep (the lower id).
        newest = min(rosters, key=lambda event: (-event.created_at, event.id))
        try:
            body = json.loads(newest.content)
        except json.JSONDecodeError as exc:
            raise RosterError(f"the hosted roster {newest.id[:12]}… of {gateway[:12]}… is not JSON: {exc}") from exc
        keys = body.get("keys") if isinstance(body, dict) else None
        if (not isinstance(body, dict) or body.keys() != {"v", "keys"} or type(body["v"]) is not int
                or body["v"] != ROSTER_VERSION or not isinstance(keys, list)
                or not all(isinstance(key, str) and _HEX64.fullmatch(key) for key in keys)):
            raise RosterError(f"the hosted roster {newest.id[:12]}… of {gateway[:12]}… is not "
                              f'{{"v": {ROSTER_VERSION}, "keys": [<64 hex>, …]}}: nothing was taken from it')
        return frozenset(keys)

    def sync(self, room: str) -> dict:
        """`topic sync`: the keeper's duty, safe to repeat. Every member that reads the room is
        sent the epochs it is owed and has not been sent."""
        return self._cli("topic", "sync", room)

    def epoch(self, room: str) -> int:
        return KeyRing.open(self.home, self._trust(room), PERSONA).current

    def approve(self, room: str, pubkey: str, role: str, history: str) -> dict:
        """`topic approve`: admit `pubkey`, or change its role. A reader is given the epochs
        `history` names; a write-only member is given none."""
        given = [] if role == "write-only" else ["--history", history]
        return self._cli("topic", "approve", room, pubkey, "--role", role, *given)

    def revoke(self, room: str, pubkey: str) -> dict:
        """`topic revoke`: the relay stops serving the room to `pubkey`, and the room rotates
        to an epoch it is never given."""
        return self._cli("topic", "revoke", room, pubkey)


def relay_info(settings: Settings) -> RelayInfo:
    return fetch_info(settings.relay_dial_url, timeout_s=settings.relay_timeout_s or DEFAULT_WAIT_S)
