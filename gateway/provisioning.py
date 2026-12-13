"""A hosted user's key, relay membership, rooms and invites, kept by nostr-mailbox itself.

Each user has a nostr-mailbox home of its own, `HOMES_DIR/<digest of sub>` (HOMES_DIR defaults
to DATA_DIR/homes, and may be a memory-backed tmpfs off the persistent volume), laid out as
`crosswire setup` would lay out a laptop's: the identity `default` (the user's key), the
campaign's `nostr.toml` (operator: that key; a NIP-44 campaign_key of its own), and per
room a topic declaration and a keyring. The gateway writes that home from the database and
then runs nostr-mailbox's own commands in it (`topic create`, `topic invite`), in this
process, as the CLI would. So a room made here is a nostr-mailbox topic in every respect:
the user's key created the NIP-29 group and is its admin and keeper, epoch 1 is a fresh key,
the ring is backed up to the key itself as a NIP-59 gift wrap, and `crosswire` and the
console's Org viewer open it like any other.

The home's own files are the live copy, and nostr-mailbox rewrites them as it works; the
database holds the user's key, campaign key, room keyrings and the declarations of joined rooms
sealed (store.Sealer), and is brought up to date after every change (`snapshot`). A home that
is lost is written again from the database (`materialize`). A room the user created declares
the user as its operator; a room the user joined declares what nostr-mailbox's join kept (the
keeper's invite's, unless the home already declared that topic), sealed beside its keyring, so
a rebuilt home never trusts different operators. A room recorded before declarations were kept
(`legacy`) has its declaration read back from the home that holds it, this one or the one under
DATA_DIR/homes before HOMES_DIR moved it, and is never declared with the member as operator (a
copy that names the member alone was written by an earlier gateway, not by the keeper, and is
passed over): a legacy room no home declares is left undeclared, says so in the log, and is
recovered by redeeming its keeper's fresh invite. So is a joined room an earlier gateway sealed
with a declaration this one does not keep (the member as its one operator, or one outside the
hosted join policy, `_redeclarable`): the keeper's fresh invite declares it again.

Every declaration a home holds for a room is held to the hosted join policy (`_policy`): one
topic id for group and keyring, this relay, this campaign, no blob server and no campaign key of
its own. A declaration outside it is never recorded, and is removed from the live home, where
nostr-mailbox's MCP would otherwise still read the topic from disk.

A private gateway's homes declare `require_encryption`: nostr-mailbox then takes a room's keys
only from the authorities a declaration names (operators, and `invite_pubkeys`), and a room
invite only as a grant one of them signed. Who that is, the gateway decides from its own
inventory (`_check_authority`): the account of this gateway that created the room. A signed grant
is redeemed against a pin the gateway writes for that one join, the home's own declaration with
the verified author as the room's one operator and one invite authority (`_grant_pin`), so a
joined room's declaration names exactly that key (never the member), and no unsigned token's
claim becomes a room authority. Its expiry is checked again under the user's lock, right before
it is redeemed. A room joined from an unsigned invite before the gateway went private keeps the
epochs it holds, names no invite authority, and so takes none of its keeper's later epochs until
the keeper's signed invite is redeemed into it, which declares it again. On a public gateway an
invite into a room an account of this gateway created must name that account as its inviter,
signed or not, and an unsigned one must name no other key in its rosters; one into a room made
elsewhere is taken as its inviter declares it, as nostr-mailbox's own `join` takes an unsigned
token (gateway/README.md, "Room invites on a public gateway": nothing authenticates its owner
or operators).

The database is the inventory of the rooms a home holds, and the room quota counts it. A room
is reserved (store.Store.reserve_room: the count and the row in one transaction) before
`topic create` or `join` runs, and the reservation becomes the room once the home holds the
room's declaration and keyring. One that left nothing in the home is given back only when the
relay is known to hold nothing of it: what failed was refused before the relay admitted anything
(nostr-mailbox's own refusal, or the relay's), and, for a join, the reservation is this
attempt's own (an earlier, unfinished join may hold the membership), or, for a creation, the
relay says the account's key did not create the group (nostr-mailbox refuses to create one its
key created when no backup of its ring is readable). A timeout or a lost connection may have
admitted the account, so that reservation stays, counted, and the next creation of that room or
join of it resumes it. A topic a home holds that the database does not (a join from before joins
were recorded) is recorded when the home is next written, with the declaration and keyring the
home holds.

Everything that changes one user's home or quota runs under that user's lock (`locked`): a
browser tab and an MCP client acting at once never make two keys, two enrollments or two
copies of one room. That includes every read that can save a keyring (a session's key sync)
and every `snapshot`, which also refuses to seal a ring that lost an epoch or a keeper
registry revision the sealed copy holds (a stale ring written over a newer one) and writes the
sealed copy back instead, so a rotation is never rolled back. `locked` takes an `authorize`
check that runs once the lock is held, before anything it guards: a request queued behind the
lock acts only if its credential still holds when its turn comes. A long poll cannot hold the
lock for its whole wait, so it runs in a disposable copy of the home made under the lock
(`wait_home`): its key sync saves rings into the copy, never into the live home, and nothing
of the copy is kept. The copy is made file by file, and no symbolic link is followed or copied:
the home itself a link, or a link anywhere in it (a keyring folder linked to a live one, say),
refuses the poll, checked before anything is written into the home for it.

A room invite is read by `tokens.TokenRewriter.room_invite` alone and redeemed as a typed
value (`_redeem`): the gateway encodes the token nostr-mailbox's `join` receives, after `--`,
so no user text reaches its command line. The room quota is checked under the user's lock
before the invite is spent. So are the terms the console minted it under (`_minted_terms`): one
its keeper cancelled is refused (410), and one minted for one email address is refused to an
account recorded with another (403), both before anything reaches the relay.

Who is in a room, and as what, is read from the relay (the group's creation and its keeper's
moderation events, nostr-mailbox's `groups.Topic`), and changed only by the room's keeper (the
account whose ring holds the keeper registry) with nostr-mailbox's own commands in its home.
The ncli relay admits whoever spends an invite's group code and keeps no record of that join
request, so nostr-mailbox's keeper never learns of the redemption: a member who redeemed an
invite stays out of the keeper's roster, and is handed no later epoch, until the keeper admits
it (`topic approve`, nostr-mailbox's own way for this). When an account of this gateway redeems
an invite of a keeper kept here, the gateway does that for the keeper, in the invite's own role
and history (`_admit_here`): it marks the invite redeemed in the
keeper's ring and runs `topic approve` in the keeper's home, under the keeper's lock; one that
fails is said to the member (502), and the keeper's next synced access read (`?sync=1`)
admits it (`_admit_redeemed`). A key the relay lists as a member (its own signed 39002) that the keeper
never admitted, such as a CLI that redeemed an invite, is listed `confirmed: false` for the
keeper to admit in a role or remove. The keeper's own commands:
`topic approve` to admit a requester or change a member's role, `topic revoke` to remove one
(which rotates the room to an epoch the removed key is never given), and `Topic.decline` for a
join request. Cancelling an invite records the cancellation, so the gateway refuses to redeem
it, and takes its redeem key out of the keeper's ring, so nostr-mailbox's keeper vouches for no
redemption of it should its relay ever show one. A token is still a bearer secret: one already
copied holds the epoch keys it was minted with, and a CLI that spends its code past this gateway
is seated by the relay; the keeper sees that key unconfirmed, never hands it a later epoch, and
removes it.

nostr-mailbox internals this module relies on (one place to look when nostr-mailbox moves):
`cli.build_parser`, `cli._from_environment`, `cli._write_trust_file`, `cli._register_org`,
`cli._mapping`, `cli._as_topic`, `cli._decode_invite_token`, `cli._redeem_invite` (with a decoded
grant and a pin, as `relay join` calls it), `cli._join_url`, `cli._org_path`, `cli.read_org`,
`cli._write_org`, the `read` command's output (`Message.to_dict`), and the file layout of
`identity` and `keyring`."""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import tempfile
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace

from nostr_mailbox import bech32, cli, identity, secp256k1
from nostr_mailbox import keyring as keyrings
from nostr_mailbox._files import write_private
from nostr_mailbox.errors import NostrError
from nostr_mailbox.groups import GROUP_MEMBERS, ROLES, Topic, topic_id
from nostr_mailbox.identity import DEFAULT_NAME, LocalSigner, load_identity
from nostr_mailbox.profile import Kind, ProfileError, Trust
from nostr_mailbox.relay import INVITE_TTL, RelayClient, RelayRejected, fetch_info

from .admission import parse_address, suspended
from .config import Settings
from .errors import ApiError
from .roster import HostedRoster
from .store import DAY_S, OWNER_HEX, QuotaExceeded, Room, Store, User, day_start
from .tokens import DIAL_KEYS, RESERVED_CHANNELS, RoomInvite, TokenRewriter, relay_name

log = logging.getLogger("gateway")

PERSONA = DEFAULT_NAME                  # one identity per hosted home
DEFAULT_ROOM = "main"
# A room's NIP-29 group id is `<slug>-<first OWNER_HEX (12) hex of the owner's pubkey>`: group
# ids are relay-wide, and two users each want a room called `main`. 12 hex is 48 bits of the
# key; nostr-mailbox's topic id allows 64 characters, which leaves the slug 51.
ROOM_SLUG = re.compile(r"^[a-z0-9][a-z0-9_-]{0,50}$")
# The disposable homes of long polls (`wait_home`), under HOMES_DIR beside the homes (whose
# names are 32 hex digits, so never this one).
WAITS = ".waits"
# A relay invite lives as long as the relay's own inviteTTL (templates/shared/relay.yaml);
# nostr-mailbox records the same value.
_DURATION = re.compile(r"^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$")
# Relay answers that mean "this key may not read here": not (yet) a member.
NOT_A_MEMBER = ("restricted", "auth-required")
# Failures of `topic create` or `join` known to come before the relay admitted anything:
# nostr-mailbox's own refusals (it checks everything before it sends, and says "nothing was sent
# or written"), the relay's refusal of what was sent, and the gateway's own. Any other failure (a
# timeout, a lost connection, a full disk) may have come after the relay admitted the account.
REFUSED_BEFORE_ADMISSION = (ProfileError, RelayRejected, ApiError)
# A key or an event id as the relay writes it: 64 lowercase hex digits.
HEX64 = re.compile(r"^[0-9a-f]{64}$")
# What a console invite gives unless the keeper says otherwise: a reader and writer, handed the
# room's keys from the moment it is minted (the room rotates first), not its history.
INVITE_ROLE, INVITE_HISTORY = "read-write", "from-now"


class Interrupted(RuntimeError):
    """What `materialize` knows of a reservation it finds: an earlier creation or join of it did
    not finish (the gateway stopped, or the outcome was not known), so the relay may already
    have admitted the account."""


class OutsidePolicy(RuntimeError):
    """A room declaration in a home that names what no hosted room may (`Provisioner._policy`)."""


class UnsafeHome(RuntimeError):
    """A home (or the folder of long polls' copies) that holds a symbolic link, or something
    that is neither a folder nor a regular file, where a long poll would write or copy."""


def _plain(path: Path, *, folder: bool = False) -> None:
    """UnsafeHome unless `path` itself (never what a link names) is a folder or, unless
    `folder`, a regular file."""
    mode = os.lstat(path).st_mode
    if not (stat.S_ISDIR(mode) or (not folder and stat.S_ISREG(mode))):
        raise UnsafeHome(f"{path} is {'a symbolic link' if stat.S_ISLNK(mode) else 'not a plain folder or file'}"
                         ": a long poll writes into and copies a home that holds no link, so a key sync never "
                         "writes outside it through one. The poll was refused")


def _walk_err(exc: OSError) -> None:
    raise UnsafeHome(f"cannot inspect {exc.filename or 'home'} ({exc.strerror or exc}): "
                     "a home with an unreadable folder cannot be verified free of symbolic links") from exc


def _refuse_links(home: Path) -> None:
    """UnsafeHome if the home `home` is itself a link, or holds one (or anything that is neither
    a folder nor a regular file, or an unreadable folder) anywhere: checked before anything writes
    in it."""
    _plain(home, folder=True)
    for root, folders, files in os.walk(home, onerror=_walk_err):  # never descends a linked folder
        for name in (*folders, *files):
            _plain(Path(root) / name)


def _copy_home(source: Path, target: Path) -> None:
    """Copy the home `source` into the empty folder `target`, file by file, following and
    keeping no symbolic link: `source` itself a link, a link anywhere in it, or anything that is
    neither a folder nor a regular file refuses the copy (UnsafeHome). Folders are made 0700 and
    files keep their mode, as nostr-mailbox requires of key folders and keyrings."""
    _plain(source, folder=True)
    for root, folders, files in os.walk(source, onerror=_walk_err):  # never descends a linked folder
        here = Path(root)
        there = target / here.relative_to(source)
        for name in (*folders, *files):
            _plain(here / name)
        for name in folders:
            (there / name).mkdir(mode=0o700)
        for name in files:
            fd = os.open(here / name, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as src:
                mode = stat.S_IMODE(os.fstat(src.fileno()).st_mode)
                out = os.open(there / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
                with os.fdopen(out, "wb") as dst:
                    shutil.copyfileobj(src, dst)


def _duration_s(text: str) -> int:
    found = _DURATION.fullmatch(text)
    if not text or found is None:
        raise ValueError(f"nostr-mailbox's INVITE_TTL {text!r} is not an h/m/s duration")
    hours, minutes, seconds = (int(part or 0) for part in found.groups())
    return hours * 3600 + minutes * 60 + seconds


INVITE_TTL_S = _duration_s(INVITE_TTL)


class _Parser(argparse.ArgumentParser):
    """nostr-mailbox's parser, raising instead of exiting: the gateway builds every command
    line itself, so a refusal is a bug here, and it must not end the server."""

    def error(self, message: str):
        raise RuntimeError(f"nostr-mailbox refused the gateway's own command line: {message}")


def npub(pubkey: str) -> str:
    return bech32.encode(bech32.NPUB, bytes.fromhex(pubkey))


def refused_membership(exc: BaseException) -> bool:
    """Whether `exc` is the relay refusing a key that is not (or no longer) a member: ncli's
    `restricted:` for a NIP-29 group's read or post, `auth-required:` for the relay itself."""
    return isinstance(exc, RelayRejected) and exc.prefix in NOT_A_MEMBER


def not_a_member(room: Room) -> ApiError:
    """What a room route answers once the relay refuses the account's key `room`
    (`refused_membership`): 403, a fact about the account, never an outage."""
    return ApiError("not_a_member", f"The relay no longer lets this account read or post in #{room.slug}: its keeper "
                    "removed it, or has not admitted it yet.", status=403, field="room", room=room.slug)


def _ring_facts(text: str) -> tuple[dict, int | None] | None:
    """(epochs, keeper registry revision) of a keyring file, or None if it is not one."""
    try:
        body = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(body, dict) or not isinstance(body.get("epochs", {}), dict):
        return None
    registry = body.get("registry")
    rev = registry.get("rev") if isinstance(registry, dict) else None
    return body.get("epochs", {}), rev if type(rev) is int else None


def ring_covers(held: str, sealed: str) -> bool:
    """Whether the ring `held` keeps everything the ring `sealed` keeps: every epoch with the
    same key, and (on the keeper) a registry revision at least as new. Epochs are only ever
    added and a keeper's revision only grows, so a ring that does not cover the sealed copy
    is an older ring written over a newer one."""
    mine, theirs = _ring_facts(held), _ring_facts(sealed)
    if mine is None or theirs is None:
        return False
    (epochs, rev), (sealed_epochs, sealed_rev) = mine, theirs
    if any(epochs.get(epoch) != key for epoch, key in sealed_epochs.items()):
        return False
    return sealed_rev is None or (rev is not None and rev >= sealed_rev)


def ring_view(text: str) -> dict:
    """What a room's keyring says of its holder: `keeper` (it holds the keeper registry),
    `epoch` (the newest epoch it holds, 0 for none) and `held_epochs`; and the `registry`."""
    body = json.loads(text)
    epochs = sorted(int(epoch) for epoch in (body.get("epochs") or {}))
    registry = body.get("registry")
    return {"keeper": isinstance(registry, dict), "epoch": max(epochs, default=0), "held_epochs": epochs,
            "registry": registry if isinstance(registry, dict) else None}


def room_role(room: Room, view: dict) -> str:
    """The role `room`'s holder has in it: a keeper reads and writes; a member, the role its
    invite or its keeper last gave it, else read-write while it holds a key and write-only
    while it holds none."""
    if view["keeper"]:
        return "read-write"
    if room.role in ROLES:
        return room.role
    return "read-write" if view["held_epochs"] else "write-only"


@dataclass(frozen=True)
class Quotas:
    rooms_used: int
    rooms_limit: int
    invites_used: int
    invites_limit: int
    resets_at: int

    def to_dict(self) -> dict:
        return {"rooms": {"used": self.rooms_used, "limit": self.rooms_limit,
                          "remaining": max(0, self.rooms_limit - self.rooms_used)},
                "invites_today": {"used": self.invites_used, "limit": self.invites_limit,
                                  "remaining": max(0, self.invites_limit - self.invites_used),
                                  "resets_at": self.resets_at}}


class Provisioner:
    def __init__(self, settings: Settings, store: Store, *, clock=time.time):
        self.settings, self.store, self.clock = settings, store, clock
        self.tokens = TokenRewriter(settings)
        self.gateway_signer = LocalSigner(settings.gateway_secret)
        self._relay_key: str | None = None      # the relay's NIP-11 `self`, read once
        # HOSTED_KEY_ROSTER=true: the keys of the accounts in good standing, published for the
        # relay's reconciler (gateway/roster.py). None: nothing is published.
        self.roster = (HostedRoster(store, self.gateway_signer, self._client, clock=clock)
                       if settings.publish_hosted_roster else None)

    # ------------------------------------------------------------------ places
    @staticmethod
    def _digest(sub: str) -> str:
        return hashlib.sha256(b"crosswire-gateway/home/v1\x1f" + sub.encode("utf-8")).hexdigest()[:32]

    def home_of(self, sub: str) -> Path:
        return self.settings.homes_dir / self._digest(sub)

    def _homes(self, sub: str) -> list[Path]:
        """Where this user's home is (HOMES_DIR) and, when HOMES_DIR moved it, where it was
        before (DATA_DIR/homes), if that is still there: the places a declaration of a room
        the database does not hold may be read back from."""
        live, before = self.home_of(sub), self.settings.data_dir / "homes" / self._digest(sub)
        return [live] + ([before] if before != live and before.is_dir() else [])

    @contextlib.contextmanager
    def locked(self, sub: str, authorize: Callable[[], None] | None = None) -> Iterator[None]:
        """This user's lock, across threads and processes: an exclusive flock on a file of
        its own. Not re-entrant: a holder never asks for it again. `authorize` runs once the
        lock is held and before what it guards: a request that waited for the lock acts only
        if its credential still holds then (it raises otherwise, and nothing runs)."""
        path = self.settings.data_dir / "locks" / f"{self._digest(sub)}.lock"
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            if authorize is not None:
                authorize()
            yield
        finally:
            os.close(fd)                        # closing the descriptor releases the lock

    @contextlib.contextmanager
    def wait_home(self, user: User, authorize: Callable[[], None] | None = None) -> Iterator[Path]:
        """A disposable copy of the user's home for one long poll, made under the user's lock
        (after `authorize`) from the reconciled home: the poll's sessions read and sync keys
        there, so a ring they save can never land over a rotation in the live home. Nothing
        of the copy is kept: an epoch its sync fetched is fetched again by the next session in
        the live home, under the lock. Cursors carry no path of the home (a topic is named by
        its id, an org's bus by the live home's own declaration, which the copy's registry
        names), so a cursor from a long poll continues in the live home and back. The copy
        follows and keeps no symbolic link (`_copy_home`): a keyring folder linked to the live
        one would let the poll's sync save into it, so a home that holds a link refuses the poll.
        The home is checked for links before `snapshot` writes a missing ring into it, so a
        linked keyring folder (or a linked home) is refused before anything is written through it."""
        root = self.settings.homes_dir / WAITS
        root.mkdir(mode=0o700, exist_ok=True)
        try:
            _plain(root, folder=True)
        except UnsafeHome as exc:
            log.error("a long poll of %s was refused: %s", self._digest(user.sub), exc)
            raise ApiError("unsafe_home", str(exc), status=500) from exc
        scratch = Path(tempfile.mkdtemp(prefix=f"{self._digest(user.sub)}-", dir=root))
        try:
            with self.locked(user.sub, authorize):
                home = self.home_of(user.sub)
                try:
                    _refuse_links(home)
                    self.snapshot(user)
                    _copy_home(home, scratch)
                except UnsafeHome as exc:
                    log.error("a long poll of %s was refused: %s", self._digest(user.sub), exc)
                    raise ApiError("unsafe_home", str(exc), status=500) from exc
            yield scratch
        finally:
            shutil.rmtree(scratch)

    def clear_waits(self) -> int:
        """Remove the disposable homes of long polls a stopped process left behind (each holds
        a copy of a user's key): how many there were. Call before serving: the gateway is one
        process, so none of them is in use."""
        root = self.settings.homes_dir / WAITS
        if not root.is_dir():
            return 0
        left = sum(1 for _ in root.iterdir())
        shutil.rmtree(root)
        return left

    # ------------------------------------------------------------------ relay
    def _client(self, signer) -> RelayClient:
        return RelayClient(self.settings.dial_url, signer, timeout_s=self.settings.relay_timeout_s,
                           allow_cleartext=self.settings.relay_internal_url is not None,
                           auth_url=self.settings.relay_public_url)

    def dial(self, user: User) -> RelayClient:
        """A relay client as `user`'s own key, not yet connected: where the gateway's sockets
        dial (the internal Service when it can), proving NIP-42 to the relay's public URL."""
        return self._client(self.signer(user))

    def _reads(self, client: RelayClient) -> bool:
        """Whether the relay lets this authenticated key read: it is a member."""
        try:
            client.query({"kinds": [int(Kind.HEARTBEAT)], "limit": 1})
        except RelayRejected as exc:
            if exc.prefix in NOT_A_MEMBER:
                return False
            raise
        return True

    def _enroll(self, signer: LocalSigner) -> str:
        """Make `signer` a relay member: the gateway's own enrolled key mints one single-use
        invite (NIP-43 kind 28935, checked to be signed by the relay's NIP-11 `self`), and
        the user's key redeems it (kind 28934). A key that already reads (an enrollment
        whose record was lost) spends no invite."""
        info = fetch_info(self.settings.dial_url, timeout_s=self.settings.relay_timeout_s,
                          allow_cleartext=self.settings.relay_internal_url is not None)
        if not info.advertises_private:
            raise ApiError("relay_not_private", f"{self.settings.dial_url} does not advertise both "
                           "auth_required and membership_required; no invite is spent on it", status=502)
        with self._client(signer) as mine:
            if self._reads(mine):
                return "already a member"
        with self._client(self.gateway_signer) as gateway:
            invite = gateway.request_invite(relay_pubkey=info.self_pubkey)
        with self._client(signer) as mine:
            return mine.join(invite["code"])

    # ------------------------------------------------------------------ the home
    def _cli(self, home: Path, *argv: str) -> dict:
        """One nostr-mailbox command in `home`, as the user's identity, in this process."""
        args = cli.build_parser(parser_class=_Parser).parse_args(
            ["--home", str(home), "--identity", PERSONA,
             "--timeout-seconds", str(self.settings.relay_timeout_s), *argv])
        cli._from_environment(args)
        return args.func(args)

    def _root_mapping(self, user: User) -> dict:
        """The home's own declaration. A private gateway's says `require_encryption`: its
        rooms take keys only from the authorities a declaration names, and invites only as
        grants one of them signed."""
        mapping = {"schema": "cf.transport/1", **self.settings.dial_declaration,
                   "campaign": self.settings.campaign, "operator_pubkeys": [npub(user.pubkey)],
                   "campaign_key": self.store.campaign_key(user.sub)}
        if self.settings.admission.restricted:
            mapping["require_encryption"] = True
        return mapping

    def signer(self, user: User) -> LocalSigner:
        """The account's own key: it signs the grants the account's home mints, and their
        public form (`tokens.TokenRewriter.outbound`)."""
        signer = LocalSigner(self.store.user_secret(user.sub))
        if signer.pubkey != user.pubkey:
            raise RuntimeError(f"the sealed key of {self._digest(user.sub)} is not the key recorded beside it")
        return signer

    def _write_identity(self, home: Path, user: User) -> None:
        path = home / "identities" / f"{PERSONA}.json"
        if not path.exists():
            secret = self.store.user_secret(user.sub)
            if secp256k1.pubkey_gen(secret).hex() != user.pubkey:
                raise RuntimeError(f"the sealed key of {user.sub!r} is not the key recorded beside it")
            body = {"schema": identity.SCHEMA, "name": PERSONA, "pubkey": user.pubkey,
                    "npub": npub(user.pubkey),
                    "signer": {"type": "local", "nsec": bech32.encode(bech32.NSEC, secret)}}
            write_private(path, json.dumps(body, indent=2) + "\n", exclusive=True)
        held = load_identity(PERSONA, base=home)
        if held.pubkey != user.pubkey:
            raise RuntimeError(f"{path} holds key {held.pubkey[:12]}…, not {user.pubkey[:12]}… that the "
                               "database records for this user; nothing was done with either")

    def _settle(self, path: Path, mapping: dict) -> None:
        """Write the declaration `mapping` at `path` unless it already says exactly that."""
        wanted = Trust.from_mapping(mapping, source=str(path))
        if not path.is_file() or Trust.load(path) != wanted:
            cli._write_trust_file(path, mapping)

    def _redial(self, home: Path) -> None:
        """Point every declaration in `home` that names this relay at today's dial address,
        so a change of RELAY_INTERNAL_URL reaches homes written before it."""
        dial = self.settings.dial_declaration
        for path in sorted((home / cli.TOPICS).glob("*.toml")):
            mapping = cli._mapping(Trust.load(path))
            if relay_name(mapping) == self.settings.relay_public_url:
                self._settle(path, {**{k: v for k, v in mapping.items()
                                       if k not in ("relay", "relay_auth_url", "allow_cleartext")}, **dial})
        for path in sorted((home / cli.ORGS).glob("*.toml")):
            entry = cli.read_org(path)
            if entry["relay"] != dial["relay"] and entry["campaign"] == self.settings.campaign:
                cli._write_org(path, {**entry, "relay": dial["relay"]})

    def _policy(self, mapping: dict, group: str) -> str | None:
        """What puts a room declaration outside the hosted join policy, or None: the same
        topic id as group and keyring, this relay (RELAY_PUBLIC_URL), this campaign, no blob
        server of its own, and no campaign key (a topic's keys live in its keyring alone)."""
        if not (mapping.get("group") == mapping.get("keyring") == group):
            return f"declares group {mapping.get('group')!r} and keyring {mapping.get('keyring')!r}, not {group!r}"
        if relay_name(mapping) != self.settings.relay_public_url:
            return f"declares the relay {relay_name(mapping)}, not {self.settings.relay_public_url}"
        if mapping.get("campaign") != self.settings.campaign:
            return f"declares campaign {mapping.get('campaign')!r}, not the hosted campaign {self.settings.campaign!r}"
        if mapping.get("blossom"):
            return f"names a blob server of its own ({mapping['blossom']}); hosted rooms use the relay's own"
        if mapping.get("campaign_key"):
            return "carries a campaign key; a room's keys live in its keyring alone"
        return None

    def _sealable(self, mapping: dict) -> dict:
        """A room declaration as the gateway seals and writes it: its relay named by
        RELAY_PUBLIC_URL, no dial address. On a private gateway, whose homes take a room's
        keys only from the authorities a declaration names, `invite_pubkeys` are kept only
        from a declaration a signed grant wrote (it says `require_encryption`, and names the
        one author the gateway verified): an unsigned token's are claims nobody signed."""
        sealed = {**{k: v for k, v in mapping.items() if k not in DIAL_KEYS}, "relay": self.settings.relay_public_url}
        if self.settings.admission.restricted and not sealed.get("require_encryption"):
            sealed.pop("invite_pubkeys", None)
        return sealed

    def _held_declaration(self, path: Path, group: str) -> dict:
        """The declaration of topic `group` that the file `path` holds, as the gateway seals it
        (`_sealable`). OutsidePolicy if it is outside the hosted join policy (`_policy`); what
        Trust.load raises if it is no declaration."""
        mapping = cli._mapping(Trust.load(path))
        problem = self._policy(mapping, group)
        if problem is not None:
            raise OutsidePolicy(f"{path} {problem}; nothing was recorded from it")
        return self._sealable(mapping)

    def _drop_live(self, sub: str, home: Path, path: Path, why: Exception) -> None:
        """Remove a room declaration the gateway will not record from `sub`'s live home, where
        nostr-mailbox's MCP would still read its topic from disk. A home DATA_DIR/homes kept
        from before HOMES_DIR is only read, never changed."""
        if home != self.home_of(sub):
            return
        path.unlink()
        log.error("removed %s from the live home: %s", path, why)

    def _recover(self, room: Room) -> dict | None:
        """A legacy room's declaration, read back from the first home that declares it within
        the hosted join policy, and sealed (the room is `joined` from then on); None, logged,
        when no home does. The member is never written in as the room's operator: a copy that
        names the member alone was written by an earlier gateway, not by the room's keeper,
        and is passed over like one outside the policy, and removed from the live home."""
        for home in self._homes(room.owner_sub):
            path = home / cli.TOPICS / f"{room.group_id}.toml"
            if not path.is_file():
                continue
            try:
                declaration = self._held_declaration(path, room.group_id)
                if self._member_operated(room, declaration):
                    raise OutsidePolicy(f"{path} names the member itself as the room's one operator: an earlier "
                                        "gateway wrote that copy, the room's keeper did not; nothing was recorded "
                                        "from it")
            except (RuntimeError, ProfileError) as exc:
                log.error("legacy room %s: %s", room.group_id, exc)
                self._drop_live(room.owner_sub, home, path, exc)
                continue
            self.store.adopt_declaration(room, declaration)
            log.warning("legacy room %s: its declaration was read back from %s and sealed", room.group_id, path)
            return declaration
        log.error("legacy room %s was recorded before declarations were kept, and no home declares it (%s): "
                  "nothing is written for it, so it is not readable here until its keeper's fresh invite is "
                  "redeemed. Its operators are never guessed", room.group_id,
                  ", ".join(str(h) for h in self._homes(room.owner_sub)))
        return None

    def _member_operated(self, room: Room, declaration: dict) -> bool:
        """Whether a declaration of a room the member did not create names the member itself as
        the room's one operator: an earlier gateway wrote it so (a legacy copy, or a signed join
        pinned to the home's own operators), the room's keeper never did."""
        return declaration.get("operator_pubkeys") == [npub(self.store.user(room.owner_sub).pubkey)]

    def _wrong_local_roster(self, room: Room, declaration: dict) -> bool:
        """Whether a joined room created on this gateway carries an operator/role roster that
        differs from its sole keeper (e.g. an extra operator or the member itself sealed by an
        earlier version)."""
        creators = self.store.room_creators(room.group_id)
        if not creators:
            return False
        try:
            declared = Trust.from_mapping(declaration, source="sealed room declaration")
        except ProfileError:
            return True
        named = (declared.operator_pubkeys | declared.lead_pubkeys
                 | declared.reviewer_pubkeys | declared.invite_pubkeys)
        return declared.operator_pubkeys != creators or bool(named - creators)

    def _room_mapping(self, trust: Trust, room: Room) -> dict | None:
        """The declaration of `room` in the home: for a room the user created, the user's own
        campaign with the user as operator (and `require_encryption` on a private gateway); for a
        room the user joined, the declaration its join kept (sealed in the database, or read back
        from a home for a legacy room), dialing today's address. None for a legacy room no home
        declares or a joined room whose sealed roster violates hosted authority rules."""
        if room.origin == "created":
            mapping = cli._mapping(cli._as_topic(trust, room.group_id))
            if self.settings.admission.restricted:
                mapping["require_encryption"] = True
            return mapping
        declaration = self.store.room_declaration(room) if room.origin == "joined" else self._recover(room)
        if declaration is None:
            return None
        if not (declaration.get("group") == declaration.get("keyring") == room.group_id):
            raise RuntimeError(f"the sealed declaration of room {room.group_id!r} names another group; "
                               "nothing was written from it")
        problem = self._policy(declaration, room.group_id)
        if problem is not None:
            path = self.home_of(room.owner_sub) / cli.TOPICS / f"{room.group_id}.toml"
            log.error("the sealed declaration of room %s %s: it is not written into the home, and the room is not "
                      "readable here until its keeper's fresh invite is redeemed", room.group_id, problem)
            if path.is_file():
                self._drop_live(room.owner_sub, self.home_of(room.owner_sub), path, OutsidePolicy(problem))
            return None
        return {**{k: v for k, v in self._sealable(declaration).items() if k not in DIAL_KEYS},
                **self.settings.dial_declaration}

    def _land(self, home: Path, room: Room, failure: BaseException | None = None, *,
              resumed: bool = False) -> Room | None:
        """The reserved `room`, recorded from what its creation or join left in `home`: the
        room, once the home holds both its declaration and its keyring; None, its reservation
        given back, when the home holds neither and nothing failed, or what failed is known to
        have left the relay holding nothing of the room (`_held_on_relay`); None, still reserved
        (it counts against the quota) and logged, when the home holds one of them, or neither
        after any other failure: the next creation or join of that room resumes the reservation.
        `resumed`: the reservation is one an earlier, unfinished attempt left."""
        topic = home / cli.TOPICS / f"{room.group_id}.toml"
        ring = keyrings.keyring_path(home, PERSONA, room.group_id)
        if topic.is_file() and ring.is_file():
            declaration = None if room.origin == "created" else self._held_declaration(topic, room.group_id)
            return self.store.finish_room(room, ring.read_text(), declaration)
        if not topic.exists() and not ring.exists():
            held = None if failure is None else self._held_on_relay(room, failure, resumed=resumed)
            if held is None:
                self.store.release_room(room)
                return None
            log.error("room %s (%s) stays reserved, counted against the room quota: its %s failed (%s: %s) before "
                      "the home held anything of it, and %s. The next %s resumes the reservation", room.group_id,
                      room.origin, "creation" if room.origin == "created" else "join", type(failure).__name__,
                      failure, held, f"creation of #{room.slug}" if room.origin == "created" else "join of that room")
            return None
        log.error("room %s (%s) is reserved, and the home holds its %s but not its %s: it stays reserved, counted "
                  "against the room quota, until a join of it completes", room.group_id, room.origin,
                  "declaration" if topic.exists() else "keyring", "keyring" if topic.exists() else "declaration")
        return None

    def _held_on_relay(self, room: Room, failure: BaseException, *, resumed: bool) -> str | None:
        """Why the relay may hold the reserved `room` (so its reservation stays) after `failure`
        left nothing of it in the home, or None when it is known to hold nothing of it. Only a
        failure refused before the relay admitted anything (REFUSED_BEFORE_ADMISSION) can say
        so, and only of this attempt: a reservation an earlier, unfinished join left (`resumed`)
        may already hold the membership. A creation's refusal says nothing of an earlier one
        either (nostr-mailbox refuses to create a group this key already created when no backup
        of its ring is readable), so the relay is asked who created the group (`_creator`)."""
        if not isinstance(failure, REFUSED_BEFORE_ADMISSION):
            return "it failed at a point where the relay may already have admitted the account"
        if room.origin == "created":
            creator = self._creator(room)
            if creator is False:
                return None
            return ("the relay holds the group, created by this account's key" if creator else
                    "the relay could not say whether it holds the group, created by this account's key")
        if resumed:
            return "an earlier join of it did not finish, so the relay may already hold the account's membership"
        return None

    def _creator(self, room: Room) -> bool | None:
        """Whether the relay holds the NIP-29 group of `room`, created by its account's key: True;
        False when it holds no creation of it or another key's, or answers that this key may not
        read the group (its creator is its admin, and reads it); None, logged, when the relay
        could not be asked."""
        signer = self.signer(self.store.user(room.owner_sub))
        try:
            with self._client(signer) as client:
                made = Topic(client, room.group_id).creation()
        except RelayRejected as exc:
            # If the account is still a relay member (`self._reads(client)`), a group-level
            # `restricted` proves this key is not the group's admin/creator. If relay membership
            # itself was revoked, `restricted` is ambiguous (the group may still exist), so keep.
            if exc.prefix in NOT_A_MEMBER:
                try:
                    with self._client(signer) as check:
                        if self._reads(check):
                            return False
                except (NostrError, OSError):
                    pass
            log.error("room %s: the relay refused to say who created its group (%s)", room.group_id, exc, exc_info=exc)
            return None
        except (NostrError, OSError) as exc:
            log.error("room %s: the relay could not be asked who created its group (%s: %s)", room.group_id,
                      type(exc).__name__, exc, exc_info=exc)
            return None
        return made is not None and made.pubkey == signer.pubkey

    def _adopt(self, user: User) -> None:
        """Record each topic a home of the user holds (declaration and keyring) that the
        database does not: a room joined before joins were recorded, kept with the declaration
        and keyring its home holds. It counts against the room quota from then on, even past
        the limit: the quota counts what the account holds. A declaration outside the hosted
        join policy (`_policy`) is never recorded, and is removed from the live home, keyring or
        not, since nostr-mailbox's MCP reads a topic from its declaration on disk."""
        for home in self._homes(user.sub):
            for path in sorted((home / cli.TOPICS).glob("*.toml")):
                group = path.stem
                if self.store.room_by_group(user.sub, group) is not None:
                    continue
                if group in RESERVED_CHANNELS:
                    log.error("%s declares the topic %r, which nostr-mailbox's MCP reads as the campaign bus: not "
                              "recorded as a room", path, group)
                    continue
                try:
                    declaration = self._held_declaration(path, group)
                except (RuntimeError, ProfileError) as exc:
                    log.error("a topic in the home is not recorded as a room: %s", exc)
                    self._drop_live(user.sub, home, path, exc)
                    continue
                ring = keyrings.keyring_path(home, PERSONA, group)
                if not ring.is_file():
                    continue
                self.store.insert_room(user.sub, self._free_slug(user.sub, group), group, ring.read_text(),
                                       self.clock(), declaration=declaration)
                log.warning("room %s was in %s but not in the database: recorded with the declaration and keyring "
                            "that home holds; the account now holds %d of %d rooms", group, home,
                            self.store.room_count(user.sub), self.settings.max_rooms_per_user)

    def materialize(self, user: User) -> Path:
        """The user's home, written from the database: the key and the campaign declaration
        and its org registry entry wherever missing, the rooms a home holds that the database
        does not recorded (`_adopt`) and interrupted reservations that landed recorded (`_land`;
        one that left nothing stays reserved, as its outcome is unknown), per room
        the topic's declaration as the database records it, and the keyrings reconciled with
        their sealed copies (`snapshot`). Call under the user's lock."""
        home = self.home_of(user.sub)
        if home.exists() or home.is_symlink():
            try:
                _refuse_links(home)
            except UnsafeHome as exc:
                log.error("home %s refused before materialize: %s", self._digest(user.sub), exc)
                raise ApiError("unsafe_home", str(exc), status=500) from exc
        self._write_identity(home, user)
        self._redial(home)
        root = home / "nostr.toml"
        self._settle(root, self._root_mapping(user))
        trust = Trust.load(root)
        org = SimpleNamespace(home=str(home), identity=PERSONA)
        if not cli._org_path(org, trust.campaign).is_file():     # as `setup` records it
            cli._register_org(org, trust, trust_file=root)
        for room in self.store.pending_rooms(user.sub):
            try:
                landed = self._land(home, room, Interrupted("an earlier attempt did not finish"))
            except (RuntimeError, ProfileError) as exc:
                log.error("room %s stays reserved: what its interrupted join left is not recorded: %s",
                          room.group_id, exc)
                continue
            if landed is not None:
                log.warning("room %s: an interrupted %s had landed in the home, and is recorded", room.group_id,
                            "creation" if room.origin == "created" else "join")
        self._adopt(user)
        for room in self.store.rooms(user.sub):
            mapping = self._room_mapping(trust, room)
            if mapping is not None:
                self._settle(home / cli.TOPICS / f"{room.group_id}.toml", mapping)
        self.snapshot(user)
        return home

    def snapshot(self, user: User) -> None:
        """Each room's keyring, home and database brought to one state. Call under the user's
        lock. A ring that keeps everything the sealed copy keeps is the newer one, and is
        sealed. A ring that lost an epoch, a key or a keeper registry revision the sealed copy
        holds was written over a newer ring by a stale session: it is not sealed, and the
        sealed copy is written back, so no post goes out under a rolled-back epoch. A missing
        ring is written from the database."""
        home = self.home_of(user.sub)
        for room in self.store.rooms(user.sub):
            path = keyrings.keyring_path(home, PERSONA, room.group_id)
            sealed = self.store.room_keyring(room)
            if not path.is_file():
                write_private(path, sealed)
                continue
            held = path.read_text()
            if held == sealed:
                continue
            if ring_covers(held, sealed):
                self.store.update_keyring(room, held)
                continue
            log.error("the home's keyring of room %s holds less than its sealed copy (an epoch, a key or the keeper "
                      "registry revision differs): an older ring was written over a newer one. The sealed copy is "
                      "written back and nothing of the older ring is sealed", room.group_id)
            write_private(path, sealed)

    # ------------------------------------------------------------------ users
    def ensure_user_provisioned(self, sub: str, email: str | None, name: str | None, *,
                                record_login: bool = True, authorize: Callable[[], None] | None = None,
                                source: str | None = None) -> User:
        """The user `sub`, with everything it is owed: a key (made now, if it is new, new
        accounts are open, and today's signups and those of the network address `source`
        allow one more), relay membership, a home, and its first room.
        Safe to repeat, and safe to run twice at once: a step that completed is not redone.
        `authorize` runs once the user's lock is held (`locked`): a sign-in or bearer that
        expired while it waited for the lock provisions nothing. A suspended account is refused
        (403 account_suspended) before anything is done for it. With a hosted roster
        (HOSTED_KEY_ROSTER), the key is listed there before the relay enrolls it, and a roster
        that cannot be published enrolls nothing."""
        if not isinstance(sub, str) or not sub:
            raise ApiError("invalid_subject", "the sign-in carries no subject", status=401)
        with self.locked(sub, authorize):
            now = self.clock()
            user = self.store.user(sub)
            if user is not None and user.suspended_at is not None:
                raise suspended()
            if user is None:
                secret = secp256k1.generate_secret()
                user = self.store.insert_user(
                    sub, email, name, secret=secret, pubkey=secp256k1.pubkey_gen(secret).hex(),
                    campaign_key=os.urandom(32).hex(), now=now,
                    daily_limit=self.settings.max_daily_signups, signups_open=self.settings.signups_open,
                    source=source, source_limit=self.settings.max_signups_per_ip_day)
            home = self.materialize(user)
            if user.joined_relay_at is None:
                if self.roster is not None:
                    self.roster.publish()
                self._enroll(load_identity(PERSONA, base=home).signer(timeout_s=self.settings.relay_timeout_s))
                self.store.mark_joined(sub, now)
            first = self.store.room(sub, DEFAULT_ROOM)
            resumed = first is not None and first.pending and first.origin == "created"
            if (resumed or not self.store.room_count(sub)) and self.settings.max_rooms_per_user > 0:
                self._create_room(self.store.user(sub), DEFAULT_ROOM)
            if record_login:
                return self.store.touch_login(sub, email, name, now)
            return self.store.user(sub)

    def quotas(self, sub: str) -> Quotas:
        today = day_start(self.clock())
        return Quotas(rooms_used=self.store.room_count(sub), rooms_limit=self.settings.max_rooms_per_user,
                      invites_used=self.store.invites_since(sub, today),
                      invites_limit=self.settings.max_invites_per_user_day, resets_at=today + DAY_S)

    # ------------------------------------------------------------------ rooms
    @staticmethod
    def slug_format(slug) -> str:
        """`slug`, if it is written as a room name; 400 otherwise."""
        if not isinstance(slug, str) or not ROOM_SLUG.fullmatch(slug):
            raise ApiError("invalid_room", "A room name is 1 to 51 characters: a-z, 0-9, '-' and '_', "
                           "starting with a letter or digit.", status=400, field="slug")
        return slug

    @classmethod
    def check_slug(cls, slug) -> str:
        """`slug` as the name of a new room: written as one (`slug_format`), and not a channel
        nostr-mailbox's MCP reads as another (`bus`)."""
        slug = cls.slug_format(slug)
        if slug in RESERVED_CHANNELS:
            raise ApiError("reserved_room", f"#{slug} is the name agents use for the account's own campaign bus; "
                           "name the room otherwise.", status=400, field="slug")
        return slug

    def group_id(self, user: User, slug: str) -> str:
        return topic_id(f"{slug}-{user.pubkey[:OWNER_HEX]}")

    def _member(self, sub: str) -> User:
        user = self.store.user(sub)
        if user is None or user.joined_relay_at is None:
            raise ApiError("not_provisioned", "This account has no relay key yet; sign in again.", status=409)
        return user

    def create_room(self, sub: str, slug: str, *, authorize: Callable[[], None] | None = None) -> Room:
        slug = self.check_slug(slug)
        with self.locked(sub, authorize):
            return self._create_room(self._member(sub), slug)

    def _check_authority(self, invite: RoomInvite) -> None:
        """Whether `invite`'s inviter may hand out its room's keys here, from what this gateway
        knows: the account of this gateway that created the room is its keeper, so an invite
        into it must name that key as its inviter (and, signed, be signed by it), and an
        unsigned one, whose declaration becomes the joined room's, must name no key but the
        keeper's as an operator, lead, reviewer or invite authority. On a private gateway a
        signed grant is taken only from such an account: nothing else names its author as a
        room authority. ApiError (400, nothing spent) otherwise. (On a public gateway an
        unsigned invite into a room made elsewhere is taken as its inviter declares it, as
        nostr-mailbox's own `join` takes it: gateway/README.md, "Room invites on a public gateway".)"""
        inviter, creators = invite.author or invite.extra["owner"], self.store.room_creators(invite.group)
        if creators and inviter not in creators:
            raise ApiError("not_room_authority", f"This invite names {npub(inviter)} as the keeper who hands out the "
                           f"room's keys, but the room {invite.group} was created on this gateway by another key, "
                           "its one keeper. It was not redeemed: ask the room's keeper for an invite.",
                           status=400, field="token")
        if creators and invite.author is None:
            declared = Trust.from_mapping(invite.declaration, source="the room invite")
            named = (declared.operator_pubkeys | declared.lead_pubkeys | declared.reviewer_pubkeys
                     | declared.invite_pubkeys)
            others = ", ".join(sorted(npub(key) for key in named - creators))
            if others:
                raise ApiError("not_room_authority", f"This invite declares {others} among the room's authorities, "
                               f"but the room {invite.group} was created on this gateway by {npub(inviter)}, its "
                               "one keeper, whose own invites name no one else. It was not redeemed: ask the "
                               "room's keeper for an invite.", status=400, field="token")
        if (not creators and self.settings.admission.restricted
                and invite.author not in self.settings.trusted_room_authorities):
            raise ApiError("unknown_room_authority", f"This private relay's rooms take an invite signed by the "
                           f"account of this gateway that created the room, and no account here created "
                           f"{invite.group}, so nothing names its signer as a room authority. It was not "
                           "redeemed.", status=400, field="token")

    def _grant_pin(self, home: Path, invite: RoomInvite) -> Trust:
        """The pin a signed grant is redeemed against: the home's own declaration, as the
        topic `invite` names, with the grant's verified author as the room's one operator and
        one invite authority, and no lead or reviewer. nostr-mailbox's join takes from the pin
        alone where the room is and who governs it, and writes the room's declaration from it:
        the same relay and campaign as the home, `require_encryption`, and that one author in
        `operator_pubkeys` and `invite_pubkeys`, the only key besides the account's own whose
        deliveries of the room's keys it takes. The member is never declared the operator of a
        room it joined (the home's own operator is the member: it is the account's campaign)."""
        root = Trust.load(home / "nostr.toml")
        keeper = frozenset({invite.author})
        return replace(cli._as_topic(root, invite.group), operator_pubkeys=keeper, invite_pubkeys=keeper,
                       lead_pubkeys=frozenset(), reviewer_pubkeys=frozenset(),
                       require_encryption=True if self.settings.admission.restricted else root.require_encryption)

    def _redeem(self, home: Path, invite: RoomInvite, *, member: str | None) -> dict:
        """nostr-mailbox's own `join` in `home`. An unsigned invite is redeemed as a token the
        gateway encoded from it (`tokens.TokenRewriter.inbound_token`), after `--`, so nothing
        in it is read as an option, and no file, standard input or JSON form of an invite is
        reachable. A signed grant is redeemed as nostr-mailbox's decoder returned it once its
        signature checked out (`inbound_grant`), with only its dial address changed, against the
        pin `_grant_pin` writes: the keeper's signature is never re-made or dropped. Its
        `expires_at` is checked again here, under the user's lock, right before it is redeemed:
        nostr-mailbox's decoder checked it when the invite was read, and a signed grant is not
        decoded again, so one that lapsed while the request waited for the lock is refused
        (400 invite_expired, nothing sent)."""
        expires = invite.extra.get("expires_at")
        if expires is not None and self.clock() >= expires:
            lapsed = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires))
            raise ApiError("invite_expired", f"This invite expired at {lapsed}, while the request waited its turn. "
                           "It was not redeemed: ask its keeper for a new one.", status=400, field="token")
        signed = invite.author is not None
        token = None if signed else self.tokens.inbound_token(invite, member=member)
        args = cli.build_parser(parser_class=_Parser).parse_args(
            ["--home", str(home), "--identity", PERSONA, "--timeout-seconds", str(self.settings.relay_timeout_s),
             "join", *([] if signed else ["--", token])])
        cli._from_environment(args)
        if (args.token, args.code_file, args.member, args.trust) != (token, None, None, None):
            raise RuntimeError("nostr-mailbox's join read the gateway's command line otherwise; nothing was redeemed")
        if not signed:
            return args.func(args)
        return cli._redeem_invite(args, self.tokens.inbound_grant(invite, member=member),
                                  pin=self._grant_pin(home, invite))

    def _free_slug(self, sub: str, group: str) -> str:
        base = re.sub(r"[^a-z0-9_-]+", "-", group.lower()).strip("-_")[:50] or "room"
        if not ROOM_SLUG.fullmatch(base):
            base = "room"
        slug, suffix = base, 2
        while self.store.room(sub, slug) is not None or slug in RESERVED_CHANNELS:
            slug = f"{base[:44]}-{suffix}"
            suffix += 1
        return slug

    def join_room(self, sub: str, token_or_url, *, member: str | None = None,
                  authorize: Callable[[], None] | None = None) -> tuple[Room, dict]:
        """Redeem a room invite into the user's hosted home, and record the room among the
        user's rooms, with the declaration nostr-mailbox's join kept sealed beside its keyring:
        (the room, what nostr-mailbox's `join` said). The invite is read strictly
        (`room_invite`), and its inviter checked against what this gateway knows of the room
        (`_check_authority`). Under the user's lock (after `authorize`), a room the user already
        keeps is refused, and the room is reserved against the quota (a full quota refused),
        both before the invite is spent. A kept room the invite may declare again is the
        exception (`_redeclarable`): its keeper's fresh invite is redeemed into it
        (`_redeclare_by_invite`), and it is recorded with the declaration that join kept. A join
        that fails is settled from what it left in the
        home (`_land`). `member` is the name announced in the room (the invite's own if None)."""
        invite = self.tokens.room_invite(token_or_url)
        minted = keyrings.code_digest(invite.extra["group_code"])
        room, out = self._join_locked(sub, invite, minted, member=member, authorize=authorize)
        self._admit_here(room, minted)
        return room, out

    def _join_locked(self, sub: str, invite: RoomInvite, minted: str, *, member: str | None,
                     authorize: Callable[[], None] | None) -> tuple[Room, dict]:
        """`join_room`'s redemption, under the user's lock."""
        with self.locked(sub, authorize):
            user = self._member(sub)
            home = self.materialize(user)
            group = invite.group
            self._check_authority(invite)
            self._minted_terms(user, group, minted)
            room = self.store.room_by_group(sub, group)
            if room is not None and not room.pending:
                if self._redeclarable(room, invite):
                    redeclared, out = self._redeclare_by_invite(home, room, invite, member=member)
                    return self._redeemed(redeclared, out, invite, minted), out
                raise ApiError("room_exists", f"You already keep this room as #{room.slug}; the invite was not "
                               "used.", status=409, field="token", room=room.slug)
            resumed = room is not None          # a reservation an interrupted join left is resumed
            if room is None:
                room = self.store.reserve_room(sub, self._free_slug(sub, group), group, origin="joined",
                                               now=self.clock(), limit=self.settings.max_rooms_per_user,
                                               refused=" The invite was not used.")
            try:
                out = self._redeem(home, invite, member=member)
                if out.get("topic") != group:
                    raise RuntimeError(f"nostr-mailbox joined {out.get('topic')!r}, not the invite's room {group!r}")
            except BaseException as exc:
                landed = self._land(home, room, exc, resumed=resumed)
                if landed is not None:
                    log.warning("room %s: nostr-mailbox's join failed after the room landed in the home; it is "
                                "recorded", group)
                    self._redeemed(landed, {}, invite, minted)
                raise
            landed = self._land(home, room)
            if landed is None:
                raise ApiError("missing_keyring", "Joined the relay, but the invite gave no room key.", status=422,
                               field="token")
            return self._redeemed(landed, out, invite, minted), out

    def _minted_terms(self, user: User, group: str, invite_id: str) -> None:
        """The terms invite `invite_id` into `group` was minted under, checked before it is
        redeemed: one its keeper cancelled is refused (410 invite_cancelled), whether the console
        recorded it or the ring of the room's keeper on this gateway marks it cancelled (an
        invite an MCP client minted); and one the console minted for one email address is
        refused to an account whose recorded email is another (403 invite_email_mismatch; the
        address it is for is not said). An invite minted elsewhere has no terms here. On a
        public gateway the recorded email is the one the provider's sign-in carried."""
        row = self.store.invite(invite_id)
        marked = []
        for kept in self.store.created_rooms(group):
            registry = ring_view(self.store.room_keyring(kept))["registry"]
            record = registry["invites"].get(invite_id) if registry is not None else None
            marked.append(isinstance(record, dict) and record.get("cancelled_at") is not None)
        if (row is not None and row["cancelled_at"] is not None) or any(marked):
            raise ApiError("invite_cancelled", "The room's keeper cancelled this invite. It was not redeemed: ask "
                           "them for a new one.", status=410, field="token")
        if row is None:
            return
        target = row["target_email"]
        if target is None:
            return
        try:
            same = user.email is not None and parse_address(user.email.strip())[0] == target
        except ValueError:
            same = False
        if not same:
            raise ApiError("invite_email_mismatch", "This invite is for another email address than the one this "
                           "account signed in with. It was not redeemed: sign in with the address it was sent to, or "
                           "ask the room's keeper for an invite to yours.", status=403, field="token")

    def _admit_here(self, room: Room, invite_id: str) -> None:
        """After an account of this gateway redeemed invite `invite_id` into `room`, its keeper,
        when kept here, admits it as nostr-mailbox's own keeper would have, had the relay kept
        the join request: the invite is marked redeemed by the member's key in the keeper's ring,
        and `topic approve` runs in the keeper's home in the invite's role and history
        (`_admit_redeemed`), under the keeper's lock. Nothing is done for an invite the keeper's
        ring does not hold (one minted elsewhere), or, on a private gateway, for a keeper no longer
        admitted (logged: its own next access read lists the member unconfirmed). A failure is
        502 keeper_admission_failed: the member keeps the room, and the keeper's next synced access
        read (`room_access(sync=True)`) admits it."""
        member = self.store.user(room.owner_sub).pubkey
        for kept in self.store.created_rooms(room.group_id):
            if kept.owner_sub == room.owner_sub:
                continue
            keeper = self.store.user(kept.owner_sub)
            if self.settings.admission.restricted and self.store.private_user(keeper.sub) is None:
                log.warning("room %s: its keeper is no longer admitted here, so the member who redeemed its invite is "
                            "not admitted for it; it shows unconfirmed until the keeper admits it", room.group_id)
                continue
            try:
                with self.locked(keeper.sub):
                    home = self.materialize(keeper)
                    ring = keyrings.KeyRing.open(home, Trust.load(home / cli.TOPICS / f"{kept.group_id}.toml"), PERSONA)
                    record = ring.registry["invites"].get(invite_id) if ring.registry is not None else None
                    if not isinstance(record, dict) or record.get("redeemed_by") not in (None, member):
                        continue
                    if record.get("redeemed_by") is None:
                        record["redeemed_by"] = member
                        ring.save()
                    try:
                        with self._topic(keeper, kept) as topic:
                            roles = topic.roles()
                        self._admit_redeemed(kept, home, roles, just=member)
                    finally:
                        self.snapshot(keeper)
            except (NostrError, OSError, ApiError) as exc:
                log.error("room %s: the member who redeemed invite %s... holds the room, but its keeper's home could "
                          "not admit it (%s: %s)", room.group_id, invite_id[:12], type(exc).__name__, exc, exc_info=exc)
                raise ApiError("keeper_admission_failed", f"You joined #{room.slug}, but its keeper's key could not "
                               f"admit you yet ({type(exc).__name__}: {exc}). Until it does, you read only the keys "
                               "the invite carried; the keeper's next look at the room admits you.", status=502,
                               room=room.slug) from exc

    def _admit_redeemed(self, room: Room, home: Path, roles: dict[str, str], *, just: str | None = None) -> list[str]:
        """Admit, with nostr-mailbox's `topic approve` in the keeper's home, each key the keeper's
        ring records as having redeemed one of its invites (marked by `_admit_here`) that the
        relay's roster does not list and the ring has neither recorded as a member nor revoked
        nor refused: in the role and history that invite was minted for. `just` is a key that has
        just redeemed one: the keeper's fresh invite outranks an earlier revocation of it. Call
        under the keeper's lock; returns the keys admitted."""
        registry = keyrings.KeyRing.open(home, Trust.load(home / cli.TOPICS / f"{room.group_id}.toml"),
                                         PERSONA).registry
        refused = set((registry.get("refused") or {}).values())
        owed = {}
        for record in registry["invites"].values():
            pubkey = record.get("redeemed_by") if isinstance(record, dict) else None
            barred = pubkey in (registry.get("revoked") or {}) or pubkey in refused
            if (isinstance(pubkey, str) and HEX64.fullmatch(pubkey) and pubkey not in roles
                    and pubkey not in registry["members"] and (pubkey == just or not barred)):
                owed.setdefault(pubkey, record)
        for pubkey, record in owed.items():
            role = record.get("role") if record.get("role") in ROLES else INVITE_ROLE
            history = record.get("history") if role != "write-only" and record.get("history") in keyrings.HISTORY \
                else None
            self._cli(home, "topic", "approve", room.group_id, pubkey, "--role", role,
                      *(["--history", history] if history is not None else []))
            self.store.set_member_role(pubkey, room.group_id, role)
            log.info("room %s: its keeper admitted a member who redeemed its invite here, as %s", room.group_id, role)
        return list(owed)

    def _redeemed(self, room: Room, out: dict, invite: RoomInvite, invite_id: str) -> Room:
        """`room`, just redeemed from `invite`: the role it gave recorded on the room, and the
        console's record of the invite (if it minted it) marked redeemed."""
        role = out.get("role") or invite.role
        if role in ROLES and room.origin != "created":
            self.store.set_room_role(room.owner_sub, room.group_id, role)
        self.store.redeem_invite(invite_id, self.clock())
        return self.store.room_by_group(room.owner_sub, room.group_id) or room

    def _redeclarable(self, room: Room, invite: RoomInvite) -> bool:
        """Whether `invite` may be redeemed into the kept `room` to declare it again: a legacy
        room no home declares; a joined room whose sealed declaration an earlier gateway kept
        though it is outside the hosted join policy (it is then written into no home), or names
        the member itself as the room's one operator (`_member_operated`); or, on a private
        gateway, a room joined from an unsigned invite (its declaration does not say
        require_encryption) that this signed grant declares."""
        declaration = self.store.room_declaration(room)
        if room.origin == "legacy":
            return declaration is None
        if room.origin != "joined":
            return False
        if declaration is None or self._policy(declaration, room.group_id) is not None:
            return True
        if self._member_operated(room, declaration) or self._wrong_local_roster(room, declaration):
            return True
        if self.settings.admission.restricted and invite.author is not None:
            return not declaration.get("require_encryption")
        return False

    def _redeclare_by_invite(self, home: Path, room: Room, invite: RoomInvite, *,
                             member: str | None) -> tuple[Room, dict]:
        """Redeem the keeper's fresh `invite` into the kept `room` (`_redeclarable`; it is
        already counted, so nothing is reserved). The declaration the home holds for it is taken
        out of the home first (it is sealed in the database), since nostr-mailbox's join keeps a
        declaration a home already holds; a foreign-campaign keyring file is likewise moved aside
        so nostr-mailbox does not reject it before redeeming the fresh keeper invite. A join that
        fails restores anything moved aside if no new declaration landed."""
        topic = home / cli.TOPICS / f"{room.group_id}.toml"
        held = cli._mapping(Trust.load(topic)) if topic.is_file() else None
        if held is not None:
            topic.unlink()
        ring_path = keyrings.keyring_path(home, PERSONA, room.group_id)
        held_foreign_ring: str | None = None
        if ring_path.is_file():
            try:
                ring_text = ring_path.read_text()
                ring_body = json.loads(ring_text)
                if isinstance(ring_body, dict) and ring_body.get("campaign") != self.settings.campaign:
                    held_foreign_ring = ring_text
                    ring_path.unlink()
            except (OSError, json.JSONDecodeError):
                pass
        try:
            out = self._redeem(home, invite, member=member)
            if out.get("topic") != room.group_id:
                raise RuntimeError(f"nostr-mailbox joined {out.get('topic')!r}, not the invite's room {room.group_id!r}")
        except BaseException:
            if self._redeclared(home, room) is not None:
                log.warning("room %s: nostr-mailbox's join failed after the new declaration landed in the home; it is "
                            "recorded", room.group_id)
            else:
                if held is not None and not topic.exists():
                    cli._write_trust_file(topic, held)
                if held_foreign_ring is not None and not ring_path.exists():
                    write_private(ring_path, held_foreign_ring)
            raise
        redeclared = self._redeclared(home, room)
        if redeclared is None:
            raise RuntimeError(f"nostr-mailbox's join of kept room {room.group_id!r} left no declaration and keyring "
                               "in the home")
        log.warning("%s room %s was declared again from its keeper's fresh invite, and recorded with the declaration "
                    "that join kept", room.origin, room.group_id)
        return redeclared, out

    def _redeclared(self, home: Path, room: Room) -> Room | None:
        """`room` recorded with the declaration and keyring the home holds (the declaration
        `_redeclare_by_invite`'s join wrote, as the one held before was taken out), if it holds
        both; None otherwise."""
        topic = home / cli.TOPICS / f"{room.group_id}.toml"
        ring = keyrings.keyring_path(home, PERSONA, room.group_id)
        if not (topic.is_file() and ring.is_file()):
            return None
        return self.store.redeclare(room, ring.read_text(), self._held_declaration(topic, room.group_id))

    @staticmethod
    def _usable(room: Room) -> Room:
        """`room`, unless its group is one nostr-mailbox's MCP reads as another channel (`bus`, a
        row kept from before such rooms were refused): the console would read the room and its
        composer post to the account's campaign bus. 409, and nothing read or sent."""
        if room.group_id in RESERVED_CHANNELS:
            raise ApiError("reserved_room", f"#{room.slug} is the NIP-29 group {room.group_id!r}, which nostr-mailbox's "
                           "MCP reads as the account's own campaign bus: reading it here and posting from here would "
                           "reach two audiences. It is neither read nor written here.", status=409, field="room",
                           room=room.slug)
        return room

    def owned_room(self, sub: str, slug) -> tuple[User, Room]:
        """The member `sub` and the room it keeps called `slug`. Anything else is one 404:
        a malformed name, a room of another account and no room at all are answered alike,
        so the answer never says whether another account keeps a room by that name. The
        lookup is keyed by `owner_sub`, never by the room's name or group id alone. A kept
        room whose group nostr-mailbox's MCP reads as another channel is refused (`_usable`)."""
        user = self._member(sub)
        room = self.store.room(sub, slug) if isinstance(slug, str) and ROOM_SLUG.fullmatch(slug) else None
        if room is None or room.pending or room.owner_sub != sub:
            raise ApiError("unknown_room", "You have no room by that name.", status=404, field="room")
        return user, self._usable(room)

    def ensure_home(self, user: User) -> Path:
        """The user's home, written from the database wherever a file is missing, under the
        user's lock (a process that restarted since the user signed in holds none yet)."""
        with self.locked(user.sub):
            return self.materialize(user)

    def read_room(self, user: User, room: Room) -> dict:
        """The room's whole journal, oldest first, as nostr-mailbox's own `read bus` gives it
        in the user's home: every message decrypted, with its author's key, `meta`, `to`,
        `urgency` and `reply_to`; records the relay returned that were not valid messages
        are listed beside them (`rejected`), never dropped unseen. Reading writes nothing but
        what nostr-mailbox itself updates (a keyring its key sync completes), so it runs under
        the user's lock like every other ring change, and the ring is reconciled before and
        sealed after. A key the relay no longer lets read the room (a member its keeper
        removed) is 403 not_a_member, as `_topic` answers it."""
        home = self.home_of(user.sub)
        with self.locked(user.sub):
            self.snapshot(user)
            try:
                journal = self._cli(home, "--topic", room.group_id, "read", "bus")
                if not journal["messages"]:
                    # Some relays silently filter a removed member's events. An empty
                    # journal alone cannot distinguish removal from a quiet room.
                    with self._topic(user, room) as topic:
                        self._seated(topic, reading=room)
                return journal
            except RelayRejected as exc:
                if not refused_membership(exc):
                    raise
                raise not_a_member(room) from exc
            finally:
                self.snapshot(user)

    def _create_room(self, user: User, slug: str) -> Room:
        """`topic create` in the user's home, under the user's lock: the NIP-29 group, its
        epoch-1 key and keeper registry, and the self-addressed backup on the relay. The room
        is reserved against the quota before anything is made, and recorded from what the
        command left in the home (`_land`), whether it succeeded or not. A reservation of this
        room an interrupted creation left (its keyring saved, its backup or declaration not, or
        its outcome unknown) is resumed: `topic create` again finds the group, keeps the ring
        the home holds (or restores it from its backup) and completes what is missing."""
        home = self.materialize(user)
        group = self.group_id(user, slug)
        room = self.store.room(user.sub, slug)
        resumed = room is not None and room.pending and room.origin == "created" and room.group_id == group
        if room is not None and not resumed:
            raise ApiError("room_exists", f"You already have a room #{slug}.", status=409, field="slug")
        if not resumed and self.store.room_by_group(user.sub, group) is not None:
            raise ApiError("room_exists", f"You already keep the group {group}.", status=409, field="slug")
        if resumed:
            log.warning("room %s: resuming the creation an earlier attempt left reserved", group)
        else:
            room = self.store.reserve_room(user.sub, slug, group, origin="created", now=self.clock(),
                                           limit=self.settings.max_rooms_per_user)
        try:
            self._cli(home, "topic", "create", group)
            if self.settings.admission.restricted:
                topic_file = home / cli.TOPICS / f"{group}.toml"
                if topic_file.is_file():
                    created_map = cli._mapping(Trust.load(topic_file))
                    created_map["require_encryption"] = True
                    self._settle(topic_file, created_map)
        except BaseException as exc:
            if self._land(home, room, exc, resumed=resumed) is not None:
                log.warning("room %s: nostr-mailbox's topic create failed after the room landed in the home; it is "
                            "recorded", group)
            raise
        landed = self._land(home, room)
        if landed is None:
            raise RuntimeError(f"nostr-mailbox's topic create left no declaration and keyring of {group!r} in the home")
        return landed

    # ------------------------------------------------------------------ invites
    def check_invite_quota(self, sub: str, now: float | None = None) -> None:
        """The one daily invite quota of an account (MAX_INVITES_PER_USER_DAY), which every invite
        it mints counts against, whichever way it mints it: the console's `POST /api/invites` and
        an MCP client's `mailbox_invite` (`record_tool_invite`). 429 invite_limit once today's are
        spent, before anything is minted. Call under the account's lock, as both minters do: the
        count and the record that follows it are then one step for that account."""
        now = self.clock() if now is None else now
        today = day_start(now)
        used, limit = self.store.invites_since(sub, today), self.settings.max_invites_per_user_day
        if used >= limit:
            raise QuotaExceeded("invite_limit", f"You minted {used} of today's {limit} invites "
                                f"({100 * used / max(1, limit):.0f}%, console and connected apps together); more "
                                "open at 00:00 UTC.", limit=limit, used=used, status=429, resets_at=today + DAY_S)

    def record_tool_invite(self, user: User, minted: dict) -> str:
        """Record the invite an MCP client just minted with nostr-mailbox's `mailbox_invite`
        (`minted`: that tool's result, its `join_url` as nostr-mailbox wrote it) against the
        account's daily quota, with the terms it was minted under: its id. A room invite is filed
        under the digest of its group code, as the keeper's ring and the console file it; an org
        invite, which has none, under the digest of its relay code. Call under the account's
        lock, after `check_invite_quota`."""
        link = minted.get("join_url")
        if not link:
            raise RuntimeError("nostr-mailbox's mailbox_invite minted an invite and returned no join_url: it is not "
                               "counted against the account's daily invites")
        code, _, _, extra = cli._decode_invite_token(cli._token_from_link(link))
        invite_id = keyrings.code_digest(extra.get("group_code") or code)
        channel = minted.get("channel")
        room = self.store.room_by_group(user.sub, channel) if isinstance(channel, str) else None
        now = self.clock()
        role = minted.get("role") if minted.get("role") in ROLES else None
        history = minted.get("history") if minted.get("history") in keyrings.HISTORY else None
        self.store.insert_invite(invite_id, user.sub, room.slug if room is not None else str(channel), now,
                                 int(now) + INVITE_TTL_S, role=role, history=history)
        return invite_id

    @staticmethod
    def invite_terms(role, history, target_email) -> tuple[str, str | None, str | None]:
        """(role, history, target_email) of a console invite, checked: `role` one of
        nostr-mailbox's (default read-write); `history` all or from-now (default from-now: the
        room rotates first and the token holds only the new epoch), and none for a write-only
        invite, which gives no key; `target_email` an email address, lowercased, or None. 400
        otherwise, before anything is minted."""
        role = INVITE_ROLE if role is None else role
        if role not in ROLES:
            raise ApiError("invalid_argument", f"role is one of {', '.join(ROLES)}.", status=400, field="role")
        if role == "write-only":
            if history is not None:
                raise ApiError("invalid_argument", "A write-only invite gives none of the room's keys, so it takes no "
                               "history: leave history out.", status=400, field="history")
            if target_email is not None:
                raise ApiError("invalid_argument", "Write-only invites require the CLI. Choose a bearer link.",
                               status=400, field="target_email")
        elif history is None:
            history = INVITE_HISTORY
        elif history not in keyrings.HISTORY:
            raise ApiError("invalid_argument", f"history is one of {', '.join(keyrings.HISTORY)}: from-now gives the "
                           "newcomer the room from now on, all gives it every message so far.", status=400,
                           field="history")
        if target_email is not None:
            try:
                target_email = parse_address(target_email.strip() if isinstance(target_email, str) else "")[0]
            except ValueError as exc:
                raise ApiError("invalid_argument", f"target_email is one email address, and this one {exc}.",
                               status=400, field="target_email") from exc
        return role, history, target_email

    def _keeper_room(self, sub: str, slug) -> tuple[User, Room, dict]:
        """The member `sub`, its room `slug` (`owned_room`: anything else is 404) and what its
        ring says (`ring_view`), when `sub` keeps that room's keyring registry: 403 otherwise."""
        user, room = self.owned_room(sub, slug)
        view = ring_view(self.store.room_keyring(room))
        if not view["keeper"]:
            raise ApiError("not_keeper", f"Only the keeper of #{room.slug} admits, removes and invites members; "
                           "this account is a member of it.", status=403, field="room", room=room.slug)
        return user, room, view

    def mint_cli_invite(self, sub: str, room_slug: str, *, role: str | None = None, history: str | None = None,
                        target_email: str | None = None, authorize: Callable[[], None] | None = None) -> dict:
        """One single-use `nm1_…` topic token into the user's room, minted by `topic invite`
        in the user's home: the relay invite is requested by the user's own key (the relay
        charges that key's budget, not the gateway's), the room's group code is published
        by its keeper, and the newcomer is given the role and history `invite_terms` checked
        (by default read-write, from now on: the room rotates first). The token declares the
        relay's public URL, so `crosswire join '<join_url>'` works from any machine. On a
        private gateway it is a grant signed by the user's key, the room's keeper. Only the
        room's keeper mints (403 not_keeper). The invite is recorded with its terms, and
        `target_email`, when given, is the one address that may redeem it here. A kept room
        whose group nostr-mailbox's MCP reads as another channel is refused (`_usable`, 409),
        whatever its name, `bus` included: the name is only checked as written before it is
        looked up."""
        slug = self.slug_format(room_slug)
        role, history, target_email = self.invite_terms(role, history, target_email)
        with self.locked(sub, authorize):
            user = self._member(sub)
            room = self.store.room(sub, slug)
            if room is None or room.pending:
                raise ApiError("unknown_room", f"You have no room #{slug}.", status=404, field="room")
            self._usable(room)
            self._keeper_room(sub, slug)
            now = self.clock()
            self.check_invite_quota(sub, now)
            home = self.materialize(user)
            minted = self._cli(home, "topic", "invite", room.group_id, "--role", role,
                               *(["--history", history] if history is not None else []))
            token = self.tokens.outbound(minted["token"], signer=self.signer(user))
            code, _, _, extra = cli._decode_invite_token(token)
            join_url = cli._join_url(self.tokens.public_trust(token), token)
            invite_id = keyrings.code_digest(extra["group_code"])
            self.store.insert_invite(invite_id, sub, slug, now, int(now) + INVITE_TTL_S, role=role, history=history,
                                     target_email=target_email)
            self.snapshot(user)
        return {"id": invite_id, "token": token, "join_url": join_url, "cli_command": f"crosswire join '{join_url}'",
                "relay_code": code, "room": slug, "group_id": room.group_id, "role": role, "history": history,
                "target_email": target_email, "epochs_in_token": minted["epochs_in_token"],
                "expires_in_s": INVITE_TTL_S, "expires_at": int(now) + INVITE_TTL_S,
                "quotas": self.quotas(sub).to_dict()}

    # ------------------------------------------------------------------ who is in a room
    def room_summary(self, room: Room) -> dict:
        """A room as GET /api/me lists it: its name, group and age, whether this account keeps
        it, the role it holds it in (`room_role`), and the epochs its ring holds."""
        view = ring_view(self.store.room_keyring(room))
        return {"slug": room.slug, "group_id": room.group_id, "created_at": room.created_at,
                "keeper": view["keeper"], "role": room_role(room, view), "epoch": view["epoch"],
                "held_epochs": view["held_epochs"]}

    @staticmethod
    def member_key(value, field: str = "pubkey") -> str:
        """A member's key as 64 lowercase hex, from hex or an npub; 400 otherwise."""
        if isinstance(value, str):
            text = value.strip()
            if HEX64.fullmatch(text):
                return text
            if text.startswith("npub1"):
                try:
                    return bech32.pubkey_hex(text)
                except (ProfileError, ValueError):
                    pass
        raise ApiError("invalid_argument", f"{field} is a member's key: 64 lowercase hex digits, or its npub.",
                       status=400, field=field)

    @contextlib.contextmanager
    def _topic(self, user: User, room: Room) -> Iterator[Topic]:
        """Room `room`'s NIP-29 group on one connection as the user's key, with the operators its
        declaration in the user's home names (the group's admins besides its creator). A key the
        relay no longer lets read the group (a member its keeper removed) is 403 not_a_member."""
        trust = Trust.load(self.home_of(user.sub) / cli.TOPICS / f"{room.group_id}.toml")
        try:
            with self._client(self.signer(user)) as client:
                yield Topic(client, room.group_id, operators=trust.operator_pubkeys)
        except RelayRejected as exc:
            if not refused_membership(exc):
                raise
            raise not_a_member(room) from exc

    def _seated(self, topic: Topic, *, reading: Room | None = None) -> frozenset[str]:
        """The keys the relay itself lists as members of the group (its newest 39002, signed by
        the relay's NIP-11 `self`), whoever admitted them: a key that spent an invite's code is
        listed here before the keeper admits it."""
        if self._relay_key is None:
            info = fetch_info(self.settings.dial_url, timeout_s=self.settings.relay_timeout_s,
                              allow_cleartext=self.settings.relay_internal_url is not None)
            if info.self_pubkey is None:
                if reading is not None:  # no authenticated roster to resolve an ambiguous read
                    return frozenset()
                raise ApiError("relay_not_private", f"{self.settings.dial_url} names no `self` key in its NIP-11 "
                               "document, so its member list cannot be checked", status=502)
            self._relay_key = info.self_pubkey
        listed = topic.relay.query({"kinds": [GROUP_MEMBERS], "#d": [topic.group], "authors": [self._relay_key]})
        newest = max(listed, key=lambda event: (event.created_at, event.id), default=None)
        if newest is not None and reading is not None and topic.me not in newest.values("p"):
            raise not_a_member(reading)
        return frozenset(newest.values("p")) if newest is not None else frozenset()

    def room_access(self, user: User, room: Room, *, sync: bool = False,
                    authorize: Callable[[], None] | None = None) -> dict:
        """Who is in `room` and as what, as the relay says (`Topic.roles`: its creator, the
        keeper, and each key whose newest moderation event adds it), each with its key, whether
        it is the keeper, whether it is this account (`self`), and whether it is an account of
        this gateway (`hosted`). The keeper also reads the keys the relay lists as members that it
        never admitted (`_seated`): `confirmed: false` and no role, until it admits one in a role
        (`change_role`) or removes it. The email and name of another account are said only on a
        private gateway, whose accounts are all of the operator's admitted addresses; a public
        gateway says only an account's own. The keeper also reads the invites still open (the
        ones its ring holds unredeemed and uncancelled, with the terms the console recorded) and
        the join requests waiting for it; a member reads both empty. Asked to `sync`, the
        keeper's read first does the keeper's duty, nostr-mailbox's `topic sync` under its lock
        (after `authorize`): an invite redeemed since is admitted in the role it was minted for,
        a redemption it does not vouch for (a cancelled invite's) is refused, and each member is
        handed the epochs it is owed. That reads the whole group and may write to the relay, so
        it runs only when asked (a person opening the room's members); otherwise a key that
        redeemed an invite past this gateway shows `confirmed: false` until the keeper's next
        sync or change. A member's read never syncs. Call with the home written (`ensure_home`)."""
        view = ring_view(self.store.room_keyring(room))
        keeper = view["keeper"]
        if keeper and sync:
            with self.locked(user.sub, authorize):
                home = self.home_of(user.sub)
                self.snapshot(user)
                try:
                    self._cli(home, "topic", "sync", room.group_id)
                    with self._topic(user, room) as topic:
                        roles = topic.roles()
                    self._admit_redeemed(room, home, roles)
                finally:
                    self.snapshot(user)
            view = ring_view(self.store.room_keyring(room))
        with self._topic(user, room) as topic:
            made = topic.creation()
            roles = topic.roles()
            seated = self._seated(topic) if keeper else frozenset()
            if not keeper and made is None:
                self._seated(topic, reading=room)
            waiting = topic.requests() if keeper else []
        creator = made.pubkey if made is not None else None
        role = roles.get(user.pubkey) or room_role(room, view)
        if not keeper and roles.get(user.pubkey) in ROLES and roles[user.pubkey] != room.role:
            self.store.set_room_role(user.sub, room.group_id, roles[user.pubkey])
        hosted = self.store.users_by_pubkey({*roles, *seated, *(event.pubkey for event in waiting), user.pubkey})
        disclose = self.settings.admission.restricted

        def person(pubkey: str) -> dict:
            account = hosted.get(pubkey)
            shown = account is not None and (disclose or pubkey == user.pubkey)
            return {"pubkey": pubkey, "npub": npub(pubkey), "hosted": account is not None,
                    "email": account.email if shown else None, "name": account.name if shown else None}

        listed = {**{pubkey: None for pubkey in seated}, **roles,
                  **({} if user.pubkey in roles else {user.pubkey: role})}
        members = [{**person(pubkey), "role": held, "keeper": pubkey == creator, "self": pubkey == user.pubkey,
                    "confirmed": held is not None}
                   for pubkey, held in listed.items()]
        members.sort(key=lambda m: (not m["keeper"], not m["self"], m["npub"]))
        return {"room": room.slug, "group_id": room.group_id, "keeper": keeper, "role": role,
                "epoch": view["epoch"], "held_epochs": view["held_epochs"], "members": members,
                "invites": self._open_invites(user, room, view["registry"]) if keeper else [],
                "requests": [{"id": event.id, **person(event.pubkey), "created_at": event.created_at,
                              "reason": event.content} for event in waiting]}

    def _open_invites(self, user: User, room: Room, registry: dict) -> list[dict]:
        """The invites into `room` its keeper's ring holds that are still open: not redeemed,
        not cancelled, not expired. Their terms are the ring's, and the console's record adds
        the one address an invite is for (`target_email`, None for a bearer link). An invite
        the console did not mint (one an MCP client minted) expires one relay invite lifetime
        after it was made."""
        rows = {row["id"]: row for row in self.store.room_invites(user.sub, room.slug)}
        now, shown = self.clock(), []
        for invite_id, record in registry.get("invites", {}).items():
            row = rows.get(invite_id)
            if (not isinstance(record, dict) or record.get("redeemed_by") or not record.get("redeem_key")
                    or (row is not None and (row["redeemed_at"] is not None or row["cancelled_at"] is not None))):
                continue
            created = row["created_at"] if row is not None else int(record.get("created_at") or 0)
            expires = row["expires_at"] if row is not None else created + INVITE_TTL_S
            if expires <= now:
                continue
            shown.append({"id": invite_id, "target_email": row["target_email"] if row is not None else None,
                          "role": (row["role"] if row is not None and row["role"] else None)
                          or record.get("role", INVITE_ROLE),
                          "history": (row["history"] if row is not None and row["history"] else None)
                          or record.get("history"),
                          "for": record.get("for"), "created_at": created, "expires_at": expires})
        return sorted(shown, key=lambda invite: (invite["created_at"], invite["id"]))

    def change_role(self, sub: str, slug, pubkey, role, history=None, *,
                    authorize: Callable[[], None] | None = None) -> dict:
        """The keeper admits a join request, or changes a member's role, with nostr-mailbox's
        `topic approve` in its home. `history` is what a reader is given: from-now (the room
        rotates first) unless said otherwise, except that a member who already reads every
        epoch keeps all; a write-only member is given none, and one that read is rotated away
        from. A role a member already holds changes nothing. 400 for the keeper's own key, a
        malformed key, role or history; 404 for a key that is neither a member nor waiting."""
        pubkey = self.member_key(pubkey)
        if role not in ROLES:
            raise ApiError("invalid_argument", f"role is one of {', '.join(ROLES)}.", status=400, field="role")
        if history is not None and (role == "write-only" or history not in keyrings.HISTORY):
            raise ApiError("invalid_argument", "history is all or from-now, and a write-only member is given no "
                           "history.", status=400, field="history")
        with self.locked(sub, authorize):
            user, room, view = self._keeper_room(sub, slug)
            if pubkey == user.pubkey:
                raise ApiError("own_role", "The keeper reads and writes its own room; its role does not change.",
                               status=400, field="pubkey")
            home = self.materialize(user)
            with self._topic(user, room) as topic:
                roles = topic.roles()
                waiting = {event.pubkey for event in topic.requests()} | self._seated(topic)
            was = roles.get(pubkey)
            if was is None and pubkey not in waiting:
                raise ApiError("unknown_member", f"No member of #{room.slug} and no request to join it has that key.",
                               status=404, field="pubkey")
            out = {"room": room.slug, "group_id": room.group_id, "pubkey": pubkey, "npub": npub(pubkey),
                   "role": role, "was": was, "approved": was is None}
            if was == role:
                return {**out, "history": None, "changed": False, "epoch": view["epoch"]}
            if history is None and role != "write-only":
                record = view["registry"]["members"].get(pubkey) or {}
                history = "all" if was not in (None, "write-only") and record.get("history") == "all" else "from-now"
            said = self._cli(home, "topic", "approve", room.group_id, pubkey, "--role", role,
                             *(["--history", history] if history is not None else []))
            self.snapshot(user)
            self.store.set_member_role(pubkey, room.group_id, role)
            epoch = ring_view(self.store.room_keyring(room))["epoch"]
        return {**out, "history": history, "changed": True, "rotated_to": said.get("rotated_to"), "epoch": epoch}

    def revoke_member(self, sub: str, slug, pubkey, *, authorize: Callable[[], None] | None = None) -> dict:
        """The keeper removes a member with nostr-mailbox's `topic revoke` in its home: the relay
        stops serving it the room, and the room rotates to an epoch it is never given (what it
        already held, it keeps). 400 for the keeper's own key or a malformed one; 404 for a key
        the room neither lists nor its keeper's ring records."""
        pubkey = self.member_key(pubkey)
        with self.locked(sub, authorize):
            user, room, view = self._keeper_room(sub, slug)
            if pubkey == user.pubkey:
                raise ApiError("own_key", "A keeper does not remove itself from its own room.", status=400,
                               field="pubkey")
            home = self.materialize(user)
            with self._topic(user, room) as topic:
                roles = topic.roles()
                seated = self._seated(topic)
            if pubkey not in roles and pubkey not in view["registry"]["members"] and pubkey not in seated:
                raise ApiError("unknown_member", f"No member of #{room.slug} has that key.", status=404, field="pubkey")
            said = self._cli(home, "topic", "revoke", room.group_id, pubkey)
            self.snapshot(user)
        return {"room": room.slug, "group_id": room.group_id, "pubkey": pubkey, "npub": npub(pubkey),
                "revoked": True, "rotated_to": said["rotated_to"], "epoch": said["rotated_to"]}

    def decline_request(self, sub: str, slug, request_id, *, authorize: Callable[[], None] | None = None) -> dict:
        """The keeper declines a join request waiting for it (`Topic.decline`: a NIP-29 deletion,
        kind 9005, the relay and every admin read, so the request no longer waits). 404 for an id
        that is no request waiting in the room; 422 relay_refused, with the relay's own words, for
        a relay that does not take the deletion, and the request still waits."""
        if not (isinstance(request_id, str) and HEX64.fullmatch(request_id)):
            raise ApiError("unknown_request", "No request to join that room has that id.", status=404,
                           field="request_id")
        with self.locked(sub, authorize):
            user, room, _ = self._keeper_room(sub, slug)
            self.materialize(user)
            with self._topic(user, room) as topic:
                waiting = {event.id: event for event in topic.requests()}
                if request_id not in waiting:
                    raise ApiError("unknown_request", f"No request to join #{room.slug} waits with that id.",
                                   status=404, field="request_id")
                try:
                    topic.decline(request_id)
                except RelayRejected as exc:
                    raise ApiError("relay_refused", f"The relay did not take the decline: {exc}. The request still "
                                   "waits; leave it, or admit the key in a role.", status=422,
                                   field="request_id") from exc
        return {"room": room.slug, "group_id": room.group_id, "request_id": request_id,
                "pubkey": waiting[request_id].pubkey, "npub": npub(waiting[request_id].pubkey), "declined": True}

    def cancel_invite(self, sub: str, slug, invite_id, *, authorize: Callable[[], None] | None = None) -> dict:
        """The keeper cancels an open invite into its room: the console's record of it says
        cancelled and its redeem key is taken out of the keeper's ring (marked `cancelled_at`), so
        this gateway refuses to redeem it (410) and nostr-mailbox's keeper vouches for no
        redemption of it. A token already copied keeps the epoch keys it was minted with, and a
        CLI that spends it past this gateway is seated unconfirmed (`room_access`). 404 for an
        invite of no room of the keeper's by that name; 409 for one already redeemed. Cancelling
        one twice answers as the first time."""
        if not (isinstance(invite_id, str) and HEX64.fullmatch(invite_id)):
            raise ApiError("unknown_invite", "No invite into that room has that id.", status=404, field="invite_id")
        with self.locked(sub, authorize):
            user, room, _ = self._keeper_room(sub, slug)
            home = self.materialize(user)
            ring = keyrings.KeyRing.open(home, Trust.load(home / cli.TOPICS / f"{room.group_id}.toml"), PERSONA)
            record = ring.registry["invites"].get(invite_id)
            row = self.store.invite(invite_id)
            if row is not None and (row["owner_sub"], row["room_slug"]) != (sub, room.slug):
                row = None
            if not isinstance(record, dict) and row is None:
                raise ApiError("unknown_invite", f"No invite into #{room.slug} has that id.", status=404,
                               field="invite_id")
            if (isinstance(record, dict) and record.get("redeemed_by")) or (row is not None and row["redeemed_at"]):
                raise ApiError("invite_redeemed", "That invite was already redeemed: remove the member it admitted "
                               "instead.", status=409, field="invite_id")
            now = int(self.clock())
            if isinstance(record, dict) and record.get("redeem_key"):
                del record["redeem_key"]
                record["cancelled_at"] = now
                ring.save()
            if row is not None:
                self.store.cancel_invite(invite_id, now)
            self.snapshot(user)
        return {"room": room.slug, "group_id": room.group_id, "invite_id": invite_id, "cancelled": True}
