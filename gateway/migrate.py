"""Operator tools for a gateway's database. Run them in the gateway's image, with the gateway's own
environment (the same DATA_DIR and KEY_ENCRYPTION_KEY), while the gateway is stopped: it runs one
replica, and these tools write what it reads. `accounts`, `suspend` and `unsuspend` are the
exception: each is one read or one row's change, and may run beside a serving gateway.

    python -m gateway.migrate accounts
        Every account row: its subject (as the log names it, a digest), recorded email, relay key,
        Console account, provider links and when it was suspended. What `link-account` and
        `suspend` need to decide by hand.

    python -m gateway.migrate suspend (--sub <sub> | --email <address>)
    python -m gateway.migrate unsuspend (--sub <sub> | --email <address>)
        Suspend an account, or lift that. A suspended account is refused at every door from its
        next request on (403 `account_suspended`): browser sign-in and session, Console principal,
        bearer, each tool call of an open MCP session and each frame of an open stream. Its rooms,
        keys and invites stay as they are, so lifting the suspension gives all of it back. --email
        names every account recorded with that address. The gateway is one member of the relay
        among others and removes no key from it: the account's own relay key (`npub` below) and
        any CLI seat it invited stay enrolled until the relay's operator removes them (`ncli relay
        members remove <npub>`), or, with HOSTED_KEY_ROSTER=true, until the relay's reconciler
        evicts the account's key, which leaves the roster this tool then publishes again.

    python -m gateway.migrate link-account --sub <sub> --account-id <id>
        The account row <sub> is the Console account <id>. For the case the first principal cannot
        settle by itself: two accounts a provider sign-in made with one address (409
        `account_ambiguous`), or an account recorded under an address the Console no longer says.

    python -m gateway.migrate move-relay --from <old NIP-42 URL> [--dry-run]
        Moves what the database holds onto the relay URL this environment's RELAY_PUBLIC_URL names
        (the relay's new NCLI_NIP11_URL, both in nostr-mailbox's canonical form): every room's sealed
        keyring (its `relay`) and every joined room's sealed declaration. A value already on the new
        URL is left as it is, so a second run changes nothing; one on a third relay stops the run
        before anything is written. Invites minted before the move name the old URL in their token,
        which a joiner signs and the new relay refuses: they are listed (`open_invites`) for their
        keepers to mint again, and cancelled here unless --keep-invites, so the gateway stops
        redeeming them. The account homes need nothing: the gateway writes them again from the
        database and its environment. Members' own machines move with `crosswire relay move` (that
        also re-publishes the grants their keys signed for the old URL). With --dry-run the plan is
        printed and nothing is written.

Each prints one JSON document and exits 0, or names what is wrong on stderr and exits 2."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections.abc import Sequence

from nostr_mailbox import bech32
from nostr_mailbox.errors import NostrError
from nostr_mailbox.profile import ProfileError, canonical_relay_url

from .admission import parse_address
from .config import ConfigError, Settings
from .errors import ApiError
from .provisioning import Provisioner
from .store import Sealer, SealError, Store


class MigrationError(Exception):
    """Why a tool did nothing; the message names the row or value."""


def _digest(sub: str) -> str:
    return hashlib.sha256(sub.encode()).hexdigest()[:12]


def _canonical(value, where: str) -> str:
    try:
        return canonical_relay_url(value, where)
    except ProfileError as exc:
        raise MigrationError(str(exc)) from exc


def accounts(store: Store) -> dict:
    return {"accounts": [{"sub": row["sub"], "digest": _digest(row["sub"]), "email": row["email"],
                          "npub": bech32.encode(bech32.NPUB, bytes.fromhex(row["pubkey"])),
                          "account_id": row["account_id"], "suspended_at": row["suspended_at"],
                          "links": row["links"].split("; ") if row["links"] else []}
                         for row in store.account_rows()]}


def _named(store: Store, sub: str | None, email: str | None) -> list[str]:
    """The account rows --sub or --email names: one subject, or every account recorded with the address."""
    if sub is not None:
        if store.user(sub) is None:
            raise MigrationError(f"no account row {sub!r} (see `accounts`)")
        return [sub]
    try:
        address = parse_address(email or "")[0]
    except ValueError as exc:
        raise MigrationError(f"--email {email!r} {exc}") from exc
    subs = store.subs_by_email(address)
    if not subs:
        raise MigrationError(f"no account is recorded with {address} (see `accounts`)")
    return subs


def suspension(store: Store, settings: Settings, sub: str | None, email: str | None, *, suspend: bool,
               now: float) -> dict:
    """Suspend the accounts --sub or --email names, or lift that; then, on a gateway that
    publishes a hosted roster, publish it again, so the relay's reconciler learns of it now and
    not at the gateway's next start."""
    changed = []
    for named in _named(store, sub, email):
        user = store.user(named)
        if suspend:
            at = store.suspend(named, now)
        else:
            store.unsuspend(named)
            at = None
        changed.append({"sub": named, "digest": _digest(named), "email": user.email,
                        "npub": bech32.encode(bech32.NPUB, bytes.fromhex(user.pubkey)), "suspended_at": at})
    said = {"suspended" if suspend else "unsuspended": changed}
    if settings.publish_hosted_roster:
        try:
            said["roster"] = Provisioner(settings, store).roster.publish()
        except (NostrError, OSError, ApiError) as exc:
            raise MigrationError(f"{'suspended' if suspend else 'unsuspended'} {len(changed)} account(s), but the hosted "
                                 f"roster was not published ({type(exc).__name__}: {exc}): the relay's reconciler keeps "
                                 "the roster the relay holds until this gateway publishes again, at its next start or "
                                 "when this tool is run again") from exc
    return said


def link_account(store: Store, sub: str, account_id: str) -> dict:
    try:
        store.link_account(sub, account_id)
    except (KeyError, ValueError) as exc:
        raise MigrationError(str(exc)) from exc
    return {"linked": {"sub": sub, "account_id": account_id}}


def _moved_relay(mapping: dict, keys: tuple[str, ...], old: str, new: str, where: str) -> bool:
    """Rewrite each of `keys` that `mapping` holds from `old` to `new` (compared canonically):
    whether anything changed. A value on a third relay is MigrationError."""
    changed = False
    for key in keys:
        if key not in mapping:
            continue
        held = _canonical(mapping[key], f"{where}: {key}")
        if held == old:
            mapping[key], changed = new, True
        elif held != new:
            raise MigrationError(f"{where} names the relay {mapping[key]}, neither {old} nor {new}: nothing was written")
    return changed


def move_relay(store: Store, sealer: Sealer, settings: Settings, old: str, *, apply: bool, cancel_invites: bool,
               now: float) -> dict:
    """The move of `store` from the relay URL `old` onto settings.relay_public_url, in one write
    transaction: all of it, or (on any refusal) none of it."""
    new = settings.relay_public_url
    old = _canonical(old, "--from")
    if old == new:
        raise MigrationError(f"--from is {old}, which RELAY_PUBLIC_URL already names: set the new URL in "
                             "RELAY_PUBLIC_URL and pass the old one as --from")
    rooms, invites = [], []
    with store._db(write=True) as db:
        for row in db.execute("SELECT * FROM rooms WHERE state = 'ready' ORDER BY owner_sub, id").fetchall():
            sub, group = row["owner_sub"], row["group_id"]
            where = f"room {group} of account {_digest(sub)}"
            said = {"account": _digest(sub), "group": group, "keyring": "already", "declaration": "none"}
            try:
                ring_aad, decl_aad = Sealer.aad("keyring", sub, group), Sealer.aad("declaration", sub, group)
                ring = json.loads(sealer.open(row["encrypted_keyring"], ring_aad))
                declaration = (json.loads(sealer.open(row["encrypted_declaration"], decl_aad))
                               if row["encrypted_declaration"] is not None else None)
            except (SealError, json.JSONDecodeError) as exc:
                raise MigrationError(f"{where}: {exc}") from exc
            if not isinstance(ring, dict):
                raise MigrationError(f"{where}: its sealed keyring is not a keyring file")
            ring_moved = _moved_relay(ring, ("relay",), old, new, f"{where}: keyring")
            if "relay" not in ring:
                said["keyring"] = "names no relay"
            elif ring_moved:
                said["keyring"] = "moved"
            if declaration is not None:
                declared_moved = _moved_relay(declaration, ("relay", "relay_auth_url"), old, new, f"{where}: declaration")
                said["declaration"] = "moved" if declared_moved else "already"
            else:
                declared_moved = False
            if apply and (ring_moved or declared_moved):
                # Written as nostr-mailbox writes a keyring file and as the store seals a declaration.
                sealed_ring = (sealer.seal((json.dumps(ring, indent=2) + "\n").encode("utf-8"), ring_aad)
                               if ring_moved else row["encrypted_keyring"])
                sealed_declaration = (sealer.seal(json.dumps(declaration, sort_keys=True, separators=(",", ":"))
                                                  .encode("utf-8"), decl_aad)
                                      if declared_moved else row["encrypted_declaration"])
                db.execute("UPDATE rooms SET encrypted_keyring = ?, encrypted_declaration = ? WHERE id = ?",
                           (sealed_ring, sealed_declaration, row["id"]))
            rooms.append(said)
        for row in db.execute("SELECT * FROM invites WHERE redeemed_at IS NULL AND cancelled_at IS NULL "
                              "AND expires_at > ? ORDER BY created_at", (int(now),)).fetchall():
            invites.append({"id": row["id"][:12], "account": _digest(row["owner_sub"]), "room": row["room_slug"],
                            "target_email": row["target_email"], "expires_at": row["expires_at"],
                            "cancelled": apply and cancel_invites})
            if apply and cancel_invites:
                db.execute("UPDATE invites SET cancelled_at = ? WHERE id = ?", (int(now), row["id"]))
    return {"from": old, "to": new, "applied": apply, "rooms": rooms,
            "moved": sum(1 for r in rooms if "moved" in (r["keyring"], r["declaration"])),
            "open_invites": invites}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m gateway.migrate", description=__doc__.split("\n\n")[0])
    tools = parser.add_subparsers(dest="tool", required=True)
    tools.add_parser("accounts", help="list every account row, its Console account and provider links")
    link = tools.add_parser("link-account", help="record that an account row is a Console account")
    link.add_argument("--sub", required=True, help="the account row's subject (from `accounts`)")
    link.add_argument("--account-id", required=True, help="the Console account id")
    for name, what in (("suspend", "refuse an account at every door until it is unsuspended"),
                       ("unsuspend", "lift an account's suspension")):
        tool = tools.add_parser(name, help=what)
        which = tool.add_mutually_exclusive_group(required=True)
        which.add_argument("--sub", help="the account row's subject (from `accounts`)")
        which.add_argument("--email", help="every account recorded with this email address")
    move = tools.add_parser("move-relay", help="move sealed keyrings and declarations onto RELAY_PUBLIC_URL")
    move.add_argument("--from", dest="old", required=True, help="the relay URL the database names today")
    move.add_argument("--dry-run", action="store_true", help="print the plan, write nothing")
    move.add_argument("--keep-invites", action="store_true",
                      help="list the invites minted for the old URL without cancelling them")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        settings = Settings.from_env()
        sealer = Sealer(settings.key_encryption_key)
        store = Store(settings.data_dir / "gateway.db", sealer)
        if not store.path.is_file():
            raise MigrationError(f"no gateway database at {store.path}: point DATA_DIR at the gateway's volume")
        store.migrate()
        if args.tool == "accounts":
            said = accounts(store)
        elif args.tool == "link-account":
            said = link_account(store, args.sub, args.account_id)
        elif args.tool in ("suspend", "unsuspend"):
            said = suspension(store, settings, args.sub, args.email, suspend=args.tool == "suspend", now=time.time())
        else:
            said = move_relay(store, sealer, settings, args.old, apply=not args.dry_run,
                              cancel_invites=not args.keep_invites, now=time.time())
    except (ConfigError, MigrationError) as exc:
        print(f"gateway.migrate {args.tool}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(said, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
