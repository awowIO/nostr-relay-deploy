"""What the gateway keeps: one SQLite database in WAL mode, secrets sealed with AES-256-GCM.

Tables: `users` (one per account, with the relay key it was given, and when its operator
suspended it), `rooms` (the NIP-29 rooms a user keeps, with their keyrings and, for a room the
user joined, the room's own declaration and the role its invite gave), `invites` (each invite an
account minted, through the console or an MCP client alike: when, for the one daily quota both
count against, the role and history it gives, the one email address it is for when the keeper
named one, and when it was redeemed here or cancelled; its id is the digest the keeper's ring
files it under, never the token), `signup_sources` (how many accounts each network address made
today, by a keyed digest of the address, never the address), `oauth_states` (one browser sign-in
in flight) and `oidc_links` (which provider subject reaches which account made by a Console
principal).

Accounts are keyed on the Console's `account_id` (gateway/principal.py). A row's `sub` is the
subject it was created under and never changes, because every sealed value, its home, its lock
and its rooms name it: an account a provider sign-in made keeps its provider `sub`, and one a
principal made is `console:<account_id>`. `users.account_id` (unique, NULL until a principal names
the account) is how a principal finds either. The first principal for an account_id that no row
holds takes over the one row a provider sign-in made with the same admitted address, if there is
exactly one (its keys, rooms and bearers carry on); none makes a new account; more than one is
refused until an operator links one (`python -m gateway.migrate link-account`). A provider bearer
reaches the row its `sub` names, or the principal-made account its (issuer, subject) is linked to in
`oidc_links`. Only a Console principal that lists the account's identities makes a link
(`link_identities`), 1:1 per issuer: a bearer never links itself, whatever address it carries, since
two people can hold one address at different times, or at different providers.

A room is one account's membership of one NIP-29 group: unique per (owner_sub, slug) and per
(owner_sub, group_id). Two accounts of one gateway may both hold a group, the keeper that made
it and a member that joined it, each with its own row and keyring. A row says where the room
came from (`origin`): `created` here (its declaration is the account's own), `joined` from a
keeper's invite (its declaration sealed beside its keyring), or `legacy`, a row written before
declarations were kept whose declaration is read back from the home that holds it
(provisioning.Provisioner.materialize). A row is `pending` from the moment its room is reserved
against the account's room quota until the room it names has landed in the home: the quota
count and the reservation are one write transaction, so the inventory never misses a room the
home holds. A database written before these rules (group_id unique across the whole table, or
no `origin`) is rebuilt in place by `migrate`, and a column added since (`ADDED_COLUMNS`) is
added to the table it belongs to, NULL in every row written before it.

A sealed value is `0x01 || nonce (12 random bytes) || AES-256-GCM ciphertext and tag`. Its
associated data names what it is and whose (`nsec` of subject S, the keyring of room R of
S), so a value copied into another row or another user's row does not open: the tag check
fails and `SealError` says which value was refused."""
from __future__ import annotations

import contextlib
import json
import os
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import ApiError

SEAL_VERSION = b"\x01"
NONCE_BYTES = 12                         # the GCM nonce size NIST SP 800-38D recommends
AAD_DOMAIN = "crosswire-gateway/v1"
DAY_S = 24 * 60 * 60

# A room this gateway made is the NIP-29 group `<slug>-<first OWNER_HEX hex of the owner's
# pubkey>` (provisioning.Provisioner.group_id), as it has been since the first rooms table.
OWNER_HEX = 12
# The rooms table. `encrypted_declaration` is NULL for a room the account created (its
# declaration is the account's own, with the account as operator) and holds the sealed topic
# declaration of a room the account joined (the keeper's operators and campaign, as the
# declaration nostr-mailbox's join kept), so a home rebuilt from the database trusts the same
# operators. A `legacy` row's declaration is unknown to the database until it is read back from
# a home. A `pending` row is a reservation: no keyring yet.
ROOMS_COLUMNS = """\
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_sub             TEXT NOT NULL REFERENCES users(sub),
    slug                  TEXT NOT NULL,
    group_id              TEXT NOT NULL,
    encrypted_keyring     BLOB,
    created_at            INTEGER NOT NULL,
    encrypted_declaration BLOB,
    origin                TEXT NOT NULL CHECK (origin IN ('created', 'joined', 'legacy')),
    state                 TEXT NOT NULL DEFAULT 'ready' CHECK (state IN ('pending', 'ready')),
    role                  TEXT CHECK (role IS NULL OR role IN ('read-write', 'read-only', 'write-only')),
    CHECK (state = 'pending' OR encrypted_keyring IS NOT NULL),
    CHECK (origin <> 'created' OR encrypted_declaration IS NULL),
    CHECK (origin <> 'joined' OR state = 'pending' OR encrypted_declaration IS NOT NULL),
    UNIQUE (owner_sub, slug),
    UNIQUE (owner_sub, group_id)"""
ROOMS_COPIED = ("id", "owner_sub", "slug", "group_id", "encrypted_keyring", "created_at")
# Columns added to a table after it was first written, each with its definition: `migrate`
# adds the ones a database lacks. A room's `role` is the one its invite gave (NULL for a room
# the account created, whose keeper reads and writes, and for one joined before roles were
# kept). An invite's `role` and `history` are what it gives (NULL: minted before they were
# kept, when every console invite gave read-write and all history); `target_email`, the one
# address that may redeem it here; `redeemed_at` and `cancelled_at`, epoch seconds.
ADDED_COLUMNS = {
    # `suspended_at`: when its operator suspended the account (`gateway.migrate suspend`), epoch
    # seconds; NULL for an account in good standing.
    "users": {"account_id": "TEXT", "suspended_at": "INTEGER"},
    # When the Console said this account is no longer a member (NULL for any other withdrawal): a
    # principal it signed before then does not admit the account again.
    "private_admissions": {"withdrawn_at": "REAL"},
    "rooms": {"role": "TEXT CHECK (role IS NULL OR role IN ('read-write', 'read-only', 'write-only'))"},
    "invites": {"role": "TEXT CHECK (role IS NULL OR role IN ('read-write', 'read-only', 'write-only'))",
                "history": "TEXT CHECK (history IS NULL OR history IN ('all', 'from-now'))",
                "target_email": "TEXT",
                "redeemed_at": "INTEGER",
                "cancelled_at": "INTEGER"},
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    sub                    TEXT PRIMARY KEY,
    email                  TEXT,
    name                   TEXT,
    pubkey                 TEXT NOT NULL UNIQUE,
    encrypted_nsec         BLOB NOT NULL,
    encrypted_campaign_key BLOB NOT NULL,
    joined_relay_at        INTEGER,
    created_at             INTEGER NOT NULL,
    last_login_at          INTEGER NOT NULL,
    account_id             TEXT,
    suspended_at           INTEGER
);
CREATE TABLE IF NOT EXISTS oidc_links (
    issuer    TEXT NOT NULL,
    subject   TEXT NOT NULL,
    sub       TEXT NOT NULL REFERENCES users(sub),
    linked_at INTEGER NOT NULL,
    PRIMARY KEY (issuer, subject),
    UNIQUE (issuer, sub)
);
CREATE TABLE IF NOT EXISTS rooms (
{ROOMS_COLUMNS}
);
CREATE TABLE IF NOT EXISTS invites (
    id           TEXT PRIMARY KEY,
    owner_sub    TEXT NOT NULL REFERENCES users(sub),
    room_slug    TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    role         {INVITE_ROLE},
    history      {INVITE_HISTORY},
    target_email TEXT,
    redeemed_at  INTEGER,
    cancelled_at INTEGER
);
CREATE INDEX IF NOT EXISTS invites_by_owner ON invites (owner_sub, created_at);
CREATE INDEX IF NOT EXISTS users_by_created ON users (created_at);
CREATE TABLE IF NOT EXISTS signup_sources (
    day     INTEGER NOT NULL,
    source  TEXT NOT NULL,
    signups INTEGER NOT NULL,
    PRIMARY KEY (day, source)
);
CREATE TABLE IF NOT EXISTS oauth_states (
    state      TEXT PRIMARY KEY,
    verifier   TEXT NOT NULL,
    nonce      TEXT NOT NULL,
    return_to  TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS private_admissions (
    sub TEXT PRIMARY KEY, address TEXT, revision TEXT NOT NULL, changed_at REAL NOT NULL,
    valid_after REAL NOT NULL, active INTEGER NOT NULL, withdrawn_at REAL
);
CREATE TABLE IF NOT EXISTS private_sessions (
    id TEXT PRIMARY KEY, sub TEXT NOT NULL REFERENCES users(sub), expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS pending_admissions_by_age ON private_admissions(changed_at) WHERE active = 0;
CREATE INDEX IF NOT EXISTS private_sessions_by_sub ON private_sessions(sub);
CREATE INDEX IF NOT EXISTS private_sessions_by_expiry ON private_sessions(expires_at);
""".replace("{ROOMS_COLUMNS}", ROOMS_COLUMNS).replace("{INVITE_ROLE}", ADDED_COLUMNS["invites"]["role"]) \
    .replace("{INVITE_HISTORY}", ADDED_COLUMNS["invites"]["history"])


def _quoted(name: str) -> str:
    """An SQLite identifier, quoted (PRAGMA arguments take no bound parameters)."""
    return '"' + name.replace('"', '""') + '"'


class SealError(Exception):
    """A sealed value that does not open under this key for this purpose."""


class QuotaExceeded(ApiError):
    """A limit the operator set is reached: `limit` is its size, `used` how much of it is
    spent, and `resets_at` (for a daily one) when it opens again."""

    def __init__(self, code: str, message: str, *, limit: int, used: int, status: int,
                 resets_at: int | None = None):
        extra = {"limit": limit, "used": used, **({"resets_at": resets_at} if resets_at else {})}
        super().__init__(code, message, status=status, **extra)
        self.limit, self.used, self.resets_at = limit, used, resets_at


def day_start(now: float) -> int:
    """The start of the UTC day `now` falls in: daily quotas reset at 00:00 UTC."""
    return int(now) - int(now) % DAY_S


class Sealer:
    """AES-256-GCM with a fresh random 96-bit nonce per value and associated data that
    binds the value to its purpose and owner."""

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("an AES-256-GCM key is 32 bytes")
        self._aead = AESGCM(key)

    def __repr__(self) -> str:
        return "Sealer(AES-256-GCM)"

    @staticmethod
    def aad(purpose: str, *owners: str) -> bytes:
        return "\x1f".join((AAD_DOMAIN, purpose, *owners)).encode("utf-8")

    def seal(self, plaintext: bytes, aad: bytes) -> bytes:
        nonce = os.urandom(NONCE_BYTES)
        return SEAL_VERSION + nonce + self._aead.encrypt(nonce, plaintext, aad)

    def open(self, blob: bytes, aad: bytes) -> bytes:
        if len(blob) < 1 + NONCE_BYTES or blob[:1] != SEAL_VERSION:
            raise SealError("not a sealed value of this gateway (unknown version or too short)")
        nonce, body = blob[1:1 + NONCE_BYTES], blob[1 + NONCE_BYTES:]
        try:
            return self._aead.decrypt(nonce, body, aad)
        except InvalidTag as exc:
            raise SealError(f"the sealed value for {aad.decode('utf-8', 'replace')!r} does not open: it "
                            "was altered, belongs to another owner or purpose, or was sealed under "
                            "another KEY_ENCRYPTION_KEY") from exc


@dataclass(frozen=True)
class User:
    sub: str
    email: str | None
    name: str | None
    pubkey: str
    joined_relay_at: int | None
    created_at: int
    last_login_at: int
    admission_revision: str | None = None
    # A private gateway's revocation cutoff (epoch seconds): a bearer issued before it is
    # refused. 0 for an account whose admission never changed since it was first granted.
    admission_cutoff: float = 0.0
    # The Console account this row is (gateway/principal.py), once a principal has named it.
    account_id: str | None = None
    # When its operator suspended the account (epoch seconds); None in good standing.
    suspended_at: int | None = None


@dataclass(frozen=True)
class Room:
    owner_sub: str
    slug: str
    group_id: str
    created_at: int
    origin: str = "created"         # "created" here, "joined" from an invite, or "legacy"
    pending: bool = False           # reserved against the quota; not landed in the home yet
    role: str | None = None         # the role its invite gave (None: created here, or not kept)

    @property
    def joined(self) -> bool:
        """Joined from another keeper's invite, not created here."""
        return self.origin != "created"


class Store:
    def __init__(self, path: Path, sealer: Sealer):
        self.path, self.sealer = Path(path), sealer

    @contextlib.contextmanager
    def _db(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        """One connection per operation: each thread gets its own, as sqlite3 requires. A
        write opens with BEGIN IMMEDIATE, so a count and the insert it allows are one step."""
        conn = sqlite3.connect(self.path, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            if write:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    yield conn
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
                conn.execute("COMMIT")
            else:
                yield conn
        finally:
            conn.close()

    def migrate(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path, isolation_level=None)
        try:
            mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
            if mode != "wal":
                raise RuntimeError(f"{self.path} could not be put in WAL mode (SQLite says {mode!r}); "
                                   "put DATA_DIR on a local filesystem")
            conn.executescript(SCHEMA)
            self._migrate_rooms(conn)
            self._add_columns(conn)
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_by_account ON users (account_id) "
                         "WHERE account_id IS NOT NULL")
        finally:
            conn.close()

    @staticmethod
    def _add_columns(conn: sqlite3.Connection) -> None:
        """Add each column of `ADDED_COLUMNS` that its table lacks, in one transaction: a
        database written before the column holds NULL in it for every row it had."""
        missing = [(table, name, definition) for table, columns in ADDED_COLUMNS.items()
                   for name, definition in columns.items()
                   if name not in {row[1] for row in conn.execute(f"PRAGMA table_info({_quoted(table)})")}]
        if not missing:
            return
        conn.execute("BEGIN IMMEDIATE")
        try:
            for table, name, definition in missing:
                conn.execute(f"ALTER TABLE {_quoted(table)} ADD COLUMN {_quoted(name)} {definition}")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")

    @staticmethod
    def _migrate_rooms(conn: sqlite3.Connection) -> None:
        """Rebuild a `rooms` table written before rooms were unique per (owner_sub, group_id)
        and said where they came from: one where group_id alone is unique, or that has no
        `origin`. Every row is kept with its id and keyring. A row with a sealed declaration
        is `joined`; one without is `created` when its group is the one this gateway makes for
        its slug and owner (`<slug>-<OWNER_HEX hex of the owner's key>`), and `legacy`
        otherwise: a room joined before declarations were kept, whose declaration is read back
        from its home, never invented, so a migration never names the member its operator.
        SQLite cannot drop a UNIQUE constraint in place, so the table is copied into a new one
        and renamed, the procedure SQLite's ALTER TABLE documentation gives for other schema
        changes, in one transaction: an interrupted migration leaves the old table as it was."""
        columns = [row[1] for row in conn.execute("PRAGMA table_info(rooms)")]
        unique = []
        for index in conn.execute("PRAGMA index_list(rooms)").fetchall():
            if index[2]:
                unique.append([row[2] for row in conn.execute(f"PRAGMA index_info({_quoted(index[1])})")])
        if ["group_id"] not in unique and "origin" in columns:
            return
        declared = "r.encrypted_declaration" if "encrypted_declaration" in columns else "NULL"
        copied = ", ".join(f"r.{name}" for name in ROOMS_COPIED)
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(f"CREATE TABLE rooms_migrated (\n{ROOMS_COLUMNS}\n)")
            conn.execute(
                f"INSERT INTO rooms_migrated ({', '.join(ROOMS_COPIED)}, encrypted_declaration, origin, state) "
                f"SELECT {copied}, {declared}, CASE WHEN {declared} IS NOT NULL THEN 'joined' "
                f"WHEN r.group_id = r.slug || '-' || substr(u.pubkey, 1, {OWNER_HEX}) THEN 'created' "
                "ELSE 'legacy' END, 'ready' FROM rooms r LEFT JOIN users u ON u.sub = r.owner_sub")
            conn.execute("DROP TABLE rooms")
            conn.execute("ALTER TABLE rooms_migrated RENAME TO rooms")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")

    # ---------------------------------------------------------------- users
    @staticmethod
    def _user(row: sqlite3.Row | None) -> User | None:
        if row is None:
            return None
        keys = tuple(row.keys())
        return User(sub=row["sub"], email=row["email"], name=row["name"], pubkey=row["pubkey"],
                    joined_relay_at=row["joined_relay_at"], created_at=row["created_at"],
                    last_login_at=row["last_login_at"], account_id=row["account_id"],
                    suspended_at=row["suspended_at"],
                    admission_revision=row["revision"] if "revision" in keys else None,
                    admission_cutoff=float(row["valid_after"]) if "valid_after" in keys else 0.0)

    def user(self, sub: str) -> User | None:
        with self._db() as db:
            return self._user(db.execute("SELECT * FROM users WHERE sub = ?", (sub,)).fetchone())

    def insert_user(self, sub: str, email: str | None, name: str | None, *, secret: bytes, pubkey: str,
                    campaign_key: str, now: float, daily_limit: int, signups_open: bool = True,
                    source: str | None = None, source_limit: int | None = None) -> User:
        """Create the user, unless new accounts are closed (`signups_open` False: SIGNUPS=closed),
        today's signups already reached `daily_limit`, or the network address `source` (a keyed
        digest of it, never the address) already made `source_limit` accounts today. The counts
        and the insert run in one write transaction, so two signups at once cannot both take the
        last place. With no `source_limit` no address is counted or kept."""
        stamp, since = int(now), day_start(now)
        if source_limit is not None and source is None:
            raise ValueError("a per-address signup limit needs the address the signup came from")
        with self._db(write=True) as db:
            if not signups_open:
                raise ApiError("signups_closed", "New accounts are closed on this relay for now (SIGNUPS=closed). "
                               "People who already have an account sign in as before.", status=403)
            used = db.execute("SELECT count(*) FROM users WHERE created_at >= ?", (since,)).fetchone()[0]
            if used >= daily_limit:
                raise QuotaExceeded(
                    "daily_signups", f"Today's {daily_limit} new accounts are taken; signups open again "
                    "at 00:00 UTC.", limit=daily_limit, used=used, status=429, resets_at=since + DAY_S)
            if source_limit is not None:
                db.execute("DELETE FROM signup_sources WHERE day < ?", (since,))
                row = db.execute("SELECT signups FROM signup_sources WHERE day = ? AND source = ?",
                                 (since, source)).fetchone()
                made = row[0] if row is not None else 0
                if made >= source_limit:
                    raise QuotaExceeded(
                        "signup_source_limit", f"Your network address made {made} of the {source_limit} new "
                        f"accounts one address may make here in a day ({100 * made / max(1, source_limit):.0f}%, "
                        "MAX_SIGNUPS_PER_IP_DAY); more open at 00:00 UTC. An account you already have signs in "
                        "as before.", limit=source_limit, used=made, status=429, resets_at=since + DAY_S)
                db.execute("INSERT INTO signup_sources (day, source, signups) VALUES (?, ?, 1) "
                           "ON CONFLICT (day, source) DO UPDATE SET signups = signups + 1", (since, source))
            db.execute(
                "INSERT INTO users (sub, email, name, pubkey, encrypted_nsec, encrypted_campaign_key, "
                "joined_relay_at, created_at, last_login_at) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)",
                (sub, email, name, pubkey, self.sealer.seal(secret, Sealer.aad("nsec", sub)),
                 self.sealer.seal(campaign_key.encode("ascii"), Sealer.aad("campaign_key", sub)),
                 stamp, stamp))
            return self._user(db.execute("SELECT * FROM users WHERE sub = ?", (sub,)).fetchone())

    def signups_from(self, source: str, now: float) -> int:
        """How many accounts the network address `source` (its digest) made today."""
        with self._db() as db:
            row = db.execute("SELECT signups FROM signup_sources WHERE day = ? AND source = ?",
                             (day_start(now), source)).fetchone()
        return row[0] if row is not None else 0

    # ---------------------------------------------------------------- suspension
    def suspend(self, sub: str, now: float) -> int:
        """The operator suspends the account `sub`: every door refuses it from its next request on
        (403 account_suspended), its browser sessions end, and its key leaves the hosted roster.
        Its rooms, keys and invites stay as they are. Returns when it was suspended: now, or the
        first time for one already suspended. KeyError for no such account."""
        with self._db(write=True) as db:
            row = db.execute("SELECT suspended_at FROM users WHERE sub = ?", (sub,)).fetchone()
            if row is None:
                raise KeyError(f"no account row {sub!r}")
            if row["suspended_at"] is not None:
                return row["suspended_at"]
            db.execute("UPDATE users SET suspended_at = ? WHERE sub = ?", (int(now), sub))
            db.execute("DELETE FROM private_sessions WHERE sub = ?", (sub,))
            return int(now)

    def unsuspend(self, sub: str) -> bool:
        """Lift the suspension of `sub`: whether it was suspended. Its credentials are admitted
        again as they stand; a browser session it held is gone. KeyError for no such account."""
        with self._db(write=True) as db:
            row = db.execute("SELECT suspended_at FROM users WHERE sub = ?", (sub,)).fetchone()
            if row is None:
                raise KeyError(f"no account row {sub!r}")
            db.execute("UPDATE users SET suspended_at = NULL WHERE sub = ?", (sub,))
            return row["suspended_at"] is not None

    def subs_by_email(self, address: str) -> list[str]:
        """The subjects of the accounts recorded with the email `address` (lowercased)."""
        with self._db() as db:
            return [row["sub"] for row in db.execute("SELECT sub FROM users WHERE lower(email) = ? ORDER BY created_at",
                                                     (address,))]

    # ---------------------------------------------------------------- the hosted roster
    def hosted_keys(self) -> list[str]:
        """The relay keys of this gateway's accounts in good standing, sorted: every account but
        one its operator suspended and one whose admission was withdrawn (a refused sign-in, an
        address the allowlists no longer admit, the Console's word that its person left). An
        account whose first sign-in is still under way counts: its key is listed before the relay
        enrolls it. What gateway/roster.py publishes for a reconciler."""
        with self._db() as db:
            rows = db.execute("SELECT u.pubkey FROM users u LEFT JOIN private_admissions a ON a.sub = u.sub "
                              "WHERE u.suspended_at IS NULL AND (a.sub IS NULL OR a.address IS NOT NULL) "
                              "ORDER BY u.pubkey").fetchall()
        return [row[0] for row in rows]

    def forget_membership(self, sub: str) -> None:
        """The account `sub` lost its admission on a relay whose reconciler evicts the keys this
        gateway no longer vouches for: its relay membership is unknown from now on, so its next
        admission enrolls its key again (Provisioner.ensure_user_provisioned), spending an invite
        only if the relay no longer lets it read."""
        with self._db(write=True) as db:
            db.execute("UPDATE users SET joined_relay_at = NULL WHERE sub = ?", (sub,))

    def user_secret(self, sub: str) -> bytes:
        with self._db() as db:
            row = db.execute("SELECT encrypted_nsec FROM users WHERE sub = ?", (sub,)).fetchone()
        if row is None:
            raise KeyError(f"no user {sub!r}")
        return self.sealer.open(row[0], Sealer.aad("nsec", sub))

    def campaign_key(self, sub: str) -> str:
        with self._db() as db:
            row = db.execute("SELECT encrypted_campaign_key FROM users WHERE sub = ?", (sub,)).fetchone()
        if row is None:
            raise KeyError(f"no user {sub!r}")
        return self.sealer.open(row[0], Sealer.aad("campaign_key", sub)).decode("ascii")

    def mark_joined(self, sub: str, now: float) -> None:
        with self._db(write=True) as db:
            db.execute("UPDATE users SET joined_relay_at = ? WHERE sub = ?", (int(now), sub))

    def touch_login(self, sub: str, email: str | None, name: str | None, now: float) -> User:
        """Record a sign-in. Email and name are display data the provider may change; a
        token that carries neither (a narrow scope) keeps what was recorded."""
        with self._db(write=True) as db:
            db.execute("UPDATE users SET email = coalesce(?, email), name = coalesce(?, name), "
                       "last_login_at = ? WHERE sub = ?", (email, name, int(now), sub))
            return self._user(db.execute("SELECT * FROM users WHERE sub = ?", (sub,)).fetchone())

    def begin_admission(self, sub: str, address: str | None, revision: str, started: float,
                        now: float, ttl: float, *, by_console: bool = False) -> str | None:
        """Record a callback's decision before provisioning can block. An older sign-in
        cannot undo a withdrawal or an address change. The admission of a subject that holds
        an account is never forgotten: its row carries the revocation cutoff (`valid_after`),
        and a row deleted and written again would start at 0, letting a bearer issued before a
        withdrawal in again. Refusals for subjects with no account need a record only until
        every flow that predates them has expired: a subject with no account has no bearer to
        revive, since a private gateway's bearer never provisions.

        A cutoff starts at 0 only for a subject that holds no account yet. A subject that holds
        an account but no admission record (one a gateway that pruned withdrawals forgot, or
        one made while the gateway was public) starts at `now`: nothing says what it was
        admitted with before, so no bearer issued before this sign-in is taken.

        `by_console`: the Console withdrew the account (`address` None). A principal signed before
        `now` does not admit it again (`principal_stale`)."""
        with self._db(write=True) as db:
            db.execute("DELETE FROM private_admissions WHERE active = 0 AND changed_at < ? "
                       "AND sub NOT IN (SELECT sub FROM users)", (now - ttl,))
            db.execute("DELETE FROM private_sessions WHERE expires_at <= ?", (now,))
            row = db.execute("SELECT * FROM private_admissions WHERE sub = ?", (sub,)).fetchone()
            account = db.execute("SELECT 1 FROM users WHERE sub = ?", (sub,)).fetchone() is not None
            if address is not None:
                if started < now - ttl or (row and started <= row["valid_after"]):
                    return None
                if row and row["address"] == address:
                    return row["revision"]
                if row and started <= row["changed_at"]:
                    return None
            db.execute("DELETE FROM private_sessions WHERE sub = ?", (sub,))
            db.execute("UPDATE users SET email = NULL WHERE sub = ?", (sub,))
            # Concurrent first logins for the same address may share a grant. After a
            # withdrawal or address change, a pending flow from the old grant cannot.
            valid_after = now if row or account or address is None else 0
            # A later refusal for another reason does not lift the Console's withdrawal.
            withdrawn = now if by_console else row["withdrawn_at"] if row and address is None else None
            db.execute("INSERT OR REPLACE INTO private_admissions "
                       "(sub, address, revision, changed_at, valid_after, active, withdrawn_at) "
                       "VALUES (?, ?, ?, ?, ?, 0, ?)",
                       (sub, address, revision, now, valid_after, withdrawn))
            return revision

    def finish_admission(self, sub: str, revision: str, email: str, name: str | None,
                         session_id: str, expires_at: int, now: float) -> bool:
        with self._db(write=True) as db:
            if expires_at <= now or not db.execute(
                "UPDATE private_admissions SET active = 1 WHERE sub = ? AND revision = ? AND address IS NOT NULL",
                (sub, revision),
            ).rowcount:
                return False
            db.execute("UPDATE users SET email = ?, name = coalesce(?, name), last_login_at = ? WHERE sub = ?",
                       (email, name, int(now), sub))
            db.execute("INSERT INTO private_sessions (id, sub, expires_at) VALUES (?, ?, ?)",
                       (session_id, sub, expires_at))
            return True

    def private_user(self, sub: str, session_id: str | None = None) -> User | None:
        with self._db() as db:
            return self._user(db.execute(
                "SELECT u.*, a.revision, a.valid_after FROM users u JOIN private_admissions a USING (sub) "
                "WHERE u.sub = ? AND a.active = 1 AND a.address = lower(u.email) AND u.joined_relay_at IS NOT NULL "
                "AND u.suspended_at IS NULL "
                "AND (? IS NULL OR EXISTS (SELECT 1 FROM private_sessions WHERE id = ? AND sub = u.sub))",
                (sub, session_id, session_id)).fetchone())

    def end_session(self, sub: str, session_id: str) -> None:
        with self._db(write=True) as db:
            db.execute("DELETE FROM private_sessions WHERE sub = ? AND id = ?", (sub, session_id))

    # ---------------------------------------------------------------- accounts and their subjects
    def account_sub(self, account_id: str) -> str | None:
        """The row that is the Console account `account_id`, if one is."""
        with self._db() as db:
            row = db.execute("SELECT sub FROM users WHERE account_id = ?", (account_id,)).fetchone()
            return None if row is None else row["sub"]

    def principal_sub(self, account_id: str, address: str, *, made_prefix: str) -> str | None:
        """The row a principal for `account_id` acts as: the one that holds `account_id`; else the
        one row a provider sign-in made (its `sub` does not start with `made_prefix`) whose recorded
        email is `address`, which then takes `account_id`; else None, and the caller makes the
        account. Two or more such rows are 409 `account_ambiguous`: which of them is this person's
        is an operator's decision (`python -m gateway.migrate link-account`)."""
        prefix = made_prefix
        with self._db(write=True) as db:
            row = db.execute("SELECT sub FROM users WHERE account_id = ?", (account_id,)).fetchone()
            if row is not None:
                return row["sub"]
            rows = db.execute("SELECT sub FROM users WHERE account_id IS NULL AND lower(email) = ? "
                              "AND substr(sub, 1, ?) != ? ORDER BY created_at", (address, len(prefix), prefix)).fetchall()
            if len(rows) > 1:
                raise ApiError("account_ambiguous", f"{len(rows)} accounts here were made with this address before the "
                               "Console signed people in; an operator links the right one to this Console account "
                               "(python -m gateway.migrate link-account).", status=409)
            if rows:
                db.execute("UPDATE users SET account_id = ? WHERE sub = ? AND account_id IS NULL",
                           (account_id, rows[0]["sub"]))
                return rows[0]["sub"]
            return None

    def claim_account(self, sub: str, account_id: str) -> None:
        """Record that the row `sub` (just made for a principal) is the Console account `account_id`."""
        with self._db(write=True) as db:
            held = db.execute("SELECT account_id FROM users WHERE sub = ?", (sub,)).fetchone()
            if held is None:
                raise KeyError(f"no user {sub!r}")
            if held["account_id"] not in (None, account_id):
                raise RuntimeError(f"the account row {sub!r} is already Console account {held['account_id']!r}")
            db.execute("UPDATE users SET account_id = ? WHERE sub = ?", (account_id, sub))

    def link_account(self, sub: str, account_id: str) -> None:
        """An operator's link (gateway.migrate): the row `sub` is the Console account `account_id`.
        Refused when another row already is, or `sub` is already another account."""
        with self._db(write=True) as db:
            held = db.execute("SELECT account_id FROM users WHERE sub = ?", (sub,)).fetchone()
            if held is None:
                raise KeyError(f"no account row {sub!r}")
            other = db.execute("SELECT sub FROM users WHERE account_id = ? AND sub != ?", (account_id, sub)).fetchone()
            if other is not None:
                raise ValueError(f"Console account {account_id!r} is already the row {other['sub']!r}")
            if held["account_id"] not in (None, account_id):
                raise ValueError(f"the row {sub!r} is already Console account {held['account_id']!r}")
            db.execute("UPDATE users SET account_id = ? WHERE sub = ?", (account_id, sub))

    def bearer_sub(self, issuer: str, subject: str, *, made_prefix: str) -> str | None:
        """The row a provider bearer for (`issuer`, `subject`) acts as: the account it is linked to;
        else the row its own `sub` names; else None. Reading links nothing (`link_identities` does). A
        subject of the form `made_prefix…` names nothing: the provider cannot speak for a Console
        account."""
        if subject.startswith(made_prefix):
            return None
        with self._db() as db:
            row = db.execute("SELECT sub FROM oidc_links WHERE issuer = ? AND subject = ?", (issuer, subject)).fetchone()
            if row is not None:
                return row["sub"]
            return subject if db.execute("SELECT 1 FROM users WHERE sub = ?", (subject,)).fetchone() else None

    def link_identities(self, issuer: str, sub: str, subjects: list[str], *, now: float) -> str | None:
        """The Console says `subjects` are all the identities of `issuer` the account `sub` holds: the
        one its bearers reach it by, or None. A link that is still among them stays; any other is
        taken away, one a bearer once made by address alone included, and the first subject listed is
        linked instead, leaving whichever account it reached before (an identity belongs to one
        account). A subject that names an account row of its own keeps reaching that row."""
        with self._db(write=True) as db:
            free = [s for s in subjects if db.execute("SELECT 1 FROM users WHERE sub = ?", (s,)).fetchone() is None]
            row = db.execute("SELECT subject FROM oidc_links WHERE issuer = ? AND sub = ?", (issuer, sub)).fetchone()
            held = None if row is None else row["subject"]
            wanted = held if held in free else (free[0] if free else None)
            if wanted != held:
                db.execute("DELETE FROM oidc_links WHERE issuer = ? AND (sub = ? OR subject = ?)", (issuer, sub, wanted))
                if wanted is not None:
                    db.execute("INSERT INTO oidc_links (issuer, subject, sub, linked_at) VALUES (?, ?, ?, ?)",
                               (issuer, wanted, sub, int(now)))
            return wanted

    @staticmethod
    def _principal_stale(db: sqlite3.Connection, sub: str, issued_from: float) -> bool:
        row = db.execute("SELECT withdrawn_at FROM private_admissions WHERE sub = ?", (sub,)).fetchone()
        return row is not None and row["withdrawn_at"] is not None and issued_from <= row["withdrawn_at"]

    def principal_stale(self, sub: str, issued_from: float) -> bool:
        """Whether the Console withdrew the account `sub` at or after `issued_from`, the earliest
        moment a principal may have been signed: that principal no longer speaks for it."""
        with self._db() as db:
            return self._principal_stale(db, sub, issued_from)

    def admit_principal(self, sub: str, address: str, revision: str, *, fresh: bool, now: float,
                        issued_from: float) -> str | None:
        """A principal for the account `sub` vouched for `address`, which the allowlists admit: the
        account's admission revision, or None for a principal the Console has since withdrawn
        (`principal_stale`), which changes nothing. The
        same active admission at the same address changes nothing. Anything else records a new one,
        active at once (a principal is its own sign-in), with the account's revocation cutoff at
        `now`, so a provider bearer issued before the address changed is refused, unless the account
        was `fresh`ly made for this principal and held no admission before. Browser sessions of the
        account (cookie sign-ins at a legacy origin) end with a change."""
        with self._db(write=True) as db:
            if self._principal_stale(db, sub, issued_from):
                return None
            row = db.execute("SELECT * FROM private_admissions WHERE sub = ?", (sub,)).fetchone()
            if row is not None and row["active"] and row["address"] == address:
                db.execute("UPDATE users SET email = ? WHERE sub = ? AND (email IS NULL OR lower(email) != ?)",
                           (address, sub, address))
                return row["revision"]
            db.execute("DELETE FROM private_sessions WHERE sub = ?", (sub,))
            db.execute("UPDATE users SET email = ? WHERE sub = ?", (address, sub))
            db.execute("INSERT OR REPLACE INTO private_admissions "
                       "(sub, address, revision, changed_at, valid_after, active) VALUES (?, ?, ?, ?, ?, 1)",
                       (sub, address, revision, now, 0 if fresh and row is None else now))
            return revision

    def account_rows(self) -> list[sqlite3.Row]:
        """Every account row's subject, recorded email, Console account and links: the operator's view."""
        with self._db() as db:
            return db.execute(
                "SELECT u.sub, u.email, u.account_id, u.created_at, u.suspended_at, u.pubkey, "
                "group_concat(l.issuer || ' ' || l.subject, '; ') "
                "AS links FROM users u LEFT JOIN oidc_links l ON l.sub = u.sub GROUP BY u.sub ORDER BY u.created_at"
            ).fetchall()

    # ---------------------------------------------------------------- rooms
    @staticmethod
    def _room(row: sqlite3.Row) -> Room:
        return Room(owner_sub=row["owner_sub"], slug=row["slug"], group_id=row["group_id"],
                    created_at=row["created_at"], origin=row["origin"], pending=row["state"] == "pending",
                    role=row["role"])

    def rooms(self, sub: str) -> list[Room]:
        """The rooms `sub` keeps that have landed in its home (no reservation)."""
        with self._db() as db:
            rows = db.execute("SELECT * FROM rooms WHERE owner_sub = ? AND state = 'ready' "
                              "ORDER BY created_at, id", (sub,))
            return [self._room(row) for row in rows]

    def pending_rooms(self, sub: str) -> list[Room]:
        with self._db() as db:
            rows = db.execute("SELECT * FROM rooms WHERE owner_sub = ? AND state = 'pending' "
                              "ORDER BY created_at, id", (sub,))
            return [self._room(row) for row in rows]

    def room_count(self, sub: str) -> int:
        """Every room `sub` holds against its quota, a reservation included."""
        with self._db() as db:
            return db.execute("SELECT count(*) FROM rooms WHERE owner_sub = ?", (sub,)).fetchone()[0]

    def room(self, sub: str, slug: str) -> Room | None:
        """The row of `sub` called `slug`, a reservation included (`Room.pending`)."""
        with self._db() as db:
            row = db.execute("SELECT * FROM rooms WHERE owner_sub = ? AND slug = ?", (sub, slug)).fetchone()
        return self._room(row) if row is not None else None

    def room_by_group(self, sub: str, group_id: str) -> Room | None:
        """The row of `sub` for `group_id`, a reservation included (`Room.pending`)."""
        with self._db() as db:
            row = db.execute("SELECT * FROM rooms WHERE owner_sub = ? AND group_id = ?", (sub, group_id)).fetchone()
        return self._room(row) if row is not None else None

    def _seal_declaration(self, sub: str, group_id: str, declaration: dict) -> bytes:
        return self.sealer.seal(json.dumps(declaration, sort_keys=True, separators=(",", ":")).encode("utf-8"),
                                Sealer.aad("declaration", sub, group_id))

    def insert_room(self, sub: str, slug: str, group_id: str, keyring: str, now: float, *,
                    declaration: dict | None = None, origin: str | None = None) -> Room:
        """Record room `group_id` as one `sub` keeps, landed. `declaration` is the topic
        declaration of a room `sub` joined (sealed beside its keyring); None for a room `sub`
        created. `origin` defaults to what `declaration` says."""
        origin = origin or ("joined" if declaration is not None else "created")
        sealed = None if declaration is None else self._seal_declaration(sub, group_id, declaration)
        with self._db(write=True) as db:
            db.execute("INSERT INTO rooms (owner_sub, slug, group_id, encrypted_keyring, created_at, "
                       "encrypted_declaration, origin, state) VALUES (?, ?, ?, ?, ?, ?, ?, 'ready')",
                       (sub, slug, group_id, self._seal_keyring(sub, group_id, keyring), int(now), sealed, origin))
            return self._room(db.execute("SELECT * FROM rooms WHERE owner_sub = ? AND group_id = ?",
                                         (sub, group_id)).fetchone())

    def reserve_room(self, sub: str, slug: str, group_id: str, *, origin: str, now: float, limit: int,
                     refused: str = "") -> Room:
        """Reserve room `group_id` for `sub` against its room quota, before anything makes or
        redeems it: the count of the rooms `sub` holds (reservations included) and the
        reservation are one write transaction, so two at once cannot both take the last
        place. QuotaExceeded when `sub` already holds `limit`; `refused` is added to what it
        says."""
        if origin not in ("created", "joined"):
            raise ValueError(f"a reservation is for a room created or joined, not {origin!r}")
        with self._db(write=True) as db:
            used = db.execute("SELECT count(*) FROM rooms WHERE owner_sub = ?", (sub,)).fetchone()[0]
            if used >= limit:
                raise QuotaExceeded("room_limit", f"You keep {used} of {limit} rooms; that is the most an account "
                                    f"may keep.{refused}", limit=limit, used=used, status=409)
            db.execute("INSERT INTO rooms (owner_sub, slug, group_id, encrypted_keyring, created_at, "
                       "encrypted_declaration, origin, state) VALUES (?, ?, ?, NULL, ?, NULL, ?, 'pending')",
                       (sub, slug, group_id, int(now), origin))
            return self._room(db.execute("SELECT * FROM rooms WHERE owner_sub = ? AND group_id = ?",
                                         (sub, group_id)).fetchone())

    def finish_room(self, room: Room, keyring: str, declaration: dict | None) -> Room:
        """The reserved `room` has landed in its home: its keyring and (for a joined room)
        declaration sealed, and the row ready, in one write."""
        if (declaration is None) != (room.origin == "created"):
            raise ValueError(f"room {room.group_id!r} ({room.origin}) needs "
                             f"{'no' if room.origin == 'created' else 'a'} declaration")
        sealed = None if declaration is None else self._seal_declaration(room.owner_sub, room.group_id, declaration)
        with self._db(write=True) as db:
            done = db.execute("UPDATE rooms SET encrypted_keyring = ?, encrypted_declaration = ?, state = 'ready' "
                              "WHERE owner_sub = ? AND group_id = ? AND state = 'pending'",
                              (self._seal_keyring(room.owner_sub, room.group_id, keyring), sealed,
                               room.owner_sub, room.group_id)).rowcount
            if not done:
                raise KeyError(f"no reservation of room {room.group_id!r} of this owner")
            return self._room(db.execute("SELECT * FROM rooms WHERE owner_sub = ? AND group_id = ?",
                                         (room.owner_sub, room.group_id)).fetchone())

    def release_room(self, room: Room) -> None:
        """Give back the reservation of a room that never landed in its home."""
        with self._db(write=True) as db:
            db.execute("DELETE FROM rooms WHERE owner_sub = ? AND group_id = ? AND state = 'pending'",
                       (room.owner_sub, room.group_id))

    def room_creators(self, group_id: str) -> frozenset[str]:
        """The keys of the accounts of this gateway that created NIP-29 group `group_id` here
        (`origin` created, a reservation included): who this gateway knows to be the room's
        keeper. Empty for a group no account of this gateway made."""
        with self._db() as db:
            rows = db.execute("SELECT u.pubkey FROM rooms r JOIN users u ON u.sub = r.owner_sub "
                              "WHERE r.group_id = ? AND r.origin = 'created'", (group_id,)).fetchall()
        return frozenset(row[0] for row in rows)

    def created_rooms(self, group_id: str) -> list[Room]:
        """The landed rows of NIP-29 group `group_id` that an account of this gateway created:
        its keeper's, when it is kept here."""
        with self._db() as db:
            rows = db.execute("SELECT * FROM rooms WHERE group_id = ? AND origin = 'created' AND state = 'ready'",
                              (group_id,)).fetchall()
        return [self._room(row) for row in rows]

    def redeclare(self, room: Room, keyring: str, declaration: dict) -> Room:
        """A kept room redeemed again from its keeper's fresh invite (a `legacy` room no home
        declared, or a room joined from an unsigned invite that a signed grant now declares):
        its keyring and the declaration that join kept sealed, and the room `joined`, in one
        write."""
        with self._db(write=True) as db:
            done = db.execute("UPDATE rooms SET encrypted_keyring = ?, encrypted_declaration = ?, origin = 'joined' "
                              "WHERE owner_sub = ? AND group_id = ? AND origin IN ('legacy', 'joined') "
                              "AND state = 'ready'",
                              (self._seal_keyring(room.owner_sub, room.group_id, keyring),
                               self._seal_declaration(room.owner_sub, room.group_id, declaration),
                               room.owner_sub, room.group_id)).rowcount
            if not done:
                raise KeyError(f"no joined or legacy room {room.group_id!r} of this owner")
            return self._room(db.execute("SELECT * FROM rooms WHERE owner_sub = ? AND group_id = ?",
                                         (room.owner_sub, room.group_id)).fetchone())

    def adopt_declaration(self, room: Room, declaration: dict) -> Room:
        """A `legacy` room's declaration, read back from its home, sealed: the room is
        `joined` from now on."""
        with self._db(write=True) as db:
            done = db.execute("UPDATE rooms SET encrypted_declaration = ?, origin = 'joined' "
                              "WHERE owner_sub = ? AND group_id = ? AND origin = 'legacy'",
                              (self._seal_declaration(room.owner_sub, room.group_id, declaration),
                               room.owner_sub, room.group_id)).rowcount
            if not done:
                raise KeyError(f"no legacy room {room.group_id!r} of this owner")
            return self._room(db.execute("SELECT * FROM rooms WHERE owner_sub = ? AND group_id = ?",
                                         (room.owner_sub, room.group_id)).fetchone())

    def set_room_role(self, sub: str, group_id: str, role: str) -> None:
        """The role room `group_id` of `sub` is held in, as its invite or its keeper last gave
        it. A room `sub` created is its keeper's, and keeps no role."""
        with self._db(write=True) as db:
            db.execute("UPDATE rooms SET role = ? WHERE owner_sub = ? AND group_id = ? AND origin <> 'created'",
                       (role, sub, group_id))

    def set_member_role(self, pubkey: str, group_id: str, role: str) -> None:
        """The role the keeper of `group_id` gave the key `pubkey`, recorded on the room of the
        account of this gateway that holds that key, if one does."""
        with self._db(write=True) as db:
            db.execute("UPDATE rooms SET role = ? WHERE group_id = ? AND origin <> 'created' "
                       "AND owner_sub = (SELECT sub FROM users WHERE pubkey = ?)", (role, group_id, pubkey))

    def users_by_pubkey(self, pubkeys) -> dict[str, User]:
        """The accounts of this gateway that hold any of `pubkeys`, by key."""
        wanted = sorted(set(pubkeys))
        if not wanted:
            return {}
        with self._db() as db:
            rows = db.execute(f"SELECT * FROM users WHERE pubkey IN ({', '.join('?' * len(wanted))})",
                              wanted).fetchall()
        return {row["pubkey"]: self._user(row) for row in rows}

    def _seal_keyring(self, sub: str, group_id: str, keyring: str) -> bytes:
        return self.sealer.seal(keyring.encode("utf-8"), Sealer.aad("keyring", sub, group_id))

    def _room_row(self, db: sqlite3.Connection, room: Room) -> sqlite3.Row:
        row = db.execute("SELECT * FROM rooms WHERE owner_sub = ? AND group_id = ?",
                         (room.owner_sub, room.group_id)).fetchone()
        if row is None:
            raise KeyError(f"no room {room.group_id!r} of this owner")
        return row

    def room_keyring(self, room: Room) -> str:
        with self._db() as db:
            row = self._room_row(db, room)
        if row["encrypted_keyring"] is None:
            raise KeyError(f"room {room.group_id!r} is a reservation: it holds no keyring yet")
        return self.sealer.open(row["encrypted_keyring"], Sealer.aad("keyring", room.owner_sub, room.group_id)
                                ).decode("utf-8")

    def room_declaration(self, room: Room) -> dict | None:
        """The sealed topic declaration of a room the owner joined; None for one it created,
        and for a `legacy` one whose declaration has not been read back yet."""
        with self._db() as db:
            row = self._room_row(db, room)
        if row["encrypted_declaration"] is None:
            return None
        return json.loads(self.sealer.open(row["encrypted_declaration"],
                                           Sealer.aad("declaration", room.owner_sub, room.group_id)))

    def update_keyring(self, room: Room, keyring: str) -> None:
        with self._db(write=True) as db:
            db.execute("UPDATE rooms SET encrypted_keyring = ? WHERE owner_sub = ? AND group_id = ? "
                       "AND state = 'ready'",
                       (self._seal_keyring(room.owner_sub, room.group_id, keyring), room.owner_sub, room.group_id))

    # ---------------------------------------------------------------- invites
    def invites_since(self, sub: str, since: int) -> int:
        with self._db() as db:
            return db.execute("SELECT count(*) FROM invites WHERE owner_sub = ? AND created_at >= ?",
                              (sub, since)).fetchone()[0]

    def insert_invite(self, invite_id: str, sub: str, room_slug: str, now: float, expires_at: int, *,
                      role: str | None = None, history: str | None = None,
                      target_email: str | None = None) -> None:
        with self._db(write=True) as db:
            db.execute("INSERT INTO invites (id, owner_sub, room_slug, created_at, expires_at, role, history, "
                       "target_email) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                       (invite_id, sub, room_slug, int(now), expires_at, role, history, target_email))

    def invite(self, invite_id: str) -> sqlite3.Row | None:
        """The invite the console minted under `invite_id` (the digest of its group code), or None."""
        with self._db() as db:
            return db.execute("SELECT * FROM invites WHERE id = ?", (invite_id,)).fetchone()

    def room_invites(self, sub: str, room_slug: str) -> list[sqlite3.Row]:
        """The invites `sub` minted into its room `room_slug`, oldest first."""
        with self._db() as db:
            return db.execute("SELECT * FROM invites WHERE owner_sub = ? AND room_slug = ? ORDER BY created_at, id",
                              (sub, room_slug)).fetchall()

    def redeem_invite(self, invite_id: str, now: float) -> None:
        """Record that invite `invite_id` was redeemed here (the first time only)."""
        with self._db(write=True) as db:
            db.execute("UPDATE invites SET redeemed_at = ? WHERE id = ? AND redeemed_at IS NULL", (int(now), invite_id))

    def cancel_invite(self, invite_id: str, now: float) -> None:
        """Record that the keeper cancelled invite `invite_id` (the first time only)."""
        with self._db(write=True) as db:
            db.execute("UPDATE invites SET cancelled_at = ? WHERE id = ? AND cancelled_at IS NULL", (int(now), invite_id))

    # ---------------------------------------------------------------- sign-in
    def put_state(self, state: str, verifier: str, nonce: str, return_to: str, now: float,
                  ttl_s: float) -> None:
        """Keep one sign-in in flight, and drop those older than `ttl_s` (they cannot
        complete at the provider any more), so abandoned sign-ins do not pile up."""
        with self._db(write=True) as db:
            db.execute("DELETE FROM oauth_states WHERE created_at < ?", (int(now - ttl_s),))
            db.execute("INSERT INTO oauth_states (state, verifier, nonce, return_to, created_at) "
                       "VALUES (?, ?, ?, ?, ?)", (state, verifier, nonce, return_to, now))

    def take_state(self, state: str, now: float, ttl_s: float) -> sqlite3.Row | None:
        """The sign-in `state` names, removed so it is used once; None if unknown or stale."""
        with self._db(write=True) as db:
            rows = db.execute("DELETE FROM oauth_states WHERE state = ? RETURNING *", (state,)).fetchall()
        if not rows or rows[0]["created_at"] < now - ttl_s:
            return None
        return rows[0]
