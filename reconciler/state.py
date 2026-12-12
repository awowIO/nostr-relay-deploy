"""What the reconciler must remember across restarts, in one file of STATE_DIR (0600):

- the last generation applied and the digest of its content, which is what refuses a replayed
  or rewritten document;
- the relay member keys a desired state has listed (the directory-managed ones): one that leaves the
  directory leaves every room, even when it is no longer on the relay;
- the rooms it has created, so a key that leaves the relay leaves every one of them;
- each sealed room's owners, pinned here, where the control plane cannot add one, and when each
  key was last removed from a room, so an approval older than a removal re-admits nobody;
- whether open invite codes are still to be revoked after an eviction;
- the keeper commands a pass has started (`intents`), written before each one runs: a command the
  relay cut short, or a process that died in one, is finished and accounted for by the next pass;
- the room at which the relay rate-limited the keeper, where the next pass starts, and until
  when the keeper stays quiet so the relay's budget for its key fills again;
- receipts that carry audit records and have not reached the control plane yet.

The file is replaced whole, by rename, after each change. `locked` holds STATE_DIR for one
reconciler pass or one operator command at a time.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

VERSION = 1
FILE = "state.json"
LOCK = "lock"


class StateError(Exception):
    """STATE_DIR holds a state file this reconciler cannot read. It is never replaced by a
    fresh one: that would forget the last generation and every sealed room's owners."""


@contextlib.contextmanager
def locked(state_dir: Path) -> Iterator[None]:
    """Hold STATE_DIR: a pass and an operator's `sealed` command never interleave, and a
    second reconciler on the same directory waits."""
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(state_dir / LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)                                # closing the descriptor releases the lock


@dataclass
class State:
    path: Path
    generation: int = 0
    content_sha256: str | None = None
    managed_members: set[str] = field(default_factory=set)
    rooms: set[str] = field(default_factory=set)
    sealed: dict[str, set[str]] = field(default_factory=dict)          # room -> its pinned owners
    removed_at: dict[str, dict[str, int]] = field(default_factory=dict)  # room -> key -> unix time
    revoke_invites: bool = False
    intents: dict[str, dict[str, list[str]]] = field(default_factory=dict)  # room -> key -> [role or "", action]
    resume_room: str | None = None
    quiet_until: int = 0
    receipt_sequence: int = 0
    outbox: list[dict] = field(default_factory=list)

    @classmethod
    def load(cls, state_dir: Path) -> State:
        path = state_dir / FILE
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return cls(path=path)
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise StateError(f"cannot read {path}: {exc}") from exc
        if not isinstance(raw, dict) or raw.get("version") != VERSION:
            raise StateError(f"{path} is not a version {VERSION} reconciler state file")
        try:
            return cls(path=path, generation=int(raw["generation"]), content_sha256=raw["content_sha256"],
                       managed_members=set(raw["managed_members"]), rooms=set(raw["rooms"]),
                       sealed={room: set(owners) for room, owners in raw["sealed"].items()},
                       removed_at={room: dict(keys) for room, keys in raw["removed_at"].items()},
                       revoke_invites=raw["revoke_invites"] is True,
                       intents={room: {key: list(said) for key, said in keys.items()}
                                for room, keys in raw["intents"].items()},
                       resume_room=raw["resume_room"], quiet_until=int(raw["quiet_until"]),
                       receipt_sequence=int(raw["receipt_sequence"]), outbox=list(raw["outbox"]))
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise StateError(f"{path} is not a complete reconciler state file: {exc!r}") from exc

    def save(self) -> None:
        body = json.dumps({
            "version": VERSION, "generation": self.generation, "content_sha256": self.content_sha256,
            "managed_members": sorted(self.managed_members), "rooms": sorted(self.rooms),
            "sealed": {room: sorted(owners) for room, owners in sorted(self.sealed.items())},
            "removed_at": {room: dict(sorted(keys.items())) for room, keys in sorted(self.removed_at.items())},
            "revoke_invites": self.revoke_invites,
            "intents": {room: dict(sorted(keys.items())) for room, keys in sorted(self.intents.items())},
            "resume_room": self.resume_room, "quiet_until": self.quiet_until,
            "receipt_sequence": self.receipt_sequence, "outbox": self.outbox}, indent=1) + "\n"
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, staged = tempfile.mkstemp(dir=self.path.parent, prefix=f".{FILE}.", suffix=".part")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                os.fchmod(handle.fileno(), 0o600)
                handle.write(body)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(staged, self.path)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):    # the error that brought us here is raised
                os.unlink(staged)
            raise
