"""One pass of the reconciler: pull, check, apply the difference, report.

    1. Ask the control plane for the desired state, as the data plane's identity (azure.py).
    2. Check its signature against the pinned keys, that it is for this tenant and relay, that
       its generation is not older than the last one applied, and that it has not expired.
    3. Enroll the keeper's key on the relay, and the gateway's (GATEWAY_PUBKEY) in its role
       (GATEWAY_ROLE), where either is missing. Then compare the document with what the relay
       holds, and apply the difference, removals first:
         a. each listed room: created if it is new; keys the document no longer lists are
            revoked (the room rotates), and roles that take something away are applied;
         b. every key on the relay that is neither in the directory, nor the keeper's, nor the
            gateway's, nor one the gateway lists as an account of its own in good standing (its
            hosted roster), nor on this data plane's own allowlist is revoked from every other
            room this keeper keeps, then evicted from the relay, and every open invite code is
            revoked. A key the directory never listed goes like one that left it: a person who is
            removed may have let a second key in with an invite;
         c. keys the document lists are enrolled on the relay;
         d. each listed room admits its new keys and applies the roles that give something.
            A sealed room does that only for a key one of its pinned owners approved.
    4. Send a receipt.

It fails static. With no document, or one that is refused, nothing changes. A step that fails
is logged here in full, named in the receipt by a code, and tried again by the next pass; the
steps after it still run. Where a gateway runs (GATEWAY_PUBKEY), so does its hosted roster: a
pass that cannot read one evicts no key the directory never listed, since it cannot tell a
stranger from the gateway's own accounts, and says `keeper_failed` for the gateway's key. A key
the directory listed once and lists no more still leaves in that pass.

The keeper is one key under the relay's per-key budgets (relay.yaml `limits`), and one `topic
approve` or `topic revoke` is some seventy to a hundred reads. When the relay says
`rate-limited`, the keeper stops, the receipt says `rate_limited`, and the keeper stays quiet for
one whole window of those budgets (RELAY_LIMIT_WINDOW_SECONDS), so its next attempt meets a full
budget instead of spending each refill on a refusal. It then starts at the room it stopped in.
Each keeper command is written down before it runs (`State.intents`), so one the relay cut
short, or one a dying process left half done, is finished by nostr-mailbox's own `topic sync`
and accounted for by the pass that follows. The relay's admin CLI is under no such budget:
enrolling and evicting go on meanwhile.
"""
from __future__ import annotations

import contextlib
import logging
import shutil
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from nostr_mailbox.errors import NostrError
from nostr_mailbox.event import InvalidEvent, verify_event
from nostr_mailbox.groups import TopicError
from nostr_mailbox.keyring import keyring_path
from nostr_mailbox.relay import RelayInfo, RelayRejected

from . import contract
from .azure import TokenError
from .config import Settings
from .contract import ContractError, DesiredState, Room
from .control import ControlError, ControlPlane
from .relay import PERSONA, AdminError, Keeper, NcliAdmin, relay_info
from .state import State, locked

log = logging.getLogger("reconciler")
_ROLE_OF_TAG = {tag: role for role, tag in contract.ROLE_TAGS.items()}
OPENING = "opening a room"


def grants(old: str | None, new: str) -> bool:
    """Whether moving a key from role `old` to `new` hands it something it did not have: a
    place in the room, the room's keys, or the right to write. Anything else takes away."""
    if old is None or old == "write-only":
        return old != new
    return old == "read-only" and new == "read-write"


def _version(info: RelayInfo) -> str:
    """The relay's NIP-11 version, or "" for one a receipt cannot carry."""
    return info.version if contract._VERSION.fullmatch(info.version) else ""


def drift(desired: DesiredState, running: dict[str, str], info: RelayInfo) -> list[dict]:
    """Where what runs differs from the release the document names. The reconciler changes no
    image and no gate: it says so, and the customer's pipeline deploys the release."""
    out = []
    for name in contract.IMAGES:
        wanted = desired.release.images.get(name)
        if wanted is not None and wanted != running.get(name, ""):
            out.append({"field": f"release.images.{name}", "desired": wanted, "observed": running.get(name, "")})
    if desired.release.ncli_version != _version(info):
        out.append({"field": "release.ncli_version", "desired": desired.release.ncli_version,
                    "observed": _version(info)})
    for gate in contract.GATES:
        if desired.release.gates[gate] is not getattr(info, gate):
            out.append({"field": f"release.gates.{gate}", "desired": desired.release.gates[gate],
                        "observed": getattr(info, gate)})
    return out


@dataclass
class _RoomView:
    current: dict[str, str]             # key -> role, as the relay's signed events say
    sealed: bool = False
    owners: set[str] = field(default_factory=set)       # pinned in this data plane
    approved: dict[tuple[str, str], int] = field(default_factory=dict)  # (key, role) -> newest approval's time
    pending: int = 0


@dataclass
class _Pass:
    desired: DesiredState
    state: State
    now: int
    audit: list[dict] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    throttled_at: str | None = None     # the room at which the relay rate-limited the keeper
    throttled: bool = False             # no further keeper step in this pass
    refused: bool = False               # the relay rate-limited the keeper in this pass

    def did(self, action: str, **what) -> None:
        self.audit.append({"action": action, "ordered_at": self.desired.issued_at, "applied_at": self.now, **what})

    def error(self, code: str, **what) -> None:
        self.errors.append({"code": code, **what})


class Reconciler:
    def __init__(self, settings: Settings, *, control: ControlPlane, admin: NcliAdmin, keeper: Keeper,
                 info: Callable[[Settings], RelayInfo] = relay_info, clock: Callable[[], float] = time.time):
        self.settings, self.control, self.admin, self.keeper = settings, control, admin, keeper
        self.info, self.clock = info, clock

    # ------------------------------------------------------------------------ one pass
    def run_once(self) -> dict | None:
        """One pass. Returns the receipt it made, or None when no document could be fetched."""
        with locked(self.settings.state_dir):
            return self._pass(State.load(self.settings.state_dir))

    def _pass(self, state: State) -> dict | None:
        now = int(self.clock())
        try:
            raw = self.control.desired_state()
        except (ControlError, TokenError) as exc:
            log.warning("no desired state: %s. Nothing changes; the relay keeps serving its current members", exc)
            return None
        try:
            desired = contract.parse_desired_state(contract.verify(contract.loads(raw), self.settings.control_keys))
            contract.admit(desired, tenant_id=self.settings.tenant_id, relay_id=self.settings.relay_id, now=now,
                           last_generation=state.generation, last_content_sha256=state.content_sha256)
        except ContractError as exc:
            log.error("the desired state was refused (%s): %s. Nothing changes", exc.code, exc)
            return self._deliver(state, self._receipt(state, now, "refused", {"code": exc.code}, {}, [], []))
        run = _Pass(desired=desired, state=state, now=now)
        state.generation, state.content_sha256 = desired.generation, desired.content_sha256
        state.managed_members |= set(desired.members)
        state.save()
        observed = self._apply(run)
        state.resume_room = run.throttled_at
        if run.refused:
            state.quiet_until = int(self.clock()) + self.settings.limit_window_s
        status = "partial" if run.errors else "applied"
        log.info("generation %d %s: %d change(s), %d error(s)", desired.generation, status, len(run.audit),
                 len(run.errors))
        return self._deliver(state, self._receipt(state, now, status, {}, observed, run.audit, run.errors))

    # --------------------------------------------------------------------- the receipt
    def _receipt(self, state: State, now: int, status: str, refusal: dict, observed: dict, audit: list[dict],
                 errors: list[dict]) -> dict:
        state.receipt_sequence += 1
        return contract.check_receipt({
            "schema": contract.SCHEMA, "kind": contract.RECEIPT, "tenant_id": self.settings.tenant_id,
            "relay_id": self.settings.relay_id, "sequence": state.receipt_sequence, "generation": state.generation,
            "status": status, "sent_at": now, "refusal": refusal, "observed": observed, "audit": audit,
            "errors": errors})

    def _deliver(self, state: State, receipt: dict) -> dict:
        """Send the receipts still owed, oldest first, then this one. One that does not arrive
        is kept for the next pass when it carries an audit record; a receipt of health alone
        is superseded by the next one."""
        queue, sent = [*state.outbox, receipt], 0
        try:
            for item in queue:
                self.control.send_receipt(item)
                sent += 1
        except (ControlError, TokenError) as exc:
            log.warning("receipt %d did not reach the control plane: %s", queue[sent]["sequence"], exc)
        state.outbox = [item for item in queue[sent:] if item["audit"]]
        state.save()
        return receipt

    # ------------------------------------------------------------------- failure records
    @contextlib.contextmanager
    def _step(self, run: _Pass, what: str, *, room: str | None = None, pubkey: str | None = None) -> Iterator[None]:
        """One step against the relay. A failure is logged with its words and recorded by its
        code; the pass goes on to the steps that do not depend on it."""
        named = {key: value for key, value in (("room", room), ("pubkey", pubkey)) if value}
        try:
            yield
        except AdminError as exc:
            log.error("%s failed (relay admin CLI) %s: %s", what, named, exc)
            run.error("admin_failed", **named)
        except TopicError as exc:
            log.error("%s refused %s: %s", what, named, exc)
            run.error("room_not_ours", **named)
        except RelayRejected as exc:
            if exc.prefix == "rate-limited":
                run.throttled = run.refused = True
                run.throttled_at = run.throttled_at or room
                log.warning("%s: the relay rate-limited the keeper %s (%s). The keeper stays quiet for %ds, one "
                            "window of the relay's per-key budgets (relay.yaml `limits`), and goes on from here",
                            what, named, exc, self.settings.limit_window_s)
                run.error("rate_limited", **named)
            elif exc.prefix == "duplicate" and what == OPENING:
                # Another key created this group, and the relay shows a private group to its
                # members alone: `topic create` could not see it, and the relay refused a second.
                log.error("%s refused %s: the group is another keeper's (%s)", what, named, exc)
                run.error("room_not_ours", **named)
            else:
                log.error("%s failed %s: %s", what, named, exc)
                run.error("keeper_failed", **named)
        except (NostrError, OSError) as exc:
            log.error("%s failed %s: %s", what, named, exc)
            run.error("keeper_failed", **named)

    # ----------------------------------------------------------------------- applying
    def _apply(self, run: _Pass) -> dict:
        desired, state = run.desired, run.state
        try:
            info = self.info(self.settings)
        except (NostrError, OSError) as exc:
            log.error("the relay does not answer NIP-11 at %s: %s. Nothing was applied", self.settings.relay_dial_url,
                      exc)
            run.error("relay_unreachable")
            return {}
        self.keeper.prepare()
        members: set[str] | None = None
        held: dict[str, frozenset[str]] = {}
        with self._step(run, "enrolling the keeper", pubkey=self.keeper.pubkey):
            held = self.admin.member_roles()
            listed = set(held)
            if self.keeper.pubkey not in listed:
                self.admin.add(self.keeper.pubkey)
                listed.add(self.keeper.pubkey)
                run.did("relay.enroll", pubkey=self.keeper.pubkey)
            members = listed
        if members is None:                         # no admin CLI: nothing else can be read or changed
            return self._observed(run, info, None, {}, frozenset())
        self._enroll_gateway(run, members, held)

        if run.now < state.quiet_until:
            log.info("the keeper stays quiet for %ds more: the relay rate-limited it, and its budget is filling",
                     state.quiet_until - run.now)
            run.throttled, run.throttled_at = True, state.resume_room
            run.error("rate_limited")
        wanted = set(desired.members)
        kept = {self.keeper.pubkey, *self.settings.relay_allowlist}
        hosted: frozenset[str] | None = frozenset()
        if self.settings.gateway_pubkey is not None:
            kept.add(self.settings.gateway_pubkey)
            hosted = self._hosted(run)
            kept |= hosted or frozenset()
        # Keys the directory listed once and lists no more, whether or not they are still on the relay
        # (they leave every room), and every other key on it that nothing here vouches for.
        leaving = (state.managed_members | members) - wanted - kept
        if hosted is None:
            # No roster could be read: a key the directory never listed may be an account of the
            # gateway's, so none of them leaves in this pass.
            held_back = sorted((leaving & members) - state.managed_members)
            leaving &= state.managed_members
            if held_back:
                log.error("%d key(s) on the relay are in no directory and stay this pass: without the gateway's "
                          "hosted roster they cannot be told from its accounts", len(held_back))
        strangers = sorted((leaving & members) - state.managed_members)
        if strangers:
            log.warning("evicting %d key(s) that are on the relay and in no directory, and are not the keeper's, the "
                        "gateway's (GATEWAY_PUBKEY), on its hosted roster or on RELAY_ALLOWLIST: %s", len(strangers),
                        ", ".join(strangers))
        rooms = list(desired.rooms)
        start = next((index for index, room in enumerate(rooms) if room.id == state.resume_room), 0)
        rooms = rooms[start:] + rooms[:start]       # where the last pass was rate-limited, if it was
        views: dict[str, _RoomView] = {}
        for room in rooms:
            view = self._open(run, room)
            if view is not None:
                views[room.id] = view
                self._take_away(run, room, view)
        for room_id in sorted(state.rooms - {room.id for room in rooms}):
            if leaving or room_id in state.intents:
                self._remove_from_unlisted(run, room_id, leaving)

        for key in sorted(leaving & members):
            with self._step(run, "evicting a key from the relay", pubkey=key):
                state.revoke_invites = True
                state.save()
                self.admin.remove(key)
                members.discard(key)
                run.did("relay.evict", pubkey=key)
        if state.revoke_invites:
            with self._step(run, "revoking the open invite codes"):
                codes = self.admin.open_invites(run.now)
                for code in codes:
                    self.admin.revoke_invite(code)
                state.revoke_invites = False
                state.save()
                run.did("relay.invites_revoked", count=len(codes))
        if not run.errors and leaving - members:    # gone from every room and from the relay
            state.managed_members -= leaving - members
            state.save()

        for key in sorted(wanted - members):
            with self._step(run, "enrolling a key on the relay", pubkey=key):
                self.admin.add(key)
                members.add(key)
                run.did("relay.enroll", pubkey=key)
        for room in rooms:
            if room.id in views:
                self._give(run, room, views[room.id], members)
        return self._observed(run, info, members, views, hosted or frozenset())

    def _enroll_gateway(self, run: _Pass, members: set[str], held: dict[str, frozenset[str]]) -> None:
        """The gateway's key on the relay, in GATEWAY_ROLE when one is named: a relay nobody
        enrolled it on lets it publish its hosted roster and mint its accounts' invites. Through
        the admin CLI, so not held back while the keeper stays quiet. ncli's `members add`
        replaces the roles a record holds, so the gateway's others are named with it, and an
        enrolled gateway is never added again without one: with no GATEWAY_ROLE it is left as
        it is."""
        gateway, role = self.settings.gateway_pubkey, self.settings.gateway_role
        if gateway is None:
            return
        roles = held.get(gateway, frozenset())
        if gateway in members and (role is None or role in roles):
            return
        with self._step(run, "enrolling the gateway", pubkey=gateway):
            self.admin.add(gateway, roles | {role} if role else ())
            members.add(gateway)
            run.did("relay.enroll", pubkey=gateway)

    def _hosted(self, run: _Pass) -> frozenset[str] | None:
        """The keys on the gateway's hosted roster (`Keeper.hosted_keys`), or None, with the
        failure recorded for the gateway's key, when this pass cannot read one: the relay refused
        or rate-limited the keeper, the roster is not one this reconciler reads, the keeper is
        staying quiet, or the gateway has published none."""
        gateway = self.settings.gateway_pubkey
        if run.throttled:
            log.warning("the gateway's hosted roster is not read while the keeper stays quiet")
            return None
        roster: list[frozenset[str] | None] = []
        with self._step(run, "reading the gateway's hosted roster", pubkey=gateway):
            roster.append(self.keeper.hosted_keys(gateway))
        if not roster:
            return None
        if roster[0] is None:
            log.error("the gateway %s has published no hosted roster on the relay: start it with "
                      "HOSTED_KEY_ROSTER=true (gateway/README.md), or its accounts' keys cannot be told from "
                      "strangers", gateway)
            run.error("keeper_failed", pubkey=gateway)
        return roster[0]

    def _held(self, room_id: str) -> bool:
        """Whether the keeper's home holds the room: its declaration and its keyring."""
        home = self.keeper.home
        return (home / "topics" / f"{room_id}.toml").is_file() and keyring_path(home, PERSONA, room_id).is_file()

    def _roster(self, run: _Pass, room_id: str) -> dict[str, str] | None:
        """The room's keys and roles, read from the relay; None when a step failed. First the
        room is created or restored when the keeper's home lacks it, and what an earlier pass
        left half done is finished (`topic sync`) and written into this pass's audit."""
        state, current = run.state, None
        if run.throttled:
            return None
        with self._step(run, OPENING, room=room_id):
            if not self._held(room_id):
                made = self.keeper.ensure_room(room_id)
                if made["created"]:
                    run.did("room.create", room=room_id, epoch=made["epoch"])
            if room_id not in state.rooms:
                state.rooms.add(room_id)
                state.save()
            started = state.intents.get(room_id, {})
            if started:
                self.keeper.sync(room_id)
            roster = self.keeper.roles(room_id)
            for key, (role, action) in sorted(started.items()):
                if (roster.get(key) == role) if role else (key not in roster):
                    run.did(action, room=room_id, pubkey=key, epoch=self.keeper.epoch(room_id),
                            **({"role": role} if role else {}))
            if state.intents.pop(room_id, None) is not None:
                state.save()
            current = roster
        return current

    def _open(self, run: _Pass, room: Room) -> _RoomView | None:
        """A listed room as it stands, with its sealing settled and its approvals read."""
        state, current = run.state, self._roster(run, room.id)
        if current is None:
            return None
        pinned = state.sealed.get(room.id)
        if room.admission == "sealed" and pinned is None:
            pinned = set(room.owners)               # the first sealing takes the document's word
            state.sealed[room.id] = set(pinned)
            state.save()
            run.did("room.sealed", room=room.id, count=len(pinned))
        elif pinned is not None:
            # The control plane can take an owner away, never name a new one: that is done here,
            # in the data plane (`python -m reconciler sealed pin`).
            kept = pinned & set(room.owners if room.admission == "sealed" else room.roles)
            if kept != pinned:
                pinned = state.sealed[room.id] = kept
                state.save()
            if room.admission != "sealed":
                log.error("room %s is sealed here, and the document calls it standard: it stays sealed until "
                          "`python -m reconciler sealed release %s` is run in this data plane", room.id, room.id)
                run.error("sealed_downgrade_refused", room=room.id)
        view = _RoomView(current=current, sealed=pinned is not None, owners=set(pinned or ()))
        for raw in room.approvals:
            try:
                event = verify_event(raw)
                tags = event.tags
                if (event.pubkey not in view.owners or len(tags) != 2 or tags[0] != ("h", room.id)
                        or len(tags[1]) != 3 or tags[1][0] != "p" or tags[1][2] not in _ROLE_OF_TAG):
                    raise InvalidEvent("not a put-user for this room by one of its pinned owners")
            except InvalidEvent as exc:
                log.error("room %s: an approval was not taken: %s", room.id, exc)
                run.error("approval_invalid", room=room.id)
                continue
            said = (tags[1][1], _ROLE_OF_TAG[tags[1][2]])
            view.approved[said] = max(view.approved.get(said, 0), event.created_at)
        return view

    def _take_away(self, run: _Pass, room: Room, view: _RoomView) -> None:
        """Removals, and role changes that take something away. Never held back: not by a
        sealed room, not by a missing approval."""
        for key in sorted(set(view.current) - set(room.roles)):
            self._revoke(run, room.id, key, view.current)
        for key, role in sorted(room.roles.items()):
            old = view.current.get(key)
            if old is not None and old != role and not grants(old, role):
                self._put(run, room, key, role, view, "room.role")

    def _started(self, run: _Pass, room_id: str, key: str, role: str, action: str) -> None:
        """Write a keeper command down before it runs."""
        run.state.intents.setdefault(room_id, {})[key] = [role, action]
        run.state.save()

    def _finished(self, run: _Pass, room_id: str, key: str) -> None:
        started = run.state.intents.get(room_id, {})
        started.pop(key, None)
        if not started:
            run.state.intents.pop(room_id, None)
        run.state.save()

    def _revoke(self, run: _Pass, room_id: str, key: str, current: dict[str, str]) -> None:
        if run.throttled:
            return
        with self._step(run, "removing a key from a room", room=room_id, pubkey=key):
            # An approval signed before this moment re-admits nobody, whether or not the
            # command below gets as far as the relay.
            run.state.removed_at.setdefault(room_id, {})[key] = run.now
            self._started(run, room_id, key, "", "room.remove")
            said = self.keeper.revoke(room_id, key)
            del current[key]
            self._finished(run, room_id, key)
            run.did("room.remove", room=room_id, pubkey=key, epoch=said["rotated_to"])

    def _put(self, run: _Pass, room: Room, key: str, role: str, view: _RoomView, action: str) -> None:
        if run.throttled:
            return
        with self._step(run, "admitting a key or changing its role", room=room.id, pubkey=key):
            self._started(run, room.id, key, role, action)
            said = self.keeper.approve(room.id, key, role, room.history)
            view.current[key] = role
            self._finished(run, room.id, key)
            run.did(action, room=room.id, pubkey=key, role=role,
                    epoch=said.get("rotated_to") or self.keeper.epoch(room.id))

    def _remove_from_unlisted(self, run: _Pass, room_id: str, leaving: set[str]) -> None:
        """A room the document no longer lists keeps its members, except keys that leave the
        relay: those leave every room this keeper keeps."""
        current = self._roster(run, room_id)
        for key in sorted(leaving & set(current or ())):
            self._revoke(run, room_id, key, current)

    def _give(self, run: _Pass, room: Room, view: _RoomView, members: set[str]) -> None:
        """Admissions, and role changes that give something. In a sealed room each needs an
        approval for that key and role, signed by a pinned owner after the key's last removal."""
        removed = run.state.removed_at.get(room.id, {})
        for key, role in sorted(room.roles.items()):
            old = view.current.get(key)
            if old == role or not grants(old, role) or key not in members:
                continue                            # (a key not on the relay: its enrollment failed above)
            # A pinned owner needs nobody's approval: the pin is this data plane's own word.
            if view.sealed and key not in view.owners:
                approved_at = view.approved.get((key, role))
                if approved_at is None or approved_at <= removed.get(key, 0):
                    view.pending += 1
                    continue
            self._put(run, room, key, role, view, "room.admit" if old is None else "room.role")
        if view.pending and not view.owners:
            log.error("room %s is sealed and has no owner left: %d admission(s) wait until one is pinned here "
                      "(`python -m reconciler sealed pin %s <npub>`)", room.id, view.pending, room.id)
            run.error("no_owner", room=room.id)

    # ---------------------------------------------------------------------- observing
    def _observed(self, run: _Pass, info: RelayInfo, members: set[str] | None, views: dict[str, _RoomView],
                  hosted: frozenset[str]) -> dict:
        state, rooms = run.state, []
        for room in run.desired.rooms:
            view = views.get(room.id)
            if view is None:
                continue
            with self._step(run, "reading a room's epoch", room=room.id):
                rooms.append({"id": room.id, "admission": "sealed" if view.sealed else "standard",
                              "epoch": self.keeper.epoch(room.id), "members": len(view.current),
                              "pending": view.pending, "owners": len(view.owners)})
        usage = shutil.disk_usage(self.settings.state_dir)
        return {
            "release": {"images": dict(self.settings.running_images), "ncli_version": _version(info),
                        "gates": {gate: getattr(info, gate) for gate in contract.GATES}},
            "drift": drift(run.desired, self.settings.running_images, info),
            # `enrolled` is every key on the relay, the keeper's, the gateway's and the allowlist's
            # included; `managed` is how many of them the directory lists, and `hosted` how many
            # the gateway's roster does.
            "members": {} if members is None else {"enrolled": len(members),
                                                    "managed": len(members & set(run.desired.members)),
                                                    "hosted": len(members & hosted)},
            "rooms": rooms,
            "unlisted_rooms": len(state.rooms - {room.id for room in run.desired.rooms}),
            "store": {"total_bytes": usage.total, "used_bytes": usage.used},
        }
