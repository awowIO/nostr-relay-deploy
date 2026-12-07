"""What wakes a room's live streams (GET /api/rooms/<slug>/stream): a post this process made
into the room, and every new message the relay delivers on the room's watch.

The watch (`Lane`) is one per room that has a stream open, however many accounts and tabs
stream it: a thread of its own holding one WebSocket to the relay (the internal Service when
RELAY_INTERNAL_URL is set), authenticated (NIP-42) as the key of an account that streams the
room, with one REQ open for the room's messages (`{"kinds": [8891], "#h": [group]}`). A message
that arrives wakes every stream of the room at once, and each reads the room once. While the
socket is up nothing else reads the room: a quiet room costs one open REQ, and no read at all.

- The socket is probed with a WebSocket ping (a control frame, which no relay counts as a
  read) whenever ROOM_STREAM_KEEPALIVE_SECONDS pass without a frame, and on Linux a ping no
  peer acknowledges within RELAY_TIMEOUT_SECONDS drops the connection (TCP_USER_TIMEOUT), so a
  relay that vanished without closing is noticed instead of waited on for ever.
- A dropped socket is dialled again as nostr-mailbox's own watcher dials (spool.
  RECONNECT_FIRST_SECONDS, doubling to RECONNECT_MAX_SECONDS). Until it is back the room is
  not live (`RoomWatch.live`), and its streams read it every ROOM_STREAM_POLL_SECONDS instead.
- Each time the subscription opens (the first time and after every drop) the room's streams
  are woken once: a message that landed before the REQ was open is read then.
- The relay refusing the key (not a member of the group any more) moves the watch to the key
  of another account streaming the room, at once; with none left, the watch ends, said in
  the log, and the room's streams read it every ROOM_STREAM_POLL_SECONDS until it is opened
  again. Any other refusal ends the watch the same way.
- When the account whose key holds the socket closes its last stream of the room while other
  accounts still stream it, the socket is dialled again with one of theirs: the gateway does
  not keep acting on the relay as an account that is no longer looking.
- The last stream of a room that closes stops its watch: the socket is shut from the event
  loop (`RelayClient.interrupt`), and the thread ends.

A post through this gateway wakes its room's streams as it returns (`RoomWatch.landed`), and
the watch then sees the same message arrive. Each is told apart by the event's id, kept for
RELAY_TIMEOUT_SECONDS (the longest a post waits for the relay's OK, so the longest the two
can be apart): the second to come wakes nothing, so a post costs each stream one read.

nostr-mailbox internals used here: `RelayClient._ws` (the connection), its `_sock` and
`_send`, and `ws._PING`: nostr-mailbox's client pings nobody, and exposes no keepalive. And
`RelayClient._verified` and `Subscription._seen`, emptied after each wake: a client keeps every
event it verified (until its next paged read, which a watch never makes) and a subscription
every id it delivered, so a watch held open for days would hold every message of its room."""
from __future__ import annotations

import asyncio
import logging
import socket
import threading
import time
from collections import OrderedDict
from collections.abc import Callable

from nostr_mailbox import spool, ws
from nostr_mailbox.errors import NostrError
from nostr_mailbox.profile import Kind
from nostr_mailbox.relay import RelayClient, RelayRejected

from .provisioning import NOT_A_MEMBER
from .store import User

log = logging.getLogger("gateway")


def room_filter(group: str) -> dict:
    """The REQ a room's watch holds open: the room's messages (nostr-mailbox's kind 8891 in the
    NIP-29 group `group`), from now on (`RelayClient.subscribe_live` asks for one stored event
    and drops it)."""
    return {"kinds": [int(Kind.MESSAGE)], "#h": [group]}


def _probe(client: RelayClient) -> None:
    """A WebSocket ping on `client`'s connection: answered by the relay's WebSocket layer, read
    by nobody, and counted against no Nostr budget."""
    conn = client._ws
    if conn is not None:
        conn._send(ws._PING, b"")


def _bound_unacknowledged(client: RelayClient, timeout_s: float) -> None:
    """On Linux, drop `client`'s connection once data it sent (a ping) stays unacknowledged
    for `timeout_s`: the relay wait in force, as long as a request waits for the relay."""
    option = getattr(socket, "TCP_USER_TIMEOUT", None)
    conn = client._ws
    if option is not None and conn is not None:
        conn._sock.setsockopt(socket.IPPROTO_TCP, option, max(1, int(timeout_s * 1000)))


class Lane:
    """One room's watch: a thread, one socket, one REQ. Created and stopped on the event loop;
    it tells the loop what happens through `RoomWatch` (`went_live`, `went_down`, `saw`)."""

    def __init__(self, hub: RoomWatch, group: str, loop: asyncio.AbstractEventLoop):
        self.hub, self.group, self.loop = hub, group, loop
        self._lock = threading.Lock()
        self._readers: OrderedDict[str, User] = OrderedDict()   # by sub, in the order they came
        self._streams: dict[str, int] = {}
        self._refused: set[str] = set()
        self._holder: str | None = None
        self._client: RelayClient | None = None
        self._stop = threading.Event()
        self._rekey = False
        self._live = False
        self.delay = spool.RECONNECT_FIRST_SECONDS
        self.ended = False
        self.thread = threading.Thread(target=self._run, name=f"room-watch {group}", daemon=True)

    # ------------------------------------------------------------ the event loop's side
    def add(self, user: User) -> None:
        with self._lock:
            self._streams[user.sub] = self._streams.get(user.sub, 0) + 1
            self._readers.setdefault(user.sub, user)

    def remove(self, user: User) -> None:
        """One stream of `user` closed. Its last one, while the socket is `user`'s and another
        account still streams the room: the socket is dialled again as that account."""
        with self._lock:
            left = self._streams.get(user.sub, 0) - 1
            if left > 0:
                self._streams[user.sub] = left
                return
            self._streams.pop(user.sub, None)
            self._readers.pop(user.sub, None)
            self._refused.discard(user.sub)
            if self._holder != user.sub or not self._readers:
                return
            self._rekey = True
            client = self._client
        if client is not None:
            client.interrupt()

    def take_readers(self, ended: Lane) -> None:
        """The accounts still streaming the room of a watch that ended, given a key again."""
        with ended._lock:
            readers, streams = OrderedDict(ended._readers), dict(ended._streams)
        with self._lock:
            self._readers.update(readers)
            self._streams.update(streams)

    def stop(self) -> None:
        with self._lock:
            self._stop.set()
            client = self._client
        if client is not None:
            client.interrupt()

    # ------------------------------------------------------------------ the thread
    def _tell(self, what: Callable, *args) -> None:
        """`what(self, *args)` on the event loop: one of the hub's `went_live`, `went_down`, `saw`."""
        try:
            self.loop.call_soon_threadsafe(what, self, *args)
        except RuntimeError:            # the loop is closed: the app is gone, and so is every stream
            log.info("room %s: the event loop closed under its watch, which stops", self.group)
            self._stop.set()

    def _down(self) -> None:
        if self._live:
            self._live = False
            self._tell(self.hub.went_down)

    def _pick(self) -> User | None:
        with self._lock:
            self._rekey = False
            user = next((u for sub, u in self._readers.items() if sub not in self._refused), None)
            self._holder = user.sub if user is not None else None
            return user

    def _run(self) -> None:
        settings = self.hub.settings
        try:
            while not self._stop.is_set():
                user = self._pick()
                if user is None:
                    log.warning("room %s: no account streaming it may read it on the relay, so nothing watches it; "
                                "its streams read it every %gs (ROOM_STREAM_POLL_SECONDS) instead", self.group,
                                settings.room_stream_poll_s)
                    return
                try:
                    self._follow(user)
                except (NostrError, OSError) as exc:
                    if self._stop.is_set():
                        return
                    self._down()
                    with self._lock:
                        rekey, self._rekey = self._rekey, False
                    if rekey:
                        continue
                    if isinstance(exc, RelayRejected) and exc.prefix in NOT_A_MEMBER:
                        with self._lock:
                            self._refused.add(user.sub)
                        log.info("room %s: the relay refused the watch's key (%s); it moves to another account's",
                                 self.group, exc)
                        continue
                    if not spool.transient(exc):
                        log.error("room %s: its watch ended (%s: %s), which dialling again would not mend; its "
                                  "streams read it every %gs (ROOM_STREAM_POLL_SECONDS) until it is opened again",
                                  self.group, type(exc).__name__, exc, settings.room_stream_poll_s, exc_info=exc)
                        return
                    log.warning("room %s: its watch dropped (%s: %s); dialling again in %gs, and until then its "
                                "streams read it every %gs (ROOM_STREAM_POLL_SECONDS)", self.group,
                                type(exc).__name__, exc, self.delay, settings.room_stream_poll_s)
                else:
                    self._down()        # stopped, or moved to another account's key
                    continue
                if self._stop.wait(self.delay):
                    return
                self.delay = min(2 * self.delay, spool.RECONNECT_MAX_SECONDS)
        finally:
            self._down()
            self.ended = True

    def _follow(self, user: User) -> None:
        """One connection as `user`'s key, until it fails (raised) or is stopped or moved to
        another key (returns)."""
        settings = self.hub.settings
        client = self.hub.dial(user)
        with self._lock:
            if self._stop.is_set() or self._rekey:
                return
            self._client = client
        try:
            client.connect()
            with self._lock:
                if self._stop.is_set() or self._rekey:
                    return
            _bound_unacknowledged(client, settings.relay_timeout_s)
            with client.subscribe_live(room_filter(self.group)) as live:
                self.delay = spool.RECONNECT_FIRST_SECONDS
                self._live = True
                self._tell(self.hub.went_live)
                while True:
                    event = live.wait(time.monotonic() + settings.room_stream_keepalive_s)
                    if event is None:
                        _probe(client)
                        continue
                    ids = [event.id]
                    while (more := live.wait(time.monotonic())) is not None:
                        ids.append(more.id)     # already here: one wake covers them
                    self._tell(self.hub.saw, ids)
                    client._verified.clear()        # a watch never re-reads what it verified
                    live._seen.clear()
        finally:
            with self._lock:
                self._client = None
            client.close()


class RoomWatch:
    """The open streams of each room, the room's watch, and what wakes them. Event-loop only,
    but for the `Lane` threads, which reach it through `loop.call_soon_threadsafe`.

    `dial(user)` is a relay client as `user`'s key, not yet connected; `changed(group)` is
    what a change of the room does (the app's: drop its cached reads, then `wrote`)."""

    def __init__(self, settings, dial: Callable[[User], RelayClient]):
        self.settings, self.dial = settings, dial
        self.changed: Callable[[str], None] = self.wrote
        self.streams: dict[str, set[asyncio.Event]] = {}
        self.lanes: dict[str, Lane] = {}
        self.live_rooms: set[str] = set()
        self.closing = False
        # Event ids of a watched room, by when they were noted (`loop.time()`): what the watch
        # saw that no post here has claimed yet, and what a post here woke that the watch has
        # not seen yet.
        self._seen: dict[str, OrderedDict[str, float]] = {}
        self._posted: dict[str, OrderedDict[str, float]] = {}

    def open(self, group: str, user: User) -> asyncio.Event:
        wake = asyncio.Event()
        self.streams.setdefault(group, set()).add(wake)
        lane = self.lanes.get(group)
        if lane is not None and not lane.ended:
            lane.add(user)
            return wake
        # The room's first stream, or one after its watch ended: a new watch, which may hold
        # the key of any account streaming the room.
        ended, lane = lane, Lane(self, group, asyncio.get_running_loop())
        if ended is not None:
            lane.take_readers(ended)
        lane.add(user)
        self.lanes[group] = lane
        lane.thread.start()
        return wake

    def close(self, group: str, wake: asyncio.Event, user: User) -> None:
        held = self.streams.get(group)
        if held is None or wake not in held:
            return
        held.discard(wake)
        lane = self.lanes.get(group)
        if lane is not None:
            lane.remove(user)
        if not held:
            del self.streams[group]
            self._unwatch(group)

    def _unwatch(self, group: str) -> None:
        lane = self.lanes.pop(group, None)
        if lane is not None:
            lane.stop()
        self.live_rooms.discard(group)
        self._seen.pop(group, None)
        self._posted.pop(group, None)

    def live(self, group: str) -> bool:
        """Whether the room's watch holds its subscription now: its streams then read it only
        when woken."""
        return group in self.live_rooms

    def wrote(self, group: str) -> None:
        held = self.streams.get(group)
        if held:
            for wake in held:
                wake.set()

    # ------------------------------------------------------------ what wakes a room
    def _note(self, book: dict[str, OrderedDict[str, float]], group: str, ids) -> None:
        now = asyncio.get_running_loop().time()
        held = book.setdefault(group, OrderedDict())
        for event_id in ids:
            held[event_id] = now
        while held and next(iter(held.values())) < now - self.settings.relay_timeout_s:
            held.popitem(last=False)

    def landed(self, group: str, ids=()) -> None:
        """Posts this process made landed in `group` as `ids`: the room changed, unless its
        watch already saw every one of them (and woke the room then)."""
        seen = self._seen.get(group, {})
        fresh = [event_id for event_id in ids if seen.pop(event_id, None) is None]
        if ids and not fresh:
            return
        if group in self.lanes:
            self._note(self._posted, group, fresh)
        self.changed(group)

    def saw(self, lane: Lane, ids: list[str]) -> None:
        """The room's watch saw `ids` arrive: the room changed, unless a post here already
        woke it for every one of them."""
        if self.lanes.get(lane.group) is not lane:
            return                      # a watch that has been stopped since
        posted = self._posted.get(lane.group, {})
        fresh = [event_id for event_id in ids if posted.pop(event_id, None) is None]
        if not fresh:
            return
        self._note(self._seen, lane.group, fresh)
        self.changed(lane.group)

    def went_live(self, lane: Lane) -> None:
        """The watch's subscription opened: what landed before it is read now, once."""
        if self.lanes.get(lane.group) is not lane:
            return
        self.live_rooms.add(lane.group)
        self.changed(lane.group)

    def went_down(self, lane: Lane) -> None:
        if self.lanes.get(lane.group) is lane:
            self.live_rooms.discard(lane.group)

    def shut(self) -> None:
        """The app is shutting down: every watch stops, and every stream ends at its next turn."""
        self.closing = True
        for group in list(self.lanes):
            self._unwatch(group)
        for held in self.streams.values():
            for wake in held:
                wake.set()
