"""nostr-mailbox's MCP tools, served for each signed-in user from that user's own home.

Every request runs nostr-mailbox's own JSON-RPC handler (`mcp.handle_rpc`) or tool call
(`mcp.call_tool`) with the keywords its HTTP server uses for a remote client: the user's
home, `local_files=False` (no argument naming a file on the gateway: `mcp.LOCAL_FILE_ARGUMENTS`
are neither offered nor accepted), and `bound_persona` (the one identity of the home; no
`persona` argument is offered, and one naming another is refused). A batch is answered one
message at a time here, never handed to nostr-mailbox whole: a batch inside a batch is refused
as an invalid request (JSON-RPC 2.0 batches hold requests, not batches), so every tool call
passes the checks below. These things are done at the edge, around nostr-mailbox:

- each tool call needs one scope of the caller's access token (`needed_scope`): `crosswire.read`
  for what only reads, `crosswire.post` for what writes into a room (an acknowledgement too: its
  note is published there), `crosswire.invite` for who is in one. Every call of a message or batch
  is checked before the first one runs, so a refused batch did nothing. `tools/list` and
  `initialize` need none: a client sees every tool, and asks for the scope one needs.
- `mailbox_join` is the gateway's own: its arguments are checked against nostr-mailbox's
  schema, and the invite is redeemed by `Provisioner.join_room`, the same typed, strict path
  the console's Join room form takes (`tokens.TokenRewriter.room_invite`): the room quota is
  checked before the invite is spent, and the room is recorded with its keeper's declaration.
  No text a client sends reaches a command line.
- a join link a user mints (`mailbox_invite`) is rewritten to the relay's public URL (a
  signed grant, as a private gateway's homes mint, signed again by the user's own key, the
  key that signed it: `tokens.TokenRewriter.outbound`). The user's key is the operator of
  every room it keeps, and nostr-mailbox refuses an operator's own acts to an MCP client
  unless its server hands them over: the gateway hands over minting alone
  (`HOSTED_OPERATOR_ACTS`), call by call, since an account has no CLI to mint from. A
  revoke and a claim ruling stay refused, and no environment is set for it, so nothing
  else this process or its children serve changes. Every invite minted this way counts
  against the account's one daily invite quota, the console's too (MAX_INVITES_PER_USER_DAY,
  `Provisioner.check_invite_quota`): it is checked before nostr-mailbox mints, under the
  account's lock, and the invite is recorded there once minted, so the console lists and
  cancels it like its own.
- an account that keeps rooms is served them as its channels (`RoomChannels`): the legacy
  `bus` (the account's own campaign bus, which nobody else reads) is left out of
  `mailbox_list`, whose `default_channel` is the account's room `main` (or its first room); a
  channel (or `mailbox_invite`'s target) left out or named `bus` is that room; and a room's
  name (`main`, `#main`) is its NIP-29 group id. `tools/list` says so, and no longer requires
  the channel. An account with no room is served as nostr-mailbox serves a home.
- every tool call runs under the user's lock, with the keyrings reconciled before and sealed
  after (`Provisioner.snapshot`), because any call that opens a room's session may sync and
  save its keyring; and the caller's credential is checked again once the lock is held
  (`authorize`), so a call queued behind another, or a later call of a long batch, acts only
  while the account is still admitted (on a public gateway: while the bearer has not
  expired). A long poll (a tool that takes `wait_seconds`, asked
  to wait) would hold the lock for its whole wait, so it runs in a disposable copy of the
  home made under the lock (`Provisioner.wait_home`): its key sync never writes the live
  ring, so it cannot roll a rotation back.

Sessions (`Mcp-Session-Id`) live in this process. One is opened by `initialize`, belongs to the
subject that opened it (and, on a private gateway, to the admission revision it was opened
under), and ends with `DELETE /mcp`, when it outlives the newest bearer that used it, or when
its account opens one more than MAX_MCP_SESSIONS_PER_USER (its least recently used session
closes). nostr-mailbox internals used here: `mcp._WRITES_LOCALLY`, `mcp._answer` (the
tool-result shape) and `mcp._check_arguments` (a tool's argument schema)."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import re
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from nostr_mailbox import mcp
from nostr_mailbox.errors import NostrError

from .admission import NotAdmitted
from .config import Settings
from .errors import ApiError
from .membership import MembershipUnavailable
from .oidc import CLOCK_LEEWAY_S, SCOPE_INVITE, SCOPE_POST, SCOPE_READ, TOOL_SCOPES
from .provisioning import DEFAULT_ROOM, PERSONA, Provisioner
from .store import QuotaExceeded, Room, User
from .tokens import RESERVED_CHANNELS

log = logging.getLogger("gateway")

JOIN, INVITE, POST, LIST = "mailbox_join", "mailbox_invite", "mailbox_post", "mailbox_list"
# The scope each tool needs. `mailbox_board` needs the one of its action: reading for the actions
# listed here, posting for every other, a new one or one it does not know included.
BOARD = "mailbox_board"
TOOL_SCOPE = {LIST: SCOPE_READ, "mailbox_watch": SCOPE_READ, "mailbox_history": SCOPE_READ,
              POST: SCOPE_POST, "mailbox_ack": SCOPE_POST, BOARD: SCOPE_POST,
              JOIN: SCOPE_INVITE, INVITE: SCOPE_INVITE, "mailbox_revoke": SCOPE_INVITE}
BOARD_READS = frozenset({"route_list", "condition_list", "claim_list", "handoff_read", "checkpoint_get"})
if set(mcp.HANDLERS) != set(TOOL_SCOPE):
    raise RuntimeError(f"nostr-mailbox's tools and TOOL_SCOPE differ: {sorted(set(mcp.HANDLERS) ^ set(TOOL_SCOPE))}. "
                       "Give each tool the scope it needs before it is served")
# The tools that act in one channel, named by their `channel` argument.
CHANNEL_TOOLS = frozenset(tool["name"] for tool in mcp.tools(local_files=False, persona=False)
                          if "channel" in tool["inputSchema"].get("properties", {}))
# The operator's own acts (nostr-mailbox's `mcp.OPERATOR_ACTIONS`) a user's MCP clients may
# take as the user's key: minting a join link into a room the user keeps. Removing a member
# and ruling on a claim stay refused, as nostr-mailbox refuses them by default.
HOSTED_OPERATOR_ACTS = frozenset({INVITE})
# The tools that can long-poll: their schema takes `wait_seconds`.
WAITING = frozenset(tool["name"] for tool in mcp.tools(local_files=False, persona=False)
                    if "wait_seconds" in tool["inputSchema"].get("properties", {}))
# The harness a browser post carries in its sealed `meta` (nostr-mailbox's own web UI
# stamps `web-ui`; this is the hosted console's).
WEB_CONSOLE = "web-console"
# What a check of the caller's credential is: it returns, or raises (ApiError) and nothing runs.
Authorize = Callable[[], None] | None
# The tools that change who is in a room or which of its invites are open: the console's cached
# access lists (GET /api/rooms/<slug>/access) are read again after one.
ACCESS_TOOLS = frozenset({JOIN, INVITE})
# The session ids this gateway gives its own clients (`new_client`, `openapi_client`,
# `console_client`): `<prefix>-<12 hex>`. A post that carries one was written here, on behalf
# of a client somewhere else.
HOSTED_SESSION = re.compile(r"^(?:hosted|openapi|web)-[0-9a-f]{12}$")


def _digest(sub: str) -> str:
    """How a subject is named in the log: never the subject itself."""
    return hashlib.sha256(sub.encode()).hexdigest()[:12]


class InsufficientScope(ApiError):
    """A tool the caller's access token was not granted the scope of."""

    def __init__(self, tool: str, scope: str, held: frozenset[str]):
        super().__init__("insufficient_scope", f"{tool} needs the scope {scope}, which this access token does not "
                         "carry. Authorize the client again with it.", status=403, scope=scope)
        self.scope, self.held = scope, held


def needed_scope(name: str, arguments) -> str:
    """The scope one call of tool `name` needs."""
    if name == BOARD and isinstance(arguments, dict):
        action = arguments.get("action")
        return SCOPE_READ if isinstance(action, str) and action in BOARD_READS else SCOPE_POST
    return TOOL_SCOPE[name]


def require_scope(name: str, arguments, scopes: frozenset[str]) -> None:
    needed = needed_scope(name, arguments)
    if needed not in scopes:
        raise InsufficientScope(name, needed, scopes)


def credential_refused(exc: ApiError) -> bool:
    """Whether `exc` refuses the caller's credential (a session or bearer that no longer
    holds, an account a private gateway no longer admits or cannot check, or a token without the
    tool's scope), not what a tool was asked."""
    return exc.status == 401 or isinstance(exc, (NotAdmitted, MembershipUnavailable, InsufficientScope))


class RoomChannels:
    """The rooms an account keeps, as the channels its MCP clients name. With no room, every
    channel is passed on as nostr-mailbox reads it. With rooms, the default room is `main`, else
    the first the account made or joined; a channel left out or named `bus` is that room; `#x`
    is the room named x (or whose group is x), refused when there is none; and `x` is the group
    x when the account keeps that group, else the room named x, else passed on as it is."""

    def __init__(self, rooms: list[Room]):
        self.rooms = [room for room in rooms if room.group_id not in RESERVED_CHANNELS]
        self.by_slug = {room.slug: room for room in self.rooms}
        self.by_group = {room.group_id: room for room in self.rooms}
        self.default = self.by_slug.get(DEFAULT_ROOM) or (self.rooms[0] if self.rooms else None)

    def resolve(self, value, field: str):
        if self.default is None:
            return value
        if value is None or value == mcp.BUS:
            return self.default.group_id
        if not isinstance(value, str):
            return value
        if value.startswith("#"):
            room = self.by_slug.get(value[1:]) or self.by_group.get(value[1:])
            if room is None:
                raise mcp.ToolError(f"there is no room {value} here; your rooms: "
                                    f"{', '.join('#' + r.slug for r in self.rooms)}", code="unknown_channel",
                                    field=field, next={"tool": LIST, "arguments": {}})
            return room.group_id
        if value in self.by_group:
            return value
        room = self.by_slug.get(value)
        return room.group_id if room is not None else value

    def arguments(self, name: str, arguments):
        """Tool `name`'s `arguments` with the room they name (or leave out) named by its group."""
        if self.default is None or (name not in CHANNEL_TOOLS and name != INVITE):
            return arguments
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return arguments                # nostr-mailbox refuses it as it is
        if name == INVITE:
            if arguments.get("scope") == "org":
                return arguments
            field = "target"
        else:
            field = "channel"
        return {**arguments, field: self.resolve(arguments.get(field), field)}

    def listing(self, payload):
        """mailbox_list's channel list, for an account that keeps rooms: no `bus` row, each
        room's row named by its `room`, and the default room as `default_channel`."""
        if (self.default is None or not isinstance(payload, dict) or "default_channel" not in payload
                or not isinstance(payload.get("channels"), list)):
            return payload
        rows = []
        for row in payload["channels"]:
            if isinstance(row, dict) and row.get("id") == mcp.BUS:
                continue
            room = self.by_group.get(row.get("id")) if isinstance(row, dict) else None
            rows.append({**row, "room": room.slug} if room is not None else row)
        shown = {k: v for k, v in payload.items() if k != "default_error"}
        return {**shown, "default_channel": self.default.group_id, "default_room": self.default.slug,
                "channels": rows}

    def catalog(self, result):
        """tools/list's result, for an account that keeps rooms: each tool's channel (and
        mailbox_invite's target) described as a room, and no longer required. The catalog
        nostr-mailbox caches is copied, never changed."""
        if self.default is None or not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return result
        said = (f"A room: its id from mailbox_list, or its name (`{self.default.slug}`, `#{self.default.slug}`). "
                f"Left out, or `bus`: your room #{self.default.slug}.")
        tools = []
        for tool in result["tools"]:
            schema = tool.get("inputSchema") or {}
            properties = schema.get("properties") or {}
            field = "target" if tool.get("name") == INVITE else "channel"
            if field not in properties:
                tools.append(tool)
                continue
            schema = {**schema, "properties": {**properties, field: {**properties[field], "description": said}}}
            if field in schema.get("required", ()):
                schema = {k: v for k, v in schema.items() if k != "required"}
                required = [name for name in tool["inputSchema"]["required"] if name != field]
                if required:
                    schema["required"] = required
            tools.append({**tool, "inputSchema": schema})
        return {**result, "tools": tools}


@dataclass(eq=False)
class McpSession:
    id: str
    sub: str
    protocol: str
    client: mcp.Client
    revision: str | None = None
    expires_at: float = 0.0             # the newest expiry of a bearer that used it
    closed: asyncio.Event = field(default_factory=asyncio.Event)


class Sessions:
    """Open MCP sessions by id. A session is visible to the subject that opened it only:
    another subject naming its id is told it does not exist. So is a session opened under an
    earlier admission revision, or one no bearer has used since the newest one that did
    expired. `cap` is the most one account holds open; it is set before the app serves."""

    def __init__(self, cap: int | None = None, *, clock=time.time):
        self.cap, self.clock = cap, clock
        self._lock = threading.Lock()
        self._open: dict[str, McpSession] = {}
        self._by_sub: dict[str, OrderedDict[str, McpSession]] = {}
        # Called (on the opening thread) when a session opens: the app's sweeper may then
        # have an earlier expiry to wait for.
        self.opened: Callable[[], None] | None = None

    def _remove(self, session: McpSession) -> None:
        """Forget `session`; the caller holds the lock and sets `closed` afterwards."""
        if self._open.get(session.id) is session:
            del self._open[session.id]
        held = self._by_sub.get(session.sub)
        if held is not None:
            held.pop(session.id, None)
            if not held:
                del self._by_sub[session.sub]

    def _expired(self, session: McpSession, now: float) -> bool:
        return session.expires_at + CLOCK_LEEWAY_S <= now

    def open(self, sub: str, protocol: str, client: mcp.Client, *, revision: str | None = None,
             expires_at: float) -> McpSession:
        if self.cap is None:
            raise RuntimeError("Sessions.cap is set when the app starts serving")
        session = McpSession(id=secrets.token_urlsafe(32), sub=sub, protocol=protocol, client=client,
                             revision=revision, expires_at=expires_at)
        now, ended = self.clock(), []
        with self._lock:
            ended += [s for s in self._open.values() if self._expired(s, now)]
            for old in ended:
                self._remove(old)
            held = self._by_sub.setdefault(sub, OrderedDict())
            held[session.id] = session
            self._open[session.id] = session
            evicted = []
            while len(held) > self.cap:
                _, old = held.popitem(last=False)
                del self._open[old.id]
                evicted.append(old)
        for old in (*ended, *evicted):
            old.closed.set()
        if self.opened is not None:
            self.opened()
        if evicted:
            log.warning("account %s opened MCP session %d while it held %d of %d (100%%, MAX_MCP_SESSIONS_PER_USER): "
                        "its %d least recently used session(s) closed", _digest(sub), self.cap + len(evicted),
                        self.cap, self.cap, len(evicted))
        return session

    def get(self, sid: str, sub: str, *, revision: str | None = None,
            expires_at: float | None = None) -> McpSession | None:
        """The session `sid` of `sub`, for a request whose bearer expires at `expires_at`:
        marked as used most recently, and kept as long as that bearer."""
        now, dead = self.clock(), None
        with self._lock:
            session = self._open.get(sid)
            if session is None or session.sub != sub:
                return None
            if self._expired(session, now) or session.revision != revision:
                self._remove(session)
                dead = session
            else:
                if expires_at is not None:
                    session.expires_at = max(session.expires_at, expires_at)
                self._by_sub[sub].move_to_end(sid)
        if dead is not None:
            dead.closed.set()
            return None
        return session

    def sweep(self) -> float | None:
        """Close every session whose newest bearer has expired, used or not: (the epoch second
        the next one expires, or None when none is open). The app runs this at each expiry, so
        an abandoned session does not hold its place until the next `open` or lookup."""
        now = self.clock()
        with self._lock:
            ended = [s for s in self._open.values() if self._expired(s, now)]
            for old in ended:
                self._remove(old)
            due = min((s.expires_at + CLOCK_LEEWAY_S for s in self._open.values()), default=None)
        for old in ended:
            old.closed.set()
        if ended:
            log.info("%d expired MCP session(s) closed", len(ended))
        return due

    def close_account(self, sub: str) -> None:
        """Close every session of `sub`: its admission was withdrawn."""
        with self._lock:
            ended = list(self._by_sub.get(sub, {}).values())
            for old in ended:
                self._remove(old)
        for old in ended:
            old.closed.set()

    def drop(self, session: McpSession) -> None:
        with self._lock:
            self._remove(session)
        session.closed.set()

    def held(self, sub: str) -> int:
        with self._lock:
            return len(self._by_sub.get(sub, ()))

    def close_all(self) -> None:
        with self._lock:
            sessions, self._open, self._by_sub = list(self._open.values()), {}, {}
        for session in sessions:
            session.closed.set()


def new_client() -> mcp.Client:
    """A connection's client, before `initialize` names it: its posts carry this session id,
    so two of the user's own MCP sessions read each other as peers, as nostr-mailbox's do."""
    return mcp.Client(name=None, session_id=f"hosted-{secrets.token_hex(6)}")


def openapi_client(sub: str) -> mcp.Client:
    """The client of `/tools/*` (an OpenAPI Action): one session per user, so the Action
    recognises its own posts from one call to the next."""
    digest = hashlib.sha256(b"crosswire-gateway/openapi/v1\x1f" + sub.encode("utf-8")).hexdigest()[:12]
    return mcp.Client(name="openapi", session_id=f"openapi-{digest}")


def console_client(sub: str) -> mcp.Client:
    """The client of the console's composer (`POST /api/rooms/<slug>/messages`): harness
    `web-console`, and one session per user, so the account's MCP sessions read what the
    browser posts as a peer's message (and the browser theirs), as two seats of one key."""
    digest = hashlib.sha256(b"crosswire-gateway/web-console/v1\x1f" + sub.encode("utf-8")).hexdigest()[:12]
    return mcp.Client(name=WEB_CONSOLE, session_id=f"web-{digest}")


class Bridge:
    def __init__(self, settings: Settings, provisioner: Provisioner):
        self.settings, self.provisioner = settings, provisioner
        self.tokens = provisioner.tokens

    def server(self, user: User, client: mcp.Client, home: Path | None = None) -> dict:
        """`mcp.call_tool`'s keywords for one call of `user`, in `home` (the user's own unless
        a long poll's disposable copy is named), handing over `HOSTED_OPERATOR_ACTS` alone."""
        return {"home_dir": str(home or self.provisioner.home_of(user.sub)), "local_files": False,
                "bound_persona": PERSONA, "client": client, "timeout_seconds": self.settings.relay_timeout_s,
                "operator_acts": HOSTED_OPERATOR_ACTS}

    @contextlib.contextmanager
    def _serialized(self, user: User, name: str, arguments, authorize: Authorize):
        """One tool call of `user`, serialized with every other change of the user's keyrings:
        under the user's lock, its credential checked once the lock is held (`authorize`), with
        the rings reconciled before and sealed after; the home to run it in. A long poll runs
        in a disposable copy of the home made under the lock (`Provisioner.wait_home`), and
        never writes the live home."""
        waits = name in WAITING and isinstance(arguments, dict) and arguments.get("wait_seconds") not in (None, 0)
        if waits:
            with self.provisioner.wait_home(user, authorize) as home:
                yield home
            return
        with self.provisioner.locked(user.sub, authorize):
            self.provisioner.snapshot(user)
            try:
                yield self.provisioner.home_of(user.sub)
            finally:
                self.provisioner.snapshot(user)

    def channels(self, user: User) -> RoomChannels:
        return RoomChannels(self.provisioner.store.rooms(user.sub))

    def _public_result(self, user: User, result: dict) -> dict:
        content = result.get("structuredContent")
        if not isinstance(content, dict) or not isinstance(content.get("join_url"), str):
            return result
        shown = {**content, "join_url": self.tokens.outbound_link(content["join_url"],
                                                                  signer=self.provisioner.signer(user))}
        return mcp._answer(shown, error=bool(result.get("isError")), results="both")

    # ------------------------------------------------------------------ mailbox_join
    def join(self, user: User, arguments, authorize: Authorize = None) -> dict:
        """`mailbox_join`, the gateway's way: the arguments checked as nostr-mailbox checks
        them for a client bound to one persona, then `Provisioner.join_room` (`authorize`
        checked once the user's lock is held). Raises
        `mcp.ToolError` for arguments, `ApiError` for an invite the gateway does not redeem
        or a quota, and what nostr-mailbox's `join` raises."""
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise mcp.InvalidArguments(f"{JOIN}: arguments must be an object")
        args = {k: v for k, v in arguments.items() if v is not None}
        named = args.pop("persona", None)
        if named not in (None, PERSONA):
            raise mcp.NotThisPersona(f"this connection was granted persona {PERSONA!r} and acts as it alone, "
                                     f"not as {named!r}", field="persona")
        args = mcp._check_arguments(JOIN, args, local_files=False, persona=False)
        room, out = self.provisioner.join_room(user.sub, args["token_or_url"], member=args.get("as_member"),
                                               authorize=authorize)
        result = {"status": "joined", "channel": room.group_id, "room": room.slug, "persona": PERSONA,
                  "org": out["campaign"]}
        for key in ("role", "held_epochs", "member", "introduced_on_bus"):
            if key in out:
                result[key] = out[key]
        return result

    def _join_result(self, user: User, arguments, authorize: Authorize) -> dict:
        """`mailbox_join` as a JSON-RPC tool result: what it says, or its refusal. A
        credential that no longer holds (`authorize`) is not a tool result: it propagates."""
        try:
            return mcp._answer(self.join(user, arguments, authorize), error=False, results="both")
        except ApiError as exc:
            if credential_refused(exc):
                raise
            detail = {k: v for k, v in exc.extra.items() if k != "field"}
            field = "token_or_url" if exc.extra.get("field") in (None, "token") else exc.extra["field"]
            return mcp._answer({"code": exc.code, "field": field, "hint": exc.message, **detail},
                               error=True, results="both")
        except (NostrError, OSError) as exc:
            return mcp._answer(mcp.failure(exc), error=True, results="both")

    # ------------------------------------------------------------------ calls
    @staticmethod
    def _check_scope(message, scopes: frozenset[str]) -> None:
        """InsufficientScope for a `tools/call` whose tool needs a scope `scopes` lacks. Anything
        that runs no tool passes, to be answered as it is."""
        params = message.get("params") if isinstance(message, dict) else None
        if not isinstance(params, dict) or message.get("method") != "tools/call":
            return
        name = params.get("name")
        if isinstance(name, str) and name in TOOL_SCOPE:
            require_scope(name, params.get("arguments"), scopes)

    def _one(self, user: User, message, client: mcp.Client, authorize: Authorize):
        if isinstance(message, list):
            # Never handed to nostr-mailbox, which would answer it as a batch of its own and
            # run its tool calls past every check of this bridge.
            return {"jsonrpc": "2.0", "id": None, "error": {
                "code": -32600, "message": "a batch inside a batch is not a JSON-RPC 2.0 request: send its messages "
                                           "in the outer batch"}}
        params = message.get("params") if isinstance(message, dict) else None
        calls = (isinstance(message, dict) and message.get("jsonrpc") == "2.0" and "id" in message
                 and message.get("method") == "tools/call" and isinstance(params, dict))
        name = params.get("name") if calls else None
        if name == JOIN:
            return {"jsonrpc": "2.0", "id": message["id"],
                    "result": self._join_result(user, params.get("arguments"), authorize)}
        if name not in mcp.HANDLERS:
            # Runs no tool: initialize, ping, tools/list, a notification, a response, an
            # unknown tool or a malformed message, each answered as nostr-mailbox answers it
            # (tools/list then says how this account's rooms are named).
            reply = mcp.handle_rpc(message, results="both", **self.server(user, client))
            if (isinstance(message, dict) and message.get("method") == "tools/list" and isinstance(reply, dict)
                    and isinstance(reply.get("result"), dict)):
                reply["result"] = self.channels(user).catalog(reply["result"])
            return reply
        channels = self.channels(user)
        try:
            arguments = channels.arguments(name, params.get("arguments"))
        except mcp.ToolError as exc:
            return {"jsonrpc": "2.0", "id": message["id"],
                    "result": mcp._answer(mcp.failure(exc), error=True, results="both")}
        if arguments is not params.get("arguments"):
            message = {**message, "params": {**params, "arguments": arguments}}
        with self._serialized(user, name, arguments, authorize) as home:
            if name == INVITE:
                try:
                    self.provisioner.check_invite_quota(user.sub)
                except QuotaExceeded as exc:
                    return {"jsonrpc": "2.0", "id": message["id"], "result": mcp._answer(
                        {"code": exc.code, "hint": exc.message, **exc.extra}, error=True, results="both")}
            reply = mcp.handle_rpc(message, results="both", **self.server(user, client, home))
            result = reply.get("result") if isinstance(reply, dict) else None
            if (name == INVITE and isinstance(result, dict) and result.get("isError") is False
                    and isinstance(result.get("structuredContent"), dict)):
                self.provisioner.record_tool_invite(user, result["structuredContent"])
        result = reply.get("result") if isinstance(reply, dict) else None
        if name == INVITE and isinstance(result, dict):
            reply["result"] = self._public_result(user, result)
        elif (name == LIST and channels.default is not None and isinstance(result, dict)
              and result.get("isError") is False and isinstance(result.get("structuredContent"), dict)):
            reply["result"] = mcp._answer(channels.listing(result["structuredContent"]), error=False, results="both")
        return reply

    def rpc(self, user: User, message, client: mcp.Client, *, scopes: frozenset[str], authorize: Authorize = None):
        """The reply to one JSON-RPC message or batch, or None when none is owed. A batch is
        answered one message at a time, in order, as `mcp.handle_rpc` answers one; a batch
        inside it is refused. `scopes` is what the caller's token was granted, checked for the
        whole batch before any of it runs; `authorize` is checked before each tool call, under the
        lock."""
        if not isinstance(message, (dict, list)) or message == []:
            return mcp.handle_rpc(message, results="both", **self.server(user, client))
        for one in message if isinstance(message, list) else [message]:
            self._check_scope(one, scopes)
        if isinstance(message, list):
            replies = [reply for reply in (self._one(user, one, client, authorize) for one in message)
                       if reply is not None]
            return replies or None
        return self._one(user, message, client, authorize)

    def tool(self, user: User, name: str, arguments: dict, client: mcp.Client, *, scopes: frozenset[str],
             authorize: Authorize = None) -> dict:
        """One tool call (`POST /tools/<name>`): what the tool says, or the exception
        nostr-mailbox raised (`mcp.failure` describes it), or `ApiError` for a token
        the gateway does not redeem, a credential `authorize` no longer admits, a tool whose scope
        `scopes` lacks or an invite past the account's daily quota (429 invite_limit)."""
        require_scope(name, arguments, scopes)
        if name == JOIN:
            return self.join(user, arguments, authorize)
        channels = self.channels(user)
        arguments = channels.arguments(name, arguments)
        with self._serialized(user, name, arguments, authorize) as home:
            if name == INVITE:
                self.provisioner.check_invite_quota(user.sub)
            payload = mcp.call_tool(name, arguments, **self.server(user, client, home))
            if name == INVITE:
                self.provisioner.record_tool_invite(user, payload)
        if name == INVITE and isinstance(payload.get("join_url"), str):
            payload = {**payload, "join_url": self.tokens.outbound_link(payload["join_url"],
                                                                        signer=self.provisioner.signer(user))}
        elif name == LIST:
            payload = channels.listing(payload)
        return payload

    def post_from_console(self, user: User, room: Room, *, body: str, to: str | None,
                          reply_to: str | None, request_id: str, authorize: Authorize = None) -> dict:
        """A message the signed-in user writes in the console, posted into `room` (one the
        caller has checked the user keeps) by nostr-mailbox's own `mailbox_post`, as the
        user's key, under `console_client`: sealed with the room's current epoch key, with
        `meta` (harness `web-console`), `to` and a `reply_to` resolved on the room. The
        same `request_id` posts once (a retry answers `duplicate`). `authorize` is checked
        once the user's lock is held. Raises what `mcp.call_tool` raises."""
        arguments = {"channel": room.group_id, "body": body, "request_id": request_id}
        if to is not None:
            arguments["to"] = [to]
        if reply_to is not None:
            arguments["reply_to"] = reply_to
        # The browser's credential is the person's own session or principal, not a client's grant.
        return self.tool(user, POST, arguments, console_client(user.sub), scopes=frozenset(TOOL_SCOPES),
                         authorize=authorize)


def hosted_session(session_id) -> bool:
    """Whether `session_id` is one this gateway gives its own MCP, OpenAPI and console clients.
    nostr-mailbox stamps such a post's `meta.machine` with the server's host name (the gateway
    pod's), not its client's: that names no machine of the account's, and is not shown."""
    return isinstance(session_id, str) and HOSTED_SESSION.fullmatch(session_id) is not None


def landed(payload) -> bool:
    """Whether a mailbox_post's payload says a new message landed: `posted`. A retry of a
    request_id already posted answers `duplicate`, and changed nothing."""
    return isinstance(payload, dict) and payload.get("status") == "posted"


def calls_any(message, names: frozenset[str]) -> bool:
    """Whether a JSON-RPC message or batch calls one of the tools `names` (whatever came of it)."""
    return any(isinstance(one, dict) and one.get("method") == "tools/call" and isinstance(one.get("params"), dict)
               and one["params"].get("name") in names
               for one in (message if isinstance(message, list) else [message]))


def posted_messages(message, reply) -> dict[str, set[str]]:
    """What a JSON-RPC message or batch posted, by channel: for each `tools/call` of
    mailbox_post whose own reply is a result that is not an error and says a message landed
    (`landed`), the channel that result says it landed in (a room's group id, however the call
    named the room, or left it out), with the id of the message (when the result names one). A
    refused or failed post changed nothing, nor did a duplicate, and a notification's outcome is
    unknown."""
    calls = message if isinstance(message, list) else [message]
    replies = reply if isinstance(reply, list) else [reply]
    keys = [json.dumps(one.get("id"), sort_keys=True) for one in calls if isinstance(one, dict) and "id" in one]
    answered = {json.dumps(r.get("id"), sort_keys=True): r for r in replies if isinstance(r, dict) and "id" in r}
    channels: dict[str, set[str]] = {}
    for one in calls:
        if not (isinstance(one, dict) and "id" in one and one.get("method") == "tools/call"):
            continue
        params = one.get("params")
        if not (isinstance(params, dict) and params.get("name") == POST):
            continue
        key = json.dumps(one["id"], sort_keys=True)
        said = answered.get(key)
        result = said.get("result") if keys.count(key) == 1 and isinstance(said, dict) else None
        content = result.get("structuredContent") if isinstance(result, dict) and result.get("isError") is False \
            else None
        if landed(content) and isinstance(content.get("channel"), str):
            ids = channels.setdefault(content["channel"], set())
            if isinstance(content.get("id"), str):
                ids.add(content["id"])
    return channels
