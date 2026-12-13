"""The gateway's HTTP surface (FastAPI). Run it with
`uvicorn gateway.app:create_app --factory`, one worker: MCP sessions live in this process.

    GET  /healthz                                    {ok: true}
    GET  /.well-known/oauth-protected-resource[/mcp] RFC 9728: /mcp and who signs in for it
    GET  /auth/login                                 302 to the provider, PKCE S256 + state + nonce
                                                     (303 to <base>/ on the Console's origin, whose
                                                     sign-in is the Console's)
    GET  /auth/callback                              code → tokens → ID token checked → account
                                                     provisioned → cw_session → 302 /#relay; or
                                                     a page saying why not, with Try again
    POST /auth/logout                                cw_session cleared → 302 /#relay
    GET  /auth/logout                                a page whose button posts the logout
    GET  /api/me                                     the console's account panel; each room with
                                                     keeper, role, epoch and held_epochs; signed out,
                                                     whether new accounts are open (`signups`)
    GET  /api/thisbit-identity                       {identity}: a short-lived Thisbit host assertion
                                                     for the signed-in account, when THISBIT_IDENTITY_SECRET
                                                     and THISBIT_SITE_KEY are set (gateway/thisbit.py)
    POST /api/rooms        {slug}                    a new private room
    POST /api/rooms/join   {token}                   a room joined from another keeper's invite
                                                     (410 one its keeper cancelled, 403 one minted
                                                     for another email address)
    GET  /api/rooms/<slug>/access?sync=              who is in a room and as what; its keeper also
                                                     reads the open invites and join requests, and
                                                     with sync=1 first does its keeper's duty
    POST /api/rooms/<slug>/members/role {pubkey, role, history?}
                                                     the keeper admits a request or changes a role
    DELETE /api/rooms/<slug>/members/<pubkey>        the keeper removes a member (the room rotates, and
                                                     its streams read it again)
    POST /api/rooms/<slug>/requests/<id>/decline     the keeper declines a join request
    DELETE /api/rooms/<slug>/invites/<id>            the keeper cancels an open invite
    GET  /api/rooms/<slug>/messages?limit=           the newest messages of a room the user keeps (403
                                                     not_a_member once the relay no longer lets its
                                                     key in: its keeper removed it)
    GET  /api/rooms/<slug>/stream?limit=             the same, as Server-Sent Events: `snapshot`
                                                     at once, then again whenever it changes (a
                                                     post here, or the room's relay watch,
                                                     gateway/room_watch.py, sees one arrive)
    POST /api/rooms/<slug>/messages {body, to?, reply_to?, request_id?}
                                                     a message from the console into that room
    POST /api/membership/withdraw                    the Console's signed word that an account is no
                                                     longer a member: its admission ends, and its
                                                     sessions and streams with it (gateway/principal.py)
    POST /api/invites      {room, role?, history?, target_email?}
                                                     the keeper's single-use nm1_ CLI invite into a
                                                     room: read-write and from-now unless said, and
                                                     for one email address when target_email is set;
                                                     it counts against the one daily quota an MCP
                                                     client's mailbox_invite counts against too
    POST|GET|DELETE /mcp                             Streamable HTTP MCP, JWT bearer
    GET  /openapi.json, POST /tools/<tool>           the same tools as OpenAPI 3.1 operations

Every request but GET /healthz names one origin the gateway serves in its Host (PUBLIC_ORIGIN,
or one of LEGACY_PUBLIC_ORIGINS while clients move off it), or it is answered 421 before any route
runs; behind a tenant edge, it also carries that edge's attestation (gateway/perimeter.py). The
request then acts for that origin alone, its own origin below. On PUBLIC_ORIGIN with PUBLIC_PATH
(e.g. /wire on a company origin whose root is the Console's), every route above is under that path,
the RFC 9728 metadata is at /.well-known/oauth-protected-resource<PUBLIC_PATH>/mcp, and anything
else is 404; there the /auth routes and cookies do not exist (GET /auth/login only sends a browser on
to the hosted page at <PUBLIC_PATH>/), and a browser's credential is the Console's principal, a bearer
on /api (gateway/principal.py). With SERVE_HOSTED_CONSOLE=true the gateway serves that hosted page
itself, at <PUBLIC_PATH>, <PUBLIC_PATH>/, <PUBLIC_PATH>/join and <PUBLIC_PATH>/join/ (GET and HEAD,
gateway/hosted_console.py). Its account is keyed on the principal's
`account_id`: the first one takes over the one account a provider sign-in made with its address,
or makes one (store.Store.principal_sub). A provider bearer reaches the account its `sub` made, or
the principal-made account a principal linked it to (store.Store.bearer_sub, link_identities).

The browser routes are same-origin with the console; a POST must carry an Origin equal to
its own origin, or no Origin and `X-Crosswire-Requested-With` (which no other site can send
without a CORS preflight, which these routes never answer). A room's messages are read under
the same rule, GET included (so a browser reads the stream with fetch(), not EventSource, which
can send neither), and so is a room's access list. A room route answers only for a room whose
`owner_sub` is the session's subject; any other name is the same 404. A route that changes who
is in a room answers only for the room's keeper (403 not_keeper for a member). The MCP routes take a bearer token only,
never the cookie, and answer any origin.

What one account may hold open at once is capped, each cap stated in what it refuses:
MAX_ROOM_STREAMS_PER_USER live room streams (one more ends the account's oldest, which says
so in `event: error` `stream_replaced`), and MAX_MCP_SESSIONS_PER_USER MCP sessions and as many
GET /mcp streams (one more closes the least recently used). A stream takes its place before it
reads anything, and one that is ended while its client is not taking what it was sent is cut
off at once, so it holds nothing past the cap. An MCP session is closed when the newest bearer
that used it expires, whether or not anything asks for it again. A refused or failed post wakes
no stream and drops no cached read, nor does a retry nostr-mailbox answers `duplicate`: only a
new post that landed, into a room the account keeps, does.

Every change of an account's home or rooms waits for the account's lock, and checks the
request's credential again once it holds it (a browser session on a private gateway, a bearer
on any): a request queued behind another acts only while it is still admitted.

A private gateway (ALLOWED_EMAIL_DOMAINS or ALLOWED_EMAILS set; gateway/admission.py) admits a
person only when the provider vouches for a listed address. It checks that at each of three doors:
- /auth/callback, before anything is provisioned. A refused sign-in makes no key, takes no
  daily signup and sets no session. If the subject already has an account, its recorded email
  is cleared, which ends every session it holds.
- each read of the browser session. Its server-side session and verified address must
  still be admitted. Room reads check again before releasing their payloads.
- each bearer at /mcp and /tools/*. The token names its own origin's /mcp alone in `aud`; its own
  email must be verified and admitted, and it must be the account's recorded email. A bearer
  issued before the account's admission last changed (a withdrawal, a readmission or a new
  address: the revocation cutoff) is refused with 401, and an MCP session opened under an
  earlier admission is gone. A bearer never creates an account here: an account begins with a
  browser sign-in. With CONSOLE_MEMBERSHIP_URL set, the company's Console must also have said, at
  most membership.REVOCATION_LIMIT_S ago, that the person is still a member (gateway/membership.py):
  a no withdraws the admission, and no answer is 503.
A public gateway (neither variable set) lists nobody, and still gives an account only to a
verified email address (gateway/admission.py): /auth/callback refuses a sign-in whose ID token does
not carry `email` with `email_verified: true` before anything is provisioned, whoever it is, and a
bearer's first use makes an account under the same rule (an account that exists is reached by its
bearer as before). On either, each tool a bearer calls needs the scope mcp_bridge.needed_scope
names, or it is 403 `insufficient_scope`.

New accounts are the operator's to stop and to slow, on any gateway: SIGNUPS=closed makes none
(403 `signups_closed`), MAX_DAILY_SIGNUPS and MAX_SIGNUPS_PER_IP_DAY cap them for everyone and
per network address (429), and an account its operator suspended (`gateway.migrate suspend`) is
refused at every door, 403 `account_suspended`, from its next request on. With
HOSTED_KEY_ROSTER=true the keys of the accounts in good standing are published for the relay's
reconciler (gateway/roster.py): at start, before each enrollment, and after an admission ends.

nostr-mailbox internals used here: `mcp_http._ARGUMENT_CODES` (which tool refusals are 400) and
`mcp_http._media` (an Accept header's media types)."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from functools import partial

import anyio
import httpx
import jwt
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from jwt import PyJWKClientConnectionError
from nostr_mailbox import backend, mcp, mcp_http, origin, spool
from nostr_mailbox.errors import NostrError
from nostr_mailbox.profile import ProfileError
from nostr_mailbox.relay import RelayError, RelayRejected
from starlette.datastructures import MutableHeaders

from . import hosted_console
from .admission import NotAdmitted, suspended
from .config import Settings
from .errors import ApiError
from .mcp_bridge import (
    ACCESS_TOOLS,
    POST,
    WEB_CONSOLE,
    Bridge,
    InsufficientScope,
    Sessions,
    calls_any,
    credential_refused,
    hosted_session,
    landed,
    needed_scope,
    new_client,
    openapi_client,
    posted_messages,
)
from .membership import REVOCATION_LIMIT_S, Membership
from .oidc import (
    CLOCK_LEEWAY_S,
    IDENTITY_SCOPES,
    SCOPES_SUPPORTED,
    TOOL_SCOPES,
    SessionCodec,
    SignInError,
    Verifier,
    authorize_url,
    exchange_code,
    pkce_pair,
    same_text,
)
from .perimeter import Perimeter, ServedOrigin
from .principal import ACCOUNT_PREFIX, Principal, PrincipalRefused
from .provisioning import Provisioner, not_a_member, npub, refused_membership
from .room_watch import RoomWatch
from .store import QuotaExceeded, Room, Sealer, Store, User
from .thisbit import ASSERTION_LIFETIME_S, IdentityRefused

log = logging.getLogger("gateway")

SESSION_COOKIE, STATE_COOKIE = "cw_session", "cw_oauth"
CSRF_HEADER = "X-Crosswire-Requested-With"
RETURN_TO = "/#relay"
# Where the Console posts a withdrawal, and what that withdrawal's `aud` names under the base.
WITHDRAW_ROUTE = "/api/membership/withdraw"
SESSION_HEADER, VERSION_HEADER = "Mcp-Session-Id", "MCP-Protocol-Version"
# One request body: at most one campaign event's worth (nostr-mailbox's own frame cap).
MAX_BODY_BYTES = mcp.MAX_FRAME_BYTES
CORS = {"Access-Control-Allow-Origin": "*", "Access-Control-Expose-Headers": "Mcp-Session-Id, WWW-Authenticate"}
PREFLIGHT = {**CORS, "Access-Control-Allow-Methods": mcp_http.ALLOW_METHODS,
             "Access-Control-Allow-Headers": mcp_http.ALLOW_HEADERS}
NO_STORE = {"Cache-Control": "no-store"}
# The room stream's headers: nothing between it and the browser may cache it or hold its
# frames back (X-Accel-Buffering: nginx and the proxies that copy it buffer a response
# unless told not to).
STREAM_HEADERS = {"Cache-Control": "no-cache, no-store", "X-Accel-Buffering": "no", "Connection": "keep-alive"}
# The page a sign-in that cannot finish ends on: it runs nothing and loads nothing.
FAILED_PAGE_CSP = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
# GET /auth/logout's page: one form that posts the logout to this origin, and nothing else.
LOGOUT_PAGE_CSP = "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
# Its referrer policy. Under every other page's `no-referrer`, a browser sends a form's POST with
# `Origin: null` (Fetch: a request whose referrer policy is no-referrer serializes its origin as
# null), which `same_site` refuses. `same-origin` sends the page's origin to this origin alone.
LOGOUT_PAGE_REFERRER = "same-origin"
# Tool refusals whose repair is in the arguments (400) and the rest (422), as nostr-mailbox's
# own HTTP server answers them.
ARGUMENT_CODES = mcp_http._ARGUMENT_CODES
# The console's room feed (GET /api/rooms/<slug>/messages): how many of the newest messages
# one read returns. Unasked, nostr-mailbox's own largest page (mcp.PAGE_ROWS_MAX, 50 rows);
# at most 200, the console API's contract. A limit outside 1..200 is clamped into it.
FEED_LIMIT_DEFAULT, FEED_LIMIT_MIN, FEED_LIMIT_MAX = mcp.PAGE_ROWS_MAX, 1, 200
# The longest body the console posts: 8 KiB of UTF-8, the console API's contract, half of the
# largest event the campaign sends (profile.MAX_EVENT_BYTES, 16,384 bytes) so a body sealed
# with NIP-44 (padded, then base64's 4/3) and its meta still fits one. nostr-mailbox refuses
# an event over its own cap as well (message_too_large); both are answered 413.
MESSAGE_BODY_MAX_BYTES = 8 * 1024
# What a console post may say beside its body. `to` names one recipient: a seat, an npub, a
# harness or a session id, and the longest of those, a session id, is at most
# origin.META_MAX_CHARS characters. `reply_to` is a message id or its first 8+ hex digits
# (nostr-mailbox's REPLY_REF). `request_id` is the composer's idempotency key: 16 random
# bytes as hex, so a retried send posts once.
MESSAGE_FIELDS = frozenset({"body", "to", "reply_to", "request_id"})
REPLY_REF = backend.REPLY_REF
REQUEST_ID = re.compile(r"^[0-9a-f]{32}$")
# What POST /api/invites takes: the room, and the invite's terms (Provisioner.invite_terms).
INVITE_FIELDS = frozenset({"room", "role", "history", "target_email"})
# What POST /api/rooms/<slug>/members/role takes.
ROLE_FIELDS = frozenset({"pubkey", "role", "history"})


def _cors_route(path: str, bases: tuple[str, ...] = ()) -> bool:
    """Whether `path` is one of the routes a remote MCP client reads, under any served base path
    (the request's own path, before the perimeter takes its base off)."""
    for base in bases:
        if path.startswith(base + "/"):
            path = path[len(base):]
            break
    return path in ("/mcp", "/openapi.json") or path.startswith(("/tools/", "/.well-known/"))


# ---------------------------------------------------------------------- the room feed
def _feed_limit(raw: str | None) -> int:
    """`?limit=`: unasked FEED_LIMIT_DEFAULT; a whole number is clamped into
    FEED_LIMIT_MIN..FEED_LIMIT_MAX; anything else is refused."""
    if raw is None or not raw.strip():
        return FEED_LIMIT_DEFAULT
    try:
        asked = int(raw) if re.fullmatch(r"-?[0-9]+", raw.strip()) else None
    except ValueError:                      # more digits than Python converts
        asked = None
    if asked is None:
        raise ApiError("invalid_argument", f"limit is a whole number of messages, {FEED_LIMIT_MIN} to "
                       f"{FEED_LIMIT_MAX}.", status=400, field="limit")
    return max(FEED_LIMIT_MIN, min(FEED_LIMIT_MAX, asked))


def _sync_flag(raw: str | None) -> bool:
    """GET /access's `?sync=`: 1 does the keeper's duty first, 0 or nothing reads only."""
    if raw is None or raw == "0":
        return False
    if raw == "1":
        return True
    raise ApiError("invalid_argument", "sync is 1 (the keeper's read first admits members who redeemed its invites "
                   "and hands members the epochs they are owed) or 0.", status=400, field="sync")


def _text(value, field: str) -> str:
    """`value` as text that UTF-8 can carry: JSON admits a lone surrogate, which no relay does."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ApiError("invalid_argument", f"{field} is not valid Unicode text.", status=400, field=field) from exc
    return value


def _console_message(said) -> dict:
    """The console's post, checked whole before anything is signed: `post_from_console`'s
    keywords. Refusals are 400, and 413 for a body over MESSAGE_BODY_MAX_BYTES."""
    if not isinstance(said, dict):
        raise ApiError("invalid_argument", "Send one JSON object: {body, to?, reply_to?}.", status=400)
    if set(said) - MESSAGE_FIELDS:
        raise ApiError("unknown_argument", f"A message takes only {', '.join(sorted(MESSAGE_FIELDS))}.",
                       status=400)
    body = said.get("body")
    if not isinstance(body, str) or not body.strip():
        raise ApiError("invalid_argument", "Write a message first: body is a non-empty string.", status=400,
                       field="body")
    size = len(_text(body, "body").encode("utf-8"))
    if size > MESSAGE_BODY_MAX_BYTES:
        raise ApiError("message_too_large", f"The message is {size:,} bytes of UTF-8, "
                       f"{100 * size / MESSAGE_BODY_MAX_BYTES:.0f}% of the {MESSAGE_BODY_MAX_BYTES:,}-byte cap. "
                       "Shorten it, or post a link to where the text is kept.", status=413, field="body",
                       bytes=size, cap=MESSAGE_BODY_MAX_BYTES)
    to = said.get("to")
    if to is not None:
        if not isinstance(to, str):
            raise ApiError("invalid_argument", "to names one recipient: a seat, an npub, a harness or a session.",
                           status=400, field="to")
        try:
            (to,) = backend.normalize_to([_text(to, "to")])
        except ProfileError as exc:
            raise ApiError("invalid_argument", f"to: {exc}.", status=400, field="to") from exc
        if len(to) > origin.META_MAX_CHARS:
            raise ApiError("invalid_argument", f"to is {len(to)} characters; the longest name it can match, a "
                           f"session id, is at most {origin.META_MAX_CHARS}.", status=400, field="to")
    reply_to = said.get("reply_to")
    if reply_to is not None and not (isinstance(reply_to, str) and REPLY_REF.fullmatch(reply_to)):
        raise ApiError("invalid_argument", "reply_to is a message id, or its first 8 or more hex digits.",
                       status=400, field="reply_to")
    request_id = said.get("request_id")
    if request_id is None:
        request_id = secrets.token_hex(16)
    elif not (isinstance(request_id, str) and REQUEST_ID.fullmatch(request_id)):
        raise ApiError("invalid_argument", "request_id is 32 lowercase hex digits (16 random bytes).",
                       status=400, field="request_id")
    return {"body": body, "to": to, "reply_to": reply_to, "request_id": request_id}


def _meta(message: dict) -> dict:
    """A message's `meta` as the console shows it: nostr-mailbox's keys, but no `machine` on a
    post this gateway made for a client elsewhere (`hosted_session`), where nostr-mailbox
    stamped the gateway pod's own host name."""
    meta = message.get("meta") or {}
    hosted = hosted_session(meta.get("session_id"))
    return {key: meta[key] for key in origin.META_KEYS if key in meta and not (hosted and key == "machine")}


def _feed_row(message: dict, own: str) -> dict:
    """One message of `read bus` (nostr-mailbox's `Message.to_dict`) as the console shows it.
    `urgency` is what the reader should treat it as (nostr-mailbox's `effective_urgency`:
    the author's, else what its kind and addressing imply), and `action` says it asks for
    one. `mine`: signed by the account's own key, from any of its harnesses."""
    urgency = backend.Message(body=message["body"], kind=message["kind"], to=message.get("to") or (),
                              reply_to=message.get("reply_to"),
                              urgency=message.get("urgency")).effective_urgency
    return {"id": message["id"], "created_at": message["created_at"], "at_iso": message["at_iso"],
            "pubkey": message["author"], "npub": npub(message["author"]), "mine": message["author"] == own,
            "meta": _meta(message), "kind": message["kind"], "subject": message.get("subject") or "",
            "body": message["body"],
            "urgency": urgency, "action": urgency != "fyi", "to": list(message.get("to") or []),
            "reply_to": message.get("reply_to"), "refs": list(message.get("refs") or [])}


def _senders(messages: list[dict], own: str) -> list[dict]:
    """Who has written in the room: one row per key and harness (a key without `meta` is
    one row with harness None), most recent first, with its machines (none for posts this
    gateway made, `_meta`), how many sessions, how many messages it wrote in the whole journal
    read (`messages`, and the same as `message_count`), and when it last wrote."""
    seats: dict[tuple, dict] = {}
    for message in messages:
        meta = _meta(message)
        key = (message["author"], meta.get("harness"))
        seat = seats.setdefault(key, {"pubkey": key[0], "npub": npub(key[0]), "mine": key[0] == own,
                                      "harness": key[1], "machines": set(), "sessions": set(), "messages": 0,
                                      "last_at": message["created_at"]})
        seat["messages"] += 1
        seat["last_at"] = max(seat["last_at"], message["created_at"])
        if meta.get("machine"):
            seat["machines"].add(meta["machine"])
        if meta.get("session_id"):
            seat["sessions"].add(meta["session_id"])
    return [{**seat, "machines": sorted(seat["machines"]), "sessions": len(seat["sessions"]),
             "message_count": seat["messages"], "last_at_iso": backend.iso(seat["last_at"])}
            for seat in sorted(seats.values(), key=lambda s: s["last_at"], reverse=True)]


def _feed(room: Room, read: dict, limit: int, own: str) -> dict:
    """The body of GET /api/rooms/<slug>/messages, and of each `snapshot` its stream sends."""
    messages = read.get("messages") or []
    return {"room": room.slug, "group_id": room.group_id, "limit": limit, "total": len(messages),
            "messages": [_feed_row(m, own) for m in messages[-limit:]],
            "senders": _senders(messages, own), "rejected": len(read.get("rejected") or [])}


def _render(payload: dict) -> str:
    """`payload` as JSONResponse renders it: one line (JSON escapes every newline in a
    string), so it is one SSE `data:` field."""
    return json.dumps(payload, ensure_ascii=False, allow_nan=False, indent=None, separators=(",", ":"))


async def _first(timeout: float | None, *events: asyncio.Event) -> bool:
    """Wait until one of `events` is set or `timeout` seconds pass: whether one was set."""
    waiters = [asyncio.ensure_future(event.wait()) for event in events]
    try:
        done, _ = await asyncio.wait(waiters, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for waiter in waiters:
            waiter.cancel()
    return bool(done)


async def _done_first(task: asyncio.Future, event: asyncio.Event) -> bool:
    """Wait for `task` unless `event` is set first: whether `task` finished (its result or
    exception is then ready). When `event` wins, `task` is cancelled (a wait on a shielded
    shared read: the read itself goes on) and nothing of it is waited for or left unretrieved."""
    if task.done():
        return True
    gate = asyncio.ensure_future(event.wait())
    try:
        await asyncio.wait({task, gate}, return_when=asyncio.FIRST_COMPLETED)
    except BaseException:
        task.cancel()
        raise
    finally:
        gate.cancel()
    if task.done():
        return True
    task.cancel()
    task.add_done_callback(lambda t: t.cancelled() or t.exception())
    return False


async def _said(*frames: bytes):
    for frame in frames:
        yield frame


def _digest(sub: str) -> str:
    """How a subject is named in the log: never the subject itself."""
    return hashlib.sha256(sub.encode()).hexdigest()[:12]


class StreamSlot:
    """One live event stream of an account: `end` is set to end it, and `why` then says why.
    `evicted` is set when a newer stream of the account took its place."""

    def __init__(self, sub: str, end: asyncio.Event):
        self.sub, self.end, self.why = sub, end, None
        self.evicted = asyncio.Event()


class StreamSlots:
    """The live event streams of each account, at most `cap` at once. One more ends the
    account's oldest: the newest is the one its person is looking at. Event-loop only."""

    def __init__(self, what: str, setting: str):
        self.what, self.setting, self.cap = what, setting, None
        self.held: dict[str, list[StreamSlot]] = {}

    def take(self, sub: str, end: asyncio.Event) -> StreamSlot:
        if self.cap is None:
            raise RuntimeError("StreamSlots.cap is set when the app starts serving")
        slot = StreamSlot(sub, end)
        held = self.held.setdefault(sub, [])
        held.append(slot)
        while len(held) > self.cap:
            old = held.pop(0)
            old.why = (f"This account holds {self.cap} of {self.cap} live {self.what} (100%, {self.setting}), and a "
                       "newer one opened, so this one, the oldest, was closed.")
            old.evicted.set()
            old.end.set()
            log.warning("account %s opened a %s while it held %d of %d (100%%, %s): its oldest one is closed",
                        _digest(sub), self.what.rstrip("s"), self.cap, self.cap, self.setting)
        return slot

    def give(self, slot: StreamSlot) -> None:
        held = self.held.get(slot.sub)
        if held is not None and slot in held:
            held.remove(slot)
            if not held:
                del self.held[slot.sub]


class _EventStream(StreamingResponse):
    """An event stream that runs `done` however it ends: the client gone, the stream over, its
    task cancelled (a server that stops waiting for open streams), or its `slot` evicted while
    a frame is stuck on its way to a client that is not reading. An evicted stream whose client
    reads is told why (its frames say `stream_replaced`) and ends; one whose send is blocked
    then, or blocks afterwards, is cut off at once: its connection closes, and its watcher and
    the frame it held go with it, instead of waiting for a client that may never read again."""

    def __init__(self, frames, done, headers: dict = STREAM_HEADERS, *, slot: StreamSlot | None = None):
        super().__init__(frames, media_type="text/event-stream", headers=headers)
        self._done, self._slot = done, slot

    async def __call__(self, scope, receive, send):
        try:
            if self._slot is None:
                await super().__call__(scope, receive, send)
            else:
                await self._cut_off_when_evicted(scope, receive, send)
        finally:
            self._done()

    async def _cut_off_when_evicted(self, scope, receive, send) -> None:
        slot, blocked, began = self._slot, False, asyncio.Event()

        async def tracked(message):
            # The ASGI server's send returns at once unless the client's socket is full: a
            # send this stream is still inside when another task runs is a blocked one.
            nonlocal blocked
            blocked = True
            began.set()
            try:
                await send(message)
            finally:
                blocked = False

        async with anyio.create_task_group() as group:
            async def cut_off():
                await slot.evicted.wait()
                while True:
                    await asyncio.sleep(0)      # a send that does not block is over by now
                    if blocked:
                        break
                    began.clear()
                    await began.wait()
                log.warning("an event stream of account %s was replaced while its client was not reading what it "
                            "was sent: its connection is closed", _digest(slot.sub))
                group.cancel_scope.cancel()

            group.start_soon(cut_off)
            await super().__call__(scope, receive, tracked)
            group.cancel_scope.cancel()


class _Headers:
    """The headers every response carries unless it sets its own: nosniff, no referrer, and
    CORS on the routes a remote MCP client reads. A plain ASGI middleware: an event stream's
    sends reach the server as they are, so a blocked one is seen as blocked (`_EventStream`)."""

    def __init__(self, app, *, bases: tuple[str, ...] = ()):
        self.app, self.bases = app, bases

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        cors = _cors_route(scope["path"], self.bases)

        async def stamped(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("X-Content-Type-Options", "nosniff")
                headers.setdefault("Referrer-Policy", "no-referrer")
                if cors:
                    for name, value in CORS.items():
                        headers.setdefault(name, value)
            await send(message)

        await self.app(scope, receive, stamped)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    store = Store(settings.data_dir / "gateway.db", Sealer(settings.key_encryption_key))
    provisioner = Provisioner(settings, store)
    verifier = Verifier(settings)
    codec = SessionCodec(settings.session_secret)
    sessions = Sessions()
    room_slots = StreamSlots("room streams", "MAX_ROOM_STREAMS_PER_USER")
    mcp_slots = StreamSlots("GET /mcp streams", "MAX_MCP_SESSIONS_PER_USER")
    bridge = Bridge(settings, provisioner)
    membership = Membership(settings.membership) if settings.membership is not None else None
    ready: set[str] = set()         # subjects whose home this process has written
    roster = provisioner.roster     # None unless HOSTED_KEY_ROSTER=true
    watch = RoomWatch(settings, provisioner.dial)
    admission = settings.admission
    host_cookies = admission.restricted and settings.secure_cookies
    session_cookie = "__Host-cw_session" if host_cookies else SESSION_COOKIE
    state_cookie = "__Host-cw_oauth" if host_cookies else STATE_COOKIE
    state_path = "/" if host_cookies else "/auth"

    async def keep_roster(stale: asyncio.Event) -> None:
        """Publish the hosted roster (gateway/roster.py) whenever it is marked stale: at start, and
        after an admission ended. One that cannot be published is logged whole and tried again
        after nostr-mailbox's own longest redial wait, until it is."""
        while True:
            await stale.wait()
            stale.clear()
            try:
                await blocking(roster.publish)
            except (NostrError, OSError, ApiError) as exc:
                log.error("the hosted roster was not published (%s: %s): the reconciler keeps the last one the relay "
                          "holds. Tried again in %d s", type(exc).__name__, exc, spool.RECONNECT_MAX_SECONDS,
                          exc_info=exc)
                await asyncio.sleep(spool.RECONNECT_MAX_SECONDS)
                stale.set()

    async def sweep_sessions(opened: asyncio.Event) -> None:
        """Close each MCP session when the newest bearer that used it expires: wait for the
        soonest expiry (or a newly opened session, which may expire sooner), then sweep."""
        while True:
            opened.clear()
            due = sessions.sweep()
            await _first(None if due is None else max(0.0, due - time.time()), opened)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        store.migrate()
        settings.homes_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        left = provisioner.clear_waits()
        if left:
            log.warning("removed %d disposable long-poll home(s) a stopped gateway left in %s", left, settings.homes_dir)
        # MCP calls run on a thread pool of their own, as large as anyio's default one: a
        # mailbox_watch may wait up to mcp.WAIT_MAX_SECONDS holding its thread, and the
        # browser routes (on the default pool) must not queue behind such waits.
        app.state.mcp_threads = anyio.CapacityLimiter(
            anyio.to_thread.current_default_thread_limiter().total_tokens)
        # An account holds at most as many MCP sessions (and GET /mcp streams) as MCP calls
        # the gateway can run at once, unless MAX_MCP_SESSIONS_PER_USER says otherwise.
        sessions.cap = mcp_slots.cap = (settings.max_mcp_sessions_per_user
                                        or int(app.state.mcp_threads.total_tokens))
        room_slots.cap = settings.room_streams_per_user
        log.info("per account: %d live room streams (MAX_ROOM_STREAMS_PER_USER), %d MCP sessions and GET /mcp "
                 "streams (MAX_MCP_SESSIONS_PER_USER); homes in %s", room_slots.cap, sessions.cap, settings.homes_dir)
        if settings.thisbit is not None:
            log.info("Thisbit host identity on: GET /api/thisbit-identity signs the signed-in account for site %s "
                     "(aud %s), each identity for at most %d s and never past its session", settings.thisbit.site_key,
                     settings.thisbit.site_id or "unset", ASSERTION_LIFETIME_S)
        if membership is not None:
            log.info("bearers are held to company membership: %s is asked, and a yes holds for %d s",
                     settings.membership.url, REVOCATION_LIMIT_S)
        if settings.legacy_unscoped_clients:
            log.warning("LEGACY_UNSCOPED_CLIENTS: %d provider client(s) run every tool with a token that carries no "
                        "tool scope. Take each off the list once it has been authorized again with %s",
                        len(settings.legacy_unscoped_clients), ", ".join(TOOL_SCOPES))
        if not settings.signups_open:
            log.warning("SIGNUPS=closed: no new account is made here, whoever signs in. Accounts that exist carry on")
        if settings.max_signups_per_ip_day is not None:
            log.info("one network address (an IPv4 address, an IPv6 /64) makes at most %d account(s) a UTC day "
                     "(MAX_SIGNUPS_PER_IP_DAY), counted by the client address uvicorn reports: it takes a proxy's "
                     "X-Forwarded-For only from FORWARDED_ALLOW_IPS (%s). Behind a proxy that is not listed there, "
                     "every sign-in counts as the proxy's one address", settings.max_signups_per_ip_day,
                     os.environ.get("FORWARDED_ALLOW_IPS") or "unset: loopback alone")
        elif not admission.restricted:
            log.warning("this public gateway counts no signups per network address (MAX_SIGNUPS_PER_IP_DAY is unset): "
                        "MAX_DAILY_SIGNUPS (%d a day, for everyone together) is its only signup limit",
                        settings.max_daily_signups)
        loop, opened = asyncio.get_running_loop(), asyncio.Event()
        app.state.loop = loop
        sessions.opened = partial(loop.call_soon_threadsafe, opened.set)
        sweeper = loop.create_task(sweep_sessions(opened))
        roster_task = None
        if roster is not None:
            stale = asyncio.Event()
            roster.stale = partial(loop.call_soon_threadsafe, stale.set)
            stale.set()                         # what the relay holds may predate this process
            roster_task = loop.create_task(keep_roster(stale))
            log.info("HOSTED_KEY_ROSTER: the keys of the accounts in good standing are published as %s for the "
                     "relay's reconciler to keep (its GATEWAY_PUBKEY)", npub(provisioner.gateway_signer.pubkey))
        # What every post this process signs for an account carries in its `meta`: never this
        # pod's host name (config.HOSTED_META_KEYS). nostr-mailbox reads it from the process
        # environment at each post; it is put back as it was when the app stops.
        meta_keys_before = os.environ.get(origin.META_KEYS_ENV)
        os.environ[origin.META_KEYS_ENV] = ",".join(settings.meta_keys)
        try:
            async with httpx.AsyncClient() as client:
                app.state.http = client
                yield
        finally:
            sweeper.cancel()
            sessions.opened = None
            if roster_task is not None:
                roster_task.cancel()
                roster.stale = None
            if meta_keys_before is None:
                os.environ.pop(origin.META_KEYS_ENV, None)
            else:
                os.environ[origin.META_KEYS_ENV] = meta_keys_before
        watch.shut()
        sessions.close_all()
        if membership is not None:
            membership.close()

    app = FastAPI(title="Crosswire signup gateway", lifespan=lifespan,
                  openapi_url=None, docs_url=None, redoc_url=None)
    app.state.settings, app.state.store, app.state.provisioner = settings, store, provisioner
    app.state.room_watch, app.state.membership = watch, membership
    app.state.sessions, app.state.room_slots, app.state.mcp_slots = sessions, room_slots, mcp_slots

    # ------------------------------------------------------------------ helpers
    async def blocking(fn, *args, **kwargs):
        return await anyio.to_thread.run_sync(partial(fn, *args, **kwargs))

    async def mcp_blocking(request, fn, *args):
        """`fn(*args)` on the MCP thread pool. The bearer is checked before it runs and again
        by `fn` once the account's lock is held (`authorize`), before each tool call of a batch:
        on a private gateway, everything `check_bearer_access` checks; on a public one, that it
        has not expired and its account is not suspended, so a call queued behind the lock or late
        in a batch never acts after its bearer did."""
        authorize = partial(check_bearer_access if admission.restricted else check_bearer_public, request)

        def dispatch():
            authorize()
            return fn(*args, authorize=authorize)
        return await anyio.to_thread.run_sync(dispatch, limiter=app.state.mcp_threads)

    # Outermost last: _Headers stamps the perimeter's own refusals (421, 403) too.
    app.add_middleware(Perimeter, origins=settings.served_origins, policy=settings.ingress,
                       leeway=CLOCK_LEEWAY_S)
    app.add_middleware(_Headers, bases=tuple(o.path for o in settings.served_origins if o.path))

    @app.exception_handler(ApiError)
    async def refused(request: Request, exc: ApiError):
        if exc.code == "unauthorized" and exc.status == 401:
            return challenge(request, exc.message, invalid=True)
        if isinstance(exc, InsufficientScope):
            return step_up(request, exc)
        return JSONResponse(exc.payload(), status_code=exc.status, headers=NO_STORE)

    @app.exception_handler(NostrError)
    async def mailbox_failed(request: Request, exc: NostrError):
        """A nostr-mailbox command that failed under /api: logged whole, and answered with
        what went wrong (502 when it was the relay)."""
        log.error("%s %s: nostr-mailbox failed: %s", request.method, request.url.path, exc, exc_info=exc)
        relay = isinstance(exc, RelayError)
        return JSONResponse({"error": "relay_unavailable" if relay else "refused", "message": str(exc)},
                            status_code=502 if relay else 422, headers=NO_STORE)

    async def read_json(request: Request, *, empty_ok: bool = False):
        """The request's JSON body, or None for an empty one where `empty_ok`. A body over
        MAX_BODY_BYTES is refused before it is read whole."""
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > MAX_BODY_BYTES:
            raise ApiError("body_too_large", f"A {int(declared):,}-byte body is "
                           f"{100 * int(declared) / MAX_BODY_BYTES:.0f}% of the {MAX_BODY_BYTES:,}-byte cap.",
                           status=413)
        raw, size = [], 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > MAX_BODY_BYTES:
                raise ApiError("body_too_large", f"The body passed the {MAX_BODY_BYTES:,}-byte cap.", status=413)
            raw.append(chunk)
        body = b"".join(raw)
        if admission.restricted:
            await recheck(request)
        if not body and empty_ok:
            return None
        kind = request.headers.get("content-type", "").partition(";")[0].strip().lower()
        if kind != "application/json":
            raise ApiError("unsupported_media_type", f"Send JSON (Content-Type: application/json), not "
                           f"{kind or 'no type'}.", status=415)
        try:
            return json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise ApiError("invalid_json", f"The body is not JSON: {exc}", status=400) from exc

    def here(request: Request) -> str:
        """The served origin this request's Host names (gateway/perimeter.py set it)."""
        return request.state.origin

    def base(request: Request) -> str:
        """Where this gateway's routes are on the request's origin: the origin, or the origin and
        its base path (PUBLIC_PATH) on PUBLIC_ORIGIN."""
        return request.state.base

    def served(request: Request) -> ServedOrigin:
        return request.state.served

    def embedded(request: Request) -> bool:
        """The request is on the origin whose root is the Console's (it has a base path): its
        browser signs in with the Console's principal, and the gateway sets no cookie there."""
        return bool(served(request).path)

    def cookie_routes_only(request: Request) -> None:
        if embedded(request):
            raise ApiError("not_found", f"Sign-in on {here(request)} is the Console's: the gateway takes its "
                           "principal there and runs no sign-in of its own.", status=404)

    def same_site(request: Request) -> None:
        """The request comes from a page of its own origin: a page of another of this gateway's
        origins is another site too."""
        origin = request.headers.get("origin")
        if origin is not None and origin != here(request):
            raise ApiError("cross_site", "This request came from another site.", status=403)
        if origin is None and request.headers.get(CSRF_HEADER) is None:
            raise ApiError("cross_site", f"Send the request from the console (Origin {here(request)} "
                           f"or {CSRF_HEADER}).", status=403)

    def cookie(response: Response, name: str, value: str, *, max_age: int, path: str) -> None:
        response.set_cookie(name, value, max_age=max_age, path=path, httponly=True, samesite="lax",
                            secure=settings.secure_cookies)

    def forget(response: Response, name: str, path: str) -> None:
        response.delete_cookie(name, path=path, httponly=True, samesite="lax", secure=settings.secure_cookies)

    subject = _digest

    def signup_source(request: Request) -> str | None:
        """Which network a new account's sign-in came from, for MAX_SIGNUPS_PER_IP_DAY: a keyed
        digest (HMAC under SESSION_SECRET) of the client's IPv4 address, or of its IPv6 /64, the
        one subnet an IPv6 site is given (RFC 6177), so neither the address nor anything that
        leads back to it is kept. None when no per-address limit is set. The address is the one
        uvicorn reports as the client: a proxy's X-Forwarded-For counts only from
        FORWARDED_ALLOW_IPS, uvicorn's own setting."""
        if settings.max_signups_per_ip_day is None:
            return None
        host = request.client.host if request.client is not None else None
        try:
            address = ipaddress.ip_address(host or "")
        except ValueError as exc:
            log.error("%s %s: MAX_SIGNUPS_PER_IP_DAY is set, and this request names no client address (%r): no "
                      "account is made for it", request.method, request.url.path, host)
            raise ApiError("client_address_unknown", "This relay counts new accounts per network address, and could "
                           "not tell which one this sign-in came from. No account was made.", status=500) from exc
        if address.version == 6 and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        network = (str(address) if address.version == 4
                   else str(ipaddress.ip_network((address, 64), strict=False).network_address) + "/64")
        return hmac.new(settings.session_secret, b"crosswire-gateway/signup-source/v1\x1f" + network.encode("ascii"),
                        hashlib.sha256).hexdigest()[:32]

    def admission_ended(sub: str) -> None:
        """The account `sub` lost its admission (a refused sign-in, an address the allowlists no
        longer admit, the Console's withdrawal). With a hosted roster its key leaves the roster, so
        the relay's reconciler evicts it, and its relay membership is forgotten here, so a later
        admission enrolls it again. Blocking: SQLite."""
        if roster is not None:
            store.forget_membership(sub)
            roster.changed()

    def session_admitted(session: dict, user: User) -> bool:
        """A private gateway's session holds while the address it was admitted with is still
        admitted and is still the account's recorded email. A cookie from before the gateway
        went private names no address, so it no longer holds."""
        said = session.get("email")
        try:
            address = admission.admit(said if isinstance(said, str) else None, verified=True)
        except NotAdmitted as exc:
            log.info("session of %s refused: %s", subject(user.sub), exc.code)
            return False
        if not admission.same_address(address, user.email):
            log.info("session of %s refused: the account's recorded email is no longer the one it was "
                     "admitted with", subject(user.sub))
            return False
        return True

    def principal_of(request: Request) -> Principal | None:
        """The request's Console principal (gateway/principal.py), or None when it sends none. One
        that does not hold for this origin's base is 401 `principal_invalid`: the page asks the
        Console for a new one."""
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            return None
        try:
            return settings.principal.verify(token.strip(), audience=base(request), leeway=CLOCK_LEEWAY_S,
                                             container_id=settings.ingress.container_id if settings.ingress else None)
        except PrincipalRefused as exc:
            log.info("%s %s: %s", request.method, request.url.path, exc)
            raise ApiError("principal_invalid", f"{exc}. Ask the Console for a new principal.", status=401) from exc

    def principal_user(request: Request) -> User | None:
        """The account the request's principal is, while it holds: verified, its address still
        admitted, and the account's admission active at that address. Read-only; None otherwise.
        Blocking: SQLite."""
        try:
            principal = principal_of(request)
        except ApiError:
            return None
        if principal is None:
            return None
        sub = store.account_sub(principal.account_id)
        user = None if sub is None else store.private_user(sub)
        if user is None:
            return None
        try:
            address = admission.admit(principal.email, verified=principal.email_verified)
        except NotAdmitted:
            return None
        return user if admission.same_address(address, user.email) else None

    def principal_enter(request: Request) -> User:
        """The account the request's principal is, made or brought up to date: the first principal
        for a Console account takes over the one account a provider sign-in made with its address,
        or makes a new one (`console:<account_id>`), and every principal records the address it
        vouches for as the account's admission. An address the allowlists refuse withdraws the
        account's admission, as a refused sign-in does. Blocking: SQLite and the relay."""
        principal = principal_of(request)
        if principal is None:
            raise ApiError("signed_out", f"Send the Console's principal for {base(request)} as a bearer.", status=401)
        now = time.time()
        try:
            address = admission.admit(principal.email, verified=principal.email_verified)
        except NotAdmitted:
            known = store.account_sub(principal.account_id)
            if known is not None:
                store.begin_admission(known, None, secrets.token_urlsafe(16), now, now, settings.oauth_state_ttl_s)
                admission_ended(known)
            log.info("principal of Console account %s refused by the allowlists", principal.account_id)
            raise
        sub = store.principal_sub(principal.account_id, address, made_prefix=ACCOUNT_PREFIX)
        fresh = sub is None
        if fresh:
            sub = principal.sub

        def holds() -> None:
            if principal.expires_at + CLOCK_LEEWAY_S <= time.time():
                raise ApiError("signed_out", "The Console principal expired while it waited its turn.", status=401)

        # The earliest this principal can have been signed, the Console's clock a tick ahead or not.
        issued_from = principal.issued_at - CLOCK_LEEWAY_S
        withdrawn = ApiError("principal_invalid", "The Console withdrew this account after it signed this principal. "
                             "Ask the Console for a new one.", status=401)
        if store.principal_stale(sub, issued_from):         # before anything is made for it
            raise withdrawn
        known = store.user(sub)
        if known is not None and known.suspended_at is not None:
            raise suspended()

        def admit() -> None:
            if store.admit_principal(sub, address, secrets.token_urlsafe(16), fresh=fresh and known is None, now=now,
                                     issued_from=issued_from) is None:
                raise withdrawn

        def provision() -> None:
            provisioner.ensure_user_provisioned(sub, address, principal.name, record_login=False, authorize=holds,
                                                source=signup_source(request) if known is None else None)
            if fresh:
                store.claim_account(sub, principal.account_id)
            log.info("Console account %s %s", principal.account_id,
                     "made its account" if fresh else "finished the account it took over")

        if known is None:
            # A new account: made first (its key is on the hosted roster from the moment it has
            # one), then admitted.
            provision()
            admit()
        else:
            if not fresh and known.account_id is None and known.joined_relay_at is not None:
                raise RuntimeError(f"the account {subject(sub)} was found for a principal but names no Console account")
            # An account that exists is admitted before its key is enrolled (again): the hosted
            # roster lists an admitted account's key, and an enrollment the roster does not cover
            # would be evicted by the relay's reconciler.
            admit()
            if known.joined_relay_at is None:
                provision()
        if principal.identities is not None:
            store.link_identities(settings.oidc_issuer, sub, [subject for issuer, subject in principal.identities
                                                              if issuer == settings.oidc_issuer], now=now)
        if principal.name and (known is None or known.name != principal.name):
            store.touch_login(sub, None, principal.name, now)
        user = store.private_user(sub)
        if user is None:
            raise ApiError("signed_out", "This account is not admitted. Sign in to the Console again.", status=401)
        return user

    def session_user(request: Request) -> User | None:
        """The account the request's browser session names, while that session holds (on a
        private gateway: its server-side session and its admission) at the origin it was issued
        for. A session from before sessions named their origin was issued at PUBLIC_ORIGIN, the
        one origin there was. On the Console's origin the session is the request's principal
        (`principal_user`). Blocking: SQLite."""
        if embedded(request):
            return principal_user(request)
        session = codec.decode(request.cookies.get(session_cookie), now=time.time())
        if session is None or not isinstance(session.get("sub"), str):
            return None
        if session.get("origin", settings.public_origin) != here(request):
            return None
        if admission.restricted:
            if not isinstance(session.get("sid"), str):
                return None
            user = store.private_user(session["sub"], session["sid"])
        else:
            user = store.user(session["sub"])
        if user is None or user.joined_relay_at is None or user.suspended_at is not None:
            return None
        if session["exp"] <= time.time():
            return None
        if admission.restricted and not session_admitted(session, user):
            return None
        return user

    async def signed_in(request: Request) -> User | None:
        return await blocking(session_user, request)

    def browser_authorize(request: Request):
        """What a browser route's change checks once the account's lock is held: that its
        session still holds (on a private gateway, also its admission; on a public one, that
        its cookie has not expired), so a change queued behind the lock never runs after it."""

        def authorize() -> None:
            if session_user(request) is None:
                raise ApiError("signed_out", "This session is no longer admitted. Sign in again.", status=401)
        return authorize

    async def member(request: Request) -> User:
        same_site(request)
        if embedded(request):
            return await blocking(principal_enter, request)
        user = await signed_in(request)
        if user is None:
            raise ApiError("signed_out", "Sign in first.", status=401, login_url="/auth/login")
        return user

    def issued_after_cutoff(claims, user: User) -> bool:
        """Whether a private gateway's bearer was issued after the account's revocation cutoff
        (`admission_cutoff`, set when its admission was withdrawn, granted again or moved to
        another address). `iat` has whole-second resolution and the provider's clock may run
        up to CLOCK_LEEWAY_S ahead, so a token is after the cutoff only from the first whole
        second past it plus that leeway: one issued in the cutoff's own second is refused."""
        if user.admission_cutoff <= 0:
            return True
        return claims.issued_at is not None and claims.issued_at >= math.ceil(user.admission_cutoff) + CLOCK_LEEWAY_S

    def check_bearer_expiry(request: Request) -> None:
        if request.state.bearer_claims.expires_at + CLOCK_LEEWAY_S <= time.time():
            raise ApiError("unauthorized", "The bearer token expired.", status=401)

    def check_bearer_public(request: Request) -> None:
        """What a public gateway checks of a bearer again once its account's lock is held: that it
        has not expired, and that its account was not suspended meanwhile. Blocking: SQLite."""
        check_bearer_expiry(request)
        user = store.user(request.state.bearer_sub)
        if user is not None and user.suspended_at is not None:
            raise suspended()

    def end_open(sub: str) -> None:
        """End what the account `sub` holds open: its MCP sessions and streams, and its room streams,
        which wake, find no admission and say signed_out. Event loop only."""
        sessions.close_account(sub)
        for slots in (room_slots, mcp_slots):
            for slot in slots.held.get(sub, ()):
                slot.end.set()

    def withdraw(sub: str) -> None:
        """The Console says the account `sub` is no longer a member: its admission ends now, the
        bearers and principals issued so far stay refused, and what it holds open closes. Blocking."""
        now = time.time()
        store.begin_admission(sub, None, secrets.token_urlsafe(16), now, now, settings.oauth_state_ttl_s,
                              by_console=True)
        admission_ended(sub)
        if membership is not None:
            membership.forget(sub)
        app.state.loop.call_soon_threadsafe(end_open, sub)
        log.info("account %s withdrawn: the Console says it is no longer a member", subject(sub))

    def check_membership(claims, user: User) -> None:
        """Whether the company's Console still counts the bearer's person as a member, when there is
        one to ask (CONSOLE_MEMBERSHIP_URL). A no withdraws the account. Blocking."""
        if membership is None or membership.holds(user.sub, issuer=settings.oidc_issuer, subject=claims.sub,
                                                  account_id=user.account_id):
            return
        withdraw(user.sub)
        raise NotAdmitted("not_a_member", "The company's Console says this account is not a member of the company.")

    def check_bearer_access(request: Request) -> None:
        claims = request.state.bearer_claims
        user = store.private_user(request.state.bearer_sub)
        check_bearer_expiry(request)
        if user is None or user.admission_revision != request.state.admission_revision:
            raise NotAdmitted("sign_in_required", "This account's admission changed. Sign in again.")
        if not issued_after_cutoff(claims, user):
            raise ApiError("unauthorized", "The bearer token was issued before this account's admission last "
                           "changed. Get a new access token.", status=401)
        check_membership(claims, user)

    async def recheck(request: Request) -> None:
        """Check the original credential again after waiting for a body or private data."""
        if hasattr(request.state, "bearer_claims"):
            await blocking(check_bearer_access, request)
        elif await signed_in(request) is None:
            raise ApiError("signed_out", "This session is no longer admitted. Sign in again.", status=401)

    # ------------------------------------------------------------------ health, discovery
    @app.get("/healthz")
    async def healthz():
        return {"ok": True}

    def resource_metadata(request: Request) -> JSONResponse:
        """RFC 9728: the resource is the MCP endpoint of the origin asked, the one a client that
        fetched this document connects to."""
        return JSONResponse({"resource": settings.mcp_url_at(base(request)),
                             "authorization_servers": [settings.oidc_issuer],
                             "scopes_supported": SCOPES_SUPPORTED, "bearer_methods_supported": ["header"]})

    app.get("/.well-known/oauth-protected-resource")(resource_metadata)
    app.get("/.well-known/oauth-protected-resource/mcp")(resource_metadata)

    @app.options("/.well-known/{rest:path}")
    @app.options("/mcp")
    @app.options("/openapi.json")
    @app.options("/tools/{name}")
    async def preflight():
        return Response(status_code=204, headers=PREFLIGHT)

    # ------------------------------------------------------------------ the hosted page
    if settings.serve_hosted_console:
        # Assembled once, here: a missing or broken template stops the process at start.
        page = hosted_console.hosted_page(settings.public_path, settings.relay_public_url)
        log.info("serving the hosted page at %s, %s/, %s/join and %s/join/ on %s, asking the Console for its "
                 "principal at %s", *[settings.public_path] * 4, settings.public_origin, hosted_console.PRINCIPAL_URL)

        async def hosted(request: Request):
            """The hosted page, on the origin whose base path it lives under; elsewhere (a legacy
            origin, served at its root) there is none."""
            if not embedded(request):
                raise ApiError("not_found", f"The hosted page is at {settings.public_base}/.", status=404)
            return Response(page.html, media_type="text/html; charset=utf-8", headers=page.headers)

        for route in hosted_console.ROUTES:
            app.add_api_route(route, hosted, methods=["GET", "HEAD"], include_in_schema=False)

    # ------------------------------------------------------------------ browser sign-in
    @app.get("/auth/login")
    async def login(request: Request):
        """A sign-in at the origin asked: the provider returns to that origin's /auth/callback,
        where the state cookie this sets (host-only) is sent back. On the Console's origin the
        sign-in is the Console's: a browser that comes here (an old link, a bookmark, a client that
        names `<base>/auth/login`) is sent to the hosted page at `<base>/`, which takes it to the
        Console's sign-in and back. That sets no cookie and starts nothing here."""
        if embedded(request):
            return RedirectResponse(f"{base(request)}/", status_code=303, headers=NO_STORE)
        now = time.time()
        state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        verifier_text, challenge = pkce_pair()
        await blocking(store.put_state, state, verifier_text, nonce, RETURN_TO, now, settings.oauth_state_ttl_s)
        response = RedirectResponse(authorize_url(settings, base=base(request), state=state, nonce=nonce,
                                                  challenge=challenge),
                                    status_code=302, headers=NO_STORE)
        # The state is also bound to this browser: a callback carrying another browser's
        # state (a login CSRF) finds no matching cookie.
        ttl = int(settings.oauth_state_ttl_s)
        cookie(response, state_cookie, codec.encode({"state": state, "exp": int(now) + ttl}),
               max_age=ttl, path=state_path)
        return response

    def failed(status: int, text: str) -> HTMLResponse:
        """A sign-in that cannot finish: logged, and said on a page of its own with the way to
        start again and the way back to the console. Every word on it is escaped text, and
        its policy lets it run and load nothing."""
        # %r: one log line, whatever the provider's error_description holds.
        log.warning("sign-in did not finish (HTTP %s): %r", status, text)
        page = ('<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
                '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
                '<meta name="color-scheme" content="light dark">\n<title>Sign-in did not finish</title>\n'
                '</head>\n<body>\n<main>\n<h1>Sign-in did not finish</h1>\n'
                f'<p id="auth-error" role="alert">{html.escape(text)}</p>\n'
                f'<p><a href="/auth/login">Try again</a> · <a href="{RETURN_TO}">Back to the console</a></p>\n'
                '</main>\n</body>\n</html>\n')
        return HTMLResponse(page, status_code=status, headers={**NO_STORE, "Content-Security-Policy": FAILED_PAGE_CSP})

    @app.get("/auth/callback")
    async def callback(request: Request):
        cookie_routes_only(request)
        query, now = request.query_params, time.time()
        state, code = query.get("state"), query.get("code")
        bound = codec.decode(request.cookies.get(state_cookie), now=now)
        # The callback belongs to a sign-in this browser started: the state the provider
        # returns is the one the browser's own cookie holds.
        ours = bool(state) and bound is not None and same_text(str(bound.get("state", "")), state)
        if "error" in query:
            # The provider ended the sign-in (the person declined, or a policy refused the
            # request). Ours: that sign-in is over, so its state goes, here and in the browser.
            if ours:
                await blocking(store.take_state, state, now, settings.oauth_state_ttl_s)
            response = failed(400, f"Sign-in did not complete: {query.get('error')}"
                              + (f" ({query.get('error_description')})" if query.get("error_description") else ""))
            if ours:
                forget(response, state_cookie, state_path)
            return response
        if not code or not ours:
            return failed(400, "This sign-in is stale or was started in another browser.")
        flow = await blocking(store.take_state, state, now, settings.oauth_state_ttl_s)
        if flow is None:
            return failed(400, "This sign-in is stale or was already used.")
        try:
            tokens = await exchange_code(settings, app.state.http, base=base(request), code=code,
                                         verifier=flow["verifier"])
            claims = await blocking(verifier.id_token, tokens["id_token"], nonce=flow["nonce"])
        except SignInError as exc:
            return failed(502, str(exc))
        except jwt.InvalidTokenError as exc:
            return failed(400, f"The sign-in provider's ID token was refused: {exc}")
        except (httpx.HTTPError, PyJWKClientConnectionError) as exc:
            # The provider's token endpoint or its keys could not be reached: an outage, logged
            # whole, and said to the person instead of a bare 500.
            log.error("sign-in could not reach the provider at %s: %s", settings.oidc_base, exc, exc_info=exc)
            return failed(502, f"The sign-in provider could not be reached ({type(exc).__name__}). "
                               "Try again in a minute.")
        revision = None
        try:
            admitted = admission.admit(claims.email, verified=claims.email_verified)
        except NotAdmitted as exc:
            # Refused before anything is provisioned: a sign-in without a verified address makes
            # no account on any gateway, public or private. On a private one, an account this
            # subject already holds loses its recorded email, so the sessions it holds elsewhere
            # end too.
            if admission.restricted:
                await blocking(store.begin_admission, claims.sub, None, state, flow["created_at"],
                               time.time(), settings.oauth_state_ttl_s)
                await blocking(admission_ended, claims.sub)
            log.info("sign-in of %s refused: %s", subject(claims.sub), exc.code)
            response = failed(exc.status, exc.message)
            forget(response, state_cookie, state_path)
            forget(response, session_cookie, "/")
            return response
        if admission.restricted:
            revision = await blocking(store.begin_admission, claims.sub, admitted, state, flow["created_at"],
                                      time.time(), settings.oauth_state_ttl_s)
            if revision is None:
                return failed(403, "This sign-in has been superseded. Sign in again.")

        def sign_in_holds() -> None:
            # Checked once the account's lock is held: a sign-in that waited behind another
            # request until its ID token expired provisions nothing.
            if claims.expires_at + CLOCK_LEEWAY_S <= time.time():
                raise ApiError("signed_out", "This sign-in expired while it waited its turn. Sign in again.",
                               status=401)

        try:
            # Only a new account is counted against its network address.
            source = signup_source(request) if await blocking(store.user, claims.sub) is None else None
            user = await blocking(provisioner.ensure_user_provisioned, claims.sub,
                                  None if admission.restricted else claims.email, claims.name,
                                  record_login=not admission.restricted, authorize=sign_in_holds, source=source)
        except QuotaExceeded as exc:
            log.warning("sign-in of %s made no account: %s (%s of %s)", subject(claims.sub), exc.code, exc.used,
                        exc.limit)
            return failed(exc.status, exc.message)
        except ApiError as exc:
            log.log(logging.ERROR if exc.status >= 500 else logging.WARNING,
                    "provisioning after sign-in was refused (%s): %s", exc.code, exc.message)
            return failed(exc.status, exc.message)
        except NostrError as exc:
            log.error("provisioning after sign-in failed: %s", exc, exc_info=exc)
            return failed(502 if isinstance(exc, RelayError) else 422,
                          f"You are signed in, but your relay account could not be set up: {exc}")
        # The session lasts as long as the provider says this sign-in holds: the ID token's exp.
        # It holds at the origin it was issued for alone. A private gateway's session also names
        # the address it was admitted with.
        session = {"sub": user.sub, "exp": claims.expires_at, "origin": here(request)}
        if admission.restricted:
            sid = secrets.token_urlsafe(32)
            if not await blocking(store.finish_admission, user.sub, revision, claims.email, claims.name,
                                  sid, claims.expires_at, time.time()):
                return failed(403, "This sign-in expired or was superseded. Sign in again.")
            session.update(email=admitted, sid=sid)
        ready.add(user.sub)
        log.info("signed in %s (%s)", subject(user.sub), npub(user.pubkey))
        response = RedirectResponse(flow["return_to"], status_code=302, headers=NO_STORE)
        cookie(response, session_cookie, codec.encode(session), max_age=max(0, claims.expires_at - int(now)), path="/")
        forget(response, state_cookie, state_path)
        return response

    @app.post("/auth/logout")
    async def logout(request: Request):
        """Sign-out is a same-origin POST only: a cross-site page can navigate a browser to a
        GET with its Lax cookie, and that must not end its session."""
        cookie_routes_only(request)
        same_site(request)
        response = RedirectResponse(RETURN_TO, status_code=302, headers=NO_STORE)
        if admission.restricted:
            session = codec.decode(request.cookies.get(session_cookie), now=time.time())
            if session and isinstance(session.get("sid"), str) and isinstance(session.get("sub"), str):
                await blocking(store.end_session, session["sub"], session["sid"])
        forget(response, session_cookie, "/")
        return response

    @app.get("/auth/logout")
    async def logout_page(request: Request):
        """A page that asks: its one button posts the sign-out to this origin. Visiting it
        signs nobody out. It runs no script and loads nothing."""
        cookie_routes_only(request)
        page = ('<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
                '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
                '<meta name="color-scheme" content="light dark">\n<title>Sign out</title>\n'
                '</head>\n<body>\n<main>\n<h1>Sign out</h1>\n'
                '<form method="post" action="/auth/logout"><button type="submit">Sign out</button></form>\n'
                f'<p><a href="{RETURN_TO}">Back to the console</a></p>\n'
                '</main>\n</body>\n</html>\n')
        return HTMLResponse(page, headers={**NO_STORE, "Content-Security-Policy": LOGOUT_PAGE_CSP,
                                           "Referrer-Policy": LOGOUT_PAGE_REFERRER})

    # ------------------------------------------------------------------ the console's API
    # What a signed-out console is told of new accounts: "open", or "closed" (SIGNUPS=closed).
    signups = "open" if settings.signups_open else "closed"

    def me_payload(user: User, *, principal: bool) -> dict:
        rooms = store.rooms(user.sub)
        return {"enabled": True, "authenticated": True, "relay_url": settings.relay_public_url,
                "mcp_url": settings.mcp_url, **({"principal": True} if principal else {"logout_url": "/auth/logout"}),
                "user": {"email": user.email, "name": user.name, "npub": npub(user.pubkey), "pubkey": user.pubkey},
                "rooms": [provisioner.room_summary(r) for r in rooms],
                "quotas": provisioner.quotas(user.sub).to_dict()}

    @app.get("/api/me")
    async def me(request: Request):
        """The console's account panel. On the Console's origin, a request with no principal is
        answered `{authenticated: false, principal: true}` (the page asks the Console for one), one
        whose principal does not hold is 401 `principal_invalid`, one whose address is not admitted
        403, and a first principal for a Console account makes or takes over its account here."""
        if embedded(request):
            if principal_of(request) is None:
                return JSONResponse({"enabled": True, "authenticated": False, "principal": True,
                                     "relay_url": settings.relay_public_url, "mcp_url": settings.mcp_url,
                                     "signups": signups}, headers=NO_STORE)
            user = await blocking(principal_enter, request)
            await home_ready(user)
            return JSONResponse(await blocking(me_payload, user, principal=True), headers=NO_STORE)
        user = await signed_in(request)
        if user is not None:
            payload = await blocking(me_payload, user, principal=False)
            if not admission.restricted or await signed_in(request) is not None:
                return JSONResponse(payload, headers=NO_STORE)
        response = JSONResponse({"enabled": True, "authenticated": False, "login_url": "/auth/login",
                                 "relay_url": settings.relay_public_url, "mcp_url": settings.mcp_url,
                                 "signups": signups}, headers=NO_STORE)
        if request.cookies.get(session_cookie):
            forget(response, session_cookie, "/")
        return response

    def credential_expiry(request: Request) -> int | None:
        """When the request's browser credential stops vouching for its account: the Console
        principal's `exp` on the Console's origin, else the session cookie's (the ID token's)."""
        if embedded(request):
            held = principal_of(request)
            return None if held is None else held.expires_at
        session = codec.decode(request.cookies.get(session_cookie), now=time.time())
        return session["exp"] if session is not None else None

    @app.get("/api/thisbit-identity")
    async def thisbit_identity(request: Request):
        """The browser's account as a Thisbit signed-in reviewer (gateway/thisbit.py): `{identity}`,
        a short-lived HS256 assertion a Thisbit widget reads from its page's `data-identity-url` and
        joins with. The account is the one the request's own credential names, checked as every
        browser read is: the session cookie (on a private gateway, its admission too), or on the
        Console's origin the principal. A GET without the console's request header, since the widget
        sends none; a request a browser marks as from another site (Sec-Fetch-Site) is refused, the
        answer is never cached and no other site may embed it. 404 while the route is off, 401
        signed out, 422 for an account Thisbit would refuse (no usable name)."""
        if settings.thisbit is None:
            raise ApiError("not_found", f"Thisbit review is off on {here(request)}: this gateway signs no Thisbit "
                           "identity without THISBIT_IDENTITY_SECRET and THISBIT_SITE_KEY.", status=404)
        fetch_site = request.headers.get("sec-fetch-site")
        if fetch_site is not None and fetch_site not in ("same-origin", "none"):
            raise ApiError("cross_site", "A Thisbit identity is handed to pages of this origin only.", status=403)
        user = await signed_in(request)
        expires = await blocking(credential_expiry, request) if user is not None else None
        if user is None or expires is None:
            raise ApiError("signed_out", "Sign in first: Thisbit enrolls the person signed in here.", status=401)
        now = int(time.time())
        try:
            assertion, exp = settings.thisbit.sign(npub=npub(user.pubkey), name=user.name, email=user.email,
                                                   verified_email=admission.restricted, now=now, expires_at=expires)
        except IdentityRefused as exc:
            log.info("Thisbit identity of %s refused: %s", subject(user.sub), exc)
            raise ApiError("identity_refused", str(exc), status=422) from exc
        log.info("Thisbit identity signed for %s, %d s (site %s)", subject(user.sub), exp - now, settings.thisbit.site_key)
        return JSONResponse({"identity": assertion},
                            headers={**NO_STORE, "Cross-Origin-Resource-Policy": "same-origin"})

    @app.post("/api/rooms", status_code=201)
    async def rooms(request: Request):
        user = await member(request)
        body = await read_json(request)
        slug = body.get("slug") if isinstance(body, dict) else None
        try:
            room = await blocking(provisioner.create_room, user.sub, slug, authorize=browser_authorize(request))
        finally:
            access_changed()
        log.info("room %s created", room.group_id)
        return JSONResponse({"room": {"slug": room.slug, "group_id": room.group_id, "created_at": room.created_at},
                             "quotas": (await blocking(provisioner.quotas, user.sub)).to_dict()},
                            status_code=201, headers=NO_STORE)

    @app.post("/api/rooms/join", status_code=201)
    async def join_room(request: Request):
        user = await member(request)
        body = await read_json(request)
        if not (isinstance(body, dict) and len(body) == 1 and set(body) <= {"token", "token_or_url"}):
            raise ApiError("invalid_argument", "Send one JSON object: {token}, the room invite link or nm1_ token.",
                           status=400, field="token")
        try:
            room, _ = await blocking(provisioner.join_room, user.sub, next(iter(body.values())),
                                     authorize=browser_authorize(request))
        finally:
            access_changed()
        log.info("room %s joined", room.group_id)
        return JSONResponse({"room": {"slug": room.slug, "group_id": room.group_id, "created_at": room.created_at},
                             "quotas": (await blocking(provisioner.quotas, user.sub)).to_dict()},
                            status_code=201, headers=NO_STORE)

    @app.post("/api/invites", status_code=201)
    async def invites(request: Request):
        user = await member(request)
        body = await read_json(request)
        if not isinstance(body, dict):
            raise ApiError("invalid_argument", "Send one JSON object: {room, role?, history?, target_email?}.",
                           status=400)
        if set(body) - INVITE_FIELDS:
            raise ApiError("unknown_argument", f"An invite takes only {', '.join(sorted(INVITE_FIELDS))}; "
                           f"{', '.join(sorted(set(body) - INVITE_FIELDS))} is not one of them, and nothing was "
                           "minted.", status=400)
        try:
            minted = await blocking(provisioner.mint_cli_invite, user.sub, body.get("room"), role=body.get("role"),
                                    history=body.get("history"), target_email=body.get("target_email"),
                                    authorize=browser_authorize(request))
        finally:
            access_changed()
        if admission.restricted:
            await recheck(request)
        log.info("CLI invite minted into %s (%s, %s%s)", minted["group_id"], minted["role"], minted["history"],
                 ", for one address" if minted["target_email"] else "")
        return JSONResponse(minted, status_code=201, headers=NO_STORE)

    @app.post(WITHDRAW_ROUTE)
    async def membership_withdraw(request: Request):
        """The Console's withdrawal of an account (principal.Withdrawal), a signed bearer and no body:
        the account it names, and every account its listed identities reach. One the gateway does not
        know is recorded too, so a principal signed for it before now makes no account. Doing it twice
        is doing it once."""
        if settings.principal is None or not embedded(request):
            raise ApiError("not_found", f"No Console signs accounts in on {here(request)}.", status=404)
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        try:
            if scheme.lower() != "bearer" or not token.strip():
                raise PrincipalRefused("send the Console's signed withdrawal as a bearer")
            said = settings.principal.withdrawal(
                token.strip(), audience=base(request) + WITHDRAW_ROUTE, leeway=CLOCK_LEEWAY_S,
                container_id=settings.ingress.container_id if settings.ingress else None)
        except PrincipalRefused as exc:
            log.warning("%s %s: a withdrawal was refused: %s", request.method, request.url.path, exc)
            raise ApiError("withdrawal_invalid", f"{exc}.", status=401) from exc

        def withdraw_all() -> None:
            subs = {store.account_sub(said.account_id) or ACCOUNT_PREFIX + said.account_id}
            subs |= {store.bearer_sub(issuer, subject, made_prefix=ACCOUNT_PREFIX)
                     for issuer, subject in said.identities if issuer == settings.oidc_issuer}
            for sub in subs - {None}:
                withdraw(sub)
        await blocking(withdraw_all)
        return JSONResponse({"withdrawn": True}, headers=NO_STORE)

    # ------------------------------------------------------------------ who is in a room
    # GET /access is read once for every request of the account that asks while it is under
    # way, and what it read is kept for `cache_ttl` (the room feed's own): tabs that open the
    # room's members together, or a console that renders twice, cost the relay one read. Any
    # change of a room through this gateway (`access_changed`) drops every kept access list and
    # every read under way, so the next request reads again. A read asked to sync (`?sync=1`)
    # is never answered from what is kept, and shares only a read that syncs too.
    type AccessKey = tuple[str, str, str | None]
    access_reading: dict[tuple[AccessKey, bool], asyncio.Task] = {}
    access_kept: dict[AccessKey, tuple[float, dict]] = {}
    # How long a read of a room is reused: the journal for a stream's first snapshot, an access
    # list for the next request. Well under the fallback poll, so a stream without its watch
    # never reads its own stale copy.
    cache_ttl = min(4.0, settings.room_stream_poll_s / 2.0)

    def access_changed() -> None:
        access_kept.clear()
        access_reading.clear()          # a read begun before the change is neither kept nor shared

    def expire_access(key: AccessKey, deadline: float) -> None:
        hit = access_kept.get(key)
        if hit is not None and hit[0] == deadline:
            del access_kept[key]

    async def access_list(user: User, room: Room, request: Request, *, sync: bool) -> dict:
        key: AccessKey = (room.group_id, user.sub, user.admission_revision)
        loop = asyncio.get_running_loop()
        hit = access_kept.get(key)
        if not sync and hit is not None and loop.time() < hit[0]:
            return hit[1]
        flight = (key, sync)
        held = access_reading.get(flight)
        if held is None:
            held = loop.create_task(blocking(provisioner.room_access, user, room, sync=sync,
                                             authorize=browser_authorize(request)))
            access_reading[flight] = held

            def done(task):
                ok = not task.cancelled() and task.exception() is None
                if access_reading.get(flight) is task:
                    del access_reading[flight]
                    if ok:
                        deadline = loop.time() + cache_ttl
                        access_kept[key] = (deadline, task.result())
                        loop.call_at(deadline, expire_access, key, deadline)

            held.add_done_callback(done)
        # Shielded: one request that goes away does not cancel the read the others wait on.
        return await asyncio.shield(held)

    @app.get("/api/rooms/{slug}/access")
    async def room_access(slug: str, request: Request):
        """Who is in the room and as what (Provisioner.room_access), read from the relay; with
        `?sync=1`, the keeper's read first does the keeper's duty (`topic sync`)."""
        user = await member(request)
        sync = _sync_flag(request.query_params.get("sync"))
        _, room = await blocking(provisioner.owned_room, user.sub, slug)
        await home_ready(user)
        access = await access_list(user, room, request, sync=sync)
        if admission.restricted:
            await recheck(request)
        return JSONResponse(access, headers=NO_STORE)

    @app.post("/api/rooms/{slug}/members/role")
    async def member_role(slug: str, request: Request):
        user = await member(request)
        body = await read_json(request)
        if not (isinstance(body, dict) and {"pubkey", "role"} <= set(body) <= ROLE_FIELDS):
            raise ApiError("invalid_argument", "Send one JSON object: {pubkey, role, history?}.", status=400)
        try:
            changed = await blocking(provisioner.change_role, user.sub, slug, body["pubkey"], body["role"],
                                     body.get("history"), authorize=browser_authorize(request))
        finally:
            access_changed()
        if admission.restricted:
            await recheck(request)
        if changed["changed"]:
            log.info("room %s: the keeper %s a member as %s", changed["group_id"],
                     "admitted" if changed["approved"] else "set the role of", changed["role"])
        return JSONResponse(changed, headers=NO_STORE)

    @app.delete("/api/rooms/{slug}/members/{pubkey}")
    async def member_revoke(slug: str, pubkey: str, request: Request):
        user = await member(request)
        try:
            revoked = await blocking(provisioner.revoke_member, user.sub, slug, pubkey,
                                     authorize=browser_authorize(request))
        finally:
            access_changed()
        # The room changed: every stream of it reads it again now (`room_changed`, under "a room's
        # live feed"), so the removed member's open stream says not_a_member at once.
        room_changed(revoked["group_id"])
        if admission.restricted:
            await recheck(request)
        log.info("room %s: the keeper removed a member; the room rotated to epoch %s", revoked["group_id"],
                 revoked["rotated_to"])
        return JSONResponse(revoked, headers=NO_STORE)

    @app.post("/api/rooms/{slug}/requests/{request_id}/decline")
    async def request_decline(slug: str, request_id: str, request: Request):
        user = await member(request)
        body = await read_json(request, empty_ok=True)
        if body not in (None, {}):
            raise ApiError("invalid_argument", "A decline takes no arguments: send {} or nothing.", status=400)
        try:
            declined = await blocking(provisioner.decline_request, user.sub, slug, request_id,
                                      authorize=browser_authorize(request))
        finally:
            access_changed()
        if admission.restricted:
            await recheck(request)
        log.info("room %s: the keeper declined a join request", declined["group_id"])
        return JSONResponse(declined, headers=NO_STORE)

    @app.delete("/api/rooms/{slug}/invites/{invite_id}")
    async def invite_cancel(slug: str, invite_id: str, request: Request):
        user = await member(request)
        try:
            cancelled = await blocking(provisioner.cancel_invite, user.sub, slug, invite_id,
                                       authorize=browser_authorize(request))
        finally:
            access_changed()
        if admission.restricted:
            await recheck(request)
        log.info("room %s: the keeper cancelled an invite", cancelled["group_id"])
        return JSONResponse(cancelled, headers=NO_STORE)

    # ------------------------------------------------------------------ a room's live feed
    # One journal read in flight per (account, room): the console reads or streams, an account
    # may keep several tabs open, and each read is a relay session and a worker thread.
    # Requests that arrive while one is in flight share its answer, so an account holds at most
    # one thread per room it keeps, however many tabs read. The one exception: a read begun
    # before a post this process made into a room is not shared with a reader that
    # comes after the post, so the stream the post woke shows it; that is
    # at most one more read per post. A post is one at a time per account: the composer sends
    # one and waits for it, and a second meanwhile is refused (429).
    type ReadKey = tuple[str, str, str | None]
    reading: dict[ReadKey, asyncio.Task] = {}
    cached_journal: dict[ReadKey, tuple[float, dict]] = {}
    posting: set[str] = set()

    async def home_ready(user: User) -> None:
        if user.sub not in ready:
            await blocking(provisioner.ensure_home, user)
            ready.add(user.sub)

    def room_changed(group: str) -> None:
        """The room changed (a post landed, its watch saw a message arrive, or its keeper removed
        a member): every read of it kept or under way is dropped, and its streams wake."""
        for entries in (reading, cached_journal):
            for key in list(entries):
                if key[0] == group:
                    del entries[key]
        watch.wrote(group)

    watch.changed = room_changed

    def expire_read(key: ReadKey, deadline: float) -> None:
        hit = cached_journal.get(key)
        if hit is not None and hit[0] == deadline:
            del cached_journal[key]

    async def journal(user: User, room: Room, *, recent: bool = False) -> dict:
        key = (room.group_id, user.sub, user.admission_revision)
        loop = asyncio.get_running_loop()
        hit = cached_journal.get(key)
        if recent and hit is not None and loop.time() < hit[0]:
            return hit[1]
        held = reading.get(key)
        if held is None:
            held = loop.create_task(blocking(provisioner.read_room, user, room))
            reading[key] = held

            def done(task):
                ok = not task.cancelled() and task.exception() is None
                if reading.get(key) is task:
                    del reading[key]
                    if ok:
                        deadline = loop.time() + cache_ttl
                        cached_journal[key] = (deadline, task.result())
                        loop.call_at(deadline, expire_read, key, deadline)

            held.add_done_callback(done)
        # Shielded: one waiter that goes away does not cancel the read the others wait on.
        return await asyncio.shield(held)

    @app.get("/api/rooms/{slug}/messages")
    async def room_messages(slug: str, request: Request):
        user = await member(request)
        limit = _feed_limit(request.query_params.get("limit"))
        _, room = await blocking(provisioner.owned_room, user.sub, slug)
        await home_ready(user)
        read = await journal(user, room)
        if admission.restricted:
            await recheck(request)
        return JSONResponse(_feed(room, read, limit, user.pubkey), headers=NO_STORE)

    @app.get("/api/rooms/{slug}/stream")
    async def room_stream(slug: str, request: Request):
        """The room feed as Server-Sent Events, under the same checks as GET /messages, every
        refusal answered before the stream opens. `event: snapshot` carries what GET /messages
        answers, at once and then each time it changes. The room's journal is read again when
        it changes: a post through this gateway lands in it, or the room's watch (one REQ held
        open on the relay, gateway/room_watch.py) sees a message from anywhere else arrive, or
        comes up (again). While the watch is up nothing else reads the room; while it is down,
        the stream reads it every ROOM_STREAM_POLL_SECONDS. After ROOM_STREAM_KEEPALIVE_SECONDS
        with nothing sent, a `: keepalive` comment goes. A read that fails is logged and said
        in `event: error`, and the stream ends; the console reconnects or polls GET /messages.
        A read the relay refuses because the account's key is no longer a member of the room (its
        keeper removed it, which wakes the room's streams at once) says `not_a_member`, as GET
        /messages answers it with 403, and the stream ends; the console stops reading the room.
        The stream ends when the client goes or the app shuts down. Before each frame it sends
        (snapshot or keepalive), and before and after each read, its session is checked again
        (on a public gateway, its cookie's expiry; on a private one, also its admission): one
        that no longer holds gets `event: error` `signed_out`, and the stream ends. A stream a newer one of the account
        replaces stops waiting for a read under way at once, during its first read or any later
        one, and sends nothing of it: it says `stream_replaced` and ends."""
        user = await member(request)
        limit = _feed_limit(request.query_params.get("limit"))
        _, room = await blocking(provisioner.owned_room, user.sub, slug)
        await home_ready(user)
        group = room.group_id
        # Watched before the first read, so a post that lands during it still wakes the stream.
        # The stream's place is taken with it, once every refusal is answered and before the
        # first read: one past the account's cap ends its oldest, and no read is made outside it.
        wake = watch.open(group, user)
        slot = room_slots.take(user.sub, wake)

        def replaced() -> bytes:
            said = {"error": "stream_replaced", "message": f"{slot.why} This tab reads the room every few "
                    "seconds instead."}
            return f"event: error\ndata: {_render(said)}\n\n".encode()

        try:
            # First snapshot: reuse the read /messages just completed seconds ago (if any) so opening
            # the stream right after /messages does not double-hit the relay's per-pubkey REQ budget.
            # A newer stream of the account may take this one's place while the read is under way
            # (behind one slow read shared by several): this one then stops waiting for it at once
            # (the shared read goes on for the others), and gives its watch and place back before
            # anything is rendered or sent.
            first = asyncio.ensure_future(journal(user, room, recent=True))
            if not await _done_first(first, slot.evicted):
                room_slots.give(slot)
                watch.close(group, wake, user)
                return _EventStream(_said(replaced()), lambda: None)
            read = first.result()
            if slot.why is not None:
                room_slots.give(slot)
                watch.close(group, wake, user)
                return _EventStream(_said(replaced()), lambda: None)
            shown = _render(_feed(room, read, limit, user.pubkey))
        except BaseException:
            room_slots.give(slot)
            watch.close(group, wake, user)
            raise
        poll, keepalive = settings.room_stream_poll_s, settings.room_stream_keepalive_s

        async def frames():
            nonlocal shown
            clock = asyncio.get_running_loop().time
            signed_out = b'event: error\ndata: {"error":"signed_out","message":"Sign in again."}\n\n'
            if await signed_in(request) is None:
                yield signed_out
                return
            if slot.why is not None:
                yield replaced()
                return
            yield f"event: snapshot\ndata: {shown}\n\n".encode()
            read_at, quiet_until = clock() + poll, clock() + keepalive
            while True:
                # The room's watch up: only a wake reads the room. Down: so does `poll` passing
                # (at once, when it passed while the watch was up, to catch up on what it missed).
                due = quiet_until if watch.live(group) else min(read_at, quiet_until)
                pause = due - clock()
                if pause > 0 and not wake.is_set():
                    try:
                        await asyncio.wait_for(wake.wait(), pause)
                    except TimeoutError:
                        pass
                if watch.closing or await request.is_disconnected():
                    return
                if slot.why is not None:
                    yield replaced()
                    return
                if wake.is_set() or (not watch.live(group) and clock() >= read_at):
                    wake.clear()
                    if await signed_in(request) is None:
                        yield signed_out
                        return
                    # As the first read: a newer stream that takes this one's place while the
                    # read is under way ends this one at once, and nothing of the read is sent.
                    reading_now = asyncio.ensure_future(journal(user, room))
                    if not await _done_first(reading_now, slot.evicted):
                        yield replaced()
                        return
                    try:
                        read = reading_now.result()
                    except (ApiError, NostrError, OSError) as exc:
                        if await signed_in(request) is None:
                            yield signed_out
                            return
                        if isinstance(exc, ApiError):
                            # The relay refused this account the room (not_a_member: its keeper
                            # removed it): said as GET /messages says it, not as an outage.
                            log.info("%s %s: the room stream ends: %s", request.method, request.url.path, exc.code)
                            said = exc.payload()
                        else:
                            log.error("%s %s: the room stream's read failed, so the stream ends: %s", request.method,
                                      request.url.path, exc, exc_info=exc)
                            relay = isinstance(exc, (RelayError, OSError))
                            said = {"error": "relay_unavailable" if relay else "refused", "message": str(exc)}
                        yield f"event: error\ndata: {_render(said)}\n\n".encode()
                        return
                    if slot.why is not None:
                        yield replaced()
                        return
                    read_at = clock() + poll
                    fresh = _render(_feed(room, read, limit, user.pubkey))
                    if fresh != shown:
                        if await signed_in(request) is None:
                            yield signed_out
                            return
                        if slot.why is not None:
                            yield replaced()
                            return
                        shown, quiet_until = fresh, clock() + keepalive
                        yield f"event: snapshot\ndata: {shown}\n\n".encode()
                if clock() >= quiet_until:
                    if await signed_in(request) is None:
                        yield signed_out
                        return
                    quiet_until = clock() + keepalive
                    yield b": keepalive\n\n"

        def done() -> None:
            room_slots.give(slot)
            watch.close(group, wake, user)

        return _EventStream(frames(), done, slot=slot)

    def post_refused(request: Request, room: Room, exc: NostrError | OSError) -> JSONResponse:
        """A post nostr-mailbox or the relay refused, answered as /tools answers it, but a
        body over nostr-mailbox's own event cap is 413, the relay's rate limit 429, and its
        refusal of a key that is no longer a member of the room 403 not_a_member, as the feed
        answers it."""
        if refused_membership(exc):
            log.info("%s %s: the post was refused: not_a_member", request.method, request.url.path)
            return JSONResponse(not_a_member(room).payload(), status_code=403, headers=NO_STORE)
        said = mcp.failure(exc)
        code = said["code"]
        if code == "message_too_large":
            status = 413
        elif code in ARGUMENT_CODES:
            status = 400
        elif isinstance(exc, RelayRejected) and exc.prefix == "rate-limited":
            status = 429
        elif isinstance(exc, RelayError):
            status = 502
        else:
            status = 422
        log.log(logging.ERROR if status >= 500 else logging.WARNING, "%s %s: the post was refused (%s): %s",
                request.method, request.url.path, code, said["hint"], exc_info=exc if status >= 500 else None)
        return JSONResponse({"error": code, "message": said["hint"],
                             **({"field": said["field"]} if said.get("field") else {})},
                            status_code=status, headers=NO_STORE)

    @app.post("/api/rooms/{slug}/messages", status_code=201)
    async def room_post(slug: str, request: Request):
        user = await member(request)
        user, room = await blocking(provisioner.owned_room, user.sub, slug)
        said = _console_message(await read_json(request))
        if user.sub in posting:
            raise ApiError("busy", "Your previous message is still on its way; send this one when it lands.",
                           status=429)
        posting.add(user.sub)
        try:
            await home_ready(user)
            if admission.restricted:
                await recheck(request)
            posted = await blocking(bridge.post_from_console, user, room, **said,
                                    authorize=browser_authorize(request))
        except (NostrError, OSError) as exc:
            return post_refused(request, room, exc)
        finally:
            posting.discard(user.sub)
        if landed(posted):
            watch.landed(room.group_id, [posted["id"]] if isinstance(posted.get("id"), str) else [])
        return JSONResponse({"room": room.slug, "group_id": room.group_id, "status": posted["status"],
                             "id": posted["id"], "request_id": said["request_id"],
                             "reply_to": posted.get("reply_to", said["reply_to"]),
                             "to": [said["to"]] if said["to"] is not None else [], "harness": WEB_CONSOLE,
                             "bytes_used_pct": posted.get("bytes_used_pct")},
                            status_code=200 if posted["status"] == "duplicate" else 201, headers=NO_STORE)

    # ------------------------------------------------------------------ hosted MCP
    def challenge(request: Request, message: str, *, invalid: bool) -> JSONResponse:
        value = f'Bearer resource_metadata="{settings.resource_metadata_url_at(served(request))}"'
        if invalid:
            value += ', error="invalid_token"'
        return JSONResponse({"error": "unauthorized", "message": message}, status_code=401,
                            headers={"WWW-Authenticate": value, **CORS, **NO_STORE})

    def step_up(request: Request, exc: InsufficientScope) -> JSONResponse:
        """A tool the token was not granted: 403 with the whole scope to ask for (RFC 6750 §3.1),
        since a client authorizes again with exactly what this names."""
        asked = [scope for scope in SCOPES_SUPPORTED if scope in (*IDENTITY_SCOPES, *exc.held, exc.scope)]
        value = (f'Bearer resource_metadata="{settings.resource_metadata_url_at(served(request))}", '
                 f'error="insufficient_scope", scope="{" ".join(asked)}"')
        return JSONResponse(exc.payload(), status_code=exc.status,
                            headers={"WWW-Authenticate": value, **CORS, **NO_STORE})

    def forbidden(exc: NotAdmitted) -> JSONResponse:
        """A valid bearer this private gateway does not admit: 403, not 401, so a client
        does not loop through sign-in for a token that would be refused again."""
        return JSONResponse(exc.payload(), status_code=exc.status, headers={**CORS, **NO_STORE})

    def sign_in_at(request: Request) -> str:
        """Where a person begins or renews an account: the console on the Console's origin, which
        signs in with its principal, else this origin's own sign-in."""
        return f"{settings.public_base}/" if settings.public_path else f"{here(request)}/auth/login"

    async def admitted_bearer(request: Request, claims) -> User | JSONResponse:
        """A private gateway's bearer: its own verified email is admitted, and it is the
        recorded email of an account that a browser sign-in (or a Console principal) made, which
        its subject reaches (store.bearer_sub). Nothing is provisioned here."""
        try:
            address = admission.admit(claims.email, verified=claims.email_verified)
            sub = await blocking(store.bearer_sub, settings.oidc_issuer, claims.sub, made_prefix=ACCOUNT_PREFIX)
            request.state.bearer_sub = sub
            user = None if sub is None else await blocking(store.private_user, sub)
            held = None if sub is None or user is not None else await blocking(store.user, sub)
            if held is not None and held.suspended_at is not None:
                raise suspended()
            if user is None or user.joined_relay_at is None:
                raise NotAdmitted("sign_in_required", "This relay is private, and an account here begins with a "
                                  f"browser sign-in at {sign_in_at(request)}. Sign in there, then "
                                  "connect again." + (
                                      " Your account there must be linked to the sign-in this token is from."
                                      if settings.principal is not None and sub is None else ""))
            if not admission.same_address(address, user.email):
                raise NotAdmitted("sign_in_required", "This account was last admitted with another address, or "
                                  f"its admission was withdrawn. Sign in at {sign_in_at(request)} "
                                  "with the address this token names, then connect again.")
        except NotAdmitted as exc:
            log.info("bearer of %s refused: %s", subject(claims.sub), exc.code)
            return forbidden(exc)
        if not issued_after_cutoff(claims, user):
            log.info("bearer of %s refused: issued before its revocation cutoff", subject(claims.sub))
            return challenge(request, "The bearer token was issued before this account's admission last "
                             "changed. Get a new access token.", invalid=True)
        await blocking(check_membership, claims, user)
        if user.sub not in ready:
            await blocking(provisioner.ensure_home, user)
            ready.add(user.sub)
        return user

    async def bearer(request: Request) -> User | JSONResponse:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            return challenge(request, f"Send an access token from {settings.oidc_issuer} as a bearer.",
                             invalid=False)
        try:
            claims = await blocking(verifier.access_token, token.strip(), base=base(request))
        except jwt.InvalidTokenError as exc:
            return challenge(request, f"The bearer token was refused: {exc}", invalid=True)
        if claims.sub.startswith(ACCOUNT_PREFIX):
            log.warning("a bearer from %s names the subject form %s… that only Console accounts have: refused",
                        settings.oidc_issuer, ACCOUNT_PREFIX)
            return challenge(request, "The bearer token's subject is not one this provider may name.", invalid=True)
        request.state.bearer_claims = claims
        request.state.bearer_sub = claims.sub
        if admission.restricted:
            user = await admitted_bearer(request, claims)
            if isinstance(user, User):
                request.state.admission_revision = user.admission_revision
                await recheck(request)
            return user
        known = await blocking(store.user, claims.sub)
        if known is not None and known.suspended_at is not None:
            log.info("bearer of %s refused: account_suspended", subject(claims.sub))
            return forbidden(suspended())
        if known is not None and known.joined_relay_at is not None and claims.sub in ready:
            return known
        source = None
        if known is None:
            # A bearer makes an account only for a verified address, as a browser sign-in does.
            # An account that exists is reached as it always was, whatever its token carries.
            try:
                admission.admit(claims.email, verified=claims.email_verified)
            except NotAdmitted as exc:
                log.info("bearer of %s makes no account: %s", subject(claims.sub), exc.code)
                return forbidden(NotAdmitted(exc.code, f"{exc.message} Or sign in at {sign_in_at(request)} first: an "
                                             "account made there is reached by this token as it is."))
            source = signup_source(request)
        # The bearer's expiry is checked again once the account's lock is held: a first use that
        # waited behind another request until its bearer expired creates no account, relay
        # membership or room.
        user = await blocking(provisioner.ensure_user_provisioned, claims.sub, claims.email, claims.name,
                              record_login=False, authorize=partial(check_bearer_expiry, request), source=source)
        ready.add(user.sub)
        return user

    def rpc_error(status: int, code: int, message: str, headers: dict | None = None) -> JSONResponse:
        return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": message}},
                            status_code=status, headers={**(headers or {}), **NO_STORE})

    def open_session(named: str, user: User, claims):
        return sessions.get(named, user.sub, revision=user.admission_revision, expires_at=claims.expires_at)

    def no_session(named: str) -> JSONResponse:
        return rpc_error(404, -32001, f"no open session {named!r} here. It was never opened, or it was closed: "
                                      "by DELETE /mcp, because the newest bearer that used it expired, because the "
                                      "account's admission changed, or because the account opened more than "
                                      f"{sessions.cap} sessions (MAX_MCP_SESSIONS_PER_USER) and this one was its "
                                      "least recently used. initialize opens a new one")

    async def rooms_changed(user: User, posted: dict[str, set[str]]) -> None:
        """Wake the streams of each room the account keeps that `posted` (channel: the ids of
        the messages that landed there) names: only a post that landed there changed it."""
        if posted:
            kept = {room.group_id for room in await blocking(store.rooms, user.sub)}
            for group in posted.keys() & kept:
                watch.landed(group, sorted(posted[group]))

    def only_sse(request: Request) -> bool:
        kinds = mcp_http._media(request.headers.get("accept"))
        return "text/event-stream" in kinds and not kinds & {"application/json", "application/*", "*/*"}

    @app.post("/mcp")
    async def mcp_post(request: Request):
        user = await bearer(request)
        if isinstance(user, Response):
            return user
        version = request.headers.get(VERSION_HEADER)
        if version is not None and version not in mcp.PROTOCOL_VERSIONS:
            return rpc_error(400, -32600, f"{VERSION_HEADER} {version!r} is not one this server speaks: "
                                          f"{list(mcp.PROTOCOL_VERSIONS)}")
        try:
            message = await read_json(request)
        except ApiError as exc:
            if exc.status in (401, 403):
                raise
            return rpc_error(exc.status, -32700 if exc.code == "invalid_json" else -32600, exc.message)
        batch = message if isinstance(message, list) else [message]
        opening = [m["id"] for m in batch if isinstance(m, dict) and "id" in m and m.get("method") == "initialize"]
        named, session = request.headers.get(SESSION_HEADER), None
        claims = request.state.bearer_claims
        if named is not None and not opening:
            session = open_session(named, user, claims)
            if session is None:
                return no_session(named)
        client = session.client if session is not None else new_client()
        try:
            reply = await mcp_blocking(request, partial(bridge.rpc, scopes=claims.scopes), user, message, client)
        finally:
            if calls_any(message, ACCESS_TOOLS):
                access_changed()
        await rooms_changed(user, posted_messages(message, reply))
        if admission.restricted:
            await recheck(request)
        headers = dict(NO_STORE)
        if opening:
            replies = reply if isinstance(reply, list) else [reply]
            done = next((r for r in replies if isinstance(r, dict) and "result" in r and r.get("id") == opening[0]),
                        None)
            if done is not None:
                headers[SESSION_HEADER] = sessions.open(user.sub, done["result"]["protocolVersion"], client,
                                                        revision=user.admission_revision,
                                                        expires_at=claims.expires_at).id
        if reply is None:
            return Response(status_code=202, headers=headers)
        if only_sse(request):
            frame = f"event: message\ndata: {json.dumps(reply, separators=(',', ':'))}\n\n".encode()
            return Response(frame, media_type="text/event-stream", headers=headers)
        return JSONResponse(reply, headers=headers)

    @app.get("/mcp")
    async def mcp_stream(request: Request):
        user = await bearer(request)
        if isinstance(user, Response):
            return user
        if "text/event-stream" not in mcp_http._media(request.headers.get("accept")):
            return rpc_error(406, -32600, "GET /mcp opens a stream of server messages: send Accept: "
                                          "text/event-stream (requests go by POST)")
        named = request.headers.get(SESSION_HEADER)
        claims = request.state.bearer_claims
        session = open_session(named, user, claims) if named is not None else None
        if named is not None and session is None:
            return no_session(named)
        closed = session.closed if session is not None else asyncio.Event()
        keepalive = settings.mcp_sse_keepalive_s
        # One past the account's cap ends its oldest GET /mcp stream.
        ended = asyncio.Event()
        slot = mcp_slots.take(user.sub, ended)

        async def stream():
            yield (b": ready. This server sends nothing here unasked; the stream stays open until its session "
                   b"closes or the bearer that opened it expires\n\n")
            clock = asyncio.get_running_loop().time
            next_comment = clock() + keepalive if keepalive is not None else None
            while not closed.is_set() and slot.why is None:
                # The stream ends with the bearer that opened it, public or private.
                remaining = claims.expires_at + CLOCK_LEEWAY_S - time.time()
                if remaining <= 0:
                    return
                timeout = min(remaining, max(0, next_comment - clock()) if next_comment is not None else remaining)
                if admission.restricted:
                    timeout = min(timeout, settings.room_stream_poll_s)
                if await _first(timeout, closed, ended):
                    return
                if admission.restricted:
                    try:
                        await recheck(request)
                    except ApiError:
                        return
                if next_comment is not None and clock() >= next_comment:
                    next_comment = clock() + keepalive
                    yield b": keepalive\n\n"

        headers = {**NO_STORE, **({SESSION_HEADER: session.id} if session is not None else {})}
        return _EventStream(stream(), partial(mcp_slots.give, slot), headers=headers, slot=slot)

    @app.delete("/mcp")
    async def mcp_delete(request: Request):
        user = await bearer(request)
        if isinstance(user, Response):
            return user
        named = request.headers.get(SESSION_HEADER)
        if named is None:
            return rpc_error(400, -32600, f"DELETE /mcp closes the session named in {SESSION_HEADER}, and none "
                                          "was named")
        session = open_session(named, user, request.state.bearer_claims)
        if session is None:
            return no_session(named)
        sessions.drop(session)
        return JSONResponse({"closed": session.id}, headers=NO_STORE)

    # ------------------------------------------------------------------ OpenAPI
    @app.get("/openapi.json")
    async def openapi(request: Request):
        doc = mcp_http.openapi(base(request), auth=True)
        doc["info"] = {**doc["info"], "title": "Crosswire Hosted MCP"}
        # A hosted caller acts as its account's one identity: no `persona` argument is offered.
        for item in doc["paths"].values():
            schema = item["post"]["requestBody"]["content"]["application/json"]["schema"]
            schema["properties"] = {k: v for k, v in schema["properties"].items() if k != "persona"}
            if "required" in schema:
                schema["required"] = [k for k in schema["required"] if k != "persona"]
        doc["components"]["securitySchemes"] = {
            "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT",
                           "description": f"An access token from {settings.oidc_issuer} for "
                                          f"{settings.mcp_url_at(base(request))}"},
            "oauth2": {"type": "oauth2", "flows": {"authorizationCode": {
                "authorizationUrl": f"{settings.oidc_auth_origin.rstrip('/')}/oauth2/auth",
                "tokenUrl": f"{settings.oidc_base}/oauth2/token",
                "scopes": {scope: TOOL_SCOPES.get(scope, scope) for scope in SCOPES_SUPPORTED}}}}}
        doc["security"] = [{"oauth2": SCOPES_SUPPORTED}, {"bearerAuth": []}]
        for path, item in doc["paths"].items():
            # What the tool needs whatever its arguments (a board action that only reads needs less).
            scope = needed_scope(path.rsplit("/", 1)[-1], None)
            item["post"]["security"] = [{"oauth2": [*IDENTITY_SCOPES, scope]}, {"bearerAuth": []}]
        return JSONResponse(doc)

    @app.post("/tools/{name}")
    async def tool(name: str, request: Request):
        user = await bearer(request)
        if isinstance(user, Response):
            return user
        if name not in mcp.HANDLERS:
            return JSONResponse({"error": f"no tool {name!r}; tools: {sorted(mcp.HANDLERS)}", "type": "UnknownTool"},
                                status_code=404)
        try:
            arguments = await read_json(request, empty_ok=True)
        except ApiError as exc:
            if exc.status in (401, 403):
                raise
            return JSONResponse({"error": exc.message, "type": exc.code}, status_code=exc.status)
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return JSONResponse({"error": f"POST /tools/{name} takes the tool's arguments as one JSON object",
                                 "type": "InvalidArguments"}, status_code=400)
        try:
            payload = await mcp_blocking(request, partial(bridge.tool, scopes=request.state.bearer_claims.scopes),
                                         user, name, arguments, openapi_client(user.sub))
        except ApiError as exc:
            if name in ACCESS_TOOLS:
                access_changed()
            if credential_refused(exc):         # the credential, not the tool: answered as /mcp answers it
                raise
            if admission.restricted:
                await recheck(request)
            return JSONResponse({"error": exc.message, "type": exc.code, "code": exc.code}, status_code=exc.status)
        except (NostrError, OSError) as exc:
            if name in ACCESS_TOOLS:
                access_changed()
            if admission.restricted:
                await recheck(request)
            said = mcp.failure(exc)
            if isinstance(exc, mcp.NotThisPersona):
                status = 403
            elif said["code"] in ARGUMENT_CODES:
                status = 400
            elif isinstance(exc, RelayError):
                status = 502
            else:
                status = 422
            hint = said.pop("hint")
            return JSONResponse({"error": hint, "type": type(exc).__name__, **said}, status_code=status)
        if name in ACCESS_TOOLS:
            access_changed()
        if name == POST and landed(payload) and isinstance(payload.get("channel"), str):
            await rooms_changed(user, {payload["channel"]: {payload["id"]} if isinstance(payload.get("id"), str)
                                       else set()})
        if admission.restricted:
            await recheck(request)
        return JSONResponse(payload)

    return app
