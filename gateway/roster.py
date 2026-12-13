"""The hosted roster: which relay keys are this gateway's accounts in good standing.

A relay under a directory's reconciler (reconciler/README.md) evicts every key the directory does
not list. The gateway makes a key of its own for each account, which no directory lists, so with
HOSTED_KEY_ROSTER=true it says which keys those are, and the reconciler keeps exactly them beside
the directory's. The roster is one event on the relay itself, where both already are:

    kind 30078 (NIP-78, application-specific data), `d` = "crosswire/hosted-keys",
    signed by GATEWAY_NSEC, content {"v": 1, "keys": ["<64 hex>", ...]} with the keys sorted

It is addressable, so the relay keeps the newest. The reconciler pins GATEWAY_PUBKEY already and
takes a roster from no other key. It lists a key, never whose it is: any member of the relay can
read the event, and learns which member keys are hosted here and nothing more.

Who is listed is `store.Store.hosted_keys`: every account but a suspended one and one whose
admission was withdrawn. Only a private gateway publishes one (gateway/config.py).

A key is listed before the relay enrolls it: `publish` runs under the account's lock, right before
its invite is redeemed, and raises when the roster cannot be written, so nothing is enrolled that
the reconciler would evict a minute later. Every other change (a withdrawal, a suspension lifted or
set while the gateway runs, a start) only marks the roster stale, and the app publishes it from a
task of its own, again after a failure, so a relay that is down never fails a withdrawal.

One event carries at most what nostr-mailbox's relay client reads back in one message
(`relay.MAX_MESSAGE_BYTES`, less the relay's own `max_message_length` if that is smaller). A
roster past it is refused here, with how full it is: the account that would not fit is not made.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
from collections.abc import Callable

from nostr_mailbox.relay import EVENT_ENVELOPE_BYTES, MAX_MESSAGE_BYTES, RelayClient

from .errors import ApiError
from .store import Store

log = logging.getLogger("gateway")

KIND = 30078
D_TAG = "crosswire/hosted-keys"
VERSION = 1
_HEX64 = re.compile(r"[0-9a-f]{64}")


def content(keys) -> str:
    """The roster event's content for `keys`: sorted, each once, so one set is one text."""
    listed = sorted(set(keys))
    if not all(isinstance(key, str) and _HEX64.fullmatch(key) for key in listed):
        raise ValueError("a roster lists public keys of 64 lowercase hex characters")
    return json.dumps({"v": VERSION, "keys": listed}, separators=(",", ":"))


class HostedRoster:
    """Publishes the roster as the gateway's own key. `client` makes a relay client for a signer
    (Provisioner._client). One publish at a time in this process, each stamped after the one the
    relay holds, so the relay never keeps an older roster over a newer one."""

    def __init__(self, store: Store, signer, client: Callable[[object], RelayClient], *, clock=time.time):
        self.store, self.signer, self._client, self.clock = store, signer, client, clock
        self._lock = threading.Lock()
        # Called (from any thread) when the roster may no longer say what the database does.
        self.stale: Callable[[], None] | None = None

    def changed(self) -> None:
        """The set of accounts in good standing changed, or may have: publish again soon."""
        if self.stale is not None:
            self.stale()

    def publish(self) -> dict:
        """Write the roster the database holds now, unless the relay already holds exactly it:
        {keys, bytes, cap, published}. Raises what the relay client raises, and ApiError (503
        hosted_roster_full) for a roster one event cannot carry."""
        with self._lock:
            keys = set(self.store.hosted_keys())
            text, count = content(keys), len(keys)
            with self._client(self.signer) as relay:
                held = relay.query({"kinds": [KIND], "authors": [self.signer.pubkey], "#d": [D_TAG]})
                newest = max(held, key=lambda event: (event.created_at, event.id), default=None)
                cap = relay.event_cap(MAX_MESSAGE_BYTES - EVENT_ENVELOPE_BYTES)
                if newest is not None and newest.content == text:
                    return {"keys": count, "bytes": newest.wire_bytes, "cap": cap, "published": False}
                stamp = max(int(self.clock()), newest.created_at + 1 if newest is not None else 0)
                event = relay.sign(KIND, [["d", D_TAG]], text, created_at=stamp)
                used = 100 * event.wire_bytes / cap
                if event.wire_bytes > cap:
                    raise ApiError("hosted_roster_full", f"This relay's hosted roster would list {count} keys in "
                                   f"{event.wire_bytes:,} bytes, {used:.0f}% of the {cap:,} bytes one event carries "
                                   "(nostr-mailbox's relay.MAX_MESSAGE_BYTES, or the relay's max_message_length). "
                                   "Nothing was published, and no account was made.", status=503)
                relay.publish(event)
        log.info("hosted roster published: %d key(s), %d bytes, %.1f%% of the %d bytes one event carries", count,
                 event.wire_bytes, used, cap)
        return {"keys": count, "bytes": event.wire_bytes, "cap": cap, "published": True}
