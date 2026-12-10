"""python -m reconciler            poll the control plane every POLL_SECONDS until SIGTERM
python -m reconciler --once     one pass, then exit (0: a receipt was made; 1: no document)
python -m reconciler sealed …   the sealed rooms' owners, pinned in this data plane (STATE_DIR)

The `sealed` commands are the customer's own: they run where the relay runs (`kubectl exec`
into the reconciler container, or `docker compose exec reconciler`), never from the control
plane, and read STATE_DIR alone.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
from pathlib import Path

from nostr_mailbox import bech32
from nostr_mailbox.relay import DEFAULT_WAIT_S

from . import config
from .azure import TokenSource
from .control import ControlPlane
from .engine import Reconciler
from .relay import Keeper, NcliAdmin
from .state import State, StateError, locked

log = logging.getLogger("reconciler")


def build(settings: config.Settings) -> Reconciler:
    return Reconciler(settings, control=ControlPlane(settings, TokenSource(settings)),
                      admin=NcliAdmin(settings.ncli_config, timeout_s=settings.relay_timeout_s or DEFAULT_WAIT_S),
                      keeper=Keeper(settings))


def serve(once: bool) -> int:
    settings = config.load(os.environ)
    reconciler = build(settings)
    log.info("reconciling relay %s of tenant %s against %s every %ds as keeper %s", settings.relay_id,
             settings.tenant_id, settings.control_url, settings.poll_seconds, bech32.npub(reconciler.keeper.pubkey))
    if once:
        return 0 if reconciler.run_once() is not None else 1
    stop = threading.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: stop.set())
    while not stop.is_set():
        try:
            reconciler.run_once()
        except Exception:
            # Every failure a pass expects, it has already logged and recorded. This is one it
            # did not expect. The process stays up on purpose: it shares the relay's pod, and a
            # container that exits takes the pod, and so the relay, out of its Service. Nothing
            # more is applied until a pass succeeds, which is what failing static means here.
            log.exception("the pass failed; nothing more is applied until the next one, in %ds",
                          settings.poll_seconds)
        stop.wait(settings.poll_seconds)
    return 0


def sealed(args: argparse.Namespace) -> int:
    state_dir = Path(os.environ.get("STATE_DIR", "").strip() or "/var/lib/crosswire-reconciler")
    with locked(state_dir):
        state = State.load(state_dir)
        if args.action == "list":
            print(json.dumps({room: [bech32.npub(key) for key in sorted(owners)]
                              for room, owners in sorted(state.sealed.items())}, indent=2))
            return 0
        if args.room not in state.sealed:
            print(f"room {args.room!r} is not sealed here (sealed: {', '.join(sorted(state.sealed)) or 'none'})",
                  file=sys.stderr)
            return 2
        if args.action == "release":
            del state.sealed[args.room]
            said = f"room {args.room} is no longer sealed here: the next desired state decides its admission"
        else:
            key = bech32.pubkey_hex(args.pubkey)
            (state.sealed[args.room].add if args.action == "pin" else state.sealed[args.room].discard)(key)
            said = (f"room {args.room}: {bech32.npub(key)} is {'now' if args.action == 'pin' else 'no longer'} "
                    f"an owner here ({len(state.sealed[args.room])} pinned)")
        state.save()
    print(said)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m reconciler", description=__doc__.split("\n\n")[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--once", action="store_true", help="one pass, then exit")
    commands = parser.add_subparsers(dest="command")
    rooms = commands.add_parser("sealed", help="the sealed rooms' pinned owners").add_subparsers(
        dest="action", required=True)
    rooms.add_parser("list", help="every sealed room and its owners")
    for name, text in (("pin", "make a key an owner of a sealed room"),
                       ("unpin", "stop a key being an owner of a sealed room")):
        command = rooms.add_parser(name, help=text)
        command.add_argument("room")
        command.add_argument("pubkey", help="npub or 64 hex")
    rooms.add_parser("release", help="unseal a room: its admission is the desired state's again").add_argument("room")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(asctime)s %(levelname)s %(message)s")
    try:
        return sealed(args) if args.command == "sealed" else serve(args.once)
    except (config.ConfigError, StateError, bech32.Bech32Error) as exc:
        print(f"reconciler: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
