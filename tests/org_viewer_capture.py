"""A topic journal written by nostr-mailbox itself, for the console's Org viewer to read.

Nothing here encrypts or signs on its own: nostr-mailbox's CLI runs in this process against
its LoopbackRelay (a real relay on a loopback socket), as two personas of two homes. The
keeper creates topic `weights` (its keyring travels to itself as a NIP-59 gift wrap, kind
8892), invites a peer who joins with the token and is introduced on the bus, and both post
v0.2, v0.3 and v0.4 messages, a reply, an alert and a handoff packet. One message is
published twice under one idempotency key through the backend's own `_publish`, the copy a
retry race leaves, so a reader has to keep the earliest. Every event the relay stores is
recorded, with the two secret keys and the peer's keyring file (it holds its epochs only in
that file, never in a gift wrap).

    python3 tests/org_viewer_capture.py <nostr-mailbox checkout>/skills/nostr-mailbox \
        > tests/fixtures/org-viewer-wire.json

regenerates the recorded fixture; test_hydrate.py also runs `capture` on a fresh journal
when NOSTR_MAILBOX_SRC names a checkout."""
from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
from pathlib import Path

CAMPAIGN, TOPIC = "camp", "weights"
# Where each post says it came from, set through nostr-mailbox's own variables, so nothing of
# the machine that runs the capture (its host name, its harness, its session) reaches the wire.
KEEPER_META = {"CROSSWIRE_MACHINE": "build-rig", "CROSSWIRE_HARNESS": "claude-code",
               "CROSSWIRE_SESSION_ID": "sess-alpha-0001"}
SIBLING_META = {**KEEPER_META, "CROSSWIRE_SESSION_ID": "sess-alpha-0002"}
PEER_META = {"CROSSWIRE_MACHINE": "gpu-box", "CROSSWIRE_HARNESS": "codex",
             "CROSSWIRE_SESSION_ID": "thread-beta-0003"}
EVIDENCE = "ab" * 32            # a blob sha256 a finding cites


def custody(home: Path) -> dict[str, str]:
    """A test home keeps its keys in plaintext files, never in this machine's Keychain or
    Secret Service (nostr-mailbox's documented opt-in for tests), and leaves contextfeed alone.
    The keychain named does not exist, so nothing can fall through to the default one."""
    return {"CROSSWIRE_SECRET_STORE": "plaintext", "CROSSWIRE_KEYCHAIN": str(home / ".absent.keychain-db"),
            "CONTEXTFEED_STATE_DIR": str(home / ".no-contextfeed")}


def capture(src: Path) -> dict:
    sys.path.insert(0, str(src))
    from nostr_mailbox import LoopbackRelay, bech32, cli, identity, origin
    from nostr_mailbox.backend import CampaignSession, Message, NostrRelayChannelBackend
    from nostr_mailbox.keyring import KeyRing
    from nostr_mailbox.profile import Trust

    ambient = {*origin.ENVIRONMENT, cli.TRUST_ENV, cli.IDENTITY_ENV, cli.SEAT_ENV, "NOSTR_MAILBOX_HOME"}
    saved = dict(os.environ)

    def run(home: Path, persona: str, *argv: str, meta: dict | None = None) -> dict:
        for name in ambient:
            os.environ.pop(name, None)
        os.environ.update(custody(home))
        # The v0.4 meta the viewer and the recorded fixture know (origin.META_KEYS_ENV), so the
        # v0.5 owner, agent and workspace this shell and checkout would add stay out of the journal.
        os.environ["CROSSWIRE_META_KEYS"] = "machine,harness,session_id"
        os.environ.update(meta or {})
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main(["--home", str(home), "--persona", persona, *argv])
        if status != 0:
            raise RuntimeError(f"nostr-mailbox {' '.join(argv)} as {persona}: {err.getvalue() or out.getvalue()}")
        return json.loads(out.getvalue())

    def secret_hex(home: Path, persona: str) -> str:
        spec = identity.load_identity(persona, base=home).signer_spec
        return bech32.decode(bech32.NSEC, spec["nsec"]).hex()

    try:
        with tempfile.TemporaryDirectory() as tmp, LoopbackRelay(member_claims=True) as relay:
            ops, peer = Path(tmp) / "ops", Path(tmp) / "peer"
            made = run(ops, "keeper", "setup", "--relay", relay.url, "--campaign", CAMPAIGN)
            relay.add_member(bech32.pubkey_hex(made["npub"]))
            run(ops, "keeper", "topic", "create", TOPIC)
            token = run(ops, "keeper", "topic", "invite", TOPIC, "--for", "peer-agent", "--history", "all")["token"]
            run(peer, "peer", "join", token, meta=PEER_META)

            def post(home: Path, persona: str, *argv: str, meta: dict | None = None) -> str:
                return run(home, persona, "--topic", TOPIC, "post", "bus", *argv, meta=meta)["id"]

            plain = post(ops, "keeper", "Weights sync starts at 09:00 UTC.", "--subject", "kickoff", "--no-meta")
            finding = post(ops, "keeper", "The checkout test fails on a cold cache.\nSecond line of detail.",
                           "--kind", "finding", "--subject", "Checkout test fails", "--to", "peer-agent",
                           "--urgency", "blocker", "--ref", f"blob:{EVIDENCE}", meta=KEEPER_META)
            review = post(peer, "peer", "Reproduced; the patch fixes it.", "--kind", "review",
                          "--subject", "Re: checkout", "--reply-to", finding[:8], meta=PEER_META)
            post(ops, "keeper", "Disk on gpu-box is at 91%.", "--kind", "alert", "--subject", "disk", meta=SIBLING_META)
            run(ops, "keeper", "--topic", TOPIC, "handoff", "send", "--original-goal", "Ship the receipt fix",
                "--open-condition", "Cold-cache run on gpu-box", "--evidence", "Reproduced twice",
                "--next-action", "Run the suite with the patch", meta=KEEPER_META)
            # The copy a retry race leaves: the same message under the same key, published again.
            for name in ambient:
                os.environ.pop(name, None)
            signer = identity.load_identity("peer", base=peer).signer(timeout_s=5.0)
            topic_trust = Trust.load(peer / "topics" / f"{TOPIC}.toml")     # what `join` wrote
            ring = KeyRing.open(peer, topic_trust, "peer")
            with CampaignSession(topic_trust, signer, keyring=ring) as session:
                channel = NostrRelayChannelBackend(session)
                note = Message(body="Nightly run queued.", kind="note", subject="nightly",
                               meta={"machine": "gpu-box", "harness": "codex", "session_id": "thread-beta-0003"})
                first = channel.post("bus", note, key="nightly-2026-12-03")
                channel._publish("bus", note, "nightly-2026-12-03")
            keyring_file = json.loads((peer / "keyrings" / "peer" / f"{TOPIC}.json").read_text())
            # What nostr-mailbox itself makes of the journal: the oracle a reader is held to.
            journal = run(ops, "keeper", "--topic", TOPIC, "read", "bus")
            packets = run(ops, "keeper", "--topic", TOPIC, "handoff", "read", "--all-seats")
            events = sorted((e.to_dict() for e in relay.stored()), key=lambda e: (e["created_at"], e["id"]))
            return {
                "relay": relay.url, "campaign": CAMPAIGN, "topic": TOPIC,
                "keeper": {"secret": secret_hex(ops, "keeper"), "pubkey": bech32.pubkey_hex(made["npub"])},
                "peer": {"secret": secret_hex(peer, "peer"), "pubkey": signer.pubkey, "keyring_file": keyring_file},
                "ids": {"plain": plain, "finding": finding, "review": review, "note": first.id},
                "journal": journal, "handoffs": packets,
                "events": events,
            }
    finally:
        os.environ.clear()
        os.environ.update(saved)


if __name__ == "__main__":
    json.dump(capture(Path(sys.argv[1])), sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")
