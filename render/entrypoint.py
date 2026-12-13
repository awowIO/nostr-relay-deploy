#!/usr/bin/env python3
"""The single container's start: one private relay for one owner, on a platform that gives it a
host name, TLS, a port and a disk (docs/deploy-to-render.md).

    entrypoint.py                      check the environment and the disk, start the pinned ncli
                                       relay on loopback, enroll the owner, then serve the edge
                                       (Caddy) on PORT until one of the two stops or SIGTERM comes
    entrypoint.py admin <arguments>    `ncli relay <arguments>` against the running relay, as the
                                       relay's own key: `entrypoint.py admin members list`
                                       (`relay-admin members list` in the image)
    entrypoint.py check                render both files from the environment into a folder of
                                       their own and have ncli and Caddy check them; nothing
                                       starts and the disk is not touched (the image's build
                                       runs it)

What it reads from the environment, and nothing else:

    PORT                   required   the port the platform routes to (Render sets it)
    OWNER_NPUB             required   the owner's public key, npub1… or 64 hex: the one key enrolled
    RELAY_SIGNING_SECRET   required   at least 32 bytes of secret; the relay's own key is derived
                                      from it (HMAC-SHA256), so the key itself is in no variable
    RELAY_HOST             optional   the relay's public host name; RENDER_EXTERNAL_HOSTNAME if unset
    RELAY_NAME, EVENTS_PER_MINUTE, MAX_BLOB_BYTES, MAX_UPLOADS_PER_SIGNER
                           optional   the relay settings of relay.toml.example, which gives the
                                      value of each one left unset
    DATA_DIR               optional   where the disk is mounted (the image sets it)

The owner. OWNER_NPUB is enrolled with the relay's one role, which alone may mint invite codes
(templates/shared/relay.yaml, member claims off): nobody is admitted by visiting the relay first,
and there is no bootstrap password. The first start on an empty disk records the owner beside the
store (`relay-identity.json`), before the relay ever runs. Every later start holds the environment
to that record and refuses to run otherwise: with no OWNER_NPUB, with another owner than the one
recorded, with a store on the disk and no record of whose it is, and with a signing secret that
derives another relay key than the one the relay first ran with. Changing a variable replaces
nobody: docs/deploy-to-render.md says how an owner is replaced on purpose.

It starts as root only where the platform hands it a disk another user owns: it gives the mount
to RUN_AS and drops to it before anything else runs. ncli and Caddy never run as root.

Standard library only, with scripts/hydrate.py for the two files it renders.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "scripts"))
sys.path.insert(0, str(HERE.parent / "scripts"))

import hydrate  # scripts/hydrate.py: scripts/ beside this file in the image, the repository's own here

# The unprivileged user everything runs as: the relay's on every other target (compose.yaml).
RUN_AS = (65532, 65532)
# Where ncli's relay.yaml keeps its store and logs relative to (templates/shared/relay.yaml), and
# where an operator's `ncli relay … --config /app/ncli/relay.yaml` finds the configuration.
APP_DIR = Path("/app/ncli")
IDENTITY_FILE = "relay-identity.json"
IDENTITY_SCHEMA = "crosswire.single/1"
# What the relay's own key is derived for: a domain of its own, so the secret signs nothing else.
KEY_DOMAIN = b"crosswire-relay/nip11-signing-key/v1"
# RFC 2104 §3: an HMAC key shorter than the hash's output (32 bytes for SHA-256) weakens it. A
# platform's generated value (Render: 256 random bits, base64) is 44 characters.
SECRET_MIN_BYTES = 32
# The order of secp256k1's group: a secret key is 1 … N-1.
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
# How often the start looks whether the relay answers yet, and how long it gives the relay's first
# answer; each answer that does not come doubles that, so a slow start is waited out. It waits as
# long as the relay runs: the platform's health check is the deadline, not this file.
POLL_SECONDS = 0.2
NIP11_ACCEPT = "application/nostr+json"


class StartError(Exception):
    """Why the container does not start; the message says what to change."""


def say(message: str) -> None:
    print(f"[relay] {message}", file=sys.stderr, flush=True)


# ================================================================================ public keys
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values: list[int]) -> int:
    generators = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = (checksum & 0x1FFFFFF) << 5 ^ value
        for bit, generator in enumerate(generators):
            if top >> bit & 1:
                checksum ^= generator
    return checksum


def public_key(text: str, name: str) -> str:
    """`text` as a public key in 64 lowercase hex: from that form, or from an npub (NIP-19:
    bech32 as BIP-173 defines it, its checksum checked, 32 bytes). StartError otherwise."""
    said = text.strip()
    if len(said) == 64 and all(char in "0123456789abcdef" for char in said):
        return said
    refused = StartError(f"{name} must be a public key: npub1… (63 characters) or 64 lowercase hex characters. "
                         "It is public: paste the npub your client shows, never an nsec")
    if said.startswith("nsec1"):
        raise StartError(f"{name} holds an nsec, a SECRET key. Remove it from this service's environment now, treat "
                         "that key as exposed, and set the matching npub instead")
    if not said.startswith("npub1") or said != said.lower() or len(said) != 63:
        raise refused
    try:
        data = [_BECH32.index(char) for char in said[5:]]
    except ValueError:
        raise refused from None
    if _polymod([ord(char) >> 5 for char in "npub"] + [0] + [ord(char) & 31 for char in "npub"] + data) != 1:
        raise StartError(f"{name} is not a whole npub: its checksum does not hold (a character is missing or changed)")
    bits = "".join(f"{value:05b}" for value in data[:-6])
    if len(bits) % 8 >= 5 or "1" in bits[len(bits) - len(bits) % 8:]:
        raise refused
    raw = int(bits[:len(bits) - len(bits) % 8], 2).to_bytes(len(bits) // 8, "big")
    if len(raw) != 32:
        raise refused
    return raw.hex()


def npub(pubkey: str) -> str:
    """`pubkey` (64 hex) as an npub, for messages a person reads."""
    bits = "".join(f"{byte:08b}" for byte in bytes.fromhex(pubkey))
    bits += "0" * (-len(bits) % 5)
    data = [int(bits[index:index + 5], 2) for index in range(0, len(bits), 5)]
    expanded = [ord(char) >> 5 for char in "npub"] + [0] + [ord(char) & 31 for char in "npub"]
    checksum = _polymod(expanded + data + [0] * 6) ^ 1
    data += [checksum >> 5 * (5 - index) & 31 for index in range(6)]
    return "npub1" + "".join(_BECH32[value] for value in data)


def signing_key(secret: str) -> str:
    """The relay's own secret key, 64 hex: HMAC-SHA256 of KEY_DOMAIN under RELAY_SIGNING_SECRET.
    The same secret always gives the same relay; another secret is another relay."""
    raw = secret.encode("utf-8")
    if len(raw) < SECRET_MIN_BYTES:
        raise StartError(f"RELAY_SIGNING_SECRET is {len(raw)} bytes, and the relay's key is derived from it: it must "
                         f"be at least {SECRET_MIN_BYTES} bytes of secret (a platform-generated 256-bit value is 44 "
                         "characters)")
    key = hmac.new(raw, KEY_DOMAIN, hashlib.sha256).digest()
    if not 0 < int.from_bytes(key, "big") < SECP256K1_N:
        raise StartError("RELAY_SIGNING_SECRET derives a value that is no secp256k1 key (one secret in 2^128 does): "
                         "generate another")
    return key.hex()


# ================================================================================= settings
@dataclass(frozen=True)
class Settings:
    port: int
    host: str
    owner: str                          # 64 hex
    relay_key: str                      # the relay's secret key, 64 hex: never logged
    data_dir: Path
    config: hydrate.Config

    def __repr__(self) -> str:          # never the key
        return f"Settings(host={self.host!r}, port={self.port}, owner={npub(self.owner)})"

    @property
    def relay_url(self) -> str:
        """The URL every member signs in NIP-42 (NCLI_NIP11_URL)."""
        return f"wss://{self.host}"

    @property
    def relay_env(self) -> dict[str, str]:
        """What ncli reads, relay and admin CLI alike."""
        return {"NCLI_NIP11_URL": self.relay_url, "NCLI_NIP11_PRIVKEY": self.relay_key,
                "HOME": str(self.data_dir), "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")}


def _number(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    if not (raw.isascii() and raw.isdigit() and int(raw) > 0):
        raise StartError(f"{name} must be a whole number greater than zero, got {raw!r}")
    return int(raw)


def load(env: Mapping[str, str], *, app_dir: Path = APP_DIR) -> Settings:
    """The environment as this container's settings, or StartError naming every problem at once."""
    problems: list[str] = []
    values: dict[str, object] = {}

    def attempt(name: str, make):
        try:
            values[name] = make()
        except (StartError, hydrate.HydrateError) as exc:
            problems.append(str(exc))

    def port() -> int:
        raw = env.get("PORT", "").strip()
        if not (raw.isascii() and raw.isdigit() and 0 < int(raw) < 65536):
            raise StartError(f"PORT must be the port the platform routes to (1 to 65535), got {raw!r}")
        return int(raw)

    def owner() -> str:
        if not env.get("OWNER_NPUB", "").strip():
            raise StartError("OWNER_NPUB is not set. This relay admits its owner's key and whoever its owner invites, "
                             "and nobody by default: set it to the owner's public key (npub1…). Without it nothing "
                             "starts")
        return public_key(env["OWNER_NPUB"], "OWNER_NPUB")

    def host() -> str:
        named = env.get("RELAY_HOST", "").strip() or env.get("RENDER_EXTERNAL_HOSTNAME", "").strip()
        if not named:
            raise StartError("RELAY_HOST is not set, and the platform names no host (RENDER_EXTERNAL_HOSTNAME): set "
                             "RELAY_HOST to the host name members reach this relay at")
        return hydrate.hostname(named, "RELAY_HOST")

    def relay_key() -> str:
        if not env.get("RELAY_SIGNING_SECRET"):
            raise StartError("RELAY_SIGNING_SECRET is not set: the relay's own key is derived from it. Let the "
                             "platform generate one (render.yaml does), and never change it afterwards")
        return signing_key(env["RELAY_SIGNING_SECRET"])

    attempt("port", port)
    attempt("owner", owner)
    attempt("host", host)
    attempt("relay_key", relay_key)
    config = None
    try:
        # Every relay setting this container does not take from its environment is the example's.
        example = hydrate.load_config(hydrate.EXAMPLE_CONFIG, targets=[])["relay"]
        relay = {**example, "relay_host": values.get("host") or example["relay_host"], "relay_path": "",
                 "member_claims": False, "relay_name": env.get("RELAY_NAME", "").strip() or example["relay_name"],
                 "events_per_minute": _number(env, "EVENTS_PER_MINUTE", example["events_per_minute"]),
                 "max_blob_bytes": _number(env, "MAX_BLOB_BYTES", example["max_blob_bytes"]),
                 "max_uploads_per_signer": _number(env, "MAX_UPLOADS_PER_SIGNER", example["max_uploads_per_signer"])}
        config = hydrate.parse_config({**relay, "hygiene": {"forbidden_tokens": []}}, Path("the environment"),
                                      targets=[])
    except (StartError, hydrate.HydrateError) as exc:
        problems.append(str(exc))
    if problems:
        raise StartError("this relay's environment is not complete:\n  - " + "\n  - ".join(problems))
    return Settings(port=values["port"], host=values["host"], owner=values["owner"], relay_key=values["relay_key"],
                    data_dir=Path(env.get("DATA_DIR", "").strip() or app_dir / "data"), config=config)


# ============================================================================ the owner record
def _store_exists(data_dir: Path) -> bool:
    """Whether a relay has run on this disk: ncli keeps its store under `db/` (relay.yaml `store`)."""
    store = data_dir / "db"
    return store.is_dir() and any(store.iterdir())


def _is_key(value) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def read_identity(data_dir: Path) -> dict | None:
    """The record of who this disk's relay belongs to, or None on a disk that has none."""
    path = data_dir / IDENTITY_FILE
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, json.JSONDecodeError) as exc:
        raise StartError(f"{path} cannot be read ({exc}). It says whose relay this disk holds; nothing starts without "
                         "it. Restore it from the disk's snapshot") from exc
    keys = [record.get("owner"), record.get("relay")] if isinstance(record, dict) else []
    if (not isinstance(record, dict) or record.get("schema") != IDENTITY_SCHEMA or not _is_key(keys[0])
            or not (keys[1] is None or _is_key(keys[1]))):
        raise StartError(f"{path} is not an owner record this image wrote ({IDENTITY_SCHEMA}). Nothing starts on a "
                         "disk whose owner it cannot read")
    return record


def write_identity(data_dir: Path, record: dict) -> None:
    """Write the record whole or not at all: a new file beside it, renamed over it."""
    path = data_dir / IDENTITY_FILE
    temporary = path.with_name(f".{IDENTITY_FILE}.{os.getpid()}.writing")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(json.dumps(record, indent=2, sort_keys=True) + "\n")
        out.flush()
        os.fsync(out.fileno())
    os.replace(temporary, path)


def hold_owner(settings: Settings, *, now: float) -> dict:
    """The disk's owner record, held to OWNER_NPUB: written on an empty disk (the first start),
    and otherwise required to name the same owner. StartError for a disk whose owner is another
    key, or that holds a relay's store and no record of whose it is."""
    record = read_identity(settings.data_dir)
    if record is None:
        if _store_exists(settings.data_dir):
            raise StartError(f"{settings.data_dir} holds a relay's store and no {IDENTITY_FILE}: whose relay it is "
                             "cannot be told, and OWNER_NPUB does not decide it. Restore the record from the disk's "
                             "snapshot, or see docs/deploy-to-render.md, \"Replacing the owner\"")
        record = {"schema": IDENTITY_SCHEMA, "owner": settings.owner, "relay": None, "recorded_at": int(now)}
        write_identity(settings.data_dir, record)
        say(f"first start on this disk: its owner is {npub(settings.owner)}, recorded in {IDENTITY_FILE}")
        return record
    if record["owner"] != settings.owner:
        raise StartError(f"this relay's owner is {npub(record['owner'])} (recorded on its disk at its first start), "
                         f"and OWNER_NPUB names {npub(settings.owner)}. Changing the variable replaces nobody, so "
                         "nothing was started. Set OWNER_NPUB back, or see docs/deploy-to-render.md, \"Replacing the "
                         "owner\"")
    return record


def hold_relay_key(settings: Settings, record: dict, relay_pubkey: str) -> dict:
    """Hold the relay's own key to the one it first ran with (recorded then): a signing secret
    that was regenerated is another relay, whose members and rooms this store does not belong to."""
    if record.get("relay") is None:
        record = {**record, "relay": relay_pubkey}
        write_identity(settings.data_dir, record)
        return record
    if record["relay"] != relay_pubkey:
        raise StartError(f"this relay first ran as {npub(record['relay'])}, and RELAY_SIGNING_SECRET now derives "
                         f"{npub(relay_pubkey)}: the secret was changed or generated again. Every member checks the "
                         "relay's key, so it was stopped. Put the first secret back")
    return record


# ================================================================================ the processes
def drop_privileges(data_dir: Path, app_dir: Path = APP_DIR) -> None:
    """As root: give the disk's mount point and the configuration folder to RUN_AS, then become
    it, for good. As anyone else: check that the disk can be written, and say who owns it if not."""
    data_dir.mkdir(parents=True, exist_ok=True)
    if os.geteuid() == 0:
        uid, gid = RUN_AS
        for folder in (data_dir, app_dir):
            held = folder.stat()
            if (held.st_uid, held.st_gid) != RUN_AS:
                os.chown(folder, uid, gid)
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    if not os.access(data_dir, os.W_OK | os.X_OK):
        held = data_dir.stat()
        raise StartError(f"{data_dir} cannot be written by uid {os.geteuid()} (it belongs to {held.st_uid}:"
                         f"{held.st_gid}, mode {held.st_mode & 0o777:o}): mount the disk there, writable for the "
                         "container's user")


def render(settings: Settings, app_dir: Path = APP_DIR) -> None:
    """relay.yaml and the Caddyfile, from scripts/hydrate.py's own templates, private to this user."""
    for name, text in hydrate.single_container_files(settings.config).items():
        path = app_dir / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(text)


def check(settings: Settings) -> None:
    """Both files as this environment renders them, checked by the programs that read them:
    `ncli relay --check` and `caddy validate`. In a folder of its own, removed afterwards."""
    with tempfile.TemporaryDirectory() as folder:
        render(settings, Path(folder))
        for name, argv, env in (
                ("relay.yaml", ["ncli", "relay", "--check", "--config", f"{folder}/relay.yaml"], settings.relay_env),
                ("Caddyfile", ["caddy", "validate", "--config", f"{folder}/Caddyfile", "--adapter", "caddyfile"],
                 {"PORT": str(settings.port), "HOME": folder, "PATH": settings.relay_env["PATH"]})):
            done = subprocess.run(argv, capture_output=True, text=True, env={**env, "HOME": folder}, cwd=folder,
                                  check=False)
            if done.returncode != 0:
                raise StartError(f"`{' '.join(argv[:3])}` refused the rendered {name} (exit status "
                                 f"{done.returncode}):\n{done.stdout}{done.stderr}")
            say(f"{name}: checked by `{' '.join(argv[:3])}`")


def relay_identity(wait: float, port: int = hydrate.RELAY_PORT) -> str | None:
    """The relay's own public key from its NIP-11 document on loopback (`self`), or None when it
    does not answer within `wait` seconds."""
    request = urllib.request.Request(f"http://127.0.0.1:{port}/", headers={"Accept": NIP11_ACCEPT})
    try:
        with urllib.request.urlopen(request, timeout=wait) as response:
            document = json.loads(response.read())
    except (urllib.error.URLError, OSError, json.JSONDecodeError):
        return None
    own = document.get("self") if isinstance(document, dict) else None
    return own if isinstance(own, str) and len(own) == 64 else None


def admin(settings: Settings, *arguments: str, app_dir: Path = APP_DIR) -> dict:
    """`ncli relay <arguments> --json` against the running relay, signed with the relay's key."""
    argv = ["ncli", "relay", *arguments, "--json", "--config", str(app_dir / "relay.yaml")]
    done = subprocess.run(argv, capture_output=True, text=True, env=settings.relay_env, cwd=app_dir, check=False)
    if done.returncode != 0:
        said = (done.stderr.strip().splitlines() or [""])[-1]
        raise StartError(f"`{' '.join(argv[:4])} …` exited {done.returncode}: {said}")
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError as exc:
        raise StartError(f"`{' '.join(argv[:4])} …` did not print JSON: {exc}") from exc


def enroll_owner(settings: Settings, app_dir: Path = APP_DIR) -> None:
    """The owner's key on the relay, in the owner's role: enrolled, or its enrollment confirmed.
    Safe at every start: ncli answers an enrolled key with the record it holds."""
    held = admin(settings, "members", "add", settings.owner, "--role", hydrate.OWNER_ROLE, app_dir=app_dir)
    if held.get("pubkey") != settings.owner or hydrate.OWNER_ROLE not in (held.get("roles") or []):
        raise StartError(f"the relay did not enroll {npub(settings.owner)} as its {hydrate.OWNER_ROLE}: it answered "
                         f"{json.dumps(held, sort_keys=True)}")


def disk_report(data_dir: Path) -> str:
    usage = shutil.disk_usage(data_dir)
    return (f"{data_dir}: {usage.used:,} of {usage.total:,} bytes used ({100 * usage.used / usage.total:.1f}%). "
            "Messages and blobs share it, and the relay has no quota of its own: grow the disk before it fills")


def serve(settings: Settings, app_dir: Path = APP_DIR) -> int:
    """Run the relay, hold it to the disk's record, enroll the owner, then run the edge; stop both
    when either stops or a signal asks. The exit status: 0 after a signal, else the status of the
    process that stopped by itself (never 0: it was meant to run)."""
    stopping: list[int] = []
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda received, _frame: stopping.append(received))
    record = hold_owner(settings, now=time.time())
    render(settings, app_dir)
    say(disk_report(settings.data_dir))
    relay = subprocess.Popen(["ncli", "relay", "--config", str(app_dir / "relay.yaml")], env=settings.relay_env,
                             cwd=app_dir)
    edge = None
    try:
        own, wait = None, POLL_SECONDS
        while own is None and relay.poll() is None and not stopping:
            own = relay_identity(wait)
            if own is None:
                time.sleep(POLL_SECONDS)
                wait *= 2
        if own is not None:
            hold_relay_key(settings, record, own)
            enroll_owner(settings, app_dir)
            say(f"{settings.relay_url} is the relay {npub(own)}; its owner {npub(settings.owner)} is enrolled and "
                "mints its invites. Serving on port " + str(settings.port))
            edge = subprocess.Popen(
                ["caddy", "run", "--config", str(app_dir / "Caddyfile"), "--adapter", "caddyfile"], cwd=app_dir,
                env={"PORT": str(settings.port), "HOME": str(app_dir), "XDG_DATA_HOME": str(app_dir / ".caddy"),
                     "XDG_CONFIG_HOME": str(app_dir / ".caddy"), "PATH": settings.relay_env["PATH"]})
            while relay.poll() is None and edge.poll() is None and not stopping:
                time.sleep(POLL_SECONDS)
    finally:
        running = [process for process in (edge, relay) if process is not None]
        for process in running:                 # the edge first: no new request reaches a stopping relay
            if process.poll() is None:
                process.terminate()
            process.wait()
    if stopping:
        say(f"stopped on signal {stopping[0]}")
        return 0
    stopped = next((name, process.returncode) for name, process in (("relay", relay), ("edge", edge))
                   if process is not None and process.returncode is not None)
    say(f"the {stopped[0]} stopped by itself (exit status {stopped[1]}), so the container stops")
    return stopped[1] or 1


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    try:
        settings = load(os.environ)
        if argv == ["check"]:
            check(settings)
            return 0
        drop_privileges(settings.data_dir)
        if argv[:1] == ["admin"]:
            os.execvpe("ncli", ["ncli", "relay", *argv[1:], "--config", str(APP_DIR / "relay.yaml")],
                       settings.relay_env)
        if argv:
            raise StartError(f"unknown arguments {argv}: run it bare, as `check`, or as `admin <ncli relay "
                             "arguments>`")
        return serve(settings)
    except StartError as exc:
        say(f"not started: {exc}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
