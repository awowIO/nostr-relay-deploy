"""Witnesses for the single container's start (render/entrypoint.py), without Docker.

Real here: the environment it reads, the disk it keeps its owner record on (a folder of the
test's), scripts/hydrate.py rendering both files from the repository's own templates, and, with
NOSTR_MAILBOX_SRC, nostr-mailbox's own bech32 and secp256k1 against this file's standard-library
ones. The processes it starts (ncli, Caddy) and everything between them and a client are witnessed
against the built image by tests/test_hydrate.py's single-container test; nothing here stands in
for them.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "render"))

import entrypoint
import hydrate

OWNER = "9d317be1ad6498d980b377c09cb42dfaa201ce2e0d4170fa0bc3e974b521b470"
OTHER = "26ee29c8f72b9b217810e2b2e624ed7b1c382e54b96f9c28edbdf97d51b7b3c8"
RELAY = "e872f9840b3d1b9e2f6f3b6d7d2f8f3d5b1a2c3d4e5f60718293a4b5c6d7e8f9"
SECRET = "a platform-generated value, forty-four chars"


def environment(tmp_path: Path, **changes: str) -> dict[str, str]:
    """What render.yaml gives the container, on a disk of this test's."""
    env = {"PORT": "10000", "OWNER_NPUB": entrypoint.npub(OWNER), "RELAY_SIGNING_SECRET": SECRET,
           "RENDER_EXTERNAL_HOSTNAME": "crosswire-relay.example.com", "DATA_DIR": str(tmp_path / "data"), **changes}
    return {name: value for name, value in env.items() if value is not None}


def settled(tmp_path: Path, **changes: str) -> entrypoint.Settings:
    settings = entrypoint.load(environment(tmp_path, **changes))
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    return settings


# ================================================================================= public keys
def test_an_owner_is_named_by_an_npub_or_its_hex_and_never_by_a_secret_key():
    npub = entrypoint.npub(OWNER)
    assert npub.startswith("npub1") and len(npub) == 63
    assert entrypoint.public_key(npub, "OWNER_NPUB") == OWNER == entrypoint.public_key(f"  {OWNER}\n", "OWNER_NPUB")
    flipped = npub[:20] + ("q" if npub[20] != "q" else "p") + npub[21:]
    with pytest.raises(entrypoint.StartError, match="checksum does not hold"):
        entrypoint.public_key(flipped, "OWNER_NPUB")
    for wrong in (npub[:-1], npub.upper(), OWNER.upper(), OWNER[:-2], "npub1" + "b" * 58, "relay.example.com", ""):
        with pytest.raises(entrypoint.StartError, match="must be a public key"):
            entrypoint.public_key(wrong, "OWNER_NPUB")
    with pytest.raises(entrypoint.StartError, match="holds an nsec, a SECRET key") as refused:
        entrypoint.public_key("nsec1" + "q" * 58, "OWNER_NPUB")
    assert "q" * 58 not in str(refused.value), "the message never repeats the key"


@pytest.mark.skipif(not os.environ.get("NOSTR_MAILBOX_SRC"), reason="set NOSTR_MAILBOX_SRC=<nostr-mailbox checkout>/src")
def test_its_keys_are_the_keys_nostr_mailbox_reads():
    """The standard-library bech32 here against nostr-mailbox's own, both ways, and the derived
    relay key against its secp256k1: a secret key ncli and every member's client can use."""
    sys.path.insert(0, os.environ["NOSTR_MAILBOX_SRC"])
    from nostr_mailbox import bech32, secp256k1

    for index in range(64):
        secret = secp256k1.generate_secret()
        pubkey = secp256k1.pubkey_gen(secret).hex()
        theirs = bech32.encode(bech32.NPUB, bytes.fromhex(pubkey))
        assert entrypoint.npub(pubkey) == theirs and entrypoint.public_key(theirs, "OWNER_NPUB") == pubkey
        derived = bytes.fromhex(entrypoint.signing_key(f"{SECRET} {index}"))
        assert len(secp256k1.pubkey_gen(derived)) == 32


def test_the_relays_key_is_derived_from_the_secret_and_from_nothing_else():
    key = entrypoint.signing_key(SECRET)
    assert len(key) == 64 and key == entrypoint.signing_key(SECRET), "the same secret is the same relay"
    assert key != entrypoint.signing_key(SECRET + "!") and SECRET.encode().hex() not in key
    assert 0 < int(key, 16) < entrypoint.SECP256K1_N
    with pytest.raises(entrypoint.StartError, match=r"is 31 bytes.*at least 32 bytes"):
        entrypoint.signing_key("x" * 31)


# ================================================================================== settings
def test_the_environment_is_read_whole_and_every_problem_is_named_at_once(tmp_path):
    settings = entrypoint.load(environment(tmp_path))
    assert (settings.port, settings.host, settings.owner) == (10000, "crosswire-relay.example.com", OWNER)
    assert settings.relay_url == "wss://crosswire-relay.example.com"
    assert settings.relay_env["NCLI_NIP11_PRIVKEY"] == entrypoint.signing_key(SECRET)
    assert SECRET not in repr(settings) and settings.relay_key not in repr(settings)
    # A custom domain names the relay; without one it is the platform's host name.
    assert entrypoint.load(environment(tmp_path, RELAY_HOST="relay.example.org")).host == "relay.example.org"
    # Every relay setting it does not take from its environment is relay.toml.example's.
    example = hydrate.load_config(hydrate.EXAMPLE_CONFIG, targets=[])["relay"]
    relay = settings.config["relay"]
    assert {name: relay[name] for name in ("relay_name", "events_per_minute", "max_blob_bytes",
                                           "max_uploads_per_signer")} == {
        name: example[name] for name in ("relay_name", "events_per_minute", "max_blob_bytes", "max_uploads_per_signer")}
    assert (relay["member_claims"], relay["relay_path"]) == (False, "")
    tuned = entrypoint.load(environment(tmp_path, RELAY_NAME="Our relay", MAX_BLOB_BYTES="1048576",
                                        EVENTS_PER_MINUTE="30", MAX_UPLOADS_PER_SIGNER="1")).config["relay"]
    assert (tuned["relay_name"], tuned["max_blob_bytes"], tuned["events_per_minute"],
            tuned["max_uploads_per_signer"]) == ("Our relay", 1048576, 30, 1)

    with pytest.raises(entrypoint.StartError) as refused:
        entrypoint.load({"PORT": "0", "RELAY_SIGNING_SECRET": "short", "MAX_BLOB_BYTES": "lots"})
    said = str(refused.value)
    for problem in ("PORT must be the port", "OWNER_NPUB is not set", "RELAY_HOST is not set",
                    "RELAY_SIGNING_SECRET is 5 bytes", "MAX_BLOB_BYTES must be a whole number"):
        assert problem in said, problem
    with pytest.raises(entrypoint.StartError, match="RELAY_SIGNING_SECRET is not set"):
        entrypoint.load(environment(tmp_path, RELAY_SIGNING_SECRET=None))
    with pytest.raises(entrypoint.StartError, match="RELAY_HOST"):
        entrypoint.load(environment(tmp_path, RELAY_HOST="https://relay.example.org/"))


def test_it_renders_the_relay_and_its_edge_from_the_repositorys_own_templates(tmp_path):
    settings = settled(tmp_path, RELAY_NAME="Our relay")
    app = tmp_path / "app"
    app.mkdir()
    entrypoint.render(settings, app)
    assert {path.name: path.stat().st_mode & 0o777 for path in app.iterdir()} == {"relay.yaml": 0o600, "Caddyfile": 0o600}
    assert {name: (app / name).read_text() for name in ("relay.yaml", "Caddyfile")} == \
        hydrate.single_container_files(settings.config)
    relay, caddy = (app / "relay.yaml").read_text(), (app / "Caddyfile").read_text()
    assert 'name: "Our relay"' in relay and "memberClaims: false" in relay
    assert f"{hydrate.OWNER_ROLE}: {{can: [createclaim]}}" in relay
    assert ":{$PORT} {" in caddy and f"reverse_proxy {hydrate.SINGLE_UPSTREAM}" in caddy
    assert f'header >Cache-Control "{hydrate.BLOB_CACHE_CONTROL}"' in caddy
    # Nothing of the environment's secrets is written into either file.
    assert settings.relay_key not in relay + caddy and SECRET not in relay + caddy


# ============================================================================= the owner record
def test_the_first_start_records_the_owner_and_every_later_start_is_held_to_it(tmp_path):
    settings = settled(tmp_path)
    record = entrypoint.hold_owner(settings, now=1_800_000_000)
    path = settings.data_dir / entrypoint.IDENTITY_FILE
    assert record == json.loads(path.read_text()) == {"schema": entrypoint.IDENTITY_SCHEMA, "owner": OWNER,
                                                      "relay": None, "recorded_at": 1_800_000_000}
    assert path.stat().st_mode & 0o777 == 0o600 and [p.name for p in settings.data_dir.iterdir()] == [path.name]
    assert entrypoint.hold_owner(settings, now=1_900_000_000) == record, "the same owner: nothing is written again"
    # The same key, named the other way, is the same owner.
    assert entrypoint.hold_owner(settled(tmp_path, OWNER_NPUB=OWNER), now=0) == record

    with pytest.raises(entrypoint.StartError) as refused:
        entrypoint.hold_owner(settled(tmp_path, OWNER_NPUB=entrypoint.npub(OTHER)), now=0)
    said = str(refused.value)
    assert entrypoint.npub(OWNER) in said and entrypoint.npub(OTHER) in said
    assert "Changing the variable replaces nobody" in said and json.loads(path.read_text()) == record


def test_a_disk_that_holds_a_relay_and_no_record_of_its_owner_starts_nothing(tmp_path):
    settings = settled(tmp_path)
    store = settings.data_dir / "db"
    store.mkdir()
    assert entrypoint.hold_owner(settings, now=1)["owner"] == OWNER, "an empty store folder is no relay yet"
    (settings.data_dir / entrypoint.IDENTITY_FILE).unlink()
    (store / "relay.db").write_bytes(b"a store")
    with pytest.raises(entrypoint.StartError, match="holds a relay's store and no relay-identity.json"):
        entrypoint.hold_owner(settings, now=2)
    assert not (settings.data_dir / entrypoint.IDENTITY_FILE).exists(), "OWNER_NPUB did not decide it"


@pytest.mark.parametrize("held", [
    "not json", "[]", json.dumps({"schema": "another/1", "owner": OWNER, "relay": None}),
    json.dumps({"schema": entrypoint.IDENTITY_SCHEMA, "owner": OWNER.upper(), "relay": None}),
    json.dumps({"schema": entrypoint.IDENTITY_SCHEMA, "owner": OWNER, "relay": "soon"}),
    json.dumps({"schema": entrypoint.IDENTITY_SCHEMA, "relay": None}),
])
def test_an_owner_record_it_cannot_read_starts_nothing_and_is_left_as_it_is(tmp_path, held):
    settings = settled(tmp_path)
    path = settings.data_dir / entrypoint.IDENTITY_FILE
    path.write_text(held)
    with pytest.raises(entrypoint.StartError, match=r"relay-identity\.json"):
        entrypoint.hold_owner(settings, now=1)
    assert path.read_text() == held


def test_the_relay_is_held_to_the_key_it_first_ran_with(tmp_path):
    settings = settled(tmp_path)
    record = entrypoint.hold_owner(settings, now=1)
    pinned = entrypoint.hold_relay_key(settings, record, RELAY)
    assert pinned["relay"] == RELAY and entrypoint.read_identity(settings.data_dir) == pinned
    assert entrypoint.hold_relay_key(settings, pinned, RELAY) == pinned
    with pytest.raises(entrypoint.StartError) as refused:
        entrypoint.hold_relay_key(settings, pinned, OTHER)
    assert "the secret was changed or generated again" in str(refused.value)
    assert entrypoint.npub(RELAY) in str(refused.value) and entrypoint.read_identity(settings.data_dir) == pinned


def test_a_disk_it_cannot_write_is_said_with_who_owns_it(tmp_path):
    data = tmp_path / "data"
    data.mkdir(mode=0o500)
    if os.geteuid() == 0:
        pytest.skip("root writes anywhere: the image's own start is witnessed against the built image")
    with pytest.raises(entrypoint.StartError, match=rf"cannot be written by uid {os.geteuid()} .*mode 500"):
        entrypoint.drop_privileges(data, tmp_path)
    data.chmod(0o700)
    entrypoint.drop_privileges(data, tmp_path)


def test_the_blueprint_names_what_the_image_reads():
    """render.yaml against the image and its start: the Dockerfile it builds, the disk where the
    start keeps the store, the health check the edge routes, and the three variables the start
    requires, none of them holding a value of anyone's."""
    blueprint = (REPO / "render.yaml").read_text()
    dockerfile = (REPO / "render" / "Dockerfile").read_text()
    for line in ("runtime: docker", "dockerfilePath: ./render/Dockerfile", "dockerContext: .",
                 f"healthCheckPath: {hydrate.SINGLE_HEALTH_PATH}", 'autoDeployTrigger: "off"',
                 f"mountPath: {entrypoint.APP_DIR}/data", "- key: OWNER_NPUB\n        sync: false",
                 "- key: RELAY_SIGNING_SECRET\n        generateValue: true", '- key: PORT\n        value: "10000"'):
        assert line in blueprint, line
    assert "npub1" not in blueprint.replace("npub1…", "") and "nsec1" not in blueprint
    assert f"DATA_DIR={entrypoint.APP_DIR}/data" in dockerfile and "EXPOSE 10000" in dockerfile
    assert f"ARG NCLI_IMAGE={hydrate.NCLI_IMAGE}\n" in dockerfile, "the release every target pins"
    pinned = [line for line in dockerfile.splitlines() if line.startswith("ARG ")]
    assert len(pinned) == 3 and all("@sha256:" in line for line in pinned), "every base is pinned by digest"
    assert "USER " not in dockerfile and "pip install" not in dockerfile and "apt-get" not in dockerfile
