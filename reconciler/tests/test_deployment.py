"""The reconciler as scripts/hydrate.py deploys it: a second container of the relay's pod on
Kubernetes, a service in the relay's network namespace on Compose, and nothing at all unless
`[reconciler] enabled = true`.

Real here: hydrate.py's own rendering of the checked-in templates, `kubectl kustomize` on the
Kubernetes tree, `docker compose config` on the Compose file, and the reconciler's own settings
loader reading the environment those two write. Not covered: a pod on a live AKS cluster with
Workload Identity, and the service on a live Azure VM.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import hydrate
import pytest
from nostr_mailbox import bech32, secp256k1

from reconciler import config

REPO = Path(__file__).resolve().parents[2]
IMAGE = "registry.example.com/crosswire-reconciler@sha256:" + "5e" * 32
GATEWAY = "registry.example.com/crosswire-gateway@sha256:" + "6a" * 32
CONTROL_KEY = "c3" * 32
GATEWAY_KEY, GUEST_KEY = (secp256k1.pubkey_gen(bytes([n]) * 32).hex() for n in (1, 2))
SETTINGS = {"enabled": True, "image": IMAGE, "gateway_image": GATEWAY, "gateway_pubkey": bech32.npub(GATEWAY_KEY),
            "relay_allowlist": [GUEST_KEY], "control_url": "https://control.example.com",
            "control_keys": [CONTROL_KEY, "d4" * 32], "control_audience": "api://crosswire-control",
            "authority_host": "https://login.example.com", "tenant_id": "11111111-2222-3333-4444-555555555555",
            "relay_id": "relay-example", "identity_client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "campaign": "acme", "poll_seconds": 45}


def example() -> dict:
    return tomllib.loads(hydrate.EXAMPLE_CONFIG.read_text())


def configured(reconciler: dict | None = SETTINGS, **changes) -> hydrate.Config:
    """relay.toml.example with `changes` at its top level and this [reconciler] (None: no section)."""
    raw = {**example(), **changes}
    if reconciler is None:
        del raw["reconciler"]
    else:
        raw["reconciler"] = {**raw["reconciler"], **reconciler}
    return hydrate.parse_config(raw, hydrate.EXAMPLE_CONFIG)


def refusal(**changes) -> str:
    with pytest.raises(hydrate.ConfigError) as refused:
        configured({**SETTINGS, **changes})
    return str(refused.value)


def test_without_a_reconciler_the_templates_render_what_they_always_did():
    absent, off = configured(None), configured({"enabled": False})
    for render in (hydrate.kubernetes_files, hydrate.compose_files):
        files = render(absent)
        assert files == render(off), "no [reconciler] section and enabled = false are one configuration"
        assert "reconciler.yaml" not in files
        for name in ("statefulset.yaml", "kustomization.yaml", "compose.yaml", ".env.example"):
            assert "reconciler" not in files.get(name, ""), name
    k8s = hydrate.kubernetes_files(absent)
    assert "  egress: []\n" in k8s["networkpolicy.yaml"], "the relay's pod still opens no connection"
    assert "serviceAccountName" not in k8s["statefulset.yaml"]
    # The example itself, and a configuration written before there was a reconciler, hydrate.
    hydrate.parse_config(example(), hydrate.EXAMPLE_CONFIG)
    assert example()["reconciler"]["enabled"] is False


def sidecar_environment(statefulset: str) -> dict[str, str]:
    """The reconciler container's literal environment, as statefulset.yaml writes it."""
    container = statefulset.partition("        - name: reconciler\n")[2].partition("          securityContext:")[0]
    return {name: json.loads(value) for name, value in
            re.findall(r"^ +- \{ name: ([A-Z0-9_]+), value: (\".*\") \}$", container, re.MULTILINE)}


def test_kubernetes_runs_the_reconciler_as_a_second_container_of_the_relays_pod(tmp_path):
    files = hydrate.kubernetes_files(configured(relay_path="/wire"))
    sts, off = files["statefulset.yaml"], hydrate.kubernetes_files(configured(None, relay_path="/wire"))["statefulset.yaml"]
    assert f"          image: {IMAGE}\n" in sts and f"          image: {hydrate.NCLI_IMAGE}\n" in sts
    assert "      serviceAccountName: nostr-relay-reconciler\n" in sts
    assert "      automountServiceAccountToken: false\n" in sts, "no token for this cluster's API is mounted"
    # What Kubernetes never updates in place is what it was: the sidecar is a change to the pod
    # template alone, rolled out when the operator deletes the pod.
    for immutable in ("  serviceName: nostr-relay\n", "  podManagementPolicy: OrderedReady\n",
                      "  selector: { matchLabels: { app: nostr-relay } }\n"):
        assert immutable in sts and immutable in off
    assert sts.partition("  volumeClaimTemplates:")[2] == off.partition("  volumeClaimTemplates:")[2]
    assert sts.partition("        - name: reconciler\n")[0] == \
        off.partition("      volumes:\n")[0].replace("      automountServiceAccountToken: false\n",
                                                      "      automountServiceAccountToken: false\n"
                                                      "      serviceAccountName: nostr-relay-reconciler\n"), \
        "the relay's own container is untouched"
    container = sts.partition("        - name: reconciler\n")[2].partition("      volumes:\n")[0]
    for line in ("readOnlyRootFilesystem: true", "allowPrivilegeEscalation: false", "capabilities: { drop: [ALL] }",
                 "secretKeyRef: { name: nostr-relay-signing, key: RELAY_SIGNING_KEY }",
                 "secretKeyRef: { name: nostr-relay-reconciler, key: KEEPER_KEY }",
                 "{ name: data, mountPath: /app/ncli/data }", "{ name: keeper-home, mountPath: /run/crosswire-keeper }",
                 "{ name: config, mountPath: /app/ncli/relay.yaml, subPath: relay.yaml, readOnly: true }",
                 "{ name: azure-identity-token, mountPath: /var/run/secrets/azure/tokens, readOnly: true }"):
        assert line in container, line
    assert "ports:" not in container and "resources:" not in container
    assert "          emptyDir: { medium: Memory }\n" in sts, "the keeper's home never reaches the volume"
    assert "serviceAccountToken: { audience: api://AzureADTokenExchange, path: azure-identity-token }" in sts

    # The environment the template writes is one the reconciler starts with.
    env = sidecar_environment(sts)
    settings = config.load({**env, "NCLI_NIP11_PRIVKEY": "ab" * 32, "KEEPER_KEY": "cd" * 32})
    assert (settings.identity, settings.client_id) == ("workload", SETTINGS["identity_client_id"])
    assert settings.authority_host == "https://login.example.com"
    assert str(settings.federated_token_file) == "/var/run/secrets/azure/tokens/azure-identity-token"
    assert settings.desired_state_url == "https://control.example.com/api/v1/crosswire/relays/relay-example/desired-state"
    assert settings.control_keys == {CONTROL_KEY, "d4" * 32} and settings.control_audience == "api://crosswire-control"
    assert (settings.relay_public_url, settings.relay_dial_url) == ("wss://relay.example.com/wire", "ws://127.0.0.1:5500")
    assert env["NCLI_NIP11_URL"] == "wss://relay.example.com/wire", "the admin CLI names the relay as the relay does"
    assert settings.running_images == {"ncli": hydrate.NCLI_IMAGE.rpartition("@")[2], "reconciler": "sha256:" + "5e" * 32,
                                       "gateway": "sha256:" + "6a" * 32}
    assert (settings.gateway_pubkey, settings.relay_allowlist) == (GATEWAY_KEY, {GUEST_KEY})
    assert (settings.poll_seconds, settings.limit_window_s, settings.campaign) == (45, 60, "acme")
    assert str(settings.state_dir) == "/app/ncli/data/reconciler" and str(settings.keeper_home) == "/run/crosswire-keeper"

    account = files["reconciler.yaml"]
    assert "kind: ServiceAccount" in account and "automountServiceAccountToken: false" in account
    assert f'azure.workload.identity/client-id: "{SETTINGS["identity_client_id"]}"' in account
    assert "kind: Role" not in account and "RoleBinding" not in account, "it can do nothing in the cluster"
    policy = files["networkpolicy.yaml"]
    assert "egress: []" not in policy.partition("---")[0]
    assert "ports: [{ protocol: UDP, port: 53 }, { protocol: TCP, port: 53 }]" in policy
    assert "    - ports: [{ protocol: TCP, port: 443 }]\n" in policy, "HTTPS out, and no other port"
    assert "  - reconciler.yaml" in files["kustomization.yaml"]

    if shutil.which("kubectl") is None:
        pytest.skip("kubectl is not installed")
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    built = subprocess.run(["kubectl", "kustomize", str(tmp_path)], capture_output=True, text=True, check=False)
    assert built.returncode == 0, built.stderr
    assert built.stdout.count("kind: ServiceAccount") == 1 and built.stdout.count("kind: StatefulSet") == 1
    assert "        name: reconciler\n" in built.stdout and "        name: relay\n" in built.stdout


def test_compose_runs_the_reconciler_in_the_relays_network_namespace(tmp_path):
    files = hydrate.compose_files(configured())
    assert "KEEPER_KEY=\n" in files[".env.example"]
    if shutil.which("docker") is None:
        pytest.skip("docker is not installed: `docker compose config` reads the hydrated file")
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    (tmp_path / ".env").write_text("RELAY_HOST=relay.example.com\nRELAY_SIGNING_KEY=" + "ab" * 32
                                   + "\nKEEPER_KEY=" + "cd" * 32 + "\n")
    done = subprocess.run(["docker", "compose", "-f", str(tmp_path / "compose.yaml"), "config", "--format", "json"],
                          capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    services = json.loads(done.stdout)["services"]
    service = services["reconciler"]
    assert service["network_mode"] == "service:relay", "ncli's admin CLI dials localhost:5500 and nothing else"
    assert service["image"] == IMAGE and service["user"] == "65532:65532" and service["read_only"] is True
    assert service["cap_drop"] == ["ALL"] and "ports" not in service
    assert "/run/crosswire-keeper:uid=65532,gid=65532,mode=0700" in service["tmpfs"]
    mounts = {volume["target"]: volume for volume in service["volumes"]}
    assert mounts["/app/ncli/relay.yaml"]["read_only"] is True and "/app/ncli/data" in mounts
    assert services["relay"]["image"] == hydrate.NCLI_IMAGE and "network_mode" not in services["relay"]

    settings = config.load(service["environment"])
    assert (settings.identity, settings.client_id) == ("imds", SETTINGS["identity_client_id"])
    assert settings.imds_endpoint == config.IMDS_ENDPOINT and settings.federated_token_file is None
    assert (settings.relay_public_url, settings.relay_dial_url) == ("wss://relay.example.com", "ws://127.0.0.1:5500")
    assert settings.keeper_key == "cd" * 32 and service["environment"]["NCLI_NIP11_PRIVKEY"] == "ab" * 32
    assert str(settings.state_dir) == "/app/ncli/data/reconciler"
    # Without the keeper's key in .env, Compose refuses the file: no half-configured service starts.
    (tmp_path / ".env").write_text("RELAY_HOST=relay.example.com\nRELAY_SIGNING_KEY=" + "ab" * 32 + "\n")
    done = subprocess.run(["docker", "compose", "-f", str(tmp_path / "compose.yaml"), "config", "--quiet"],
                          capture_output=True, text=True, check=False)
    assert done.returncode != 0 and "Set KEEPER_KEY" in done.stderr


def test_a_reconciler_section_is_checked_in_full():
    assert "must be an image pinned by digest" in refusal(image="registry.example.com/crosswire-reconciler:1.0")
    assert "must be an image pinned by digest" in refusal(gateway_image="crosswire-gateway:latest")
    assert "reconciler.control_url must be an https:// origin" in refusal(control_url="http://control.example.com")
    assert "reconciler.control_url must be an https:// origin" in refusal(control_url="https://control.example.com/api")
    assert "at least one Ed25519 public key" in refusal(control_keys=[])
    assert "at least one Ed25519 public key" in refusal(control_keys=["c3" * 31])
    assert "lists a key twice" in refusal(control_keys=[CONTROL_KEY, CONTROL_KEY])
    assert "reconciler.tenant_id must be a lowercase UUID" in refusal(tenant_id="contoso.example")
    assert "reconciler.relay_id must be" in refusal(relay_id="../other")
    assert "reconciler.poll_seconds must be a positive integer" in refusal(poll_seconds=0)
    assert "reconciler.enabled must be true or false" in refusal(enabled="yes")
    assert "reconciler.gateway_pubkey is empty" in refusal(gateway_pubkey="")
    assert configured({**SETTINGS, "gateway_image": "", "gateway_pubkey": "", "relay_allowlist": []})
    pasted = bech32.encode(bech32.NSEC, bytes([1]) * 32)
    for change in ({"gateway_pubkey": pasted}, {"relay_allowlist": [GUEST_KEY, pasted]}):
        said = refusal(**change)
        assert "must be a public key" in said and pasted not in said, "a secret key pasted by mistake is not repeated"
    assert "unknown key 'command' at the [reconciler]" in refusal(command="sh -c …")
    raw = example()
    del raw["reconciler"]["relay_id"]
    with pytest.raises(hydrate.ConfigError, match="missing key reconciler.relay_id"):
        hydrate.parse_config(raw, hydrate.EXAMPLE_CONFIG)


def test_the_keepers_quiet_window_is_the_window_relay_yaml_gives_one_key():
    """After the relay rate-limits its key the keeper waits one whole window of the relay's
    per-key budgets. hydrate.py tells it that window; relay.yaml is where it is set."""
    relay_yaml = hydrate.compose_files(configured())["relay.yaml"]
    budgets = re.findall(r"perPubkey: \{events: \d+, per: (\w+), burst: \d+\}", relay_yaml)
    assert budgets == ["1m", "1m"] and hydrate.LIMIT_WINDOW_SECONDS == 60
    assert sidecar_environment(hydrate.kubernetes_files(configured())["statefulset.yaml"])[
        "RELAY_LIMIT_WINDOW_SECONDS"] == "60"


def test_apply_makes_the_keepers_secret_once(tmp_path, monkeypatch):
    def toml(value) -> str:
        if isinstance(value, bool):
            return str(value).lower()
        if isinstance(value, list):
            return "[" + ", ".join(toml(item) for item in value) + "]"
        if isinstance(value, dict):
            return "{" + ", ".join(f"{json.dumps(k)} = {toml(v)}" for k, v in value.items()) + "}"
        return json.dumps(value)

    raw = example()
    raw["reconciler"] = {**raw["reconciler"], **SETTINGS}
    lines = [f"{key} = {toml(value)}" for key, value in raw.items() if not isinstance(value, dict)]
    for section, values in raw.items():
        if isinstance(values, dict):
            lines += [f"[{section}]", *(f"{key} = {toml(value) if value != {} else '{}'}" for key, value in values.items())]
    cfg = tmp_path / "relay.byoc.local.toml"
    cfg.write_text("\n".join(lines) + "\n")
    monkeypatch.setattr(hydrate, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(hydrate, "BUILD_DIR", tmp_path / ".build")
    calls, held = [], set()

    def kubectl(argv, *, stdin=None):
        calls.append((argv, stdin))
        if "get" in argv:
            return f"secret/{argv[argv.index('secret') + 1]}" if argv[argv.index("secret") + 1] in held else ""
        if "create" in argv:
            held.add(argv[argv.index("generic") + 1])
        return ""

    monkeypatch.setattr(hydrate, "run_kubectl", kubectl)
    assert hydrate.main(["--config", str(cfg), "--target", "kubernetes", "--apply"]) == 0
    created = [(argv, stdin) for argv, stdin in calls if "create" in argv]
    assert [argv[argv.index("generic") + 1] for argv, _ in created] == ["nostr-relay-signing", "nostr-relay-reconciler"]
    argv, key = created[1]
    assert "--from-file=KEEPER_KEY=/dev/stdin" in argv and re.fullmatch(r"[0-9a-f]{64}", key), "never in argv or a file"
    assert key != created[0][1] and key not in " ".join(" ".join(a) for a, _ in calls)
    order = [("create" in argv, "apply" in argv and "-k" in argv) for argv, _ in calls]
    assert order.index((True, False)) < order.index((False, True)), "the Secrets are there before the pod is"

    calls.clear()
    assert hydrate.main(["--config", str(cfg), "--target", "kubernetes", "--apply"]) == 0
    assert not [argv for argv, _ in calls if "create" in argv], "an existing keeper key is left untouched"


def test_the_image_carries_the_relays_own_admin_cli_and_pinned_dependencies():
    dockerfile = (REPO / "reconciler" / "Dockerfile").read_text()
    assert f"ARG NCLI_IMAGE={hydrate.NCLI_IMAGE}\n" in dockerfile, "the admin CLI is the pinned relay's own binary"
    base = re.search(r"^ARG PYTHON_IMAGE=(\S+)$", dockerfile, re.MULTILINE).group(1)
    assert f"ARG PYTHON_IMAGE={base}\n" in (REPO / "gateway" / "Dockerfile").read_text(), "one base image for both"
    assert "@sha256:" in base and "USER 65532:65532" in dockerfile and "EXPOSE" not in dockerfile
    pinned = dict(re.findall(r"^([a-z0-9-]+)==(\S+)", (REPO / "reconciler" / "requirements.txt").read_text(), re.MULTILINE))
    project = tomllib.loads((REPO / "pyproject.toml").read_text())
    group = dict(requirement.split("==") for requirement in project["dependency-groups"]["reconciler"])
    assert group == {name: pinned[name] for name in group}, "the suite runs the reconciler on what its image installs"
    gateway = dict(re.findall(r"^([a-z0-9-]+)==(\S+)", (REPO / "gateway" / "requirements.txt").read_text(), re.MULTILINE))
    assert pinned == {name: gateway[name] for name in pinned}, "and on the versions the gateway's image installs"


def test_an_operators_reconciler_settings_are_kept_out_of_what_git_publishes():
    tokens, _ = hydrate.private_tokens(configured(), hydrate.load_config(hydrate.EXAMPLE_CONFIG))
    for private in (IMAGE, GATEWAY, CONTROL_KEY, "https://control.example.com", SETTINGS["tenant_id"],
                    SETTINGS["identity_client_id"]):
        if private.casefold() not in hydrate.EXAMPLE_CONFIG.read_text().casefold():
            assert private.casefold() in tokens, private
    assert SETTINGS["tenant_id"] in tokens and CONTROL_KEY in tokens
