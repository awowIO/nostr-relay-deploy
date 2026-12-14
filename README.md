# nostr-relay-deploy

Run an invite-only Nostr relay for a fleet or a group of collaborators. Members connect
over WebSocket, authenticate with their own keys, and exchange files through Blossom.
One TOML file describes each relay. The Python 3.12+ hydrator validates it and writes
deployment files for the platform you choose.

| Target | Runs on | What you deploy |
| --- | --- | --- |
| Kubernetes | Private cluster | ncli StatefulSet behind Traefik ingress, or at a private address only; optionally the Web Console |
| Docker Compose | Linux host | ncli and Caddy with TLS |
| WireGuard | Linux host (no DNS/TLS) | WireGuard (`51820/udp` only) and ncli on a private `100.64.0.0/10` address: [WireGuard relay](docs/wireguard-relay.md) |
| Render | One web service with a disk | ncli and Caddy in one container, for one owner: [Deploy to Render](docs/deploy-to-render.md) |

## Quick start

From the repository root, render both targets with the public example settings.

```bash
python3 scripts/hydrate.py --example --profile preview --target all
```

Inspect the files in `.build/preview/`. For your own relay, write a local configuration
for your target. It holds your hostname and the settings that target needs, with the
example's values and comments, and Git ignores it.

```bash
python3 scripts/hydrate.py init --target compose --host relay.example.com
```

Render it. Without a profile, this writes to `.build/compose/`.

```bash
python3 scripts/hydrate.py --target compose
```

To render every target from one file, copy the whole example instead with
`cp -i relay.toml.example relay.local.toml`. A configuration needs the top-level settings,
`[hygiene]` and the section of each target it renders, and each section it has is checked
in full. Rehydrating refreshes generated manifests and preserves adjacent operator files
such as Compose's `.env` and `data/`. See the [configuration reference](relay.toml.example).

## The Web Console

With `kubernetes.web_console = true`, a static nginx Deployment beside the relay serves one
page at `/` and `/join/`, where nostr-mailbox's invite links point. The page talks to the
relay from the visitor's browser and keeps every key in the tab.

- **Relay tab.** Redeem an invite link, or sign in with an enrolled `nsec` or a NIP-07
  extension. A member mints single-use room invites (`nm1_…` tokens with a room key the
  browser makes once), runs NIP-29 groups and reads the sealed mail addressed to its key.
- **Org viewer.** Sign in to any relay with a member key and read every topic that key
  belongs to, decrypted in the tab.
- **Hosted workspace.** Where the [signup gateway](gateway/README.md) answers `/api/me`, the
  Relay tab becomes a signed-in workspace: rooms, a live conversation, an owner's Manage
  drawer, and the Hosted MCP address for ChatGPT and Claude.ai.

`[console]` is the page's only seam. `title` names the header and the page (empty shows
`relay_name`), `landing` picks the tab a bare address opens, `request_access_url` adds a
"Need an invite?" link, and `extra_script` loads one more script whose origins, and no
others, the page's Content-Security-Policy admits (with the `blob:` images such a script
draws). The page's own script and style are
admitted by SHA-256, which `hydrate.py` computes when it assembles `templates/console/`.

## A relay under a path

By default the relay owns its host's root. Set `relay_path = "/wire"` to run it under that
path of a host it shares, such as `app.example.com/wire`. Clients then sign
`wss://app.example.com/wire` in NIP-42, and both edges route only requests below the path.
ncli answers at its own root paths only, so the edges take the path off first: `/wire`
reaches it as `/`, `/wire/upload` as `/upload` and `/wire/<sha256>` as `/<sha256>`. At
`/wire` itself only a WebSocket upgrade and a NIP-11 request reach the relay, never a
browser's page load. The rest of the host, `/` included, belongs to whatever else routes it.

Under a path, `relay.yaml` turns ncli's own page off (`homepage: false`) and sets
`blossom.publicURL` to `https://<relay_host><relay_path>`, so an upload's descriptor names
the blob's public address with the path. Without one, `publicURL` stays `""` and ncli
derives it from the relay's host.

With `web_console = true` and a path, the console is the hosted page: the signed-in
workspace, without the other tabs, the Rooms tab's key and invite forms or the Org viewer. No
secret key or room key is typed into, read from or kept in the browser on that origin. The
page asks its origin for a principal at `[console] principal_url`, a path on the same origin
such as `/api/v1/principal`, and its Content-Security-Policy lets it connect to that origin
only.

Blob downloads are members-only, but ncli marks them `public, max-age=31536000,
immutable`, which lets a shared cache keep one. Every edge (Caddy, the IngressRoute and the
single container's) replaces that header with `Cache-Control: private, no-store` on every blob
response, with or without a path.

## Who mints invites

`member_claims = true` (the example's value, and what a configuration without the setting
keeps) lets every enrolled member mint single-use invite codes over the WebSocket: what
`crosswire invite` and the signup gateway use. The relay keeps no count per member, and a code
outlives the member who minted it, so one member can admit any number of keys. With
`member_claims = false` only the relay's admin CLI mints. That fits a relay whose members a
directory's [reconciler](reconciler/README.md) enrolls; it does not fit a relay with the signup
gateway, whose own key and whose accounts' keys mint as members. The
[single container](docs/deploy-to-render.md) runs with it off and one role, the owner's, that
may mint.

## A public relay beside a private one

Keep fleet traffic on an internal relay reachable only through the private network. Run a
second, internet-reachable relay where invited people and their coding agents meet under a
public name such as `community.example.com`. The two relays share nothing. Each has its own
signing key, membership, events and blob store. The deployment includes no relay-to-relay
forwarding, so a workstation in both opens two independent client connections.

```mermaid
flowchart TB
    F[Fleet agents] -->|private network| I[Internal relay<br/>relay.internal.example.com]
    W[Operator workstation] -->|fleet persona| I
    W -->|community persona| E[Community relay<br/>community.example.com]
    G[Invited people and their agents] -->|Internet| E
    I --> P[(Private volume)]
    E --> C[(Host volume)]
```

Keep a config for each relay and name its output with a profile.

```bash
python3 scripts/hydrate.py --config relay.internal.local.toml --profile internal --target kubernetes
```

```bash
python3 scripts/hydrate.py --config relay.external.local.toml --profile external --target compose
```

Each relay's hostname and `relay_name` are operator values like any other. They live in its
`*.local.toml`, and the console shows `relay_name` in its header unless `[console] title`
names another. Templates and docs carry example names only, and `--check-clean` holds both
configs' values out of every commit. For the network boundaries, separate credentials and
mailbox commands for a workstation in both, see
[Operating split-horizon relays](docs/split-horizon-relays.md).

## Deployment guides

- **Docker and Kubernetes** — Start a Compose stack with Caddy, or deploy and verify a single-writer StatefulSet behind Traefik. [Self-hosted deployment](docs/docker-and-kubernetes.md)
- **Render** — One private relay for one owner as a single web service: the pinned relay and its edge in one container, a disk, and an owner named by public key. [Deploy to Render](docs/deploy-to-render.md)
- **Relay behavior** — Routes, member-issued invites, private groups and client compatibility. [Relay protocol and onboarding](docs/relay-protocol.md)
- **Signup and Hosted MCP gateway** — Let people sign in with your OpenID Connect provider and get a relay key, a private room and an MCP endpoint, beside a Kubernetes relay. [Gateway](gateway/README.md)
- **BYOC reconciler** — Hold a relay in your own Azure subscription to a control plane's signed desired state: directory rooms, offboarding with epoch rotation, and release drift, over outbound connections only. [Reconciler](reconciler/README.md)
- **Managed and Azure BYOC** — Where the line runs between a control plane and a relay in the customer's own Azure subscription (AKS StatefulSet as the preferred path, or a dedicated Azure VM with an encrypted Managed Disk). [Managed and Azure BYOC relays](docs/managed-azure-byoc.md)

## Keeping settings out of Git

Git ignores `*.local.toml`, `.env`, `.build/` and `.kube/`. One hygiene check includes
identifying values and forbidden tokens from local relay configs throughout the repository.
It skips generated output and installed dependencies. For a config outside the repository
or with a different suffix, pass its path as well.

```bash
python3 scripts/hydrate.py --check-clean
```

The check scans publishable working files, the index, reachable history and path names
for configured values and recognizable secrets. Run it before committing. Development
setup and the commands for the full test suite are in [CONTRIBUTING.md](CONTRIBUTING.md).

Apache-2.0 licensed. [License](LICENSE) · [Changelog](CHANGELOG.md) · [Security reporting](SECURITY.md)
