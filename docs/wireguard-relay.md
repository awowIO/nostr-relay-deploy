# WireGuard-native private relay

`--target wireguard` renders a self-hosted, invite-gated Crosswire relay with **zero public
DNS, zero TLS certificates, and zero public TCP ports**. The host exposes a single UDP port
(default `51820/udp`) that silently drops every packet not authenticated by a pinned Curve25519
peer key.

`ncli` runs inside the WireGuard container's network namespace (`network_mode: "service:wireguard"`)
with IP forwarding disabled (`net.ipv4.ip_forward = 0`) and an `iptables` rule dropping TCP
`5500` on any interface other than `wg0` and `lo`.

## Why `100.64.0.0/10`

`[wireguard] subnet` is validated to lie inside RFC 6598 CGNAT (`100.64.0.0/10`, default
`100.127.42.0/24`). That matches Crosswire's `vpn_only = true` address policy natively, so
clients dial `ws://100.127.42.1:5500` with `vpn_only = true` and zero DNS lookups. A narrow
`/24` route on `wg0` also coexists cleanly beside Tailscale or NetBird without route conflicts.

## Defense-in-depth layers

1. **Stealth WireGuard (L3):** Curve25519 peer authentication (plus optional per-peer
   `PresharedKey`) on one UDP port; no TCP port `80`, `443`, or `5500` is published on the host.
2. **Client `vpn_only = true`:** Crosswire refuses to dial any address outside loopback or
   `100.64.0.0/10` even if an environment variable tries to turn it off.
3. **Relay gates & key pin:** `auth_required: true`, `membership_required: true`,
   `inviteMaxUses: 1`, `membersOnly: {upload: true, download: true}`, and `relay_pubkey` pinned
   in `nostr.toml` so clients check the relay's NIP-11 `self` key before authenticating.
4. **End-to-end encryption & vault custody:** `require_encryption = true` enforces NIP-44 v2
   topic epoch keyrings for messages and Blossom blobs; `crosswire vault migrate --to keychain`
   seals client keys at rest.

## 1. Configure and hydrate

Generate a WireGuard keypair on each peer device (for example `wg genkey | tee private.key | wg pubkey`),
keeping each private key strictly on its own device. Then create a gitignored local config:

```bash
python3 scripts/hydrate.py init --target wireguard --host relay.example.com
```

Edit `[wireguard]` in `relay.local.toml` with your server's public `endpoint` (`<public-ip>:51820`),
`listen_port`, `subnet`, `relay_ip`, and each peer's `name`, unique `ip`, and `public_key`:

```toml
[wireguard]
endpoint = "198.51.100.10:51820"
listen_port = 51820
subnet = "100.127.42.0/24"
relay_ip = "100.127.42.1"
cpus = "2"
memory_limit = "4G"
peers = [
  { name = "operator", ip = "100.127.42.2", public_key = "<44-char-base64-pubkey>" },
  { name = "teammate", ip = "100.127.42.3", public_key = "<44-char-base64-pubkey>" },
]
```

Render into `.build/wireguard/`:

```bash
python3 scripts/hydrate.py --target wireguard
python3 scripts/hydrate.py --check-clean
```

This writes `compose.yaml`, `relay.yaml`, `.env.example`, `wg0.conf.example`,
`nostr.toml.example`, and one split-tunnel client profile per peer under `peers/<name>.conf.example`.

## 2. Deploy on the host

Copy `.build/wireguard/` to a Linux host (kernel 5.6+ with built-in WireGuard) whose firewall
allows **only inbound UDP `51820`** (no public TCP ports needed):

```bash
umask 077
sudo install -d -o 65532 -g 65532 data
( set -C; printf 'RELAY_SIGNING_KEY=%s\n' "$(openssl rand -hex 32)" > .env )
cp -n wg0.conf.example wg0.conf && chmod 600 wg0.conf
```

Generate the relay's WireGuard keypair on the host and paste `PrivateKey` into `wg0.conf`
(keeping the printed `PublicKey` for each peer's client profile):

```bash
docker run --rm --entrypoint sh \
  docker.io/linuxserver/wireguard:1.0.20250521@sha256:f33891344345b1f78705e723b633e3a3f94d08ae75ca1a5f48c5a449c35bf460 \
  -c 'k=$(wg genkey); printf "PrivateKey = %s\n# PublicKey = %s\n" "$k" "$(printf %s "$k" | wg pubkey)"'
```

Start the stack:

```bash
docker compose config --quiet && docker compose up -d
```

Keep `.env`, `wg0.conf`, and `data/` out of Git. `hydrate.py --check-clean` fails if a
`PrivateKey = ...`, `PresharedKey = ...`, or `RELAY_SIGNING_KEY` ever enters a tracked file.

## 3. Connect peers and enrol Crosswire

1. Give each peer their `peers/<name>.conf.example` with the relay's WireGuard `PublicKey`
   filled in (each peer fills in their own `PrivateKey` locally). Because `AllowedIPs` is
   `<relay_ip>/32`, only traffic to the relay enters the tunnel; normal internet traffic is
   untouched. For mobile WireGuard apps you can render a QR code on the host:
   ```bash
   docker compose exec -T wireguard qrencode -t ansiutf8 < peers/<name>.conf
   ```
2. With the WireGuard tunnel active on the operator workstation, fetch NIP-11 and note the
   `self` pubkey:
   ```bash
   curl -fsS -H 'Accept: application/nostr+json' http://100.127.42.1:5500/
   ```
3. Run `crosswire setup` (use a dedicated `--home` if this workstation also connects to another
   relay), set `relay_pubkey`, `vpn_only = true`, and `require_encryption = true` in
   `nostr.toml`, and seal local keys:
   ```bash
   crosswire --home ~/.config/crosswire-private setup \
     --relay ws://100.127.42.1:5500 --campaign <campaign> \
     --allow-cleartext --compose compose.yaml
   crosswire --home ~/.config/crosswire-private vault migrate --to keychain
   ```
4. Mint single-use signed topic invites (`crosswire topic invite ...`) and send each peer their
   `nostr.toml` + `nm1_` token over a separate verified channel. Each peer runs `crosswire join`
   and can open the local Web UI with `crosswire ui` (which serves over `127.0.0.1` while
   Python talks to `ws://100.127.42.1:5500` over WireGuard).

## Adding or revoking a peer

- **Add:** append a peer entry under `[wireguard] peers`, re-hydrate, update `wg0.conf` on the
  host, restart the `wireguard` container (`docker compose restart wireguard`), and mint a
  single-use topic invite.
- **Revoke:** remove the peer's `[Peer]` block from `wg0.conf` and restart `wireguard` to cut
  off network access immediately, then revoke their Nostr key from the relay/topic and run
  `crosswire topic rotate` so future messages use a fresh epoch key.
