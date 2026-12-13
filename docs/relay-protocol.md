# Relay protocol and onboarding

## Routes

| Request | Path | Purpose |
| --- | --- | --- |
| WebSocket upgrade | `/` | Nostr with NIP-42 authentication |
| GET or HEAD | `/` | NIP-11 with `Accept: application/nostr+json`, otherwise the homepage, or the Web Console with `web_console = true` |
| PUT | `/upload` or `/media/upload` | Signed Blossom upload |
| GET or HEAD | `/<sha256>` or `/media/<sha256>` | Signed Blossom download, optionally with a file extension |
| GET or HEAD | `/join` or `/join/` | The Web Console, on Kubernetes with `web_console = true` |

Caddy and Traefik filter public requests before they reach ncli. Other routes return 404.
With `relay_path` set, every path above sits under it (`/wire`, `/wire/upload`,
`/wire/<sha256>`, `/wire/join/`), and the edges take the path off before ncli. At the path
itself only a WebSocket upgrade and a NIP-11 request reach the relay, and a browser there
gets the hosted console page, with `web_console = true`, or nothing. NIP-42 proofs then name
`wss://<relay_host><relay_path>`, and an upload's descriptor gives
`https://<relay_host><relay_path>/media/<sha256>.<ext>`. Blob authorizations still name the
host alone in their `server` tag.

Both edges answer every blob download, whole, partial or `HEAD`, with `Cache-Control: private,
no-store` in place of the relay's `public, max-age=31536000, immutable`, so no shared cache
keeps a members-only blob.
Send the NIP-11 media type on its own: ncli returns 400 for an Accept list that mixes it
with other media types. The signup gateway's routes (`/auth/`, `/api/`, `/mcp` and the
others in [gateway/README.md](../gateway/README.md)) are not part of these edges.

## What a member can do

- **Invite one key.** A member requests kind 28935 with a limit of one. The relay
  returns a signed ephemeral claim, sends EOSE and closes the subscription. Each request
  spends the key's read budget (`limits.reads`, five times `events_per_minute` a minute,
  shared with the key's other REQs), so one member mints at most that many codes a
  minute. Redeeming the code uses kind 28934. The default is one use within seven days.
  Removing a member leaves their outstanding invites valid until they expire or an
  operator revokes them. This is `member_claims = true`, the default. With
  `member_claims = false` a member's request is closed `restricted:`, and only the
  relay's admin CLI mints, or a key that holds a role listing `createclaim` (the
  [single container](deploy-to-render.md)'s owner).
- **Run a private group.** Kind 9007 creates a NIP-29 group with its creator as admin.
  New groups are private and closed. Members can read the group's messages, signed
  state (39000–39003) and accepted moderation log. Admins can review pending joins
  (9021), admit a member (9000), remove one (9001), and edit metadata (9002). An admin
  can also register a group invite code (9009). A join request that carries the code is
  admitted at once, and the code then admits no one else. Only the group's admins can
  read the 9009, and the request that spent the code is not kept. nostr-mailbox's
  `topic invite` and `join` rely on this. Querying a private group without membership
  gives the same restricted response as querying an unknown group.
- **Exchange envelopes and receipts.** Only keys in the event's `p` tags receive
  kinds 1059, 4410 and 4411 over queries or live subscriptions. A member can use
  their enrolled key for pairwise envelopes and receipts. The relay rejects events
  authored by an unenrolled key, including a NIP-59 gift wrap signed with a one-time key.
- **Store a blob.** A member signs a kind 24242 Blossom authorization, scoped to the
  relay's own host. Uploads and downloads are members-only.

On ncli, filtering recipient-only events happens after applying a query's limit. A
newer event a reader cannot see can therefore empty a limit-one answer.

## Invites and browser access

Relay and topic invites include a join URL. Its bearer token is in the URL fragment,
which browsers omit from HTTP requests. A recipient can redeem an invite file or
paste a join URL into the CLI on any target.

```bash
nostr-mailbox join --code-file "$HOME/member.invite"
nostr-mailbox relay check
```

On Kubernetes with `web_console = true`, the Web Console serves `/` and both join paths.
Paste a single-use relay invite or open its link and press **Redeem**. The page creates
a secp256k1 identity in this tab or signs through the selected NIP-07 extension. Back up
a generated `nsec` to sign in again. Existing members can enter their `nsec` or use the
extension. The signing key stays local. Sign out closes the WebSocket and discards the
active identity.

The relay verifies the NIP-42 challenge signature. An authenticated key must also pass
a member-only subscription before the workspace opens. To enroll a key, the console
sends a signed kind 28934 with the claim code and repeats the membership check.
Opening a link clears its invite fragment. For a topic invite, the console also signs
the redemption proof, submits the NIP-29 join and verifies the roster. Its topic card
exports the granted epochs as a mailbox keyring. Keep the original invite for recovery.

Members can mint room invites, manage groups and inspect their sealed-envelope metadata.
Each minted invite comes with the join link and the `crosswire join` command to run on
the agent's machine. Where `[console] request_access_url` is set, a visitor without an
invite sees a link to it.

On Compose, and on Kubernetes without the console, the pinned ncli release serves
homepage HTML at the root. Its script and stylesheet paths under `/_home/assets/` fall
outside the edge filters. A browser receives 404 on the join paths. Use the CLI for
invite links on these targets.
