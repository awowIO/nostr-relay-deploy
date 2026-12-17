# Changelog

## Unreleased

- The reconciler now enrolls `GATEWAY_PUBKEY` on a fresh relay and restores it if removed.
  Set `GATEWAY_ROLE` to keep that key in a role defined by the relay. Existing roles are preserved.
- **A public gateway admits verified email addresses only, a breaking change for a provider that
  does not verify them.** A sign-in, and a bearer's first use, makes an account only when one token
  carries `email` and `email_verified: true`; anything less is refused before a key is made (403
  `email_missing`, `email_unverified`, `email_malformed`). An account that exists is reached by its
  bearer as before, and its browser sign-in needs the verified address too.
- `SIGNUPS=closed` stops new accounts at every door, `MAX_SIGNUPS_PER_IP_DAY` caps them per network
  address (an IPv4 address or an IPv6 /64, kept as a keyed digest; set uvicorn's
  `FORWARDED_ALLOW_IPS` behind an ingress), and `python -m gateway.migrate suspend` / `unsuspend`
  refuses one account at every door or lifts that. `/api/me` tells a signed-out console whether new
  accounts are open.
- **One daily invite quota.** An invite an MCP client mints with `mailbox_invite` now counts against
  `MAX_INVITES_PER_USER_DAY` beside the console's, is refused past it before anything is minted, and
  is listed and cancelled by the console like its own.
- **The gateway's hosted accounts stay on a reconciled relay.** With `HOSTED_KEY_ROSTER=true` a
  private gateway publishes which relay keys are its accounts in good standing (one addressable
  event its key signs), and the reconciler keeps exactly those beside the directory's: a key leaves
  the relay at the pass after its account's admission ends or it is suspended, and is enrolled again
  when the account is admitted again. Where `GATEWAY_PUBKEY` is set, a pass that reads no roster
  evicts no key the directory never listed and reports `keeper_failed` for the gateway's key, so no
  upgrade order evicts a hosted account. A receipt's `observed.members` gains `hosted`. This replaces
  "a gateway's hosted accounts must be in the directory" below.
- `member_claims` is a relay setting (top level of `relay.toml`): `true`, the default where it is
  left out, keeps member-minted invite codes; `false` leaves minting to the relay's admin CLI.
- **Deploy to Render.** `render.yaml` and `render/` are a single-container relay for one owner: the
  pinned ncli and a digest-pinned Caddy serving the shared route table on `PORT`, with
  `Cache-Control: private, no-store` on every blob and `/healthz` for the platform. `OWNER_NPUB` is
  the one key enrolled and the only one that mints invites; the start refuses a missing or replaced
  owner and a regenerated signing secret. See `docs/deploy-to-render.md`.
- The Web Console's Rooms tab leads with "Start free with your email" where a gateway answers, says
  plainly that a hosted account's keys are kept by the relay's sign-in service, and labels a key of
  one's own and the CLI as the advanced ways in.

- **Tool scopes, a breaking change for MCP clients.** A bearer on `/mcp` and `/tools/*` runs only the
  tools of the scopes it was granted: `crosswire.read`, `crosswire.post`, `crosswire.invite`. They are
  advertised in the RFC 9728 metadata and the OpenAPI document, and a call outside them is 403
  `insufficient_scope`. Let the provider grant them before deploying this gateway, then authorize
  clients again; `LEGACY_UNSCOPED_CLIENTS` lists client ids that keep every tool meanwhile.
- **A bearer no longer links itself to a Console account by its email address.** Only the account's own
  principal does, with the new optional claim `identities`; have the Console send it before deploying
  this gateway, or no new MCP client reaches an account a principal made. Links already made stay
  until a principal that carries the claim says otherwise.
- `CONSOLE_MEMBERSHIP_URL` and `CONSOLE_MEMBERSHIP_TOKEN_FILE` hold every bearer to company membership:
  the Console's yes is kept for at most 300 seconds, its no withdraws the account, and no answer past
  that is 503. `POST /api/membership/withdraw` lets the Console end an account at once. Without them a
  gateway asks nobody, as before.
- The tenant edge's attestation must name the request's `host`, live at most 5 seconds and carry a
  `policy_version` that is a whole number no older than the newest one seen.
- **The reconciler evicts every key on the relay that nothing vouches for**, not only one that left the
  directory: what stays is the directory, the keeper, `GATEWAY_PUBKEY` (needed with
  `RELEASE_GATEWAY_IMAGE`) and `RELAY_ALLOWLIST`. A `[reconciler]` section gains `gateway_pubkey` and
  `relay_allowlist`. Read "The relay's members" in `reconciler/README.md` before upgrading: a gateway's
  hosted accounts must be in the directory.
- The reconciler proves its identity a third way, `IDENTITY_MODE=token_file`: the pod's projected
  service account token at `TOKEN_FILE`, presented as it is to a control plane that verifies it
  against the cluster's own OIDC issuer (a K3s spoke), with no Azure client id or Entra token host.
  The file is read again once the token held expires or the control plane answers `401`, and a
  token whose `aud` does not name `CONTROL_AUDIENCE`, or that has expired, is never sent.
  `AZURE_IDENTITY` stays as the older name of `IDENTITY_MODE` for `workload` and `imds`.
- `SERVE_HOSTED_CONSOLE=true` makes the gateway serve the hosted page itself at `<PUBLIC_PATH>`,
  `<PUBLIC_PATH>/`, `<PUBLIC_PATH>/join` and `<PUBLIC_PATH>/join/`, byte for byte hydrate.py's
  hosted page with `principal_url` `/api/v1/auth/principal`, under its exact SHA-256
  Content-Security-Policy, so a spoke needs no console pod or ConfigMap. The gateway image now
  carries `templates/console/` (a `console` build context).
- `CONSOLE_PRINCIPAL_KEYS_FILE` and `INGRESS_ATTESTATION_KEYS_FILE` take the Console's and the
  edge's Ed25519 public keys from a file of PEM or 64-hex keys, instead of the inline variables or
  beside them.
- `reconciler/` is the v1 pull-based Crosswire BYOC reconciler: it pulls a desired state signed
  with Ed25519 over its canonical JSON (`crosswire.control/v1`, specified with a test vector in
  `reconciler/README.md`), refuses one that is unsigned by a pinned key, for another tenant or
  relay, expired, older than the last applied or rewritten under its generation, and applies the
  difference with `ncli relay members` and nostr-mailbox's `topic approve` and `topic revoke`,
  removals first. A sealed room admits only what an owner pinned in the data plane signed for. A
  key that leaves the directory leaves every room and the relay, with every open invite code.
  It reports NIP-11 version and gate drift from a digest-only release, and sends a receipt of
  identifiers, counts and state. It proves the managed identity by AKS Workload Identity or a
  VM's metadata service.
- `[reconciler]` (optional; `enabled = true`) renders it beside the relay: a second container of
  the StatefulSet's pod with a ServiceAccount bound to no Role, DNS and HTTPS egress for that
  pod, and `--apply` creating the keeper's Secret `nostr-relay-reconciler`; or a Compose service
  in the relay's network namespace, with `KEEPER_KEY` in `.env`. An existing configuration needs
  no change, and without the section the relay's pod template is byte for byte what it was.
  `examples/azure-vm/` gains `keeperKeySecretName` and the `tenantId` output.
- The gateway enrolls its signed-in people in a Thisbit review: with `THISBIT_IDENTITY_SECRET` and
  `THISBIT_SITE_KEY` (and optionally `THISBIT_SITE_ID`), `GET /api/thisbit-identity` signs a
  15-minute host assertion for the browser's account that Thisbit's `verify` admits, and
  `[console] extra_script.identity_url` puts `data-identity-url` on the widget's tag.
- The hosted page on a company origin is Crosswire: its own title and mark, a crumb back to the
  workspace at the origin's root, a quiet account pill, and a sign-in card that says which of
  signed out, refused or unavailable it is (with Try again), never a bare 401.
- A gateway under a base path keeps every redirect under it: the base is the request's ASGI
  `root_path`, so `/wire/api/me/` redirects to `/wire/api/me` (it went to the origin's `/api/me`),
  and `/wire/auth/login` sends a browser to the hosted page at `/wire/`.
- `docs/managed-azure-byoc.md` specifies the managed and Azure BYOC tiers: the trust boundary
  between a control plane and a relay in the customer's subscription (AKS StatefulSet preferred,
  reusing `--target kubernetes`, or a dedicated Azure Linux VM with an encrypted Managed Disk),
  two-mode room admission (automatic Entra sync by default, optional human-owner approval for
  sealed rooms), the pull-based reconciler (v1) and the no-publisher-access Marketplace Managed
  Application (v2). `examples/azure-vm/` is a Bicep starter for the dedicated Azure VM path,
  compiled and not yet deployed.
- The gateway answers only the origins it serves: a `Host` naming any other is 421 before any
  route runs, and each request's Origin check, RFC 9728 metadata, bearer audience, sign-in and
  session belong to its own origin. `LEGACY_PUBLIC_ORIGINS` keeps an old host answering while
  clients move off it. `TENANT_DOMAIN` and `PUBLIC_PATH` make a gateway one company's
  `https://<company>.<domain>/wire`, beside its relay at `wss://<company>.<domain>/wire` (the
  canonical NIP-42 URL), and require it to be private. `INGRESS_ATTESTATION_KEYS`,
  `TENANT_ACCESS_POLICY` and `TENANT_CONTAINER_ID` require a tenant edge's signed attestation,
  checked against the company's access policy, on every request; its ids may be numbers or strings.
- On a company origin the gateway signs people in with the Console's principal (`CONSOLE_PRINCIPAL_KEYS`,
  `CONSOLE_PRINCIPAL_ISSUER`), a short-lived EdDSA JWT sent as a bearer, and keys each account on
  its Console `account_id`. An account an OpenID Connect provider made keeps its relay key, rooms and
  bearers: the first principal for its email takes it over, and `python -m gateway.migrate
  link-account` settles the rest.
- Relay URLs are compared in one canonical form (no trailing slash, lowercase host, no default
  port), so a relay under a path works end to end. `python -m gateway.migrate move-relay` reseals
  every stored keyring and room declaration onto a new relay URL and cancels the old URL's open
  invites.
- The hosted Web Console page serves only the server-sealed workspace: it keeps no key in the
  browser, reaches the gateway with the Console's principal and never sends a cookie to it.
- `relay_path` runs the relay under a path of a host it shares (`/wire`): `NCLI_NIP11_URL` and
  the documented URLs carry it, the IngressRoute (with `nostr-relay-path-root` and
  `nostr-relay-path-strip` Middlewares) and the Caddyfile route only below it and take it off
  before ncli, and only a WebSocket upgrade or NIP-11 request reaches the relay at the path
  itself. `relay.yaml` gains `homepage` (off under a path) and `blossom.publicURL` (the path's
  address, so upload descriptors carry it; `""` at the root). With `web_console = true`, the
  console under a path is the hosted page: `HOSTED_CONSOLE_SCRIPTS`, `body.html` without its
  raw-keys regions, `connect-src 'self'`, and `[console] principal_url`, which it requires.
  An existing `relay.local.toml` needs `relay_path = ""` and, with a `[console]` section,
  `principal_url = ""`; its `relay.yaml` changes, so an apply renames the relay's ConfigMap and
  leaves an OnDelete rollout of `nostr-relay-0` pending.
- Both edges send every blob download with `Cache-Control: private, no-store` in place of
  ncli's `public, max-age=31536000, immutable`, which let a shared cache keep a members-only blob.
- A member its keeper removed is told so: the room feed, a fresh stream and a post answer 403
  `not_a_member` instead of 502, the removal wakes the room's streams so an open one ends with
  `event: error` `not_a_member`, and the console stops reading that room and says so in plain words.
  The gateway also recognizes removal from the relay's signed member list when reads return empty.

## 0.1.0

- `hydrate.py` validates one TOML file per relay and renders Kubernetes (ncli StatefulSet behind
  Traefik, or at a private address only) and Docker Compose (ncli and Caddy with TLS).
- Named profiles render several relays from one checkout; `hydrate.py init` writes a starting
  `relay.local.toml` for one target.
- `--check-clean` holds operator values and recognizable secrets out of working files, the index,
  reachable history and path names.
- `relay.yaml` makes the relay invite-only: members mint single-use invites, run private NIP-29
  groups, exchange recipient-only envelopes and store members-only Blossom blobs.
- Caddy and Traefik share one edge filter for NIP-11, the WebSocket, Blossom and the console.
- The Web Console (`kubernetes.web_console = true`) serves `/` and `/join/`: redeem an invite,
  sign in with an `nsec` or NIP-07, mint room invites and read sealed mail in the tab.
- Its Org viewer reads every topic a member key belongs to; its hosted workspace shows rooms, a
  live conversation and an owner's Manage drawer where the signup gateway answers.
- From-now history starts when an invite is created. Write-only invites require a CLI bearer link. The read-only role is advisory.
- `[console]` sets the title, the landing tab, an optional request-access link and one optional
  extra script, whose origins alone the SHA-256 Content-Security-Policy admits.
- `gateway/` signs people in with an OpenID Connect provider and gives each a relay key, a private
  room and a Hosted MCP endpoint, beside a Kubernetes relay.
- Tests run nostr-mailbox's CLI and the console against the pinned ncli relay and nostr-mailbox's
  LoopbackRelay, and the gateway against LoopbackRelay.
