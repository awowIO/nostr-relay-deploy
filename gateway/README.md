# Signup and Hosted MCP gateway

A small service that runs beside the relay and lets a person join it without an invite. They
sign in with your OpenID Connect provider (Ory Hydra, or any OIDC server with JWT access tokens),
which must vouch for their email address (`email_verified: true`), and the gateway:

1. gives the account a relay key of its own, and enrolls that key with a single-use NIP-43
   invite that the gateway's own member key mints;
2. opens the account's first private room (`main`): a NIP-29 group the account's key created and
   keeps, with an epoch-1 key and a self-addressed backup, made by nostr-mailbox's own
   `topic create`, so `crosswire` opens it like any other room;
3. serves nostr-mailbox's MCP tools for that account at `/mcp` (Streamable HTTP) and
   `/tools/<tool>` (OpenAPI 3.1), for ChatGPT, Claude.ai and other remote MCP clients that sign in
   with the same provider;
4. mints single-use `crosswire join '<link>'` invites into the account's rooms, charged to the
   account's own key and its daily quota, and lets a room's keeper admit, re-role and remove
   members, cancel invites and decline join requests;
5. serves each room's messages to the console, live, and posts into the room from the browser
   as the account's own key with harness `web-console`, so the account's MCP and CLI agents read
   the browser as a peer.

The relay's console (`templates/console/`) asks `GET /api/me`. Where the gateway answers, it
shows the signed-in account's rooms and a composer; where nothing answers, it shows the plain
relay console.

Nothing in this directory names an operator. Every domain, client and secret comes from the
environment.

## Configuration

| Variable | Required | What it is |
|---|---|---|
| `PUBLIC_ORIGIN` | yes | The relay's public HTTPS origin, e.g. `https://relay.example.com`. The console, `/auth/*`, `/api/*` and `/mcp` are served here, and a request whose `Host` names another host is answered 421 (see [Origins, company hosts and the tenant edge](#origins-company-hosts-and-the-tenant-edge)). Access tokens must name it, or it plus `/mcp`, in `aud`. A private gateway takes `<PUBLIC_ORIGIN>/mcp` alone. Everything the gateway hands out (the console's `mcp_url`, join links) names this origin. |
| `RELAY_PUBLIC_URL` | yes | The relay's public WebSocket URL, e.g. `wss://relay.example.com` or `wss://acme.app.example.com/wire`. Invite links name it, and so does every NIP-42 proof. It must be the URL the relay takes NIP-42 proofs for: ncli's `NCLI_NIP11_URL`, byte for byte, which ncli compares literally. Write it in nostr-mailbox's canonical form (`canonical_relay_url`: lowercase host, no default port, no trailing slash); any other spelling stops the process with the canonical one named. |
| `RELAY_INTERNAL_URL` | no | Where the gateway dials the relay inside the cluster, e.g. `ws://nostr-relay:5500`. If set, hosted homes dial it, with `allow_cleartext` and `relay_auth_url = RELAY_PUBLIC_URL`. Every token that leaves the gateway declares `RELAY_PUBLIC_URL` alone. |
| `OIDC_ISSUER` | yes | The provider's issuer, compared byte for byte with `iss`. The gateway fetches the JWKS from `<issuer>/.well-known/jwks.json` and exchanges codes at `<issuer>/oauth2/token`. |
| `OIDC_AUTH_ORIGIN` | no | The origin browsers are sent to (`<origin>/oauth2/auth`), when another host fronts the issuer. Defaults to the issuer. |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | yes | The gateway's own confidential client (`client_secret_basic`). Its redirect URI is `<PUBLIC_ORIGIN>/auth/callback`. Its allowed audiences must include `<PUBLIC_ORIGIN>/mcp`, the one audience a browser sign-in asks for. |
| `SESSION_SECRET` | yes | HMAC-SHA256 key for the browser cookies. At least 32 bytes (RFC 2104 §3). |
| `KEY_ENCRYPTION_KEY` | yes | 64 hex characters: the AES-256-GCM key that seals account keys, campaign keys and room keyrings in the database. |
| `GATEWAY_NSEC` | yes | An `nsec1…` (or 64-hex) key that is an enrolled relay member. It is used only to mint one invite per new account. The relay limits how fast one key can mint (`events_per_minute`), and that limit also caps signups per minute. |
| `DATA_DIR` | no | Default `/data`. Holds `gateway.db` (SQLite, WAL), the per-account lock files and, unless `HOMES_DIR` is set, `homes/<digest>/`, one nostr-mailbox home per account. |
| `HOMES_DIR` | no | An absolute path for the account homes instead of `DATA_DIR/homes`. Point it at a memory-backed tmpfs (a Kubernetes `emptyDir` with `medium: Memory`) so the homes' key files never reach the persistent volume or its backups. See [Storage and keys](#storage-and-keys). |
| `SIGNUPS` | no | `open` (the default) or `closed`. Closed, no new account is made, whoever signs in: 403 `signups_closed` at the browser's door and a bearer's, and `/api/me` says `signups: "closed"` so the console says so. Accounts that exist carry on. See [Who gets an account](#who-gets-an-account). |
| `MAX_DAILY_SIGNUPS` | no | New accounts per UTC day, default 200. When it is reached, a new account gets 429 and existing accounts still sign in. |
| `MAX_SIGNUPS_PER_IP_DAY` | no | New accounts one network address may make per UTC day: an IPv4 address, or an IPv6 /64. Unset, no address is counted or kept, and a public gateway says so in its log at start. See [Who gets an account](#who-gets-an-account) for which address is counted. |
| `MAX_ROOMS_PER_USER` | no | Rooms an account keeps, default 5. The first room counts. |
| `MAX_INVITES_PER_USER_DAY` | no | Invites an account mints per UTC day, default 20: one quota for the console's invites and an MCP client's `mailbox_invite` together. |
| `HOSTED_KEY_ROSTER` | no | `true` publishes which relay keys are this gateway's accounts in good standing, for the relay's reconciler to keep. Only on a private gateway. See [The hosted roster](#the-hosted-roster). |
| `MAX_ROOM_STREAMS_PER_USER` | no | Live room streams one account may hold open at once. Default: `MAX_ROOMS_PER_USER`, at least 1, so an account can watch every room it may keep at the same time. One more ends the account's oldest stream. |
| `MAX_MCP_SESSIONS_PER_USER` | no | MCP sessions one account may hold open at once, and as many `GET /mcp` streams. Default: the size of the gateway's MCP thread pool (anyio's default limiter, 40 threads), the most MCP calls it can run at once. One more closes the account's least recently used session or oldest stream. The startup log states both caps. |
| `CAMPAIGN` | no | The campaign each hosted home declares. Default `crosswire`, the same default as `crosswire setup`. |
| `RELAY_TIMEOUT_SECONDS` | no | How long to wait for one relay answer. Defaults to nostr-mailbox's own wait. |
| `OIDC_STATE_TTL_SECONDS` | no | How long a sign-in may take. Default 1800, Hydra's default `ttl.login_consent_request`. |
| `MCP_SSE_KEEPALIVE_SECONDS` | no | If set, `GET /mcp` streams send a comment at this interval, for proxies that close idle streams. If unset, the stream sends nothing unasked, as nostr-mailbox's own server does. |
| `ROOM_STREAM_POLL_SECONDS` | no | How often a room stream reads the room while the room's watch is down. The watch is one socket per streamed room that holds a REQ open on the relay, so a post from anywhere wakes the stream at once and a quiet room is not read at all. Default 30 seconds: nostr-mailbox's longest redial wait (`spool.RECONNECT_MAX_SECONDS`). On a private gateway, an open `GET /mcp` stream checks its admission at this interval too. |
| `ROOM_STREAM_KEEPALIVE_SECONDS` | no | A room stream that has sent nothing for this long checks its session and sends a comment, so proxies that close idle connections keep it open. The room's watch pings its relay socket at the same interval. Default 15. |
| `CROSSWIRE_META_KEYS` | no | nostr-mailbox's own: the only `meta` keys a post carries. The gateway sets it while it serves, to every key but `machine`, because nostr-mailbox would otherwise stamp each hosted post with the gateway's host name. Set it to narrow the keys further. A value that names `machine` stops the process. |
| `ALLOWED_EMAIL_DOMAINS` | no | Makes the relay private (see [Private relays](#private-relays)). Domains, separated by commas or spaces, e.g. `example.com, example.org`. A person is admitted when the provider vouches for an address at one of them exactly. A subdomain is admitted only if it is listed too. Set but empty, the gateway does not start. |
| `ALLOWED_EMAILS` | no | Makes the relay private. Whole addresses, e.g. `guest@example.org`, admitted on the same terms. Set either variable, or both. Set but empty, the gateway does not start. |
| `LEGACY_PUBLIC_ORIGINS` | no | Origins the gateway also answers on while clients move off them, separated by commas or spaces, e.g. a shared host the company used before it had its own. Each one is a whole front door of its own (see [Origins, company hosts and the tenant edge](#origins-company-hosts-and-the-tenant-edge)). None may share a host and port with `PUBLIC_ORIGIN` or with another. Set but empty, the gateway does not start. |
| `PUBLIC_PATH` | no | The path the gateway's whole surface lives under on `PUBLIC_ORIGIN`, e.g. `/wire`, when the origin's root belongs to another application (a company's Console). Its routes are then `<PUBLIC_PATH>/api/*`, `<PUBLIC_PATH>/mcp` and so on, and its MCP metadata is at `/.well-known/oauth-protected-resource<PUBLIC_PATH>/mcp`. With it set, browsers sign in with the Console's principal (`CONSOLE_PRINCIPAL_*`), the gateway sets no cookie there, and it must be private. See [Company origins](#origins-company-origins-and-the-tenant-edge). |
| `TENANT_DOMAIN` | no | Makes the gateway one company's Crosswire on that company's origin: the parent of the per-company origins, e.g. `app.example.com`. `PUBLIC_ORIGIN` must then be `https://<company>.<TENANT_DOMAIN>`, `PUBLIC_PATH` set, `RELAY_PUBLIC_URL` exactly `wss://<company>.<TENANT_DOMAIN><PUBLIC_PATH>`, and the gateway private. Set but empty, the gateway does not start. `TENANT_WIRE_DOMAIN`, the retired `<company>-wire` host, stops the process with a message naming this one. |
| `CONSOLE_PRINCIPAL_KEYS`, `CONSOLE_PRINCIPAL_ISSUER` | with `PUBLIC_PATH`, both | The Console's Ed25519 public keys (64 hex each, separated by commas or spaces, more than one while it rotates; or from `CONSOLE_PRINCIPAL_KEYS_FILE`) and its issuer, compared byte for byte with a principal's `iss`. See [The Console's principal](#the-consoles-principal). One without the other, or either without `PUBLIC_PATH`, the gateway does not start. |
| `CONSOLE_PRINCIPAL_KEYS_FILE` | no | The absolute path of a file of the Console's Ed25519 public keys, instead of `CONSOLE_PRINCIPAL_KEYS` or beside it (the gateway takes every key either lists): PEM public keys (`-----BEGIN PUBLIC KEY-----`, as `openssl pkey -pubout` writes them) and 64-hex keys separated by commas or whitespace, in any mix, such as a mounted Secret or ConfigMap. It is read once, at start. A file it cannot read, that lists no key, or that holds anything else (a private key, an RSA or EC key, a stray word) stops the process, naming what it found. A blank `CONSOLE_PRINCIPAL_KEYS` beside it counts as unset. |
| `INGRESS_ATTESTATION_KEYS`, `TENANT_ACCESS_POLICY`, `TENANT_CONTAINER_ID` | no, but all three or none | Behind a tenant edge: the edge's Ed25519 public keys (64 hex each, separated by commas or spaces, more than one while it rotates; or from `INGRESS_ATTESTATION_KEYS_FILE`), the company's access policy (`sso`, `sso+network` or `private`) and the company container this gateway serves. Every request but `/healthz` must then carry the edge's attestation (see [The tenant edge's attestation](#the-tenant-edges-attestation)), and a Console principal must name the same container. One or two of them set, the gateway does not start. |
| `INGRESS_ATTESTATION_KEYS_FILE` | no | The edge's keys from a file, as `CONSOLE_PRINCIPAL_KEYS_FILE` takes the Console's: instead of `INGRESS_ATTESTATION_KEYS` or beside it, PEM or 64 hex. With it, `TENANT_ACCESS_POLICY` and `TENANT_CONTAINER_ID` are needed as with the inline keys. |
| `CONSOLE_MEMBERSHIP_URL`, `CONSOLE_MEMBERSHIP_TOKEN_FILE` | no, but both or neither | The Console route that says whether a person is still a member of the company (`https://`; plain `http://` on loopback only), and the absolute path of a file holding the gateway's own bearer for it, such as a projected service account token, read for each question. Every bearer on `/mcp` and `/tools/*` is then held to that answer (see [Company membership](#company-membership)). It needs a private gateway and `TENANT_CONTAINER_ID`, the company it asks about. Unset, nobody is asked. One without the other, or a file that is empty or cannot be read, stops the process. |
| `LEGACY_UNSCOPED_CLIENTS` | no | For the move to [tool scopes](#tool-scopes): the provider's client ids (`client_id` in the access token), separated by commas or spaces, that still run every tool with a token that carries no `crosswire.*` scope. Unset, no client does. Set but empty, the gateway does not start. |
| `SERVE_HOSTED_CONSOLE` | no | `true` makes the gateway serve the hosted page itself, at `<PUBLIC_PATH>`, `<PUBLIC_PATH>/`, `<PUBLIC_PATH>/join` and `<PUBLIC_PATH>/join/`, so no console Deployment, nginx or ConfigMap is needed beside it (see [The hosted page](#the-hosted-page)). Default `false`. It needs `PUBLIC_PATH`; anything but `true` or `false` stops the process. |
| `TRUSTED_ROOM_AUTHORITIES` | no | Private gateways only: keeper keys (`npub1…` or 64 hex, separated by commas or spaces) whose signed grants are redeemed for rooms no account of this gateway created. Unset, a private gateway takes no such grant. Set but empty or malformed, the gateway does not start. |
| `THISBIT_IDENTITY_SECRET`, `THISBIT_SITE_KEY` | no, but both or neither | A Thisbit site's identity secret (`is_…`, shown once when signed-in reviewers are turned on) and its publishable key (`pk_…`). Together they turn on `GET /api/thisbit-identity` (see [Thisbit review](#thisbit-review)). One without the other, or a key that is not a `pk_` key, the gateway does not start. |
| `THISBIT_SITE_ID` | no | The same site's id (a UUID). With it every identity names the site in `aud`, which Thisbit compares with the site's id (never its key) and requires on an `identity_only` site. Without the two above, the gateway does not start. |

A value that is missing or malformed stops the process with a message naming it.

The gateway refuses to start if `NOSTR_MAILBOX_TRUST`, `NOSTR_MAILBOX_IDENTITY`,
`NOSTR_MAILBOX_SEAT`, `NOSTR_MAILBOX_HOME`, `CROSSWIRE_SESSION_ID`, `CROSSWIRE_HARNESS`, or a
harness's own session variable (`CLAUDE_CODE_SESSION_ID`, `CLAUDE_SESSION_ID`,
`CODEX_THREAD_ID`, `ANTIGRAVITY_CONVERSATION_ID`) is set. Each one would apply to every account
at once. A session variable would make every account's browser and MCP sessions one session, so
none of them would read the others' posts as a peer's.

### The provider

- Register one confidential client for the gateway, with redirect URI
  `<PUBLIC_ORIGIN>/auth/callback`, scopes `openid email profile`, and audience
  `<PUBLIC_ORIGIN>/mcp`. With `LEGACY_PUBLIC_ORIGINS`, register `<origin>/auth/callback` and
  `<origin>/mcp` for each of them too: a sign-in returns to the origin it started at. A browser sign-in asks for that one audience alone, as `audience` and
  as RFC 8707 `resource`: a provider that grants one audience per authorization refuses a
  request that names two (`invalid_target`) at its consent step, and the person never comes
  back.
- Access tokens for `/mcp` and `/tools/*` must name `<PUBLIC_ORIGIN>`, `<PUBLIC_ORIGIN>/mcp`
  or both in `aud`, and nothing else. A private gateway takes exactly `<PUBLIC_ORIGIN>/mcp`, the
  resource its metadata advertises, and needs `iat`. A client that holds an origin-only grant
  stops working when the gateway is made private.
- Token times are checked with one second of leeway, the resolution of a JWT NumericDate. A
  provider clock more than a second ahead is refused.
- MCP clients register themselves through Dynamic Client Registration. They find the provider
  through `/.well-known/oauth-protected-resource/mcp`, which the `WWW-Authenticate` header of
  every 401 from `/mcp` points to. They need JWT access tokens whose `aud` names the gateway.
- MCP clients ask for what `scopes_supported` advertises, the three [tool scopes](#tool-scopes)
  among it. The provider must know `crosswire.read`, `crosswire.post` and `crosswire.invite`, let
  its clients register for them, and write the granted ones into the access token, **before** this
  gateway is deployed: one that refuses an unknown scope refuses the client. With Hydra, they are in
  the client's `scope` and come out in `scp`. The gateway's own client needs none of them.
- The browser session lasts as long as the ID token: `cw_session` expires at the ID token's
  `exp`. After that, Sign in goes through the provider again, and with a live provider session
  it comes straight back.

### Tool scopes

An access token runs the tools of the scopes it was granted, on a public gateway and a private one
alike. They are read from `scope` (RFC 9068's text) and `scp` (Hydra's list).

| Scope | Tools |
|---|---|
| `crosswire.read` | `mailbox_list`, `mailbox_watch`, `mailbox_history`, and `mailbox_board`'s reading actions: `route_list`, `condition_list`, `claim_list`, `handoff_read`, `checkpoint_get` |
| `crosswire.post` | `mailbox_post`, `mailbox_ack` (its note and outcome are published in the room), and every other `mailbox_board` action |
| `crosswire.invite` | `mailbox_invite`, `mailbox_join`, `mailbox_revoke` |

A call outside them is `403` `{error: "insufficient_scope", message, scope}`, before anything runs,
with `WWW-Authenticate: Bearer …, error="insufficient_scope", scope="…"` naming everything to ask
for: the identity scopes, what the token already had, and the one it lacks. A JSON-RPC batch is
checked whole first, so a refused one ran nothing. `initialize`, `ping` and `tools/list` need no
scope. The browser's session and principal are the person's own and are not held to scopes.

A token from before the scopes carries none, and runs no tool until its client is authorized again.
To move clients one at a time, list their ids in `LEGACY_UNSCOPED_CLIENTS`; the gateway warns at
each start while any is listed. A listed client whose token does carry a tool scope is held to it.

### Who gets an account

**A verified email address, on every gateway.** A sign-in makes or reaches an account only when one
token carries `email` and `email_verified: true` (the JSON value, never `"true"` or `1`), and the
address reads strictly (see [Private relays](#private-relays) for the parsing). A public gateway
lists nobody and admits any such address; a private one also holds it to its lists. A sign-in
without one is refused before anything is made: no key, no daily signup, no session, and the page
says why (403 `email_missing`, `email_unverified` or `email_malformed`). So the provider must
release the `email` scope and verify addresses; one that does neither gives nobody an account here.

A bearer's first use (`/mcp`, `/tools/*`) makes an account on a public gateway under the same rule:
the access token must carry the verified pair (at the top level, or under Hydra's `ext`), or the
call is 403 and names the browser sign-in. An account that exists is reached by its bearer whatever
address the token carries, as before.

**The operator's switches.**

- `SIGNUPS=closed` stops new accounts at once, at every door.
- `MAX_DAILY_SIGNUPS` caps new accounts a day for everyone together.
- `MAX_SIGNUPS_PER_IP_DAY` caps them per network address. The address is the one uvicorn reports as
  the client, and uvicorn takes a proxy's `X-Forwarded-For` only from the addresses in its own
  `FORWARDED_ALLOW_IPS` (loopback, unless set). **Behind an ingress, set `FORWARDED_ALLOW_IPS` to the
  ingress's addresses**, or every sign-in counts as the ingress's one address and the limit becomes
  one for everyone. The gateway logs what it counts by at start. It keeps a keyed digest of the
  address (HMAC under `SESSION_SECRET`) with today's count, never the address, and drops yesterday's.
  A refusal is 429 `signup_source_limit` with `limit`, `used` and `resets_at`. A request whose client
  address cannot be told makes no account (500 `client_address_unknown`).
- `python -m gateway.migrate suspend` refuses one account at every door until `unsuspend`
  ([Operator tools](#operator-tools)).

Each limit counts account creation only: a person who already has an account signs in whatever the
counts say.

### The hosted roster

A relay under a directory's reconciler (`reconciler/README.md`) evicts every key the directory does
not list, and the gateway's accounts each have a relay key no directory lists. With
`HOSTED_KEY_ROSTER=true` the gateway says which keys those are: one addressable event on the relay,
kind `30078` with `d` `crosswire/hosted-keys`, signed by `GATEWAY_NSEC`, whose content is
`{"v": 1, "keys": [...]}`. The reconciler pins the gateway's key already (`GATEWAY_PUBKEY`) and keeps
exactly the keys on the roster.

- **Who is listed.** Every account but a suspended one and one whose admission ended (a refused
  sign-in, an address the allowlists no longer admit, the Console's withdrawal). It lists keys,
  never whose they are; any member of the relay can read it.
- **When it is written.** A new account's key is listed before the relay enrolls it, under the
  account's lock: a roster that cannot be published enrolls nothing, and the sign-in says so (502).
  The gateway also publishes at start and after an admission ends, from a task of its own that
  tries again every 30 seconds until the relay takes it, so a relay that is down fails no
  withdrawal. `gateway.migrate suspend` and `unsuspend` publish it themselves.
- **Coming back.** An account whose admission ended loses its relay membership at the reconciler's
  next pass. The gateway forgets that membership when the admission ends, so the account's next
  admission lists its key and enrolls it again.
- **How many.** The roster is one event, at most what nostr-mailbox's relay client reads back in one
  message (131,072 bytes, about 1,900 keys), or the relay's `max_message_length` if that is smaller.
  Each publication logs how full it is. Past it the publication is refused (503
  `hosted_roster_full`) and the account that would not fit is not made.
- **Only a private gateway.** A public one would vouch for anyone its provider signs in, so the
  gateway refuses to start with `HOSTED_KEY_ROSTER=true` and no allowlist.

### Room invites on a public gateway

A public gateway (neither `ALLOWED_EMAIL_DOMAINS` nor `ALLOWED_EMAILS` set) redeems unsigned room
invites, because an ordinary `crosswire` home mints unsigned ones, and so do its own homes. It
also redeems keeper-signed grants, as a private gateway does.

- **A room an account of this gateway created.** The gateway knows the room's keeper, so the
  invite must name that account as its inviter, signed or not. An unsigned invite's declaration
  becomes the joined room's, so it must name no other key as an operator, lead, reviewer or
  invite authority. Anything else is refused with 400 `not_room_authority`, and nothing is
  spent.
- **A room made elsewhere (a keeper outside this gateway).** Nothing authenticates an unsigned
  invite's inviter (`owner`) or its operators: the gateway takes them as the token declares
  them, as nostr-mailbox's own `crosswire join` does on a laptop, and the member's key sync
  takes the room's later epoch keys from them. The token is a bearer secret, so whoever handed it
  to the member decided who the room's authorities are. The relay still checks the token's relay
  code and group code, so a token made up without real codes is refused.
- **To require signed grants everywhere,** run the gateway private.

### Private relays

Set `ALLOWED_EMAIL_DOMAINS`, `ALLOWED_EMAILS` or both, and the gateway admits only the people they
list. With neither set, the gateway is public, and this section does not apply.

- **Who is admitted.** A person whose token carries `email` and `email_verified: true` (the JSON
  value true: `"true"` and `1` are refused), with the address listed in `ALLOWED_EMAILS` or its
  domain listed in `ALLOWED_EMAIL_DOMAINS`. Domains match whole: `example.com` admits
  `person@example.com`, not `person@sub.example.com`, `person@evil-example.com` or
  `person@example.com.evil.test`. Case does not matter.
- **What is refused.** A token with no email, an unverified email, or an address that cannot be
  read strictly: anything beyond ASCII, more than one `@`, a quoted local part, an address
  literal, a trailing dot. List an internationalized domain in its `xn--` form.
- **Where it is checked.**
  - At `/auth/callback`, before anything is provisioned. A refused person gets a 403 page that
    says why. No key is made, no daily signup is used and no session is set. If the subject
    already has an account, its recorded email is cleared, which ends the account's sessions
    and refuses its bearers until a sign-in is admitted again.
  - At every read of the session cookie: the session ID in SQLite and the address against the
    current lists. Logout retires that browser's session. A refused login or a change of
    admitted address retires every session of that subject. Room reads check again before
    returning messages or sending a snapshot. An open stream checks again before every frame,
    keepalives included, and ends with `signed_out` when its session loses access.
  - At every bearer on `/mcp` and `/tools/*`. The access token must carry its own verified,
    admitted email, equal to the account's recorded email, at the top level or under `ext`
    (where Hydra puts the consent session's claims). `email` and `email_verified` are read from
    the same place, and mirrored fields must agree. An account needs a completed private
    browser sign-in before its bearer can use the relay. A refusal is a 403 `{error, message}`,
    where `error` is `email_missing`, `email_unverified`, `email_malformed`, `not_admitted` or
    `sign_in_required`.
  - Against the company's Console, when `CONSOLE_MEMBERSHIP_URL` is set: see
    [Company membership](#company-membership).
  - Against a revocation cutoff. When an account's admission is withdrawn, granted again or
    moved to another address, the gateway records the time. A bearer whose `iat` is not past it
    gets a 401 `invalid_token` challenge, so its client fetches a new token. `iat` is in whole
    seconds and the provider's clock may run a second ahead, so a token counts as past the
    cutoff from the first whole second after it plus one. An account with no admission record
    gets its cutoff at its next admitted sign-in, so no bearer from before that sign-in is
    taken. An MCP session belongs to the admission it was opened under: after a readmission its
    id answers 404, and the client initializes again.
- **Rooms take signed invites only.** A private gateway's homes declare nostr-mailbox's
  `require_encryption`: a room's keys are taken only from the keys its declaration names, and a
  room invite only as a grant its keeper signed (nostr-mailbox's corporate invites). The
  console's and MCP's invites are grants signed by the minting account's own key, declaring the
  public relay alone, so a laptop whose pinned declaration names the keeper takes them. A
  member's home redeems a grant from the account of this gateway that created the room, or from
  a key listed in `TRUSTED_ROOM_AUTHORITIES`, as nostr-mailbox decoded it (signature checked,
  only the dial address changed), against a pin the gateway writes for that one join. The
  joined room declares that keeper as its one operator and invite authority. The grant's
  `expires_at` is checked again under the account's lock, right before redemption. Refusals are
  400s, and nothing is reserved or spent: `invite_expired`, `signed_invite_required` for an
  unsigned token, `not_room_authority` for a grant whose signer did not create the room here,
  `unknown_room_authority` for a room no account here created and no trusted authority signed,
  and `invalid_token` for a grant edited under its signature.
- **What the provider must send.** `email` and `email_verified` in the ID token and, for MCP
  clients, in the access token. With Hydra, the consent step sets both in the session's
  `id_token` and `access_token` claims.
- **What the gateway trusts.** The provider's `email_verified`. A provider that lets someone
  register an address at a listed domain without proving they control it admits that person.
  The issuer must establish ownership of the specific address, or receive equivalent assurance
  from a trusted directory; in a multitenant federation, a directory ID alone gives none. These
  lists govern gateway credentials. A redeemed CLI invite grants a separate relay membership,
  with its own revocation.

On private HTTPS gateways the browser cookies are `__Host-cw_oauth` and `__Host-cw_session`:
`Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`. The host prefix keeps sibling domains from
setting either cookie.

### Origins, company origins and the tenant edge

- **Every request names one origin the gateway serves.** Its `Host` header (HTTP/2's
  `:authority`) must name the host and port of `PUBLIC_ORIGIN` or of one of
  `LEGACY_PUBLIC_ORIGINS`, in any case, with the scheme's default port spelled out or left out.
  Anything else is answered `421` `misdirected_request` before any route runs. That includes a
  second `Host` header, a trailing dot, userinfo and a path. A connection a client reuses for
  another host under one wildcard certificate (HTTP/2 coalescing) reaches nothing. So does a
  host a proxy routes here by mistake. `GET /healthz` alone answers on any `Host`, because the
  kubelet probes the pod at its own address. The proxy in front must pass the client's `Host` on
  unchanged, which Traefik and Caddy do by default.
- **On an origin with a base path, every route is under it.** With `PUBLIC_PATH=/wire`, a request
  to `PUBLIC_ORIGIN` must name `/wire` or a path under `/wire/` (whole segments: `/wirex` is not
  under it), or `/.well-known/oauth-protected-resource/wire/mcp`, the RFC 9728 §3.1 metadata of the
  resource `<PUBLIC_ORIGIN>/wire/mcp`. Anything else is `404` `not_found` before any route runs: the
  rest of the origin is the Console's. The gateway takes the base off itself (it is the request's
  ASGI `root_path`, so a redirect it makes, such as `/wire/api/me/` to `/wire/api/me`, stays under
  it), so the proxy forwards these paths unchanged. Legacy origins are served at their root, as before.
- **The request then acts for that origin and base alone.** Its `Origin` check takes that origin,
  so a page of the gateway's other origin is another site. Its RFC 9728 metadata, OpenAPI `servers`
  and `WWW-Authenticate` name that base's `/mcp`. A bearer must name that base (or its `/mcp`; on a
  private gateway its `/mcp` alone), so a token for another served origin, or for the company
  origin without `/wire`, is a `401` challenge. On a legacy origin a sign-in started there asks for
  that origin's `/mcp` and returns to its `/auth/callback`, and its session cookie holds there
  alone. A session from before sessions named their origin counts as `PUBLIC_ORIGIN`'s. On the
  origin with a base path there is no sign-in, cookie or `/auth/*` route of the gateway's
  (`404`; `GET /wire/auth/login` alone is a `303` to the hosted page at `/wire/`): browsers sign in
  with [the Console's principal](#the-consoles-principal).
- **A company's Crosswire.** With `TENANT_DOMAIN` set, the gateway serves one company on that
  company's origin, `https://<company>.<TENANT_DOMAIN>` (one lowercase DNS label, no port), under
  `PUBLIC_PATH` (`/wire`), with `RELAY_PUBLIC_URL = wss://<company>.<TENANT_DOMAIN>/wire`. The
  gateway must be private, and `ALLOWED_EMAIL_DOMAINS` / `ALLOWED_EMAILS` list that company's own
  domains and people: every company signs in with the same provider, so a public company gateway
  would give anyone an account on this company's relay. No legacy origin may sit under
  `TENANT_DOMAIN`, where every host is some company's. The edge routes to this gateway's port 8080,
  unchanged and with the cookie jar stripped: `/wire/api/`, `/wire/mcp`, `/wire/openapi.json`,
  `/wire/tools/` and `/.well-known/oauth-protected-resource/wire/mcp`.
- **The relay checks NIP-42, not the gateway.** ncli takes proofs for the one URL it knows itself
  by (`NCLI_NIP11_URL`), compared literally. The gateway signs its hosted homes' proofs for
  `RELAY_PUBLIC_URL`, and every invite and token it hands out names that URL. The two must be the
  same URL. A company's relay is its own ncli StatefulSet, with its own store and
  `NCLI_NIP11_URL = wss://<company>.<TENANT_DOMAIN>/wire`. The pinned ncli answers the WebSocket and
  NIP-11 only at `/`, so the edge strips `/wire` toward it: `wss://<origin>/wire` reaches ncli's `/`,
  and the Blossom paths under `/wire/` its root paths, with `blossom.publicURL` set to
  `https://<origin>/wire` so a blob's descriptor names its public address (`templates/shared/relay.yaml`,
  `relay_path`). If the two URLs differ, a sign-in fails with 502 and no account joins the relay.
- **Moving a relay to a company origin.** One relay takes one NIP-42 URL, so its `NCLI_NIP11_URL`
  and the gateway's `RELAY_PUBLIC_URL` move together, with the gateway stopped:
  1. `python -m gateway.migrate move-relay --from <old URL> --dry-run`, in the gateway's image, with
     its environment and the new `RELAY_PUBLIC_URL`: the plan (every room's sealed keyring and joined
     declaration, and the open invites that name the old URL). Then without `--dry-run`. See
     [Operator tools](#operator-tools).
  2. Start the relay with the new `NCLI_NIP11_URL` and the gateway with the new environment; the
     account homes are written again from the database.
  3. Members' own machines run `crosswire relay move --to <new URL>` (nostr-mailbox): it rewrites
     their declarations and keyrings and publishes again, for the new URL, the grants their keys
     signed for the old one. They may keep dialling the old address while it still routes to the
     relay.
  Put the old origin in `LEGACY_PUBLIC_ORIGINS` so MCP clients that know it keep working. An invite
  minted before the move names the old relay URL, is cancelled by the move and refused as
  `foreign_relay`; mint it again.

### The Console's principal

On the origin with a base path, the root and its one browser session (the `__Host-` cookies) belong
to the company's Console, and the edge strips the cookie jar toward `/wire/*`. The gateway's hosted
page (`templates/console/`, the hosted variant hydrate.py renders with `relay_path`) holds no key
and no cookie of its own. It asks the Console for a **principal** and sends it as
`Authorization: Bearer <principal>` on every `/wire/api/*` call. It keeps it in memory only, never
in storage, and asks again when the gateway answers `401` `principal_invalid`.

What the Console serves the page (the URL is `[console] principal_url` in hydrate.py):

- `POST <principal_url>` with `Content-Type: application/json`, `X-Crosswire-Requested-With: 1`,
  the Console's own session cookie (same origin), and the body `{"audience": "<origin>/wire"}`.
  The Console checks its session and that `Origin` is its own origin, and answers `200 {"token": "<JWT>"}`,
  or `401` (optionally `{"login_url": "/…"}`, a same-origin path the page links to) when nobody is
  signed in.
- The JWT is signed with Ed25519 (`alg: EdDSA`) by a key listed in `CONSOLE_PRINCIPAL_KEYS` or
  `CONSOLE_PRINCIPAL_KEYS_FILE`, and
  carries `iss` (`CONSOLE_PRINCIPAL_ISSUER`), `aud` (exactly `<origin>/wire`, one string), `iat` and
  `exp` (whole seconds; the Console sets the lifetime, and the gateway adds no cap of its own: a room
  stream ends when its principal expires, and the page reopens it), `account_id` (the Console
  account, a string or an integer), `email` with `email_verified: true` (the address the Console
  vouches for), `tenant_id` and `container_id` (strings or integers; `container_id` equal to
  `TENANT_CONTAINER_ID` behind a tenant edge), and optionally `name` and `identities`.
- `identities` is a list of `{"issuer", "subject"}`: the account's identities at this gateway's
  `OIDC_ISSUER`, all of them. Others are ignored, so leave them out. It is the only thing that lets an
  MCP client, which signs in with the provider, reach an account a principal made. **A Console that
  does not send it gets no new MCP client connected to such an account.**

The gateway admits the principal's address as it admits a sign-in's (`ALLOWED_EMAIL_DOMAINS`,
`ALLOWED_EMAILS`). A refused address is `403`, and it withdraws the account's admission, as a refused
sign-in does, until a principal with an admitted address arrives.

**Accounts are keyed on the Console's `account_id`.** The first principal for an `account_id` takes
over the one account a provider sign-in made with the same admitted address, with its key, rooms,
sealed copies and the bearers its MCP clients hold. With no such account it makes a new one. With two
or more it answers `409` `account_ambiguous`, and an operator links the right one
(`python -m gateway.migrate link-account`). A provider bearer (`/wire/mcp`, `/wire/tools/*`) reaches
the account its `sub` made, or a principal-made account it is linked to. Only a principal makes that
link, from its `identities`: one provider subject per issuer and account, the first one listed unless
the one already linked is still among them. A bearer never links itself, whatever address it
carries. Each principal that carries `identities` brings the link up to date: an identity it no longer
lists stops reaching the account, and so does one an earlier version of this gateway linked by address
alone. A principal without the claim changes no link. `python -m gateway.migrate accounts` lists the
links. A bearer whose `sub` is written as a Console account's (`console:…`) is refused.

### Company membership

An MCP client's refresh token outlives a person's place in the company by months, and the allowlists
say only that the address is the company's. With `CONSOLE_MEMBERSHIP_URL` set, a bearer on `/mcp` and
`/tools/*` also needs the Console's word that its person is still a member. Without it, as on a
gateway with no Console beside it, nobody is asked and bearers work as they always did.

The gateway asks (`gateway/membership.py`):

```
POST <CONSOLE_MEMBERSHIP_URL>
Authorization: Bearer <the contents of CONSOLE_MEMBERSHIP_TOKEN_FILE>
Content-Type: application/json

{"container_id": "9", "issuer": "<OIDC_ISSUER>", "subject": "<the bearer's sub>", "account_id": "42"}
```

`account_id` is the Console account, or `null` for an account no principal has named yet; the Console
then finds it by the linked identity. The Console checks the caller, then answers `200
{"member": true}` or `200 {"member": false}`, for whether that account can read that company now. Every
other answer, a redirect included, counts as none.

- **Yes** holds for 300 seconds from when it was asked, in memory alone, and is then asked again.
- **No** withdraws the account: `403` `not_a_member`, its MCP sessions, streams and room streams end,
  and refreshed tokens stay refused (`sign_in_required`) until a newer principal or sign-in admits it.
- **No answer** changes nothing while the last yes holds. Past it, `503` `membership_unavailable`, and
  nobody is withdrawn: the next answer decides.

**To withdraw at once**, the Console need not wait to be asked. It posts, with no body:

```
POST <origin>/wire/api/membership/withdraw
Authorization: Bearer <JWT>
```

The JWT is signed with a principal key, and carries `iss`, `iat`, `exp` (at most 300 seconds after
`iat`), `account_id`, `tenant_id`, `container_id` and optionally `identities`, as a principal does, with
`aud` the route's own URL, `<origin>/wire/api/membership/withdraw`. It ends the named account, and any
account its `identities` reach, and answers `200 {"withdrawn": true}`, also the second time. Anything
else is `401` `withdrawal_invalid`. A principal signed before the withdrawal no longer admits the
account (`401` `principal_invalid`), so the page has to ask the Console again. It works with or without
`CONSOLE_MEMBERSHIP_URL`. It goes through the tenant edge like any other request.

Two things this does not reach: a browser sign-in with the provider at a `LEGACY_PUBLIC_ORIGINS` host,
which the allowlists alone admit, and a relay key the person enrolled with a CLI of their own, which
the relay's administrator or the [reconciler](../reconciler/README.md#the-relays-members) removes.

### The hosted page

With `SERVE_HOSTED_CONSOLE=true` the gateway serves the hosted page at `<PUBLIC_PATH>`,
`<PUBLIC_PATH>/`, `<PUBLIC_PATH>/join` and `<PUBLIC_PATH>/join/` (`GET` and `HEAD`) on
`PUBLIC_ORIGIN`, and nowhere else: a legacy origin, served at its root, has none. It is the page
`scripts/hydrate.py` renders for a relay under `relay_path` (`templates/console/`, the hosted
variant), with no `[console]` title, extra script or request-access link, and `principal_url`
`/api/v1/auth/principal`: the page asks the Console of its own origin for its principal there. The
gateway assembles it once, at start, from `templates/console/`, which its image carries
(`gateway/hosted_console.py`), and the tests hold it to hydrate.py's byte for byte. It is sent with:

- `Content-Security-Policy: default-src 'none'; script-src 'sha256-…'; style-src 'sha256-…'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
  the two hashes those of the page's one inline script and one inline style;
- `Cache-Control: no-cache`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, as the console's nginx sends them.

At `<PUBLIC_PATH>` itself the relay also answers: the edge sends a WebSocket upgrade and a NIP-11
request there to the relay, and a browser's `GET` or `HEAD` here.

### Thisbit review

With `THISBIT_IDENTITY_SECRET` and `THISBIT_SITE_KEY` set, the gateway enrolls its signed-in people in
a Thisbit review of the console as signed-in reviewers: no review link and no name prompt, and the
same person is the same reviewer in every browser. Thisbit's widget reads a same-origin URL named by
its tag's `data-identity-url`, which `[console] extra_script.identity_url` writes
(`relay.toml.example`), and joins with what it answers.

`GET /api/thisbit-identity` answers `200 {"identity": "<JWT>"}` for the browser's signed-in account,
read as every browser read is (the session cookie, and on a private gateway its admission; on the
company origin, the Console's principal). The JWT is HS256 under the site's identity secret, the one
algorithm Thisbit takes, with:

- `sub`: the account's public address (its `npub1…`), the same whichever way the account signs in,
  and never the provider's subject;
- `name`: the account's display name, else its email, as Thisbit shows a reviewer: 2 to 60 characters
  with no control or invisible formatting characters. An account with neither gets `422`
  `identity_refused`, since Thisbit would refuse it;
- `email`: on a private gateway only, where every account's address is one the provider verified and
  the allowlists admitted. Thisbit matches it to a member of its workspace, so a public gateway, whose
  addresses are the provider's word alone, signs none. An address under a special-use domain
  (`.test`, `.local` and the like), which Thisbit's address check refuses, is left out too;
- `aud`: `THISBIT_SITE_ID`, when set;
- `iat` and `exp`: 15 minutes, the lifetime the company Console gives the review identities it signs
  for the same widget, and never past the session or principal that vouched for it. The widget asks
  again once it has passed, so a session that ended stops vouching then.

It needs no `X-Crosswire-Requested-With` header, since the widget sends none. A request the browser
marks as from another site (`Sec-Fetch-Site: cross-site` or `same-site`) is `403` `cross_site`, and the
answer carries `Cache-Control: no-store` and `Cross-Origin-Resource-Policy: same-origin`. Signed out it
is `401` `signed_out`; with the two variables unset, `404`.

On a company origin the edge strips the cookie jar toward `/wire/*`, and the widget's own request
carries no principal, so the gateway cannot tell who it is for: there, point `identity_url` at the
Console's own review identity route, which signs the person its session holds for the company's site.

### The tenant edge's attestation

With `INGRESS_ATTESTATION_KEYS` (or `INGRESS_ATTESTATION_KEYS_FILE`), `TENANT_ACCESS_POLICY` and
`TENANT_CONTAINER_ID` set, the edge that enforces the company's access policy also signs each request it forwards. The gateway checks
that signature again, so a request that bypassed the edge, or that the edge routed to the wrong
company, is refused here too. Every request but `GET /healthz` must carry exactly one
`X-Ingress-Attestation` header, a JWT signed with one of the listed Ed25519 keys (`alg: EdDSA`),
whose claims are:

| Claim | Must be |
|---|---|
| `aud` | The origin the edge routed the request to, as one string, equal to the request's own origin. |
| `exp`, `iat` | Whole seconds, current with one second of leeway, and at most 5 seconds apart: an attestation is for one request. |
| `host` | The request's own host, lowercase and without a port. Required. |
| `tenant_id`, `container_id` | Ids: each a non-empty string or an integer, compared as text, so the integer `12` and the string `"12"` are one id (the Console reads them as integers). `container_id` is `TENANT_CONTAINER_ID`. |
| `policy_version` | A whole number of 0 or more, never below the highest this process has seen for the company. An edge replica still enforcing the policy from before a change is refused until it catches up. The highest is kept in memory, so after a policy store is restored to an older version, restart the gateway. |
| `transport` | How the request reached the edge, and one the policy admits: `public` (public :443), `network` (public :443 from an allowlisted source network or with a managed client certificate), or a private transport bound to the company: `private` (the Console's name for any of them), `privatelink` or `tailscale`. |

| `TENANT_ACCESS_POLICY` | Admits |
|---|---|
| `sso` | `public`, `network`, `private`, `privatelink`, `tailscale` |
| `sso+network` | `network`, `private`, `privatelink`, `tailscale` |
| `private` | `private`, `privatelink`, `tailscale` |

A refusal is a 403 `{error, message}` before any route runs. `error` is `ingress_unattested` (no
header, two, a signature by no listed key, a wrong `aud`, a wrong or missing `host`, an expired or too
long-lived token, an older `policy_version`, a missing claim or an id that is no string or integer),
`wrong_container` or `transport_not_permitted`. The `Host` is checked first, so a misdirected
request is 421 whatever it carries. The edge must strip any `X-Ingress-Attestation` a client
sends. This check never runs in report-only mode, so while the edge runs a tightened policy in
report-only mode, keep `TENANT_ACCESS_POLICY` at the policy still enforced. Change it when
enforcement starts. With none of the three set, the header is ignored.

## Routes

| Route | |
|---|---|
| `GET /healthz` | `{ok: true}` |
| `GET`, `HEAD <PUBLIC_PATH>`, `<PUBLIC_PATH>/`, `<PUBLIC_PATH>/join`, `<PUBLIC_PATH>/join/` | With `SERVE_HOSTED_CONSOLE=true`, the hosted page (see [The hosted page](#the-hosted-page)). |
| `GET /.well-known/oauth-protected-resource[/mcp]` | RFC 9728 metadata for `<origin>/mcp` of the origin asked |
| `GET /auth/login` | 302 to the provider with PKCE S256, a single-use `state` bound to this browser by a cookie (`cw_oauth`: HttpOnly, SameSite=Lax, Secure on HTTPS, `Path=/auth`), a `nonce`, and one audience, `<PUBLIC_ORIGIN>/mcp`. On the origin with a base path, whose sign-in is the Console's, it is a `303` to the hosted page at `<base>/` instead, which takes the person to the Console's sign-in; nothing is started and no cookie is set. |
| `GET /auth/callback` | Exchanges the code, checks the ID token (signature, `iss`, `aud`, `exp`, `nonce`), on a private relay checks the address, provisions the account, sets `cw_session` (HttpOnly, SameSite=Lax, Secure on HTTPS), and redirects to `/#relay`. A sign-in that cannot finish ends on a page that says why, with Try again and a link back to the console. The page runs no script and loads nothing. |
| `POST /auth/logout` | Clears the session, then redirects to `/#relay`. |
| `GET /auth/logout` | A page whose one button posts the sign-out; visiting it signs nobody out, so a cross-site link cannot end a session. It runs no script and loads nothing. It is the one answer sent with `Referrer-Policy: same-origin` (every other is `no-referrer`): under `no-referrer` a browser posts its form with `Origin: null`, which the same-origin check refuses. |
| `GET /api/me` | The console's account panel: `{enabled, authenticated, relay_url, mcp_url}`, with `login_url` and `signups` (`open` or `closed`) when signed out, and `logout_url`, `user`, `rooms` and `quotas` when signed in. On the origin with a base path it says `principal: true` instead of the two URLs: without a principal it answers `{authenticated: false}`; a principal that does not hold is `401` `principal_invalid`; and the first principal for a Console account makes or takes over its account. Each room is `{slug, group_id, created_at, keeper, role, epoch, held_epochs}`: `keeper` says the account holds the room's keeper registry, `role` is `read-write`, `read-only` or `write-only`, `epoch` the newest epoch its ring holds (0 for none) and `held_epochs` all of them. |
| `GET /api/thisbit-identity` | `{identity}`: a short-lived Thisbit host assertion for the signed-in account, when `THISBIT_IDENTITY_SECRET` and `THISBIT_SITE_KEY` are set. See [Thisbit review](#thisbit-review). |
| `POST /api/rooms` `{slug}` | Creates a room. |
| `POST /api/rooms/join` `{token}` | Joins a room from another keeper's invite: an `nm1_` token or a join link that carries one. The invite must be for this relay, with no blob server of its own, and for this gateway's `CAMPAIGN`; it must give the room's keys (`read-write` or `read-only`); its NIP-29 `group`, `keyring` and `topic` must be one topic id; and its grant must be well formed. Anything else is refused with 400 before anything is sent. A room whose group is `bus` is refused with 400 `reserved_room` (MCP's `channel=bus` is the account's own campaign bus). The room quota, and a room the account already keeps (409 `room_exists`), are checked before the invite is spent. The token reaches nostr-mailbox's `join` after `--`, so no text a person sends reaches a command line. An invite this gateway minted is held to its terms first: one its keeper cancelled is 410 `invite_cancelled`, and one minted for another email address is 403 `invite_email_mismatch` (the address is not said). When the room's keeper is an account of this gateway, the keeper's home admits the new member at once, in the invite's role and history (`topic approve`): the ncli relay keeps no record of a join that spent an invite's code, so nostr-mailbox's keeper would not learn of it by itself. If that admission fails, the join answers 502 `keeper_admission_failed`, the member keeps the room, and the keeper's next access read with `?sync=1` admits it. |
| `GET /api/rooms/<slug>/messages?limit=` | The room's newest messages, decrypted, oldest first (default 50, 1 to 200): `{room, group_id, limit, total, messages, senders, rejected}`. Each message has `id`, `created_at`, `at_iso`, `pubkey`, `npub`, `mine`, `meta` (`harness`, `machine`, `session_id`), `kind`, `subject`, `body`, `urgency`, `action`, `to`, `reply_to` and `refs`. A post this gateway signed for a client elsewhere (the console, a hosted MCP or OpenAPI client) shows no `machine`. `senders` has one row per key and harness: `pubkey`, `npub`, `mine`, `harness`, `machines`, `sessions` (how many), `messages` and `message_count` (both how many messages it wrote in the room, not only on this page), `last_at` and `last_at_iso`. A key the relay no longer lets into the room (its keeper removed it) gets 403 `not_a_member`, never 502. |
| `GET /api/rooms/<slug>/stream?limit=` | The same feed as Server-Sent Events, under the same checks; every refusal is answered as JSON before the stream opens. `event: snapshot` carries the exact body of `GET /messages`, once at the start and again whenever it changes. A post through this gateway wakes the stream at once, and so does a post from anywhere else: the room's watch (`room_watch.py`) holds one NIP-42-authenticated REQ for the room open on the relay while any stream of the room is open. When its socket drops it is dialled again with backoff, and meanwhile the stream reads the room every `ROOM_STREAM_POLL_SECONDS`. A quiet stream sends `: keepalive` every `ROOM_STREAM_KEEPALIVE_SECONDS`. A failed read sends `event: error` (`{error, message}`) and ends the stream; a read the relay refuses because the account is no longer a member says `not_a_member`, as `GET /messages` does with 403. A keeper's removal of a member wakes the room's streams at once, so the removed member's open stream says so straight away. Before each read and frame it checks its session: one that expired (or lost its admission) gets `event: error` `signed_out`, and the stream ends. One stream past `MAX_ROOM_STREAMS_PER_USER` ends the account's oldest with `event: error` `stream_replaced`. Headers: `Cache-Control: no-cache, no-store`, `X-Accel-Buffering: no`. Read it with `fetch()`: an `EventSource` cannot send the console's header, and is refused. |
| `POST /api/rooms/<slug>/messages` `{body, to?, reply_to?, request_id?}` | Posts into the room as the account's key, harness `web-console`. `body` is at most 8 KiB of UTF-8 (413 over it), `to` names one recipient, `reply_to` is an id or its first 8+ hex digits, and `request_id` (32 hex) makes a retry post once. Answers 201 `{room, group_id, status, id, request_id, reply_to, to, harness, bytes_used_pct}`, or 200 for a duplicate. A post the relay refuses because the account is no longer a member is 403 `not_a_member`. |
| `POST /api/membership/withdraw` | The Console's signed word that an account is no longer a member. See [Company membership](#company-membership). `404` on a gateway that takes no Console principal. |
| `POST /api/invites` `{room, role?, history?, target_email?}` | The room's keeper mints a single-use invite (403 `not_keeper` for a member): `{id, token, join_url, cli_command, relay_code, room, group_id, role, history, target_email, epochs_in_token, expires_in_s, expires_at, quotas}`. `role` is `read-write` (default), `read-only` or `write-only`. `history` is `from-now` (default: the room rotates first, and the token holds only the new epoch) or `all`; a `write-only` invite gives no key and takes no `history`. `target_email` makes this gateway redeem the invite only for the account recorded with that address. It does not bind the token: a CLI that holds it can still spend its code past this gateway, and the keeper then sees that key unconfirmed, hands it no later epoch, and can remove it. Send the link privately either way. Any other field is 400 `unknown_argument`, and nothing is minted. |
| `GET /api/rooms/<slug>/access?sync=` | Who is in the room, read from the relay: `{room, group_id, keeper, role, epoch, held_epochs, members, invites, requests}`. Each member is `{pubkey, npub, role, keeper, self, confirmed, hosted, email, name}`: `keeper` marks the room's keeper, `self` this account, `hosted` an account of this gateway. Another account's `email` and `name` are said only on a private gateway; elsewhere they are null, and an account sees its own. The keeper also reads the keys the relay seats that it never admitted (`confirmed: false`, `role: null`), such as a CLI that redeemed an invite, the open `invites` (`{id, target_email, role, history, for, created_at, expires_at}`) and the waiting join `requests` (`{id, pubkey, npub, created_at, reason, hosted, email, name}`, `reason` being the requester's own words); a member reads both as empty lists. With `sync=1` the keeper's read first does the keeper's duty (nostr-mailbox's `topic sync`, and admitting members who redeemed its invites here); it reads the whole group and may write to the relay, so ask for it when a person opens the room's members, not on a timer. A `sync` value other than `0` or `1` is 400 `invalid_argument`. A key the relay no longer lets read the room gets 403 `not_a_member`. A plain read is answered from the account's last one for a few seconds; any change of a room through this gateway drops every kept list. |
| `POST /api/rooms/<slug>/members/role` `{pubkey, role, history?}` | The keeper admits a join request or an unconfirmed key, or changes a member's role, with nostr-mailbox's `topic approve`. `pubkey` is hex or an npub. Unless `history` says otherwise, a new reader is handed the room from now on (it rotates first); a member who already reads every epoch keeps all. A member made `write-only` is rotated away from. A role the member already holds changes nothing (`changed: false`). 400 `own_role` for the keeper's own key, 404 `unknown_member` for a key that is neither a member nor waiting. Answers `{room, group_id, pubkey, npub, role, was, approved, changed, history, epoch, rotated_to?}`. |
| `DELETE /api/rooms/<slug>/members/<pubkey>` | The keeper removes a member with `topic revoke`: the relay stops serving it the room, and the room rotates to an epoch it is never given (what it already held, it keeps). 400 `own_key` for the keeper itself, 404 for a key the room does not hold. Every stream of the room reads it again at once, so the removed member's open stream ends with `not_a_member`. Answers `{room, group_id, pubkey, npub, revoked, rotated_to, epoch}`. |
| `POST /api/rooms/<slug>/requests/<id>/decline` `{}` | The keeper declines a waiting join request with a NIP-29 deletion of it (kind 9005), which `templates/shared/relay.yaml` lets a group's admins publish. Answers `{room, group_id, request_id, pubkey, npub, declined: true}`, and the request no longer waits. A relay that refuses the deletion is answered 422 `relay_refused` with the relay's words, and the request keeps waiting. 404 for an id that is no waiting request. |
| `DELETE /api/rooms/<slug>/invites/<id>` | The keeper cancels an open invite: the console's record says cancelled and its redeem key leaves the keeper's ring, so this gateway refuses to redeem it (410) and nostr-mailbox's keeper vouches for no redemption of it. A cancelled token still holds the epoch keys it was minted with. 404 for an unknown id, 409 `invite_redeemed` for one already redeemed. Cancelling twice answers as the first time. |
| `POST`, `GET`, `DELETE /mcp` | MCP over Streamable HTTP, JWT bearer only. A private relay answers 403 to a bearer it does not admit, and any relay to a tool outside the bearer's [scopes](#tool-scopes). A session lasts until `DELETE /mcp`, until the newest bearer that used it expires, or until its account opens one more than `MAX_MCP_SESSIONS_PER_USER` and it is the least recently used; then its id answers 404. A `GET /mcp` stream ends with the bearer that opened it, with its session, or when its account opens one stream more than the cap. |
| `GET /openapi.json`, `POST /tools/<tool>` | The same tools as OpenAPI operations, under the same bearer checks. |

A `POST` to `/api/*` or `/auth/logout`, a room's messages read (`GET` included) and a room's
access read need either an `Origin` equal to the request's own origin, or no `Origin` and an
`X-Crosswire-Requested-With` header. A room route answers only for a room whose owner is the
session's subject: a room of another account, a malformed name and no room at all get the same
404. A route that changes who is in a room, or mints an invite into it, answers 403 `not_keeper`
to a member.

Each account has one room read in flight at a time per room, shared by concurrent readers, and
one post in flight at a time; a second post meanwhile gets 429, and so does the relay's own
per-key rate limit. Only a post that landed wakes a room's streams and drops its cached read: one
through the console, `/mcp` or `/tools/mailbox_post` whose result is not an error, or a message
from anywhere that the room's watch sees arrive.

The MCP routes take only a bearer, never the cookie. They answer CORS from any origin: a
preflight on `/mcp`, `/openapi.json`, `/tools/*` and `/.well-known/*` admits `Authorization`,
`Content-Type`, `Accept`, `Mcp-Session-Id`, `MCP-Protocol-Version` and `Last-Event-ID`, and every
answer exposes `Mcp-Session-Id` and `WWW-Authenticate`. The cookie routes answer no CORS.

Remote clients get nostr-mailbox's tools as its own HTTP server offers them to a remote client,
with no argument that names a file on the gateway and no `persona` argument (an account has one
identity). An account's rooms are its channels. `mailbox_list` leaves out `bus`, the account's
own campaign bus that nobody else reads; its `default_channel` is the group of the room `main`
(or the account's first room), named by `default_room`, and each room's row carries its name as
`room`. A channel left out, or named `bus`, is that room. A room's name (`main`, `#main`) is its
group, and so is `mailbox_invite`'s `target` unless its scope is `org`; `#name` that names no
room is refused with `unknown_channel`. An account with no room is served as nostr-mailbox serves
a home. `mailbox_join` is `POST /api/rooms/join` under another name, with the same checks, quota
and record; a token that names another relay or a blob server of its own is refused with
`foreign_relay`.

Every tool call runs under the account's lock, with its room keyrings checked before the call
and sealed after it, and its bearer checked again once the lock is held (on a private gateway its
admission, on a public one its expiry). A first bearer or browser sign-in that expired while it
waited makes no key, membership or room. A `mailbox_watch` that waits runs in a copy of the home
taken under the lock, in `HOMES_DIR/.waits/`, removed when the call ends (and at startup), so
keys its session syncs are never saved over a rotation in the live home. The copy follows and
keeps no symbolic link: a home that is a link, or holds one, refuses the poll with a logged 500
`unsafe_home` before anything is written into it. A JSON-RPC batch inside a batch is refused with
-32600 and runs nothing; the outer batch's other requests are answered.

## Storage and keys

- `gateway.db`: `users` (subject, email, name, pubkey, sealed nsec, sealed campaign key, and the
  Console `account_id` once a principal has named the account; on a private relay, `email` is the
  address the account was last admitted with, or empty once a sign-in is refused), `oidc_links`
  (which provider subject reaches which principal-made account), `rooms` (sealed keyring, and for a joined room the keeper's sealed
  declaration), `invites` (terms and timestamps, never the token), sign-ins in flight, and on a
  private gateway admission revisions, revocation cutoffs and browser sessions. A room is one
  account's membership of one group, unique per account and slug and per account and group, so
  a room's keeper and a member who joined it can both be accounts of one gateway. A sealed value
  is AES-256-GCM with a random 96-bit nonce, and its associated data names its purpose and
  owner, so a value moved to another row does not open.
- `HOMES_DIR/<digest>/` (default `DATA_DIR/homes/<digest>/`): the account's nostr-mailbox home,
  laid out as `crosswire setup` lays it out. It holds the key and the keyrings in nostr-mailbox's
  own 0600 files, because nostr-mailbox signs and decrypts from them. Anyone who can read those
  files can act as the account, whatever `KEY_ENCRYPTION_KEY` is, so keep them off the persistent
  volume: set `HOMES_DIR` to a memory-backed tmpfs. The database is the sealed copy, and the
  gateway rebuilds a lost home from it on the account's next request: the key, the campaign
  declaration, each room's declaration and each keyring. A room the account created declares the
  account as its operator; a room it joined declares the keeper's operators and campaign, as the
  invite gave them. Every room declaration a home holds must name one topic id as group and
  keyring, this relay, `CAMPAIGN`, and no blob server or campaign key of its own; one that does
  not is never recorded and is removed from the live home.
- Moving an existing gateway to `HOMES_DIR` leaves the old `DATA_DIR/homes` in place. Its files,
  and any volume backup taken while they were there, still hold usable keys: remove that
  directory yourself, and decide what happens to old backups.
- A room creation or join that fails gives its quota place back only when the relay is known to
  hold nothing of it. After a timeout or a lost connection the place stays reserved and counted,
  and creating the room again, or the keeper's next invite into it, resumes it.
- Keyrings change in one order. A room read, a tool call, an invite, a join and a room creation
  each run under the account's lock, reconcile the home's keyrings with the sealed copies first
  and seal them afterwards. A ring that lacks an epoch, a key or a keeper registry revision the
  sealed copy holds is an older ring saved over a newer one: it is not sealed, the sealed copy
  is written back, and the event is logged as an error. A rotation is never rolled back to an
  epoch a removed member still holds.
- The per-account lock is a file lock in `DATA_DIR/locks`, so a browser tab and an MCP client
  acting at the same moment never create two keys or two copies of a room.

## Deployment

Build the image as the Dockerfile header shows, run it as UID 65532 with a volume at `/data`
(and `HOMES_DIR` on a memory-backed tmpfs), and route these paths of the relay's public host to
its port 8080: `/auth/`, `/api/`, `/mcp`, `/openapi.json`, `/tools/` and
`/.well-known/oauth-protected-resource`, passing the client's `Host` on unchanged. Route those
of each `LEGACY_PUBLIC_ORIGINS` host too. With `SERVE_HOSTED_CONSOLE=true`, route a browser's `GET` and
`HEAD` of `<PUBLIC_PATH>`, `<PUBLIC_PATH>/`, `<PUBLIC_PATH>/join` and `<PUBLIC_PATH>/join/` here as well
(at `<PUBLIC_PATH>` itself, not a WebSocket upgrade or a NIP-11 request: those are the relay's). The
image carries `templates/console/` for it. `/healthz` answers health probes on any `Host`. The Kubernetes and
Compose templates in this repository do not deploy the gateway or route to it; add the
Deployment, Service and routes yourself.

Run one process with one worker: MCP sessions and room streams live in the process that opened
them. On SIGTERM uvicorn waits for open responses, so keep `--timeout-graceful-shutdown` (10 s
in the image) below the pod's termination grace period. A console whose stream was cut
reconnects.

Both cookies are SameSite=Lax on purpose. The provider's redirect back to `/auth/callback` is a
cross-site, top-level GET, which carries a Lax cookie and holds back a Strict one, so a Strict
`cw_oauth` would end every sign-in as "started in another browser".

If a perimeter gate (a forward-auth middleware) fronts the relay's host, the gate's own callback
path needs a route on that host carrying the same middleware, and the gate must forward both
gateway cookies, including the `__Host-` names on private HTTPS gateways.

## Operator tools

`python -m gateway.migrate`, run in the gateway's image with the gateway's own environment while
the gateway is stopped (it runs one replica, and these write what it reads). `accounts`, `suspend`
and `unsuspend` are the exception: each is one read or one row's change, and may run beside a
serving gateway. Each prints one JSON document and exits 0, or says what is wrong on stderr and
exits 2.

| Tool | Does |
|---|---|
| `accounts` | Lists every account row: its subject, recorded email, relay key (`npub`), Console `account_id`, provider links and when it was suspended. |
| `suspend (--sub <sub> \| --email <address>)` | Suspends an account, or every account recorded with the address. From its next request on it is refused at every door with 403 `account_suspended`: a browser session, a new sign-in, a Console principal, a bearer, each tool call of an MCP session it holds and each frame of an open stream. Nothing of it is deleted. The gateway is one member of the relay and removes no key from it: the account's own key and any CLI seat it invited stay enrolled until the relay's operator removes them (`ncli relay members remove <npub>`), or, with `HOSTED_KEY_ROSTER=true`, until the reconciler evicts the account's key, which leaves the roster this tool then publishes again. |
| `unsuspend (--sub <sub> \| --email <address>)` | Lifts it: the account's rooms, keys and invites are as they were, and its credentials are admitted again. |
| `link-account --sub <sub> --account-id <id>` | Records that the row `<sub>` is the Console account `<id>`, for what a first principal cannot settle itself (two provider-made accounts with one address). Refused when another row already is that account, or `<sub>` is another. |
| `move-relay --from <old URL> [--dry-run] [--keep-invites]` | Moves the database onto the relay URL `RELAY_PUBLIC_URL` names: every room's sealed keyring (its `relay`) and every joined room's sealed declaration, resealed for the row they belong to, in one transaction. A value already on the new URL is left alone, so it can run twice; one on a third relay stops it with nothing written. Open invites (they name the old URL in their token) are listed and, unless `--keep-invites`, cancelled. `--dry-run` prints the plan and writes nothing. |

## Tests

From the repository root:

    NOSTR_MAILBOX_SRC=<nostr-mailbox checkout>/src \
      uv run --no-project --python 3.12 --with-requirements gateway/requirements.txt \
      --with pytest python -m pytest -q gateway/tests

Real in these tests: hydrate.py's own hosted page, the one the gateway's must equal byte for byte;
key files of PEM and hex keys on disk; the relay, nostr-mailbox's `LoopbackRelay` in the test process on loopback
sockets (NIP-42, NIP-43, NIP-29 groups, NIP-59 gift wraps), switched as
`templates/shared/relay.yaml` switches ncli; nostr-mailbox, inside the gateway and as a
newcomer's own CLI in a subprocess; the SQLite file; the HTTP between the gateway and the
provider; and a uvicorn server for the event streams.

Stand-ins: the Console's membership route, a real HTTP server on loopback that checks the gateway's
token; the provider, which serves a JWKS and a token endpoint that checks the client secret,
the redirect URI and PKCE, and whose consent step grants one audience per authorization and
refuses two with `invalid_target`; and the browser, which keeps and sends cookies by RFC
6265bis's SameSite rules as written.

Not covered: a Console that implements the membership route, the withdrawal and `identities`; a real
Hydra (its login and consent screens, Dynamic Client Registration and how it grants the tool scopes); and a
real browser signing in across the provider's hosts. Run the gateway once against a real Hydra
and a real browser before production.
