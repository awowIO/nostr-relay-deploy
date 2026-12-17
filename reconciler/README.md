# Crosswire BYOC reconciler

One process that runs beside a relay in the customer's own environment and holds it to a
control plane's **desired state**. It has no port. It pulls a signed document, applies the
difference with the relay's own admin CLI and nostr-mailbox's keeper commands, and pushes a
**receipt**. [Managed and Azure BYOC relays](../docs/managed-azure-byoc.md) says why; this page
says what it does and specifies the two documents, `crosswire.control/v1`.

Nothing in this directory names an operator. Every address, key and identifier comes from the
environment.

## One pass

Every `POLL_SECONDS`:

1. It takes a token as its identity (a managed identity, or a projected service account token) and
   asks the control plane for the desired state.
2. It checks the signature against the pinned keys, that the document is for this tenant and
   relay, that its generation is not older than the last one applied, and that it has not
   expired. A document that fails any of these changes nothing, and the receipt says which.
3. It enrolls its own key on the relay, and the gateway's (`GATEWAY_PUBKEY`, in `GATEWAY_ROLE`
   when one is named), where either is missing. Then it applies the difference, removals first:
   1. each listed room is created if it is new; keys the document no longer lists are revoked
      (`topic revoke`: the relay stops serving them the room and the room rotates to a new
      epoch), and role changes that take something away are applied;
   2. keys that left the directory, and every other key on the relay that is not the keeper's, the
      gateway's, on the gateway's hosted roster or on the allowlist, are revoked from every other
      room this keeper keeps and evicted from the relay (`ncli relay members remove`), and every
      open invite code is revoked;
   3. keys the document lists are enrolled on the relay (`ncli relay members add`);
   4. each room admits its new keys and applies the role changes that give something
      (`topic approve`). A sealed room does that only for a key one of its owners approved.
4. It sends a receipt: what it changed, what it then observed, and what failed.

It fails static. With the control plane unreachable, or a document refused, the relay keeps
serving its current members. A step that fails is logged in full here, named in the receipt by a
code, and tried again by the next pass; the steps that do not depend on it still run.

## Where it runs, and what it holds

ncli's admin CLI signs each request with the relay's own key and sends it to
`localhost:<port>`, whatever `--admin-url` says. So the reconciler shares the relay's network
namespace, and nothing else reaches the admin CLI:

- **Kubernetes** (`hydrate.py --target kubernetes`): a second container of the relay's pod.
- **Compose** (`hydrate.py --target compose`): a service with `network_mode: "service:relay"`.

It needs `relay.yaml` and the relay's signing key, and none of the relay's files. A test runs
the pinned ncli image and its admin CLI from a sibling container in the same network namespace,
and shows a container that is merely on the same network being refused.

| It holds | Why |
|---|---|
| The relay's signing key (`NCLI_NIP11_PRIVKEY`) | ncli signs admin requests with it |
| The directory keeper's key (`KEEPER_KEY`) | Its key creates the directory's rooms, and so keeps them: it admits, removes and rotates |
| The epoch keys of those rooms | A keeper wraps each epoch's key to the room's readers |
| `STATE_DIR/state.json` | The last generation applied, the keys the directory manages, each sealed room's owners, work in progress |

The keeper's nostr-mailbox home (`KEEPER_HOME`) is written from `KEEPER_KEY` at start. The
templates put it on a memory-backed tmpfs, so the key file never reaches the volume or a
snapshot of it: each room's keyring comes back from the backup its keeper addresses to itself
on the relay (`topic create` restores it). `STATE_DIR` must persist: it is what refuses a
replayed document, and it is the sealed rooms' root of trust.

Because it shares the relay's pod, two things follow, and both are costs:

- **The pod's readiness is both containers'.** A reconciler container that cannot start (a
  missing Secret, an image that does not pull) keeps the pod from becoming Ready, which takes
  the relay out of its Service. `hydrate.py --apply` creates the keeper's Secret when it is
  missing, and the running process never exits on a failed pass: it logs it and tries again.
- **The pod's NetworkPolicy opens egress.** Without a reconciler the relay's pod opens no
  connection at all. With one, the policy opens DNS and TCP 443, to any address: a
  NetworkPolicy names no host. An FQDN-aware policy can narrow it to the control plane and the
  identity endpoint.

## Configuration

`scripts/hydrate.py` uses `[reconciler]` in the configuration for Kubernetes and Compose
(`relay.toml.example` explains each setting). The table also covers deployments that supply
their own environment and `relay.yaml`, including `GATEWAY_ROLE`.

| Variable | Required | What it is |
|---|---|---|
| `CONTROL_URL` | yes | The control plane's `https://` origin, with no path. |
| `CONTROL_KEYS` | yes | The Ed25519 public keys a desired state may be signed with: 64 lowercase hex each, separated by commas or spaces. More than one while the control plane rotates. |
| `CONTROL_AUDIENCE` | yes | The audience of the identity's token, e.g. `api://crosswire-control`. With `token_file`, the audience the projected token must name: a token that does not is never sent. |
| `TENANT_ID`, `RELAY_ID` | yes | The tenant the control plane names this relay under (a lowercase UUID; on Azure, the Entra tenant) and this relay's id at the control plane. A document for any other is refused, and every receipt names both. With `token_file` the tenant is used for nothing else: no token is asked of Entra. |
| `IDENTITY_MODE` | yes | How it proves its identity: `workload` (AKS Workload Identity), `imds` (an Azure VM's metadata service) or `token_file` (a projected service account token, presented as it is; see [The control plane's door](#the-control-planes-door)). `AZURE_IDENTITY`, its older name, takes `workload` or `imds`; set both and they must agree. |
| `AZURE_CLIENT_ID` | with `workload` | The user-assigned managed identity's client id. With `imds`, optional: a VM with one identity names none. Not used by `token_file`. |
| `AZURE_FEDERATED_TOKEN_FILE`, `AZURE_AUTHORITY_HOST` | with `workload` | The projected service account token, and Entra's token host. |
| `TOKEN_FILE` | with `token_file` | The absolute path of the projected service account token the kubelet writes and rotates. Read whenever a token is wanted: at the first request, once the one held has expired, and after the control plane answers `401`. |
| `RELAY_PUBLIC_URL` | yes | The relay's URL as NIP-42 proofs name it: ncli's `NCLI_NIP11_URL`. |
| `RELAY_DIAL_URL` | no | Where it dials the relay. Default `ws://127.0.0.1:5500`. Cleartext is taken for loopback only. |
| `NCLI_NIP11_PRIVKEY` | yes | The relay's own signing key. ncli's CLI reads it from the environment, as the relay does, and signs each admin request with it. |
| `NCLI_NIP11_URL`, `NCLI_CONFIG` | no | The relay's name for itself and `relay.yaml` (default `/app/ncli/relay.yaml`), as the relay's own container has them. The templates set both. |
| `KEEPER_KEY` | yes | The directory keeper's secret key: `nsec1…` or 64 hex. |
| `CAMPAIGN` | no | The campaign the directory's rooms belong to. Default `crosswire`. |
| `POLL_SECONDS` | yes | How often it asks for the desired state. Offboarding waits one poll. It is also the bound on one HTTP request. |
| `RELAY_LIMIT_WINDOW_SECONDS` | yes | The window of the relay's per-key budgets (`relay.yaml` `limits`: `per: 1m` is 60). See [The relay's budget](#the-relays-budget). |
| `RELAY_TIMEOUT_SECONDS` | no | How long to wait for one relay or admin CLI answer. Default: nostr-mailbox's own wait. |
| `STATE_DIR` | no | Default `/var/lib/crosswire-reconciler`. Must persist. |
| `KEEPER_HOME` | no | Default `STATE_DIR/keeper-home`. Point it at a tmpfs. |
| `RELEASE_NCLI_IMAGE`, `RELEASE_RECONCILER_IMAGE` | yes | The images this data plane was deployed with, each pinned by digest. |
| `RELEASE_GATEWAY_IMAGE` | no | The gateway image, where one runs. |
| `GATEWAY_PUBKEY` | with `RELEASE_GATEWAY_IMAGE` | The public key of the gateway's `GATEWAY_NSEC`, `npub1…` or 64 hex: its key is enrolled on the relay and stays there, and so do the keys on the hosted roster it signs. See [The relay's members](#the-relays-members). |
| `GATEWAY_ROLE` | no | A role of relay.yaml's `membership.roles` (such as `minter`, one whose `can` lists `createclaim`) that the gateway's key is enrolled in and held to. Only with `GATEWAY_PUBKEY`. See [The gateway's own key](#the-gateways-own-key). |
| `RELAY_ALLOWLIST` | no | Other public keys that stay on the relay though the directory does not list them (`npub1…` or 64 hex, separated by commas or spaces). See [The relay's members](#the-relays-members). |

A value that is missing or malformed stops the process with a message naming every one.

## The contract: `crosswire.control/v1`

`contract.py` is the whole of it, and needs only `cryptography`, so the control plane's tests
can import it as it is. `tests/fixtures/desired-state.v1.json` is a test vector: a signed
desired state with the exact bytes its signature is over, and a receipt with the exact bytes it
is sent as. Its signing key is the Ed25519 key whose 32-byte seed is
SHA-256 of the ASCII text `crosswire.control/v1 test vector`.

### Requests

Both are made by the data plane, with `Authorization: Bearer <token>`, for `CONTROL_AUDIENCE`:
an Entra token as the relay's managed identity (`workload`, `imds`), or the pod's projected
service account token itself (`token_file`). For an Entra token the control plane checks Entra's
signature, the tenant and the identity's object id; for a service account token, the signature
against the cluster's OIDC issuer and the service account it names. Either way it answers only
for the relay bound to that identity.

| Request | Answer |
|---|---|
| `GET /api/v1/crosswire/relays/{relay_id}/desired-state` | `200` and the envelope below. |
| `POST /api/v1/crosswire/relays/{relay_id}/receipts`, the receipt's canonical bytes, `Content-Type: application/json` | Any `2xx`. |

Anything else is no answer: nothing changes, and a receipt that carries an audit record is
kept and sent again, oldest first. After a `401` the token is asked for afresh.

### Canonical form

A document is a JSON object that holds objects, arrays, strings, booleans and integers, and
nothing else: no float, no `null`, no control character in a string or key, no duplicate key,
no integer beyond ±(2^53 − 1). Its canonical bytes are that JSON with every object's keys
sorted, no whitespace, and every character written as itself in UTF-8
(Python: `json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`).
The keys of this vocabulary are ASCII, so every language sorts them alike.

### The envelope

```json
{ "payload": { "…": "the desired state" },
  "signature": { "alg": "Ed25519", "public_key": "<64 hex>", "value": "<128 hex>" } }
```

`value` is the Ed25519 signature over the canonical bytes of `payload`, by the key
`public_key`, which must be one of `CONTROL_KEYS`. The data plane makes the canonical bytes
again from what it parsed, so key order and whitespace on the wire do not matter. Nothing of the
payload is read before the signature holds.

### The desired state

Every key is required, and no other key is accepted, at any depth.

| Key | Value |
|---|---|
| `schema`, `kind` | `"crosswire.control/v1"`, `"desired-state"` |
| `tenant_id`, `relay_id` | The tenant (a lowercase UUID) and the relay this is for. |
| `generation` | A positive integer. Every change to the document takes a new, higher one. |
| `issued_at`, `expires_at` | Unix seconds. The document is refused from `expires_at` on. |
| `release` | `{ "images": {…}, "ncli_version": "…", "gates": { "auth_required": true, "membership_required": true } }`. `images` maps `ncli` (always), `gateway` and `reconciler` to a digest, `sha256:<64 hex>`, and nothing else: no tag, no registry, no address. `ncli_version` is the NIP-11 `version` that release's relay answers. |
| `members` | The relay's directory-managed member keys: 64 lowercase hex each (never an npub), none twice. |
| `rooms` | An array of rooms, no id twice. |

A room:

| Key | Value |
|---|---|
| `id` | A nostr-mailbox topic id: `a-z`, `0-9`, `_`, `-`, at most 64, and not `bus` or `inbox`. |
| `admission` | `"standard"` or `"sealed"`. |
| `history` | What a newly admitted reader is given: `"from-now"` (the room rotates first, and it reads from the new epoch) or `"all"`. |
| `members` | `[{ "pubkey": "…", "role": "read-write" \| "read-only" \| "write-only" }]`. Every key is also in the top-level `members`. |
| `owners` | A sealed room's owners: keys that are in its `members`. `[]` for a standard room. |
| `approvals` | A sealed room's approvals (below). `[]` for a standard room. |

The same generation again is the same document again: only `issued_at` and `expires_at` may
differ, so the control plane can refresh a document's expiry without a new generation. Any
other difference under a generation already applied is refused (`generation_reused`).

A room that leaves the document is left as it is. To empty a room, list it with no members.

### The receipt

| Key | Value |
|---|---|
| `schema`, `kind` | `"crosswire.control/v1"`, `"receipt"` |
| `tenant_id`, `relay_id` | As configured. |
| `sequence` | A positive integer, one higher per receipt, kept across restarts. |
| `generation` | The last generation applied, or `0` for none. |
| `status` | `applied`, `partial` (something failed or waits; `errors` says what) or `refused`. |
| `sent_at` | Unix seconds. |
| `refusal` | `{}`, or `{ "code": … }` when refused: `malformed`, `unsupported_schema`, `bad_signature`, `unpinned_key`, `wrong_tenant`, `wrong_relay`, `stale_generation`, `generation_reused`, `expired`. |
| `observed` | `{}` when refused or the relay did not answer. Otherwise `release` (the image digests this data plane was deployed with, the relay's NIP-11 `version` and both gates), `drift` (`[{ field, desired, observed }]`), `members` (`enrolled`: every key on the relay; `managed`: how many the directory lists; `hosted`: how many the gateway's hosted roster lists), `rooms` (`[{ id, admission, epoch, members, pending, owners }]`), `unlisted_rooms` and `store` (`total_bytes`, `used_bytes` of the volume). |
| `audit` | One record per change: `action`, `ordered_at` (the document's `issued_at`), `applied_at`, and where they apply `room`, `pubkey`, `role`, `epoch`, `count`. Actions: `relay.enroll`, `relay.evict`, `relay.invites_revoked`, `room.create`, `room.sealed`, `room.admit`, `room.role`, `room.remove`. |
| `errors` | `[{ code, room?, pubkey? }]`: `relay_unreachable`, `admin_failed`, `keeper_failed`, `rate_limited`, `room_not_ours`, `approval_invalid`, `sealed_downgrade_refused`, `no_owner`. |

A receipt carries identifiers, counts and state. It carries no event, key, invite code, log
line or address, and an error is a code: its words stay in the data plane's own log.

## The relay's members

The reconciler enrolls its own key, the gateway's (`GATEWAY_PUBKEY`) and every key the document
lists, and evicts every other key but these:

- the keeper's own;
- `GATEWAY_PUBKEY`, the gateway's own member key;
- the keys on that gateway's **hosted roster**: its own accounts in good standing;
- `RELAY_ALLOWLIST`, whoever else this data plane's operator names.

`GATEWAY_PUBKEY` and `RELAY_ALLOWLIST` are set here, in the data plane: the control plane can neither
add to them nor take from them. A key no directory ever listed is evicted like one that left it. A
member can let a second key in with an invite, and that key could mint the code that brings a removed
person back. Each eviction is a `relay.evict` in the receipt, and the log names the keys nothing
vouched for.

So an invite alone no longer keeps anyone on the relay: a guest's key stays from one poll to the next
only once the directory, the gateway's roster or the allowlist names it. Before the first pass on a
relay that already has members, compare `ncli relay members list` with the directory, and list in
`RELAY_ALLOWLIST` whoever is to stay.

### The gateway's own key

After accepting a signed document, the reconciler enrolls `GATEWAY_PUBKEY` if it is missing.
It runs `ncli relay members add` and records `relay.enroll` in the receipt. This works even
while the keeper is rate-limited. Until the gateway is enrolled, it cannot publish its hosted
roster or mint the invites its accounts use to join.

The Kubernetes and Compose templates default to `member_claims = true`, so the gateway needs no
role to mint invites. These templates define no membership roles. If you disable member claims,
the gateway needs a role whose `can` lists `createclaim`. Define it in your own `relay.yaml` under
`membership.roles` and set `GATEWAY_ROLE` in the reconciler's environment. ncli accepts an
undefined role but grants nothing for it, so invites can still be refused with `restricted`.

The reconciler restores a missing `GATEWAY_ROLE` and preserves all other roles when it does so.
Changing or unsetting `GATEWAY_ROLE` leaves the previous role in place. Without a configured role,
the reconciler never adds an existing gateway again. If enrollment fails, even a gateway listed
in the directory waits for the next pass to read its roles again. A retry without roles would
erase them because ncli's `members add` replaces the entire set.

The keeper checks for a hosted roster even on the pass that enrolls the gateway, unless it is
rate-limited. On a fresh relay the gateway may not have published one yet. In that case the
receipt reports `keeper_failed` for the gateway's key and no key the directory never listed is
evicted (see below).

### The gateway's hosted accounts

A gateway makes a relay key of its own for each account it hosts, and no directory lists those keys.
Run the gateway with `HOSTED_KEY_ROSTER=true` (gateway/README.md) and it says which they are, in one
event on the relay itself, where the gateway and the keeper already are:

| | |
|---|---|
| Kind | `30078` (NIP-78), addressable: the relay keeps the newest. |
| `d` tag | `crosswire/hosted-keys` |
| Author | The gateway's own key. The reconciler takes a roster from `GATEWAY_PUBKEY` and from no other key, with the event's signature checked. |
| Content | `{"v": 1, "keys": ["<64 hex>", …]}`, the keys sorted. Anything else is not a roster, and nothing is taken from it. |

The gateway lists an account's key before the relay enrolls it, and takes it off when the account's
admission ends (a refused sign-in, an address the allowlists no longer admit, the Console's
withdrawal) or its operator suspends it. The reconciler reads the roster at every pass and keeps
exactly the keys on it: a key that left the roster is evicted at the next pass, like a key that left
the directory. The reconciler enrolls none of them and gives them no room: enrolling is the
gateway's own step, an invite its own key mints and the account's key redeems. The roster names
keys, never whose they are, and any member of the relay can read it.

**Where `GATEWAY_PUBKEY` is set, a pass that reads no roster evicts no key the directory never
listed.** It cannot tell a stranger from the gateway's accounts, so it holds all of them, logs how
many, and reports `keeper_failed` with the gateway's key as its `pubkey` for a missing or invalid
roster. While the relay rate-limits the keeper, the receipt reports `rate_limited` instead.
A key the directory listed once and lists no more still leaves in that pass. If the gateway
is down, the relay keeps the roster it last published.

When a key is evicted, **every open invite code is revoked**, not only the ones that key
minted: `ncli relay invites list` names no minter, so the relay cannot say whose a code is, and
a departed member who kept one could enroll a fresh key with it. People who were sent an
invite and have not used it need a new one.

## Rooms

The reconciler's key creates each room the document lists, and so keeps it. A room some other
key created is that keeper's: it is reported `room_not_ours` and never touched.

**Standard rooms** follow the document. **Sealed rooms** follow it for everything that takes
away, at once: a key that leaves is revoked and the room rotates, and a role is lowered. What
gives something (a new member, the room's keys for a write-only member, the right to write for
a read-only one) also needs an **approval**: a NIP-29 put-user event (kind `9000`) signed by one
of the room's owners,

```json
{ "kind": 9000, "content": "", "tags": [["h", "<room>"], ["p", "<key>", "<role tag>"]],
  "pubkey": "<owner>", "created_at": 1796900000, "id": "…", "sig": "…" }
```

with exactly those two tags, and the role tag nostr-mailbox writes (`member` for `read-write`,
`read-only`, `write-only`). The control plane carries it in the room's `approvals`; it cannot
make one. An approval counts when its signature holds, its signer is an owner **pinned in this
data plane**, it names this room, key and role, and it was signed after the key's last removal
from the room. Until then the admission waits, counted in the room's `pending`, and no key is
wrapped to the new seat.

The owners are pinned in `STATE_DIR` the first time a room is sealed, from the document's
`owners`. A pinned owner is admitted without an approval: the pin is the data plane's own
word. After that first sealing the control plane can take an owner away (by dropping it from
`owners`, or from the room) and can
never add one, and it cannot unseal the room: a document that calls a sealed room `standard`
is reported `sealed_downgrade_refused`, and the room stays sealed. Both are done by the
customer, where the relay runs:

    python -m reconciler sealed list
    python -m reconciler sealed pin <room> <npub>
    python -m reconciler sealed unpin <room> <npub>
    python -m reconciler sealed release <room>

(`kubectl -n <namespace> exec nostr-relay-0 -c reconciler -- python -m reconciler sealed list`,
or `docker compose exec reconciler python -m reconciler sealed list`.)

**Nothing signs approvals yet.** An owner's client (nostr-mailbox's CLI, or the gateway for a
hosted account) has to sign the put-user and hand it to the control plane. Until one does, a
sealed room admits its pinned owners and nobody else, which is the safe side of the gap.

A member's own client takes a room's keys from its keeper. A home that declares
`require_encryption` (every home of a private gateway) takes them only from the operators its
declaration names, so it must name the keeper's key, which the reconciler logs as an npub when
it starts.

## The release

The reconciler changes no image and no gate. It reports, in `observed.drift`, each difference
between the release the document names and what runs: the image digests it was deployed with
(`RELEASE_*_IMAGE`, which the templates write beside the image they pin), and the relay's
NIP-11 `version` and both gates, read each pass. The customer's pipeline deploys the release.

## The relay's budget

The keeper is one key under the relay's per-key budgets (`relay.yaml` `limits`). Measured
against nostr-mailbox's pinned commands: one `topic approve` is 65 to 100 subscriptions, one
`topic revoke` about 75, and reading one room's roster 7 to 9. `relay.toml.example`'s
`events_per_minute = 60` gives a key 300 reads a minute with a burst of 150, so two admissions
do not fit in one burst: against the pinned ncli the first is applied, the second is cut short,
and it is finished one window later.

When the relay answers `rate-limited`, the keeper stops, the receipt says `rate_limited`, and
the keeper asks the relay nothing for one whole window (`RELAY_LIMIT_WINDOW_SECONDS`), so its
next attempt meets a full budget instead of spending each refill on a refusal. Enrolling and
evicting go through the admin CLI and carry on meanwhile. Removals are applied before
admissions in every pass, and the pass after a refusal starts at the room it stopped in.

Each keeper command is written into `STATE_DIR` before it runs. One the relay cut short, or
one a dying process left half done, is finished by nostr-mailbox's own `topic sync` in the
next pass and appears in that pass's audit: no change is lost and none is reported twice.

Raise `events_per_minute` for a directory that changes faster than that. It is every key's
budget, not the keeper's alone.

## The control plane's door

`IDENTITY_MODE=token_file` is for a relay in a cluster whose own OIDC issuer the control plane
trusts, such as a K3s spoke: no Azure identity is involved. Project a service account token for
the control plane into the reconciler's container, and name its path in `TOKEN_FILE`:

```yaml
volumes:
  - name: control-token
    projected:
      sources:
        - serviceAccountToken: { audience: <CONTROL_AUDIENCE>, path: token }
```

The kubelet writes the token there and replaces it well before it expires. The reconciler reads
the file whenever it wants a token: at its first request, once the token it holds has passed
its `exp`, and after the control plane answers `401`. Before a token leaves, it reads (it does not
verify) the token's claims: one whose `aud` does not name `CONTROL_AUDIENCE`, or whose `exp` has
passed, is never sent, and the request fails like any other request the identity could not make,
so a file mounted by mistake (the API server's own token, say) is not handed to another party.

## Deployment

Build the image as the Dockerfile header shows, push it, and name it by digest in
`[reconciler] image`. Then `enabled = true` renders:

- **Kubernetes**: the second container, a ServiceAccount bound to no Role (its one use is
  Workload Identity: federate the managed identity with
  `system:serviceaccount:<namespace>:nostr-relay-reconciler`), and the egress above. The
  StatefulSet's immutable fields do not change. Adding the container changes the pod template,
  so it reaches the pod when `nostr-relay-0` is next deleted. The keeper's key is the Secret
  `nostr-relay-reconciler`, key `KEEPER_KEY`.
- **Compose**: the `reconciler` service, and `KEEPER_KEY` in `.env`. See
  [the Azure VM starter](../examples/azure-vm/README.md).

Without `[reconciler]`, or with `enabled = false`, nothing of it is rendered and the relay's
pod template is byte for byte what it was.

## Tests

From the repository root, with the gateway's setup (`NOSTR_MAILBOX_SRC`, and Docker for the
pinned ncli):

    uv run pytest -q reconciler/tests

Real in these tests: nostr-mailbox's `LoopbackRelay` and, in Docker, the pinned ncli release
with its own admin CLI and its own rate limiter; nostr-mailbox's keeper commands inside the
reconciler and each member's own CLI, so an admission is witnessed by a member that reads the
room and a removal by one that no longer can; the gateway's roster publisher and its key's
invites, refused on a fresh relay and minted once a pass has enrolled it, and, on the pinned ncli,
a minting role that only a key enrolled in `GATEWAY_ROLE` can use; the Ed25519 and BIP-340
signatures; the HTTP to everything it dials; `python -m reconciler --once` as a process; `kubectl kustomize` and
`docker compose config` on what hydrate.py renders, and the reconciler's own settings loader
reading the environment those write.

Stand-ins, each a real HTTP server on loopback: the control plane, Azure's instance metadata
service and Entra's token endpoint. On the loopback relay the admin CLI is a stand-in. A
`token_file` token is a JWT the tests write to a real file, as the kubelet would.

Not covered: the control plane's own implementation of this contract, a real Entra tenant or
VM identity, a kubelet's projected token and a cluster's OIDC issuer, the reconciler's image built and run, a pod on a live AKS cluster, a VM in a live
subscription, and anything that signs a sealed room's approvals.
