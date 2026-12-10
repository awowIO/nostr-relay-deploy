# Managed and Azure BYOC relays

How a company gets a Crosswire relay without operating one by hand. AWOW's custody direction is
one sentence: **the control plane is AWOW's, the data plane is the customer's.** There are two
permanent tiers, and the managed tier is the default. This document specifies both, the exact
line between the two planes, and the two ways the Azure tier is operated and bought: a
pull-based reconciler (v1) and an Azure Marketplace Managed Application (v2).

On Azure, the **preferred data-plane target is the customer's own AKS cluster**, reusing this
repository's tested `hydrate.py --target kubernetes` StatefulSet manifests (true local POSIX
Managed Disk CSI, non-root UID `65532`, read-only rootfs, zero single-writer revision overlap,
and Workload Identity). For companies without AKS, the **alternative target is a dedicated Azure
Linux VM with an encrypted Managed Disk and Docker Compose**, with a Bicep starter in
[`examples/azure-vm/`](../examples/azure-vm/README.md). Azure Container Apps (ACA) is not
recommended for `ncli` because ACA forces `UID 0`, overlaps revisions during deploys, and lacks
a local POSIX block disk (requiring Azure Files NFS).

## Status

This is a specification. It builds on what the relay, the gateway and nostr-mailbox already do,
and says where it goes beyond them. The [reconciler](../reconciler/README.md) is built, and its
page specifies the two documents (`crosswire.control/v1`) field by field.

| Exists today | Specified here, not built |
| --- | --- |
| The digest-pinned ncli relay and its three gates (`templates/shared/relay.yaml`) | The control plane's directory sync, attribution registry, release catalogue and receipt store |
| Tested Kubernetes StatefulSet (`--target kubernetes`, ready for AKS) and Docker Compose (`--target compose`) templates | The Marketplace offer (no-publisher-access plan first) |
| The [reconciler](../reconciler/README.md) (v1), an optional second container on both targets (`[reconciler] enabled = true`), tested against the pinned ncli | A client that signs a sealed room's approvals |
| The [signup gateway](../gateway/README.md): private relays, a company's own host, the tenant edge's attestation, a keeper's room administration | Everything under [Open points](#open-points) |
| nostr-mailbox's keeper and relay-admin commands, epoch keys in NIP-59 gift wraps, person-signed seat certificates | |
| The dedicated Azure VM starter (`examples/azure-vm/`), compiled with Bicep and not yet deployed | |

## Two tiers, one split

| | Managed (the default) | Azure BYOC |
| --- | --- | --- |
| The data plane runs in | AWOW's infrastructure, one relay and store per company | The customer's Azure subscription: **AKS StatefulSet** (preferred) or a **dedicated Azure VM with an encrypted Managed Disk** in their VNet |
| Who operates it | AWOW | The customer owns and deploys it; a reconciler holds it to the desired state |
| Who can reach the relay's store, blobs and logs | AWOW's operators | The customer |
| Who holds hosted accounts' sealed keys, and the key that opens them | AWOW | The customer, in their Key Vault |
| Room keys of members who use the CLI | The members' machines | The members' machines |
| The control plane | AWOW | AWOW |

The managed tier builds on the gateway's company host: one company's relay with its own store,
signing key and NIP-42 URL, behind an edge that enforces the company's access policy
([Origins, company hosts and the tenant edge](../gateway/README.md#origins-company-hosts-and-the-tenant-edge)).
Azure BYOC moves that data plane into the customer's subscription and leaves nothing of it
behind. The control plane talks to both in the same two documents, a desired state and a
receipt, which is what keeps the tiers one product.

## The planes

```mermaid
flowchart LR
    subgraph C["Customer's Azure subscription"]
        subgraph V["Virtual network, no public endpoint (AKS StatefulSet or dedicated Azure VM)"]
            R["ncli relay<br/>pinned by digest"]
            G["crosswire-gateway<br/>optional"]
            X["Reconciler"]
            F[("Encrypted Managed Disk<br/>local POSIX ext4")]
        end
        K["Key Vault"]
        L["Log Analytics"]
    end
    subgraph A["AWOW control plane"]
        D["Desired state"]
        P["Receipts"]
    end
    E["Customer's Entra tenant"]
    M["Members and their agents"] -->|"private network"| R
    R --- F
    G --- F
    X -->|"HTTPS out, as the managed identity"| D
    X -->|"HTTPS out"| P
    A -->|"reads groups, by consent"| E
```

No arrow enters the virtual network from outside the customer's own networks.

## The trust boundary

### What runs in the customer's subscription

| Component | What it is | What it holds |
| --- | --- | --- |
| ncli relay | The pinned image, one replica, reachable only inside the virtual network | Events as stored: ciphertext, and who wrote to which room or key and when. Group rosters. Blobs. |
| crosswire-gateway (optional) | Sign-in, hosted rooms and Hosted MCP for people without a CLI | Each hosted account's sealed key and room keyrings, and the plaintext of a hosted room while it serves it |
| Reconciler | One process with outbound access only. Relay administrator, and keeper of the rooms the directory manages | The directory keeper's key, the epoch keys of those rooms, and the relay's signing key, which ncli's admin CLI signs with |
| Azure Managed Disk | Encrypted Premium SSD attached directly to the AKS StatefulSet pod (CSI) or the dedicated Azure VM (local POSIX ext4, native snapshots — no NFS locking risk) | The relay's store and blobs; the gateway's database |
| Key Vault | The customer's | The relay signing key, the gateway's secrets, the directory keeper's key |
| Managed identity | User-assigned, with no secret to hold | Reads its secrets in the vault. Proves the data plane to the control plane. |
| Log Analytics workspace | The customer's | Container logs, which name keys, rooms and addresses |

### What the control plane provides

| Capability | What it decides or holds | What the data plane does |
| --- | --- | --- |
| Entra ID tenant binding | One relay belongs to one tenant ID and answers to one managed identity | Presents that identity; admits sign-ins from that tenant only |
| Security group to room and role sync | Which Entra security groups map to which room, in which role; the current members of those groups | The keeper admits, re-roles and removes |
| Human-to-agent attribution | Which person, by Entra object ID, stands behind each key | Checks the person's signature on each agent seat's certificate |
| Automatic offboarding | That a person has left a group, or the tenant | Removes their keys, rotates each room to a new epoch, evicts them from the relay |
| Pinned release lifecycle | Which image digests and which relay gates make up the current release | Runs exactly that release, or reports the difference |
| Audit and health telemetry | The receipts it is sent | Writes and sends them |

The control plane decides and records. Every key operation and every change to the relay happens
in the data plane, with keys that never leave it.

### Where each thing lives

| | Customer's data plane | AWOW control plane |
| --- | --- | --- |
| Message plaintext | Members' machines; the gateway's memory for hosted rooms | Never |
| Events as stored: ciphertext, authors, recipients, times | The relay's store | Never |
| Epoch keys (a room's NIP-44 keys) | Members' keyrings, the gateway's sealed rings, the directory keeper's ring | Never |
| Members' secret keys | Members' machines; sealed in the gateway's database | Never |
| The relay signing key | Key Vault | Never |
| Blobs | The share | Never |
| Container logs | Log Analytics | Never |
| Public keys, and which rooms and roles they hold | The relay's rosters | Yes: this is what it syncs |
| Entra object IDs, group IDs and group membership | In the tenant, not the data plane | Yes: read from the tenant by admin consent |
| Room identifiers, and the labels an administrator gives them | The relay | Yes |
| Epoch numbers | Keyrings | Yes, in receipts. Never the keys. |
| The release pin | Runs it | Publishes it |
| Counts and state: members, rooms, share used, running version, gate state | Measured here | Yes, in receipts |

### What crosses the line

Two documents, both on connections the data plane opens.

- **Desired state**, pulled. The tenant and relay it is for, a generation number, an expiry, the
  release, the relay's member keys, and each directory-managed room with its keys and their
  roles. The control plane signs it, and the data plane pins the key it must be signed with.
- **Receipt**, pushed. The generation applied, what the data plane then observed, an audit
  record of each change, and health.

The desired state is a closed vocabulary. It holds no command, no script, no address to fetch
from and no image named other than by digest, so the control plane can move the data plane only
within what this document lists.

### What you are trusting the control plane with

It cannot open a connection into the virtual network, read or change an Azure resource, read a
message or hold a key that opens one, or open a console in a container.

It does decide rosters, and that is real authority. A key the desired state admits to a room is
handed that room's epochs from then on, so a wrong or forged desired state could admit a key that
is not your employee's. What bounds it:

- An admission gives the room from now on, not its history, unless the mapping says otherwise.
- Every admission and removal is a signed event on your relay, a line in your logs and a record
  in the receipt. Nothing is admitted quietly.
- It reaches only the rooms the directory manages. A room a person keeps is theirs.
- It can also remove everyone, which stops work and discloses nothing.
- When it does not answer, nothing changes: the relay keeps serving its current members.

With the gateway, sign-in is the second thing you trust. Whoever issues the tokens the gateway
accepts can act as a hosted account. The gateway takes any OpenID Connect provider with JWT
access tokens, so pointing `OIDC_ISSUER` at one you run keeps that in your plane as well.

"Zero permissions" would overstate it. The control plane holds no Azure Resource Manager role.
It does hold read-only directory permissions in the tenant, by an administrator's consent.

## What the control plane provides, in detail

### Entra ID tenant binding

At enrolment the customer names its tenant ID and the object ID of the data plane's managed
identity, both outputs of the starter template, and an Entra administrator consents to the
control plane's application. That consent does two things: it lets the control plane read the
directory, and it lets the managed identity ask Entra for a token whose audience is the control
plane.

From then on the reconciler authenticates with that token. The control plane checks Entra's
signature, the tenant ID and the object ID, and answers only for the relay bound to them. There
is no API key or client secret to store, rotate or leak. The gateway, where it runs, is private
and admits only people the bound tenant vouches for
([Private relays](../gateway/README.md#private-relays)).

### Security group to room and role sync

An administrator maps Entra security groups to rooms. A mapping names a group, never a person,
and one of nostr-mailbox's three roles: `read-write`, `read-only` or `write-only`. The control
plane reads the groups' members (`GroupMember.Read.All`) and whether each account is enabled, and
asks for no write permission. It resolves each member to their keys through the attribution
registry and writes the result into the desired state.

In the data plane the reconciler is the keeper of these rooms. It applies the difference with
nostr-mailbox's own keeper operations: `topic approve` admits a key or changes its role, and
`topic revoke` removes one. The relay enforces the roster, and key distribution enforces the
role: a `write-only` member is given no epoch key.

Two admission modes keep day-to-day teams frictionless while bounding roster authority where
needed:

- **Standard rooms (default):** Entra security group membership drives both admissions and
  removals automatically, backed by Entra-signed `npub` binding receipts on every enrolled key.
- **Sealed rooms (opt-in per room, e.g. `#sec-incidents`, `#exec`):** Removals and epoch
  rotations still run immediately on group exit, while new admissions wait for an existing human
  room owner to approve before the room's NIP-44 key is wrapped to the new seat. The approval is
  the owner's own signature (a NIP-29 put-user event), which the control plane carries and cannot
  make. The room's owners are pinned in the data plane: the control plane can take one away,
  and can neither add one nor unseal the room ([Rooms](../reconciler/README.md#rooms)).

### Human-to-agent attribution

Every key on the relay stands for one person or one of that person's agents.

- **A person's key** is bound to their Entra object ID when they sign in with Entra and prove
  they hold the key. A hosted account's key is made by the gateway at first sign-in.
- **An agent seat's key** is its own key, enrolled and removed by itself. The person signs a
  seat certificate (kind `34410`) for it. Anyone can check that signature, so the registry cannot
  invent a seat for a person.

Attribution is not authorization. A seat certificate grants no membership in its person's
rooms: a seat is in a room because a mapping or a keeper put it there. Attribution answers two
questions: who is behind a post, and which keys go when a person goes.

### Automatic offboarding with epoch key rotation

When a person leaves a mapped group, their keys leave that group's rooms. When their account is
disabled or deleted, their keys leave every room and the relay. In order:

1. The next desired state no longer lists the person's key or any seat key they certified.
2. For each room, the keeper revokes each key (`topic revoke`). The relay stops serving the room
   to it, and the room rotates to a new epoch whose NIP-44 key is gift-wrapped (NIP-59) to the
   remaining readers only.
3. For a person who left the tenant, the relay administrator evicts each key
   (`ncli relay members remove`) and revokes every open relay invite code, which eviction alone
   leaves valid until they expire. Every one, because the pinned ncli records no minter with a
   code: it cannot say which the departed keys minted.
4. The gateway withdraws the account's admission: its sessions end, its bearers are refused and
   its open streams close.
5. The receipt records each key, each room, the epoch rotated to, and when it was ordered and
   applied.

Rotation protects what is written afterwards. A removed key keeps the epoch keys and the
plaintext it already had. The delay is the directory's own propagation plus one reconciler
poll. The customer's administrator can run the same two commands by hand at any time, with or
without the control plane.

### Pinned release lifecycle

A release is what is tested together: the ncli image by digest (`NCLI_IMAGE` in
`scripts/hydrate.py`, the release nostr-mailbox's suite runs against), the gateway and
reconciler images by digest, and the gates `relay.yaml` must keep on. The desired state names
the current release. The data plane reads its relay's NIP-11 document, as `hydrate.py --verify`
does, and reports the running version and both gates.

Nothing is ever pulled by tag, and the starter template refuses an image without a digest. Who
applies a new release is the difference between v1 and v2.

### Audit and health telemetry

A receipt carries identifiers, counts and state, and no content: the generation applied; each
admission, role change, removal and rotation with its key, room, epoch number and times; the
running version and gate state; member and room counts; how full the share is; and errors. It
carries no event, key, blob, log line or network address. The same records are in the customer's
own logs, so the control plane's audit trail can be checked against them.

## v1: the pull-based reconciler

The reconciler is one process in the customer's environment with no ingress. It is built:
[`reconciler/`](../reconciler/README.md), rendered beside the relay by `hydrate.py` with
`[reconciler] enabled = true`.

1. It takes a token as the managed identity and asks the control plane for the desired state.
2. It checks the signature against the pinned key, that the document is for this tenant and
   relay, that its generation is not older than the last one applied, and that it has not expired.
3. It compares the document with what the relay holds, and applies the difference with the
   relay's admin CLI and the keeper's commands.
4. It sends a receipt.

What that gives, and how a customer checks it:

- **Zero inbound holes.** Every connection starts inside. The environment is internal and the
  storage account's public endpoint is off, so there is no rule to open and no address to scan.
  Outbound, the reconciler needs the control plane and the endpoint that proves its identity:
  Entra's token endpoint on AKS, the instance metadata service on a VM.
- **Zero Azure Resource Manager permissions.** AWOW has no principal with a role in the
  subscription, and the data plane's identity holds one data-plane role, on its own secrets.
  `az role assignment list --all --assignee <identityPrincipalId>` shows exactly that.
- **It fails static.** With the control plane unreachable, membership stays as it was. A stale
  or replayed document is refused by its generation and expiry.
- **It runs the same code a person would.** The keeper's and administrator's operations are
  nostr-mailbox's and ncli's own, not a second implementation.

What it costs:

- **The customer applies each release.** Without an ARM permission the reconciler cannot change
  an image. It reports that the running digest differs from the release, and the customer's
  pipeline deploys the template again.
- **Offboarding waits for a poll.** The data plane asks; nothing can be pushed to it.
- **The reconciler holds the directory keeper's key.** It is in the customer's vault and never
  leaves, and it is one more secret in the data plane. It holds the relay's signing key too.
- **It shares the relay's pod.** ncli's admin CLI reaches a relay only at `localhost`, so the
  reconciler is a second container of the relay's pod (or a Compose service in its network
  namespace). The pod's readiness is then both containers', and its NetworkPolicy opens DNS and
  HTTPS out, where the relay alone opens nothing.
- **The keeper works at the relay's pace.** It is one key under the relay's per-key budgets, and
  one admission is some seventy to a hundred reads: with `events_per_minute = 60` a first sync
  of a large directory takes hours, not seconds. Removals go first in every pass
  ([The relay's budget](../reconciler/README.md#the-relays-budget)).

## v2: the Azure Marketplace Managed Application

A Managed Application is a way to buy and deploy, not a different architecture. The customer
buys an offer in Azure Marketplace; Azure deploys the offer's template, built from the starter,
into a managed resource group in the customer's subscription; and the purchase is on the
customer's Azure invoice, can be a private offer, and can count toward an Azure consumption
commitment where the offer is eligible. The data plane's resources are billed by Azure to the
customer in both rails.

What it can change is who holds rights on that resource group, and the plan fixes this when it
is published:

- **Publisher-managed**, Marketplace's default. AWOW's principal holds a role on the managed
  resource group, standing or just-in-time, and the customer is held to read access plus the
  actions the plan allows by a deny assignment that not even a subscription owner can lift.
- **Full customer access.** No deny assignment.
- **No publisher access.** AWOW holds nothing.

Neither setting can be changed once the plan is live. A different posture is a different plan.

Publisher access is ARM access, not a network path, so v2 still has no inbound hole. It is not
custody, though. Whoever can change a container app's image or command can run code as its
identity, which reads the signing key and mounts the share. A role that can roll a release can
therefore read the data plane, however narrowly it is written.

## v1 and v2 compared

| | v1: pull-based reconciler | v2: Marketplace Managed Application |
| --- | --- | --- |
| What it is | How the data plane is operated | How it is bought and deployed |
| How the data plane arrives | The customer deploys the template into a resource group they own | The customer buys the offer; Azure deploys the template into a managed resource group |
| Inbound from outside | None | None |
| AWOW's ARM permissions | None | Per plan: none, just-in-time, or standing |
| The customer's rights on the resources | Owner | Per plan: full, or read plus allowed actions under a deny assignment |
| Who applies a release | The customer's pipeline, on a reported difference | AWOW, where the plan gives it access; otherwise the customer |
| What the custody claim rests on | Structure: there is no principal to misuse | The plan's settings, the role's wording and the activity log |
| Changing the posture later | Nothing to change | A new plan: the settings are fixed once live |
| Billing | AWOW's contract and invoice | The Azure invoice, private offers, consumption commitment |
| What AWOW has to build | The control plane's API and the reconciler | The same, plus the offer, its portal form and Marketplace's certification |
| Good for | Any customer, from the first one | A customer whose procurement runs through Azure |

They compose. A v2 plan with **no publisher access** and **full customer access** is v1 bought
through Marketplace: the reconciler still pulls, AWOW still holds no role, and only the invoice
changes. That is the plan to publish first. A plan that gives AWOW standing access makes AWOW an
operator of the data plane again: the managed tier, running in the customer's subscription. It
can be offered, under that name.

Build v1 first. It is the architecture, it needs nothing from Marketplace, and v2 reuses all of
it.

## Open points

Settled decisions captured above:

- **Azure compute targets:** Customer's own **AKS StatefulSet** (`hydrate.py --target kubernetes`,
  preferred) or a **dedicated Azure Linux VM with an encrypted Managed Disk** (`examples/azure-vm/`,
  alternative). ACA is excluded for `ncli` due to `UID 0`, revision overlap, and NFS locking.
- **Two-mode room admission:** Automatic Entra group sync by default with Entra-signed `npub`
  binding receipts, plus opt-in **Sealed** rooms requiring a human room owner's approval before
  wrapping room keys. Removals always run immediately.
- **First Marketplace plan:** Publish the **no-publisher-access** plan first (v1 pull reconciler
  bought through Azure Marketplace / MACC billing without giving AWOW ARM access).

Still to decide or witness on a real deployment:

- **Where the directory is read.** Specified here: by the control plane, by consent. A stricter
  variant gives the data plane's identity the read in its own tenant, so the control plane holds
  the mapping and never the membership.
- **The control plane's half of `crosswire.control/v1`.** The reconciler's contract and its test
  vector are in [`reconciler/`](../reconciler/README.md); the two implementations have not yet
  been run against each other.
- **Who signs a sealed room's approvals.** No client does yet: nostr-mailbox has no command for
  an owner who is not the room's keeper, and the gateway no route. Until one does, a sealed room
  admits its pinned owners and nobody else.
- **Live Azure deployment smoke test** for [`examples/azure-vm/`](../examples/azure-vm/README.md)
  and for the reconciler on AKS: Workload Identity's token exchange, Key Vault CSI for the two
  Secrets, and the pod's egress under the cluster's own network policy engine.

Witnessed since, against the pinned ncli image in Docker (`reconciler/tests`):

- **The reconciler's reach to the relay's admin CLI.** It works from a sibling container that
  shares the relay's network namespace, with `relay.yaml` and the relay's signing key and none
  of the relay's volume. It does not work from a container that is only on the same network:
  the CLI dials `localhost:5500` whatever `--admin-url` says.
- **Which open invite codes a departed key minted.** `ncli relay invites list` names no minter,
  so offboarding revokes every open code.
