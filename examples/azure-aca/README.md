# A relay's data plane on Azure Container Apps

`azuredeploy.bicep` deploys the customer side of an Azure BYOC relay into one resource group
of your subscription: the pinned ncli relay with no public endpoint, its store on an Azure Files
share behind a private endpoint, and a managed identity. The architecture, and what a control
plane does from outside, is in [Managed and Azure BYOC relays](../../docs/managed-azure-byoc.md).

It is a starter. The template compiles and lints clean with Bicep CLI 0.47.16, and it has
**not yet been deployed to a subscription**: [what is still to be witnessed](#not-yet-witnessed)
lists what a first deployment has to prove.

| | |
| --- | --- |
| **You bring** | a resource group, a Key Vault holding the relay signing key, a hydrated `relay.yaml`, an address range |
| **You pass** | the pinned image, the `relay.yaml` text, the vault's name, the address range |
| **The template takes** | no secret, no hostname, no account key |
| **Azure Resource Manager roles it grants** | none: one data-plane role, `Key Vault Secrets User` on the one secret, to the relay's own identity |
| **Inbound from the internet** | none: the environment is internal and the storage account's public endpoint is off |

## What it deploys

| Resource | Why |
| --- | --- |
| User-assigned managed identity `nostr-relay` | Reads the signing key. It is also what a reconciler presents to the control plane, instead of a shared secret. |
| Role assignment on the signing-key secret | `Key Vault Secrets User` for that identity, on the secret and not the vault. |
| Virtual network `nostr-relay` | `vnetAddressPrefix` cut in two halves: `container-apps`, delegated to the environment (Azure needs a /27 or larger), and `private-endpoints`. |
| Storage account (Premium `FileStorage`), NFS share `relay-data` | The relay's event store, logs and blobs. Shared keys and the public endpoint are off. |
| Private endpoint and `privatelink.file` DNS zone | The only way to the share, from inside the virtual network. |
| Log Analytics workspace and a diagnostic setting | The relay's logs stay in this resource group. No workspace key is handed to the environment. |
| Container Apps environment `nostr-relay` | Internal: a private address in the virtual network and no public one. Consumption profile. |
| Container app `nostr-relay` | One replica of the pinned image on port 5500 behind the environment's TLS, ready when it answers NIP-11. |

The relay answers as `wss://nostr-relay.<the environment's default domain>`. That is the URL
members dial and the one every NIP-42 proof names, so the template sets it as `NCLI_NIP11_URL`.

## Deploy

Run the commands from the repository root. You need the Azure CLI, and `Owner` or
`User Access Administrator` on the resource group for the role assignment.

1. Render `relay.yaml`. `hydrate.py` has no Azure target: the starter takes the shared
   `relay.yaml` that the Compose target renders, with its three gates, and nothing else from
   that tree. Set `relay_name` and the limits. `relay_host` is not used here.

   ```bash
   python3 scripts/hydrate.py init --target compose --host relay.example.com --out relay.aca.local.toml
   "${EDITOR:-vi}" relay.aca.local.toml
   python3 scripts/hydrate.py --config relay.aca.local.toml --profile aca --target compose
   ```

2. Create the resource group and the vault, and put a fresh signing key in it. The key goes from
   OpenSSL to the vault on a pipe: it is never in an argument, a file or the template's
   parameters. With Azure RBAC on the vault you need `Key Vault Secrets Officer` to write it.
   For an existing relay, store its original key instead.

   ```bash
   rg=<resource group>
   vault=<key vault name>
   az group create --name "$rg" --location <region>
   az keyvault create --name "$vault" --resource-group "$rg" --enable-rbac-authorization true
   openssl rand -hex 32 | tr -d '\n' | az keyvault secret set --vault-name "$vault" \
     --name relay-signing-key --file /dev/stdin --output none
   ```

   The signing key is the relay's identity. Keep the vault's soft delete on, turn on purge
   protection once you mean to keep the relay, and back the secret up.

3. Deploy. The image is the release `hydrate.py` pins; the template refuses a reference without
   a digest.

   ```bash
   image=$(python3 -c 'import sys; sys.path.insert(0, "scripts"); import hydrate; print(hydrate.NCLI_IMAGE)')
   az deployment group create --resource-group "$rg" --name azuredeploy \
     --template-file examples/azure-aca/azuredeploy.bicep \
     --parameters relayImage="$image" relayConfig=@.build/aca/compose/relay.yaml \
                  keyVaultName="$vault" vnetAddressPrefix=<a /26 or larger>
   ```

   A role assignment can take a few minutes to reach Key Vault. A first deployment that stops
   because the relay could not read its secret has created everything else: run it again.

4. Make the relay's name resolve inside the virtual network. A private DNS zone has to be named
   after the environment's default domain, which Azure assigns during the deployment, and a
   Bicep file cannot name a resource after a value it learns that late.

   ```bash
   out() { az deployment group show --resource-group "$rg" --name azuredeploy \
     --query "properties.outputs.$1.value" --output tsv; }
   domain=$(out environmentDefaultDomain)
   az network private-dns zone create --resource-group "$rg" --name "$domain"
   az network private-dns link vnet create --resource-group "$rg" --zone-name "$domain" \
     --name nostr-relay --virtual-network "$(out virtualNetworkId)" --registration-enabled false
   az network private-dns record-set a add-record --resource-group "$rg" --zone-name "$domain" \
     --record-set-name '*' --ipv4-address "$(out environmentStaticIp)"
   ```

5. From a machine in the virtual network, or a network peered with it, check that the relay
   answers as configured: both gates on, and the name you set.

   ```bash
   relay_url=$(out relayUrl)
   python3 scripts/hydrate.py --config relay.aca.local.toml --verify \
     --verify-url "https://${relay_url#wss://}/"
   ```

6. Admit the first key with the relay's own admin CLI, in its container. Opening a console there
   is an Azure Resource Manager action on your container app, so it is yours alone. The second
   and third lines are the two commands nostr-mailbox itself runs through its admin reach: enrol
   a public key, or mint a raw single-use relay code.

   ```bash
   az containerapp exec --resource-group "$rg" --name nostr-relay --command /bin/sh
   ncli relay members add <public key> --config /app/ncli/relay.yaml
   ncli relay invites create --ttl 168h --max-uses 1 --json --config /app/ncli/relay.yaml
   ```

   nostr-mailbox redeems a raw code with `relay join --code-file`, against a trust file that
   names `relay_url`. From then on members mint their own invites over the WebSocket
   ([Relay protocol and onboarding](../../docs/relay-protocol.md)).

`relay.aca.local.toml` and `.build/` are gitignored. Run `python3 scripts/hydrate.py --check-clean`
before you commit anything from a checkout that holds them.

## Changing the relay

A new image or a new `relay.yaml` is a new deployment of the same template. Container Apps
starts the new revision before it stops the old one, and the relay is single-writer on one
share, so stop the running revision first. Every member's socket drops once, as it does when
`nostr-relay-0` is deleted on Kubernetes.

```bash
az containerapp revision list --resource-group "$rg" --name nostr-relay --query "[?properties.active].name" --output tsv
az containerapp revision deactivate --resource-group "$rg" --name nostr-relay --revision <active revision>
```

Then run step 3 again with the new values. The storage account's name, the share and the virtual
network's range stay as they are: changing them makes a different relay with an empty store.

## What the starter leaves out

- **The reconciler and the control plane.** The template deploys what a relay needs to run by
  itself. The identity it creates and its three identity outputs (`tenantId`,
  `identityPrincipalId`, `identityClientId`) are what a control plane enrols.
- **The signup gateway.** As on Kubernetes and Compose, the templates do not deploy
  [the gateway](../../gateway/README.md). It is a second container app in the same environment,
  with the same identity reading its four secrets from the vault, a share of its own for `/data`
  and `HOMES_DIR` on the replica's own storage. It keeps a SQLite database in WAL mode and runs
  as UID 65532, and neither has been tried on an NFS share.
- **Your own hostname.** The relay is named by the environment. For a name of yours, declare
  the custom domain and its certificate on the app's ingress in the template and set
  `NCLI_NIP11_URL` to it, so the template stays the one description of the app. Members sign the
  relay's URL, so they move with it.
- **Routes to your network.** Peering, a VPN gateway, outbound rules and network security groups
  are your network's. A group on either subnet must let the environment reach the share on
  TCP 2049.
- **Backups.** Snapshot the `relay-data` share and back up the signing key. Restore both
  together.

## Not yet witnessed

A first deployment to a real subscription has to show each of these. None is covered by the
compile.

- **The store on NFS.** ncli keeps an embedded single-writer store. That it opens, locks and
  survives a restart on an Azure Files NFS share is untested.
- **Two revisions on one share.** Whether the store's lock keeps a second replica out while the
  first still runs is unknown, which is why [Changing the relay](#changing-the-relay) stops the
  old one first.
- **Root in the container.** Container Apps has no setting for a container's user or a read-only
  root file system. The pinned ncli image declares no user, so here it runs as UID 0 with a
  writable root, where Kubernetes and Compose run it as 65532 on a read-only one. The share is
  therefore created without root squash. An image that only adds a non-root user closes this.
- **No transport encryption on the mount.** Container Apps mounts NFS in the clear, so the
  storage account cannot require secure transfer. The share answers only on its private endpoint.
- **The Key Vault reference.** Reading the secret through a vault whose public endpoint is off,
  over a private endpoint in this virtual network, is the usual arrangement and was not tried.
- **Long-lived WebSockets.** How the environment's ingress treats a quiet socket, and whether
  nostr-mailbox's reconnects cover it, has not been measured.
- **nostr-mailbox's admin reach.** `setup` enrols the operator through `--kubectl`, `--compose`
  or `--exec <prefix>`. A prefix that reaches ncli in a container app is untried, so step 6 runs
  ncli by hand, and the two ncli commands there were read from nostr-mailbox's source, not run
  on Azure.
