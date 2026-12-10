# Dedicated Azure Linux VM starter (`examples/azure-vm/`)

Alternative Azure BYOC data-plane starter for companies that do not run AKS. (If you already run
AKS, prefer `python3 scripts/hydrate.py --target kubernetes` — see
[Managed and Azure BYOC relays](../../docs/managed-azure-byoc.md).)

## Why a dedicated VM with a Managed Disk (instead of ACA)

`ncli` is a single-writer stateful Nostr relay with long-lived WebSockets and an embedded store on
local disk. Running it on a small Trusted Launch Ubuntu 24.04 LTS VM with an encrypted Premium SSD
Managed Data Disk gives you:

- **True local POSIX `ext4` storage** (no Azure Files NFS locking risk, encrypted at rest, native
  Azure Managed Disk snapshots).
- **Non-root UID `65532` and read-only container rootfs**, matching this repository's Compose and
  Kubernetes hardening.
- **Clean single-writer restarts** (`docker compose up -d` stops the old container before starting
  the new one — no overlapping revisions).
- **Zero public IP by default**, private VNet NSG, `AutomaticByPlatform` OS patching via Azure
  Update Manager, and a user-assigned Managed Identity scoped strictly to `Key Vault Secrets User`
  on the single relay signing key secret.

## Deploy

1. Generate your Compose files locally with `hydrate.py`:

   ```sh
   python3 scripts/hydrate.py init --target compose --host relay.internal.example
   python3 scripts/hydrate.py --target compose
   ```

2. Store your 64-hex relay signing key in an existing Azure Key Vault (RBAC authorization enabled)
   as secret `crosswire-relay-signing-key`.

3. Deploy the VM, encrypted Managed Disk, private VNet, and scoped Key Vault role assignment:

   ```sh
   az deployment group create \
     --resource-group <your-rg> \
     --template-file examples/azure-vm/azuredeploy.bicep \
     --parameters \
       namePrefix=crosswire-relay \
       relayHost=relay.internal.example \
       ncliImage="<digest-pinned NCLI_IMAGE from scripts/hydrate.py>" \
       keyVaultResourceId="$(az keyvault show -n <your-kv> --query id -o tsv)" \
       sshPublicKey="$(cat ~/.ssh/id_ed25519.pub)" \
       allowedClientCidr="10.0.0.0/8"
   ```

4. Copy `.build/compose/` onto the VM over your private VNet (or pull from your internal GitOps
   pipeline), fetch the signing key via the VM's Managed Identity into `.env` (`chmod 600`), point
   your internal DNS for `relay.internal.example` at the output `vmPrivateIp`, and run
   `docker compose up -d`.

5. Register the output `managedIdentityPrincipalId` and your Entra tenant ID in AWOW's control
   plane to enable Entra ID SSO, security-group room sync, and offboarding.

## The reconciler

The [reconciler](../../reconciler/README.md) holds the relay to the control plane's desired
state. On this VM it is one more Compose service, in the relay's network namespace, that asks
the instance metadata service for a token as the VM's managed identity. It is optional.

1. Build its image from `reconciler/Dockerfile` (the header shows how), push it to a registry the
   VM can pull from, and note its digest.
2. Store the directory keeper's key (`openssl rand -hex 32`) in the same Key Vault, and deploy the
   template with `keeperKeySecretName=<that secret's name>`: the identity then reads that secret
   too, and nothing else.
3. Add `[reconciler]` to your configuration, from `relay.toml.example`, with `enabled = true`,
   your image, the control plane's origin, keys and audience, and the template's outputs
   `tenantId` and `managedIdentityClientId`. Hydrate again:

   ```sh
   python3 scripts/hydrate.py --target compose
   ```

4. Copy `.build/compose/` to the VM again, add `KEEPER_KEY=` to `.env` from the vault as you did
   the signing key, and run `docker compose up -d`. The relay is not restarted: Compose starts
   the one new service.
5. `docker compose logs reconciler` shows each pass. A sealed room's owners are pinned on the VM:
   `docker compose exec reconciler python -m reconciler sealed list`.

Its state file is `data/reconciler/state.json`, on the Managed Disk with the relay's store.

## Status

- **Verified:** Compiles and lints cleanly with Bicep CLI. Passes `scripts/hydrate.py --check-clean`
  with zero hardcoded hostnames or secrets. The hydrated Compose file passes `docker compose
  config` with the reconciler, and the reconciler's token request is tested against a stand-in
  for the metadata service.
- **Not yet witnessed on a live subscription:** End-to-end `az deployment group create`, IMDS
  Managed Identity token fetch to Key Vault + AWOW control plane, the reconciler's reach to the
  metadata service from inside the relay's network namespace, and Compose bring-up on the
  mounted Managed Disk.
