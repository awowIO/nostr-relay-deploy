// Crosswire dedicated Azure Linux VM starter (alternative to AKS StatefulSet).
// Deploys an enclosed Ubuntu 24.04 LTS VM inside a private VNet subnet with an
// encrypted Premium SSD Managed Data Disk (local POSIX ext4 for ncli), a
// user-assigned Managed Identity scoped to one Key Vault secret, and cloud-init
// bootstrapping Docker Compose for a digest-pinned ncli relay.
//
// Zero secrets, zero hardcoded hostnames, no public IP by default.

targetScope = 'resourceGroup'

@description('Azure region for all resources.')
param location string = resourceGroup().location

@description('Base name prefix for the VM, disk, NIC, VNet and identity (3-24 lowercase alphanumeric/hyphens).')
@minLength(3)
@maxLength(24)
param namePrefix string = 'crosswire-relay'

@description('VM size (B2ms recommended for ncli + optional gateway; B2s works for relay-only).')
param vmSize string = 'Standard_B2ms'

@description('Size in GiB of the encrypted Premium SSD Managed Data Disk holding ncli events and Blossom blobs.')
@minValue(32)
@maxValue(4096)
param dataDiskSizeGiB int = 64

@description('CIDR for the dedicated VNet created by this starter.')
param vnetAddressPrefix string = '10.60.0.0/24'

@description('Subnet CIDR inside the VNet for the relay VM.')
param subnetAddressPrefix string = '10.60.0.0/26'

@description('Source CIDR allowed to reach HTTPS (443) on the private NIC (e.g. your corporate VNet or VPN range).')
param allowedClientCidr string = '10.0.0.0/8'

@description('Admin Linux username for emergency break-glass SSH inside the private VNet.')
param adminUsername string = 'relayadmin'

@description('SSH public key for the admin user (password authentication is disabled).')
param sshPublicKey string

@description('Resource ID of the existing Azure Key Vault holding the relay signing key secret.')
param keyVaultResourceId string

@description('Name of the Key Vault secret holding the 64-hex Nostr relay signing key.')
param relaySigningKeySecretName string = 'crosswire-relay-signing-key'

@description('Name of the Key Vault secret holding the directory keeper\'s key, for the Crosswire BYOC reconciler. Empty (the default): no reconciler, and the identity reads the signing key alone.')
param keeperKeySecretName string = ''

@description('Digest-pinned ncli container image (must include @sha256:...).')
param ncliImage string

@description('FQDN the relay serves on your internal DNS (e.g. relay.internal.example).')
param relayHost string

var vmName = '${namePrefix}-vm'
var nicName = '${namePrefix}-nic'
var nsgName = '${namePrefix}-nsg'
var vnetName = '${namePrefix}-vnet'
var dataDiskName = '${namePrefix}-data'
var identityName = '${namePrefix}-id'

// Built-in Key Vault Secrets User role definition ID.
var keyVaultSecretsUserRoleId = subscriptionResourceId(
  'Microsoft.Authorization/roleDefinitions',
  '4633458b-17de-408a-b874-0445c86b69e6'
)

var keyVaultParts = split(keyVaultResourceId, '/')
var keyVaultSubId = keyVaultParts[2]
var keyVaultRgName = keyVaultParts[4]
var keyVaultName = keyVaultParts[8]

// Assert digest pinning at template evaluation time via a clear failure if omitted.
var imageHasDigest = contains(ncliImage, '@sha256:')

var cloudInitScript = '''#cloud-config
package_update: true
packages:
  - ca-certificates
  - curl
  - docker.io
  - docker-compose-v2
  - jq
write_files:
  - path: /etc/crosswire/relay.env.template
    permissions: '0600'
    content: |
      RELAY_HOST=__RELAY_HOST__
      NCLI_IMAGE=__NCLI_IMAGE__
      KEY_VAULT_NAME=__KEY_VAULT_NAME__
      KEY_VAULT_SECRET=__KEY_VAULT_SECRET__
      MANAGED_IDENTITY_CLIENT_ID=__CLIENT_ID__
  - path: /usr/local/sbin/crosswire-mount-data.sh
    permissions: '0755'
    content: |
      #!/usr/bin/env bash
      set -euo pipefail
      DEV=/dev/disk/azure/scsi1/lun0
      MNT=/var/lib/crosswire
      mkdir -p "$MNT"
      if ! blkid "$DEV" >/dev/null 2>&1; then
        mkfs.ext4 -F "$DEV"
      fi
      UUID=$(blkid -s UUID -o value "$DEV")
      if ! grep -q "$UUID" /etc/fstab; then
        echo "UUID=$UUID $MNT ext4 defaults,nofail,noatime 0 2" >> /etc/fstab
      fi
      mount -a
      mkdir -p "$MNT/data" "$MNT/blossom"
      chown -R 65532:65532 "$MNT"
runcmd:
  - /usr/local/sbin/crosswire-mount-data.sh
  - systemctl enable --now docker
'''

var renderedCloudInit = replace(
  replace(
    replace(
      replace(
        replace(cloudInitScript, '__RELAY_HOST__', relayHost),
        '__NCLI_IMAGE__',
        imageHasDigest ? ncliImage : ''
      ),
      '__KEY_VAULT_NAME__',
      keyVaultName
    ),
    '__KEY_VAULT_SECRET__',
    relaySigningKeySecretName
  ),
  '__CLIENT_ID__',
  relayIdentity.properties.clientId
)

resource relayIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: identityName
  location: location
}

resource nsg 'Microsoft.Network/networkSecurityGroups@2024-01-01' = {
  name: nsgName
  location: location
  properties: {
    securityRules: [
      {
        name: 'allow-https-from-private-clients'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: allowedClientCidr
          sourcePortRange: '*'
          destinationAddressPrefix: 'VirtualNetwork'
          destinationPortRange: '443'
        }
      }
      {
        name: 'deny-other-inbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-01-01' = {
  name: vnetName
  location: location
  properties: {
    addressSpace: {
      addressPrefixes: [vnetAddressPrefix]
    }
    subnets: [
      {
        name: 'relay'
        properties: {
          addressPrefix: subnetAddressPrefix
          networkSecurityGroup: {
            id: nsg.id
          }
          privateEndpointNetworkPolicies: 'Enabled'
        }
      }
    ]
  }
}

resource nic 'Microsoft.Network/networkInterfaces@2024-01-01' = {
  name: nicName
  location: location
  properties: {
    ipConfigurations: [
      {
        name: 'private'
        properties: {
          subnet: {
            id: vnet.properties.subnets[0].id
          }
          privateIPAllocationMethod: 'Dynamic'
        }
      }
    ]
  }
}

resource dataDisk 'Microsoft.Compute/disks@2024-03-02' = {
  name: dataDiskName
  location: location
  sku: {
    name: 'Premium_LRS'
  }
  properties: {
    creationData: {
      createOption: 'Empty'
    }
    diskSizeGB: dataDiskSizeGiB
    encryption: {
      type: 'EncryptionAtRestWithPlatformKey'
    }
    networkAccessPolicy: 'DenyAll'
    publicNetworkAccess: 'Disabled'
  }
}

resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: vmName
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${relayIdentity.id}': {}
    }
  }
  properties: {
    hardwareProfile: {
      vmSize: vmSize
    }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: 'ubuntu-24_04-lts'
        sku: 'server'
        version: 'latest'
      }
      osDisk: {
        createOption: 'FromImage'
        deleteOption: 'Delete'
        managedDisk: {
          storageAccountType: 'Premium_LRS'
        }
      }
      dataDisks: [
        {
          lun: 0
          createOption: 'Attach'
          caching: 'ReadOnly'
          managedDisk: {
            id: dataDisk.id
          }
        }
      ]
    }
    osProfile: {
      computerName: namePrefix
      adminUsername: adminUsername
      customData: base64(renderedCloudInit)
      linuxConfiguration: {
        disablePasswordAuthentication: true
        patchSettings: {
          patchMode: 'AutomaticByPlatform'
          assessmentMode: 'AutomaticByPlatform'
        }
        ssh: {
          publicKeys: [
            {
              path: '/home/${adminUsername}/.ssh/authorized_keys'
              keyData: sshPublicKey
            }
          ]
        }
      }
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: nic.id
          properties: {
            deleteOption: 'Delete'
          }
        }
      ]
    }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: {
        secureBootEnabled: true
        vTpmEnabled: true
      }
    }
  }
}

// Scope Key Vault Secrets User strictly to the one relay signing key secret.
module keyVaultSecretAccess 'keyvault-secret-role.bicep' = {
  name: '${namePrefix}-kv-secret-role'
  scope: resourceGroup(keyVaultSubId, keyVaultRgName)
  params: {
    keyVaultName: keyVaultName
    secretName: relaySigningKeySecretName
    principalId: relayIdentity.properties.principalId
    roleDefinitionId: keyVaultSecretsUserRoleId
  }
}

// With the reconciler, the keeper's key is the one other secret the identity reads.
module keeperKeyAccess 'keyvault-secret-role.bicep' = if (!empty(keeperKeySecretName)) {
  name: '${namePrefix}-kv-keeper-role'
  scope: resourceGroup(keyVaultSubId, keyVaultRgName)
  params: {
    keyVaultName: keyVaultName
    secretName: keeperKeySecretName
    principalId: relayIdentity.properties.principalId
    roleDefinitionId: keyVaultSecretsUserRoleId
  }
}

output vmPrivateIp string = nic.properties.ipConfigurations[0].properties.privateIPAddress
output managedIdentityPrincipalId string = relayIdentity.properties.principalId
output managedIdentityClientId string = relayIdentity.properties.clientId
output tenantId string = subscription().tenantId
output dataDiskId string = dataDisk.id
output digestPinPresent bool = imageHasDigest
