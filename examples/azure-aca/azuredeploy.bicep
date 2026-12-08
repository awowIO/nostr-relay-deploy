// The data plane of a Crosswire relay in the customer's own subscription: the pinned ncli relay
// on Azure Container Apps, inside a virtual network with no public endpoint, its store on an
// Azure Files share behind a private endpoint, and a managed identity that holds no role on any
// resource but the one Key Vault secret it reads. docs/managed-azure-byoc.md says what runs here
// and what the control plane does from outside; README.md beside this file has the steps.
//
// The template takes no secret and names no host: the signing key stays in your Key Vault, and
// every address is the cloud's own suffix or a name Azure gives the deployment.

@description('The ncli relay image, pinned by digest: <registry>/<repository>:<tag>@sha256:<digest>. Use NCLI_IMAGE from scripts/hydrate.py, the release nostr-mailbox is tested against. A reference without a digest is refused.')
param relayImage string

@description('The text of the hydrated relay.yaml (.build/compose/relay.yaml from scripts/hydrate.py). It carries the relay\'s three gates, limits and name, and no secret. Secure only because Container Apps mounts a file from a secret and from nothing else.')
@secure()
param relayConfig string

@description('Name of an existing Key Vault in this resource group, with Azure RBAC authorization, that holds the relay signing key. The template reads no secret value from it.')
param keyVaultName string

@description('Name of the secret in that vault that holds the relay signing key (64 hex characters). The relay reads it at start with the managed identity.')
param relaySigningKeySecretName string = 'relay-signing-key'

@description('Address space of the relay\'s virtual network, at least a /26. It is cut in two halves: the first for the Container Apps environment, whose subnet Azure requires to be a /27 or larger, the second for private endpoints.')
param vnetAddressPrefix string

@description('Provisioned size of the relay\'s data share in GiB: the event store and the blobs share it, and nothing in the relay stops them filling it. 128 is storage_size in relay.toml.example. Azure bills the provisioned size, and 100 is the floor of a Premium file share.')
@minValue(100)
param relayDataGiB int = 128

@description('CPU cores of the relay container. 2 is cpu_request in relay.toml.example. The Consumption profile allows up to 4.')
param relayCpu string = '2'

@description('Memory of the relay container. 4Gi is memory_limit in relay.toml.example. The Consumption profile allows up to 8Gi.')
param relayMemory string = '4Gi'

@description('Redundancy of the Premium file storage account. Premium_ZRS keeps the share in three zones, in the regions that offer it.')
@allowed(['Premium_LRS', 'Premium_ZRS'])
param storageSku string = 'Premium_LRS'

@description('Globally unique name of the storage account (3 to 24 lowercase letters and digits).')
@minLength(3)
@maxLength(24)
param storageAccountName string = 'relay${uniqueString(resourceGroup().id)}'

@description('Location for every resource. Defaults to the resource group location.')
param location string = resourceGroup().location

// One relay per resource group, under one name: its own store, signing key and identity.
var name = 'nostr-relay'
var relayPort = 5500
var dataShareName = 'relay-data'
var pinnedRelayImage = contains(relayImage, '@sha256:')
  ? relayImage
  : fail('relayImage must be pinned by digest (<registry>/<repository>:<tag>@sha256:<digest>), got ${relayImage}')
var halfPrefixLength = parseCidr(vnetAddressPrefix).cidr + 1
var storageSuffix = az.environment().suffixes.storage
var filesHost = '${storageAccount.name}.file.${storageSuffix}'
var keyVaultSecretsUserRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')

// ---------------------------------------------------------------------------- identity
// The data plane's one identity. It reads the signing key, and it is what a reconciler presents
// to the control plane (docs/managed-azure-byoc.md): a token Entra issues it, never a shared
// secret. It is given no Azure Resource Manager role here, and the control plane is given none.
resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: name
  location: location
}

resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: keyVaultName

  resource signingKey 'secrets' existing = {
    name: relaySigningKeySecretName
  }
}

// The identity gets the one secret, not the vault.
resource signingKeyReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(keyVault::signingKey.id, identity.id, keyVaultSecretsUserRoleId)
  scope: keyVault::signingKey
  properties: {
    roleDefinitionId: keyVaultSecretsUserRoleId
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// ----------------------------------------------------------------------------- network
resource virtualNetwork 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: name
  location: location
  properties: {
    addressSpace: {
      addressPrefixes: [vnetAddressPrefix]
    }
    subnets: [
      {
        name: 'container-apps'
        properties: {
          addressPrefix: cidrSubnet(vnetAddressPrefix, halfPrefixLength, 0)
          delegations: [
            {
              name: 'container-apps'
              properties: {
                serviceName: 'Microsoft.App/environments'
              }
            }
          ]
        }
      }
      {
        name: 'private-endpoints'
        properties: {
          addressPrefix: cidrSubnet(vnetAddressPrefix, halfPrefixLength, 1)
        }
      }
    ]
  }

  resource containerAppsSubnet 'subnets' existing = {
    name: 'container-apps'
  }

  resource privateEndpointsSubnet 'subnets' existing = {
    name: 'private-endpoints'
  }
}

// ----------------------------------------------------------------------------- storage
// NFS, not SMB: the relay keeps an embedded single-writer store, which needs the file locks
// and ownership a POSIX file system gives, and an NFS share is mounted by network position, so
// no account key exists to hold (shared keys are off). Container Apps mounts NFS without
// transport encryption, so the account cannot require secure transfer: the share answers only
// on its private endpoint inside this virtual network, and is encrypted at rest.
resource storageAccount 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageAccountName
  location: location
  sku: {
    name: storageSku
  }
  kind: 'FileStorage'
  properties: {
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: false
    allowSharedKeyAccess: false
    allowBlobPublicAccess: false
    publicNetworkAccess: 'Disabled'
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'None'
    }
  }

  resource fileServices 'fileServices' = {
    name: 'default'

    // The pinned ncli image declares no user and Container Apps cannot set one, so the relay
    // runs as root in its container and must own what it writes: no root squash.
    resource dataShare 'shares' = {
      name: dataShareName
      properties: {
        enabledProtocols: 'NFS'
        rootSquash: 'NoRootSquash'
        shareQuota: relayDataGiB
      }
    }
  }
}

resource filesZone 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.file.${storageSuffix}'
  location: 'global'

  resource link 'virtualNetworkLinks' = {
    name: name
    location: 'global'
    properties: {
      registrationEnabled: false
      virtualNetwork: {
        id: virtualNetwork.id
      }
    }
  }
}

resource filesEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: '${name}-files'
  location: location
  properties: {
    subnet: {
      id: virtualNetwork::privateEndpointsSubnet.id
    }
    privateLinkServiceConnections: [
      {
        name: 'files'
        properties: {
          privateLinkServiceId: storageAccount.id
          groupIds: ['file']
        }
      }
    ]
  }

  resource dns 'privateDnsZoneGroups' = {
    name: 'default'
    properties: {
      privateDnsZoneConfigs: [
        {
          name: 'files'
          properties: {
            privateDnsZoneId: filesZone.id
          }
        }
      ]
    }
  }
}

// -------------------------------------------------------------------------------- logs
// The relay's logs name keys, rooms and addresses. They go to a workspace in this resource
// group through Azure Monitor, with no workspace key in the environment, and nowhere else.
resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: name
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
  }
}

// ------------------------------------------------------------------------- environment
// Internal: the environment has a private address in the virtual network and no public one, so
// nothing on the internet can open a connection to the relay. Members dial it from this network
// and the networks you peer or route to it.
resource managedEnvironment 'Microsoft.App/managedEnvironments@2025-01-01' = {
  name: name
  location: location
  properties: {
    vnetConfiguration: {
      infrastructureSubnetId: virtualNetwork::containerAppsSubnet.id
      internal: true
    }
    workloadProfiles: [
      {
        name: 'Consumption'
        workloadProfileType: 'Consumption'
      }
    ]
    appLogsConfiguration: {
      destination: 'azure-monitor'
    }
  }

  resource dataStorage 'storages' = {
    name: dataShareName
    properties: {
      nfsAzureFile: {
        server: filesHost
        shareName: '/${storageAccount.name}/${dataShareName}'
        accessMode: 'ReadWrite'
      }
    }
    // The mount finds the share by the private zone's record, and only once the share exists.
    dependsOn: [
      storageAccount::fileServices::dataShare
      filesEndpoint::dns
      filesZone::link
    ]
  }
}

resource environmentLogs 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: name
  scope: managedEnvironment
  properties: {
    workspaceId: logs.id
    logs: [
      {
        categoryGroup: 'allLogs'
        enabled: true
      }
    ]
  }
}

// ------------------------------------------------------------------------------- relay
resource relay 'Microsoft.App/containerApps@2025-01-01' = {
  name: name
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identity.id}': {}
    }
  }
  properties: {
    environmentId: managedEnvironment.id
    workloadProfileName: 'Consumption'
    configuration: {
      // One revision at a time. Container Apps still starts a new revision before it stops the
      // old one, and the relay is single-writer: see "Changing the relay" in README.md.
      activeRevisionsMode: 'Single'
      // Reachable in the virtual network, on the environment's private address, over TLS. The
      // port's whole surface is the gated relay: it reads and writes nothing before NIP-42 and
      // membership.
      ingress: {
        external: true
        targetPort: relayPort
        transport: 'http'
        allowInsecure: false
      }
      secrets: [
        {
          name: 'relay-config'
          value: relayConfig
        }
        {
          name: 'relay-signing-key'
          keyVaultUrl: keyVault::signingKey.properties.secretUri
          identity: identity.id
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'relay'
          image: pinnedRelayImage
          args: ['relay', '--config', '/app/ncli/relay.yaml']
          env: [
            // The exact URL every client signs in its NIP-42 proof, and the host a blob
            // authorization must name: this app's own name in the environment.
            {
              name: 'NCLI_NIP11_URL'
              value: 'wss://${name}.${managedEnvironment.properties.defaultDomain}'
            }
            {
              name: 'NCLI_NIP11_PRIVKEY'
              secretRef: 'relay-signing-key'
            }
            // where `ncli relay invites create` keeps its own logs
            {
              name: 'HOME'
              value: '/app/ncli/data'
            }
          ]
          resources: {
            cpu: json(relayCpu)
            memory: relayMemory
          }
          // Ready means the relay answers as a relay: its NIP-11 document, not merely an open
          // port. It does not prove the gates; `nostr-mailbox relay check` does.
          probes: [
            {
              type: 'Readiness'
              httpGet: {
                path: '/'
                port: relayPort
                httpHeaders: [
                  {
                    name: 'Accept'
                    value: 'application/nostr+json'
                  }
                ]
              }
            }
          ]
          volumeMounts: [
            {
              volumeName: 'config'
              mountPath: '/app/ncli/relay.yaml'
              subPath: 'relay.yaml'
            }
            {
              volumeName: 'data'
              mountPath: '/app/ncli/data'
            }
          ]
        }
      ]
      // One. The relay keeps an embedded single-writer store; a second replica would be a
      // second writer on the same share.
      scale: {
        minReplicas: 1
        maxReplicas: 1
      }
      volumes: [
        {
          name: 'config'
          storageType: 'Secret'
          secrets: [
            {
              secretRef: 'relay-config'
              path: 'relay.yaml'
            }
          ]
        }
        {
          name: 'data'
          storageType: 'NfsAzureFile'
          storageName: managedEnvironment::dataStorage.name
        }
      ]
    }
  }
  // The signing key is read when the first revision starts.
  dependsOn: [
    signingKeyReader
  ]
}

@description('The relay\'s WebSocket URL: what members dial, and what every NIP-42 proof names.')
output relayUrl string = 'wss://${relay.properties.configuration.ingress.fqdn}'

@description('The environment\'s default domain. Name a private DNS zone after it, with a wildcard record to environmentStaticIp, so the virtual network resolves relayUrl.')
output environmentDefaultDomain string = managedEnvironment.properties.defaultDomain

@description('The environment\'s private address in the virtual network.')
output environmentStaticIp string = managedEnvironment.properties.staticIp

@description('Resource ID of the virtual network, for the private DNS zone link and your peerings.')
output virtualNetworkId string = virtualNetwork.id

@description('The Entra tenant of this deployment: the tenant a control plane binds.')
output tenantId string = tenant().tenantId

@description('Object ID of the data plane\'s managed identity: what a control plane enrols, and the only caller it answers for this relay.')
output identityPrincipalId string = identity.properties.principalId

@description('Client ID of the data plane\'s managed identity: what a container names to take a token as it.')
output identityClientId string = identity.properties.clientId
