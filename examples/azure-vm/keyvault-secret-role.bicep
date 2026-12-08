// Helper module scoped to the existing Key Vault's resource group so the relay's
// user-assigned Managed Identity gets Key Vault Secrets User on exactly one secret.

param keyVaultName string
param secretName string
param principalId string
param roleDefinitionId string

resource kv 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: keyVaultName
}

resource kvSecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' existing = {
  parent: kv
  name: secretName
}

resource secretRoleAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(kvSecret.id, principalId, roleDefinitionId)
  scope: kvSecret
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleDefinitionId
  }
}
