@description('Azure region for all SysPulse resources')
param location string = resourceGroup().location

@description('Environment prefix (e.g. prod, staging)')
param environmentName string = 'prod'

@description('Container image pushed to ACR or GHCR')
param containerImage string = 'ghcr.io/locmat/syspulse:latest'

@secure()
@description('PostgreSQL administrator password')
param postgresAdminPassword string

@secure()
@description('Shared API key used by Linux agents to push telemetry')
param syspulseApiKey string

var suffix = uniqueString(resourceGroup().id, environmentName)
var logAnalyticsName = 'log-syspulse-${environmentName}'
var envName = 'cae-syspulse-${environmentName}'
var pgServerName = 'pg-syspulse-${suffix}'
var keyVaultName = 'kv-syspulse-${take(suffix, 10)}'
var appName = 'ca-syspulse-api-${environmentName}'
var dbName = 'syspulse'
var pgAdminUser = 'syspulseadmin'
var dbConnectionString = 'postgresql+psycopg://${pgAdminUser}:${uriComponent(postgresAdminPassword)}@${pgServerName}.postgres.database.azure.com:5432/${dbName}?sslmode=require'

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2022-10-01' = {
  name: logAnalyticsName
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
  }
}

resource containerEnv 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: envName
  location: location
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logAnalytics.properties.customerId
        sharedKey: logAnalytics.listKeys().primarySharedKey
      }
    }
  }
}

resource pgServer 'Microsoft.DBforPostgreSQL/flexibleServers@2023-06-01-preview' = {
  name: pgServerName
  location: location
  sku: {
    name: 'Standard_B1ms'
    tier: 'Burstable'
  }
  properties: {
    version: '16'
    administratorLogin: pgAdminUser
    administratorLoginPassword: postgresAdminPassword
    storage: {
      storageSizeGB: 32
    }
    backup: {
      backupRetentionDays: 7
      geoRedundantBackup: 'Disabled'
    }
    highAvailability: {
      mode: 'Disabled'
    }
  }
}

resource pgDatabase 'Microsoft.DBforPostgreSQL/flexibleServers/databases@2023-06-01-preview' = {
  parent: pgServer
  name: dbName
  properties: {
    charset: 'UTF8'
    collation: 'en_US.utf8'
  }
}

resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: keyVaultName
  location: location
  properties: {
    tenantId: subscription().tenantId
    enableRbacAuthorization: true
    sku: {
      family: 'A'
      name: 'standard'
    }
  }
}

resource apiApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: appName
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    managedEnvironmentId: containerEnv.id
    configuration: {
      ingress: {
        external: true
        targetPort: 8000
        transport: 'auto'
      }
      secrets: [
        {
          name: 'database-url'
          value: dbConnectionString
        }
        {
          name: 'api-key'
          value: syspulseApiKey
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'syspulse-api'
          image: containerImage
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: [
            {
              name: 'DATABASE_URL'
              secretRef: 'database-url'
            }
            {
              name: 'SYSPULSE_API_KEY'
              secretRef: 'api-key'
            }
          ]
          probes: [
            {
              type: 'Liveness'
              httpGet: {
                path: '/health'
                port: 8000
              }
              periodSeconds: 30
            }
          ]
        }
      ]
      scale: {
        minReplicas: 1
        maxReplicas: 3
      }
    }
  }
}

output apiFqdn string = apiApp.properties.configuration.ingress.fqdn
output postgresHost string = pgServer.properties.fullyQualifiedDomainName
output keyVaultUri string = keyVault.properties.vaultUri
