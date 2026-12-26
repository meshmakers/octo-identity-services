---
description: "Background: environment variables and deployment configuration reference"
background: true
---

# Configuration and Deployment

## Environment Variables

All Octo-specific environment variables use the `OCTO_` prefix.

```bash
# Example configuration
export OCTO_System__MongoDbConnectionString="mongodb://localhost:27017"
export OCTO_System__MongoDbDatabaseName="octo-identity"
export OCTO_Identity__SigningCertificatePath="/app/certs/signing.pfx"
export OCTO_Identity__SigningCertificatePassword="secret"
```

### Configuration Sections

#### System Configuration

```json
{
  "System": {
    "MongoDbConnectionString": "mongodb://localhost:27017",
    "MongoDbDatabaseName": "octo-identity",
    "TenantId": "System"
  }
}
```

#### Identity Configuration

```json
{
  "Identity": {
    "SigningCertificatePath": "/app/certs/signing.pfx",
    "SigningCertificatePassword": "password",
    "IssuerUri": "https://identity.example.com"
  }
}
```

##### CK methods hosted by the Identity service

| Setting | Default | Meaning |
|---------|---------|---------|
| `Methods:Identity:EnablePasswordMethods` (env `OCTO_Methods__Identity__EnablePasswordMethods`) | `false` | Offers the handlers of CK methods with a sensitive (password / secret) parameter or result **on the bus**: `User.ChangePassword`, `User.SetPassword`, `User.ResetPassword`, `User.CreateUser`, `Client.AddSecret`, `Client.UpdateSecret`, `Client.RemoveSecret`, `ApiResource.AddSecret`, `ApiResource.UpdateSecret`, `ApiResource.RemoveSecret`. Off: the service announces no password method and the gateway (GraphQL) answers `METHOD_HANDLER_NOT_AVAILABLE`. The switch governs the bus only: the REST endpoints `POST users` and `POST users/ResetPassword` are facades of `User.CreateUser` / `User.ResetPassword`, and the account pages' `POST api/manage/change-password` / `set-password` of `User.ChangePassword` / `User.SetPassword`; the secret write endpoints of `apiSecrets/client/…` and `apiSecrets/apiResource/…` are facades of the six secret methods; they work in either state - with the switch off these handlers are registered local only (in-process, no queue), so the password or secret never reaches the broker. A GraphQL call of a method that is off is refused by the asset-repo gateway **before** it sends anything (octo-common-services dispatcher: no live handler in its registry = `METHOD_HANDLER_NOT_AVAILABLE` / `no-live-handler` without a send), so the parameters never reach RabbitMQ and the event hub logs no returned-message fault; needs an asset-repo built with the common-services package (before it, one non-persistent send went to the broker and came back unroutable). **Production gate (2026-10-23): keep it off on staging-1, prod-1 and prod-2 until the restricted broker user (B0) is rolled out.** Read at start; restart after a change. **Helm:** `services.identity.methods.enablePasswordMethods` (`true`/`false`; unset renders no variable) in the octo-helm-core `octo-mesh` chart, set per cluster in octo-mesh-deployment `clusters/<cluster>/values-octo-mesh.yaml`; a CD run restarts identity and the startup log shows `EnablePasswordMethods=True/False`. Cluster state: on in test-2, staging-1, prod-1 and prod-2 since 2026-11-10/11 (recorded in the rollout notes). Rollback: `false` (or unset) and the CD. |
| `Methods:Token:*` | authority = `Identity:AuthorityUrl` | Caller token validation of the method host (issuer, keys, scope, tenant); only needed to override the defaults. See the common-services method handler SDK. |

Helm: set the first row as an environment variable of the identity service. Details and the handler pattern: `docs/identity-methods.md`, section
"CK method host of the identity service".

##### Client provisioning

| Key | Default | Meaning |
|---|---|---|
| `Identity:ClientProvisioning:AllowedClientIdPrefixes` (env `OCTO_Identity__ClientProvisioning__AllowedClientIdPrefixes__0=agent-host-`) | empty | Client id prefixes under which a holder of the role `ClientProvisioning` creates, updates and deletes its own clients (`docs/identity-methods.md`, "Client provisioning by a service client"). Empty = the role admits nothing. Prefixes shorter than three characters or covering `xt_` or `octo-` are ignored. Read on every call. **Data policy:** `ClientProvisioningPolicy` (660…57) ships in AuditOnly; switch it to Enforce together with `IdentityAdministrationPolicy` (660…51), otherwise the provisioning client is refused on the clients (fail closed). |
| `Identity:ClientProvisioning:AllowedRoleNames` (env `OCTO_Identity__ClientProvisioning__AllowedRoleNames__0=AgentSessionReporter`) | empty | Role names a holder of `ClientProvisioning` may assign with `Client.AddRole` to a client it provisioned itself (AB#10818; `docs/identity-methods.md`, "Allow-listed roles"). Empty = no role (fail-closed). Platform role names are ignored. Production content: `AgentSessionReporter` only. Read on every call. |

##### Client mirror reconciliation

| Setting | Default | Meaning |
|---------|---------|---------|
| `Identity:ClientMirrorReconciliationInterval` (env `OCTO_IDENTITY__CLIENTMIRRORRECONCILIATIONINTERVAL`) | `300` | Seconds between two passes of the client mirror reconciliation. Every identity replica compares the mirrors of `AutoProvisionInChildTenants` clients in the child tenants with their parent client and repairs differences (any client attribute: secrets incl. expiry, claims, flags, lifetimes, URIs), and removes a mirror whose parent client is missing in two consecutive passes. A secret removed, added, rotated or expired in the parent therefore reaches every child tenant within about this interval even when the immediate sync after the change failed. `0` or less switches the job off (only the immediate sync and the start-up provisioning remain). Read at start. |

Replicas need no coordination: a mirror in sync is not written, and every mirror writer (sync, provisioning, rotation,
reconciliation) writes with the version it read and retries on a conflict, so a concurrent writer wins. Metrics: meter `Meshmakers.Octo.Identity`, counters
`identity.client_mirror.reconciled` (label `outcome`: `repaired`, `removed`, `skipped`, `failed`) and
`identity.client_mirror.reconcile.runs` (label `outcome`: `ok`, `tenant_failed`). Logs name client ids and tenants, never a
secret or its hash.

##### CORS policy cache

The Identity service builds its CORS policy from the client origins (`allowedCorsOrigins`) of the system tenant
and all registered tenants and caches it in process memory.

| Setting | Default | Meaning |
|---------|---------|---------|
| `Identity:CorsPolicyCacheSeconds` (env `OCTO_IDENTITY__CORSPOLICYCACHESECONDS`) | `60` | Lifetime of the cached policy. After it expires the next request rebuilds the policy from the database, so a missed `CorsClientsUpdate` event (another pod, a client written without event) or a removed origin heals on its own. `0` or less disables the time-based expiry (event-driven invalidation only). The rebuild is single-flight per pod: requests that find the policy expired or invalidated share one load of the origins. The rebuild is logged at Debug; Information (`Identity CORS origins changed: …`, with added and removed origins) only when the origin set differs from the previous load. |

Behaviour that does not depend on the setting:

- A policy with **no allowed origin** is never cached; every request rebuilds it until at least one origin exists. A tenant
  that gets its app client mirrored in after the first request therefore works as soon as the client exists.
- `CorsClientsUpdate` (cache invalidation on all pods) is published whenever clients change: by the clients API (create, update,
  delete, secrets, overlay) and by client mirror provisioning (new mirror, sync, removal). The overlay endpoint
  (`POST {tenant}/v1/clients/{id}/overlayUris`) publishes the event even when it added no URI, so an idempotent re-apply
  refreshes the cache without touching the client.

##### Sign-in rate limits

In-memory limits per pod on the interactive sign-in endpoints (`login`, `ldap-login`, `login-2fa`, `login-2fa-email`,
`send-2fa-email`, `login-recovery`); a refused attempt gets `429` with `Retry-After: 60`. Details:
`authentication.md` § Sign-In Attempts.

| Setting (env `OCTO_IDENTITY__SIGNINRATELIMIT__…`) | Default | Meaning |
|---------|---------|---------|
| `Identity:SignInRateLimit:Enabled` | `true` | Switches the limits on. Off only for diagnosis. |
| `Identity:SignInRateLimit:PermitsPerAccountPerMinute` | `10` | Attempts per account (user name, or the user of a pending second factor) in a sliding minute. |
| `Identity:SignInRateLimit:ConcurrentAttemptsPerAccount` | `1` | Attempts of one account that may run at the same time; more are refused. |
| `Identity:SignInRateLimit:PermitsPerClientIpPerMinute` | `60` | Attempts per client address over all accounts and endpoints in a sliding minute. |
| `Identity:SignInRateLimit:UseForwardedFor` | `true` | Client address = right-most `X-Forwarded-For` entry (set by the ingress). Turn off only when the service is reachable without such a proxy — a client could otherwise choose its own address. |

##### Source user lookup rate limit

In-memory limit per pod on `POST ExternalTenantUserMappings/sourceUserLookup` (exact lookup of a user of another tenant
for a grant, `CONCEPT-SIBLING-TENANT-GRANTS.md`), per caller (subject, or client id of a service token) and target
tenant, sliding window. Hits and misses count alike. Over the limit: `429` problem `SourceUserLookupRateLimited` with the
wait time in the `Retry-After` header and the body field `retryAfterSeconds`.

| Setting (env `OCTO_IDENTITY__SOURCEUSERLOOKUPRATELIMIT__…`) | Default | Meaning |
|---------|---------|---------|
| `Identity:SourceUserLookupRateLimit:Enabled` | `true` | Switches the limit on. Off only for diagnosis. |
| `Identity:SourceUserLookupRateLimit:PermitLimit` | `20` | Lookups per caller and target tenant within the window. |
| `Identity:SourceUserLookupRateLimit:Window` | `00:10:00` | Length of the sliding window. |

##### Token signing (OpenIddict)

The OAuth2/OIDC server is **OpenIddict** (Duende IdentityServer removed).
`Identity:IdentityServerLicenseKey` no longer exists, and neither does `Identity:AutoMapperLicenseKey`
(AutoMapper was removed; a leftover `OCTO_IDENTITY__AutoMapperLicenseKey` is ignored). Token signing still comes from the static
PKCS#12 certificate (`KeyFilePath` / `KeyFilePassword`), now registered via
`AddSigningCertificate` in `OpenIddictConfiguration` — the JWKS is unchanged from the Duende
setup, so access tokens issued before the migration keep validating. The same certificate is
used as the encryption credential for OpenIddict-internal token payloads (authorization codes,
refresh tokens, device codes — never access tokens, which stay plain signed RS256 JWTs). In the
Development environment, development certificates are generated automatically.

#### Secret Encryption (`SecretEncryption` section)

Key ring for CK attributes of value type `Secret` (here the identity-provider
`ClientSecret`), bound by `AddRuntimeEngine()` like in every engine host:

| Variable | Meaning |
|----------|---------|
| `OCTO_SECRETENCRYPTION__KEYS__<kid>` | Base64, 32 bytes; `k1` = the cluster's existing `instance_secret_key` |
| `OCTO_SECRETENCRYPTION__ACTIVEKEYID` | Key id used to encrypt new values (`k1`) |
| `OCTO_SECRETENCRYPTION__LEGACYV1KEY` | Key for older `enc:v1:` values (same value as `k1`) |

Without keys the service starts and legacy clear-text secrets keep working; saving a new provider
secret fails (`SecretEncryptionNotConfiguredException`). An encrypted secret whose key id is not in
the ring (or with no ring at all) is kept stored but treated as not set (`clientSecretIsSet: false`,
error log without the value), and a provider whose secret cannot be read is skipped at scheme
registration.

#### Blueprint Variables (`Blueprints` section)

Inputs for the blueprint variable resolution (`IdentityBlueprintVariableProvider`), bound from the
`Blueprints` section / `OCTO_BLUEPRINTS__*` environment variables (binding added in `Program.cs` —
the runtime engine only registers the options class, it does not bind it). `Scheme` + `Domain` drive
the `${octo.scheme}://<slug>.${octo.domain}` composition used by `${octo.mcp.publicUrl}` in the
`System.Identity.Bootstrap` seed (mcpApi ApiResource Name, MCP client URIs). **If neither
`Blueprints:Domain` nor the dev override `Identity:ServicePublicUrlOverrides:mcp` is set, the
variable composes to an empty string and the blueprint seeds a broken mcpApi resource (`Name = "/"`)
plus relative MCP client URIs — interactive MCP logins then fail with `invalid_target`** (seen live
on test-2). In cluster deployments the helm chart wires these values; local dev uses
`OCTO_IDENTITY__SERVICEPUBLICURLOVERRIDES__MCP` instead.

```json
{
  "Blueprints": {
    "Scheme": "https",
    "Domain": "<environment-domain>",
    "Environment": "test",
    "SystemTenantId": "OctoSystem"
  }
}
```

Key options in `OctoIdentityServicesOptions`:

| Option | Env variable | Description |
|--------|-------------|-------------|
| `AuthorityUrl` | `OCTO_IDENTITY__AuthorityUrl` | Public URL of the Identity service (default: `https://localhost:5003`) |
| `RefineryStudioUrl` | `OCTO_IDENTITY__RefineryStudioUrl` | Public URL of the Data Refinery Studio SPA. When set, the `octo-data-refinery-studio` OIDC client is auto-provisioned in all tenants. |
| `DataProtection:EncryptExistingKeys` | `OCTO_IDENTITY__DATAPROTECTION__ENCRYPTEXISTINGKEYS` | Default `false`. Encryption at rest of the Data Protection key ring with the platform key ring (`SecretEncryption`). `false`: stored keys are read as they are, new keys are written unencrypted while the store holds keys (an empty store gets encrypted keys). `true`: new keys encrypted and every stored plain key rewritten encrypted at startup; identity refuses to start without a `SecretEncryption` key. Switch on per cluster only after every pod runs an image with the decryptor — see `rollout-identity-dataprotection-encryption.md`. Setting it back to `false` does not decrypt stored keys. |
| `DataProtectionKeysPath` | `OCTO_IDENTITY__DataProtectionKeysPath` | **Legacy / seed-only.** When set and the directory contains `key-*.xml` files, those keys are imported once into MongoDB at startup (zero-logout migration from the old PVC). Safe to leave unset in new deployments — DataProtection keys are always stored in MongoDB (`RtDataProtectionKey`, system tenant). |

Tenant-authorization options (`TenantAuthorizationOptions`, octo-common-services) — how the
shared `TenantAuthorizationMiddleware` treats client-credentials ("service") tokens. Bound by
`AddOctoTenantAuthorization(builder.Configuration)`; the defaults reproduce the earlier request
behaviour, so leaving the section out changes nothing:

| Option | Env variable | Description |
|--------|-------------|-------------|
| `ServiceTokenEnforcement` | `OCTO_TENANTAUTHORIZATION__SERVICETOKENENFORCEMENT` | `Disabled` \| `LogOnly` \| `Enforce` (default). `LogOnly` lets every request through but logs each service token that addresses a tenant it was not issued for — the consumer inventory to evaluate before switching an environment to `Enforce`. `Enforce` answers those with 403, including service tokens carrying no `tenant_id` at all. |
| `CrossTenantServiceClientIds` | `OCTO_TENANTAUTHORIZATION__CROSSTENANTSERVICECLIENTIDS__0`, `…__1`, … | Escape hatch for a service that genuinely fans out across tenants with one token. **Expected to stay empty** — the AI adapter worker and the mesh adapter both mint tenant-bound tokens (`acr_values=tenant:X`) and pass the `tenant_id` match on their own. Case-insensitive; a trailing `*` matches a prefix. Never list the per-tenant `octo-pipeline-sa-*` accounts, and never use this as a migration aid — that is what `LogOnly` is for. |

Identity API authorization options (`IdentityApiAuthorizationOptions`) — the tenant role
requirement of the tenant REST API (see `docs/system-api.md` § Authorization Policies):

| Option | Env variable | Description |
|--------|-------------|-------------|
| `RoleEnforcement` | `OCTO_IDENTITYAPIAUTHORIZATION__ROLEENFORCEMENT` | `Enforce` (default) \| `Warn`. `Warn` lets callers without the required tenant role through and logs every such call as a warning ("would be denied") — the caller inventory to review before switching to `Enforce`. The scope requirement and the system-tenant-only rule of the log-level endpoint are always enforced. |
| `SecretManagementRoleEnforcement` | `OCTO_IDENTITYAPIAUTHORIZATION__SECRETMANAGEMENTROLEENFORCEMENT` | `Warn` (default) \| `Enforce`. Stages the `SecretManagement` requirement of the API secret writes: `Warn` still lets `TenantManagement`/`UserManagement` through and logs "would be denied with SecretManagementRoleEnforcement=Enforce"; `Enforce` accepts only `SecretManagement`. Switch per cluster after the precheck (`docs/rollout-identity-rest-role-enforcement.md`). `RoleEnforcement=Warn` also relaxes it. |
| `CrossTenantAncestry` | `OCTO_IDENTITYAPIAUTHORIZATION__CROSSTENANTANCESTRY` | `Warn` (default) \| `Enforce` (Helm `services.identity.crossTenantAncestry`). Whether a tenant the tenant registry does not confirm as ancestor may still act as one because the target's OctoTenant identity providers point at it — for the provisioning source users, the tenant switch / token exchange and the cross-tenant login. `Warn` lets it through as before and logs `...allowed by CrossTenantAncestry=Warn ...` with both tenant ids; `Enforce` refuses it, and the admin provisioning writes (`403 CrossTenantSourceNotAncestor`) and OctoTenant provider writes (`400 OctoTenantParentNotAncestor`) refuse a non-ancestor. Read by `CrossTenantAncestryOptions` (same section). See `docs/authentication.md`, *Registry Decides Cross-Tenant Ancestry*. |

REST deprecation waves (`RestDeprecationOptions`, octo-common-services) — the dates of the deprecated REST
endpoints of a wave; see `octo-common-services/docs/rest-deprecation.md`. Identity wave 1 is `IdentityUsers1` (`PUT users/{u}/roles`,
`PUT`/`DELETE users/{u}/roles/{r}`, `POST users/{u}/merge`); the password wave is `IdentityUsersPassword` (`POST users`,
`POST users/ResetPassword`); identity wave 2 is `IdentityWave2` (the 60 write endpoints that are facades of the group, client, secret,
client mirror, data permission, admin provisioning and CRUD methods, `docs/identity-rest-facades.md`):

| Option | Env variable | Description |
|--------|-------------|-------------|
| `RestDeprecation:Waves:IdentityUsers1:Since` | `OCTO_RestDeprecation__Waves__IdentityUsers1__Since` | `yyyy-MM-dd` (UTC). Delivery day of the release that deprecates the wave; drives the `Deprecation` header. Unset: no `Deprecation` header. Helm `restDeprecation.waves.IdentityUsers1.since`. |
| `RestDeprecation:Waves:IdentityUsers1:Sunset` | `OCTO_RestDeprecation__Waves__IdentityUsers1__Sunset` | `yyyy-MM-dd` (UTC), after `Since`. Identity wave 1: since `2026-11-08`; sunset to be announced (decided by Gerald once the migration functions are implemented), so it stays empty in `octo-mesh-deployment`; drives the `Sunset` header. Unset: no `Sunset` header. Helm `restDeprecation.waves.IdentityUsers1.sunset`. |
| `RestDeprecation:Waves:IdentityUsersPassword:Since` | `OCTO_RestDeprecation__Waves__IdentityUsersPassword__Since` | `yyyy-MM-dd` (UTC). Password wave: the delivery day of the release that contains this wave (the first-party clients call `User.CreateUser` / `User.ResetPassword`); set by Ops at rollout. Unset: no `Deprecation` header, the endpoints answer exactly as before (plus the `Link` header). Helm `restDeprecation.waves.IdentityUsersPassword.since`. |
| `RestDeprecation:Waves:IdentityUsersPassword:Sunset` | `OCTO_RestDeprecation__Waves__IdentityUsersPassword__Sunset` | `yyyy-MM-dd` (UTC), after `Since`. Same date rule as wave 1: to be announced, stays empty until Gerald decides it; drives the `Sunset` header. Unset: no `Sunset` header. Helm `restDeprecation.waves.IdentityUsersPassword.sunset`. |
| `RestDeprecation:Waves:IdentityWave2:Since` | `OCTO_RestDeprecation__Waves__IdentityWave2__Since` | `yyyy-MM-dd` (UTC). Wave 2: the delivery day of the release that contains this wave; set by Ops in `octo-mesh-deployment` at rollout. Unset: no `Deprecation` header, the endpoints answer exactly as before (plus the `Link` header). Helm `restDeprecation.waves.IdentityWave2.since`. |
| `RestDeprecation:Waves:IdentityWave2:Sunset` | `OCTO_RestDeprecation__Waves__IdentityWave2__Sunset` | `yyyy-MM-dd` (UTC), after `Since`. To be announced: stays empty until Gerald decides it; drives the `Sunset` header. Unset: no `Sunset` header. Helm `restDeprecation.waves.IdentityWave2.sunset`. |

### Configuration Sources

Configuration is loaded in this order (later sources override earlier):

1. `appsettings.json`
2. `appsettings.{Environment}.json`
3. Environment variables (with `OCTO_` prefix)
4. Command-line arguments
5. User secrets (development only)

```csharp
builder.Configuration
    .AddEnvironmentVariables("OCTO_")
    .AddCommandLine(args)
    .AddUserSecrets(typeof(Program).Assembly, true);
```

### User Secrets

For local development, use .NET User Secrets:

**User Secrets ID:** `173d8e91-b831-4e8a-a43f-672c57e6a4da`

```bash
# Set a secret
dotnet user-secrets set "System:MongoDbConnectionString" "mongodb://localhost:27017"

# List secrets
dotnet user-secrets list

# Clear all secrets
dotnet user-secrets clear
```

## Build Configurations

### Standard Configurations

| Configuration | Purpose |
|--------------|---------|
| Debug | Development with debug symbols |
| Release | Production builds |
| DebugL | Local development with local NuGet packages |

### DebugL Configuration

The `DebugL` configuration is for local development when working with local Octo packages:

- Sets version to `999.0.0`
- Uses NuGet sources from `../nuget` directory
- Useful when developing Octo framework packages alongside this service

```bash
# Build with local packages
dotnet build Octo.Identity.sln -c DebugL
```

### Version Management

Versions are controlled via `Directory.Build.props`:

```xml
<PropertyGroup>
    <!-- Version for DebugL (local development) -->
    <OctoVersion Condition="'$(Configuration)'=='DebugL'">999.0.0</OctoVersion>

    <!-- Version for private NuGet server -->
    <OctoVersion Condition="'$(OctoNugetPrivateServer)'!='' And '$(OctoVersion)'==''">0.1.*</OctoVersion>

    <!-- Default public version -->
    <OctoVersion Condition="'$(OctoNugetPrivateServer)'=='' And '$(OctoVersion)'==''">3.2.*</OctoVersion>
</PropertyGroup>
```

## Docker Deployment

### Dockerfile

Located at `src/IdentityServices/Dockerfile`:

```dockerfile
FROM mcr.microsoft.com/dotnet/aspnet:11.0-resolute AS base
WORKDIR /app
EXPOSE 80
EXPOSE 443

FROM mcr.microsoft.com/dotnet/sdk:11.0-resolute AS build

ARG OCTO_PRIVATE_NUGET_SERVICE
ARG OCTO_PRIVATE_NUGET_CERTIFICATE
ARG OCTO_VERSION

# Install private NuGet CA certificate
COPY ${OCTO_PRIVATE_NUGET_CERTIFICATE} /usr/local/share/ca-certificates/nugetca.crt
RUN chmod 644 /usr/local/share/ca-certificates/nugetca.crt && update-ca-certificates

WORKDIR /src
COPY . .
ENV NUGET_XMLDOC_MODE=none
WORKDIR "/src/src/IdentityServices"
RUN dotnet build "IdentityServices.csproj" -c Release \
    -p:OctoNugetPrivateServer=${OCTO_PRIVATE_NUGET_SERVICE} \
    -p:OctoVersion=${OCTO_VERSION}

FROM build AS publish
RUN dotnet publish "IdentityServices.csproj" -c Release \
    -p:OctoNugetPrivateServer=${OCTO_PRIVATE_NUGET_SERVICE} \
    -p:OctoVersion=${OCTO_VERSION} \
    -o /app

FROM base AS final
WORKDIR /app
COPY --from=publish /app .
COPY --from=build /src/src/IdentityServices/run.sh /app/run.sh

ENTRYPOINT ["/bin/sh", "-c", "chmod +x /app/run.sh && /app/run.sh"]
```

### Build Arguments

| Argument | Description |
|----------|-------------|
| `OCTO_PRIVATE_NUGET_SERVICE` | Private NuGet feed URL |
| `OCTO_PRIVATE_NUGET_CERTIFICATE` | Path to CA certificate for private NuGet |
| `OCTO_VERSION` | Package version to use |

### Build Example

```bash
docker build \
    --build-arg OCTO_PRIVATE_NUGET_SERVICE=https://nuget.internal.example.com \
    --build-arg OCTO_PRIVATE_NUGET_CERTIFICATE=./ca.crt \
    --build-arg OCTO_VERSION=3.2.0 \
    -t octo-identity-services:latest \
    -f src/IdentityServices/Dockerfile .
```

### Runtime Configuration

Pass configuration via environment variables:

```bash
docker run -d \
    -e OCTO_System__MongoDbConnectionString="mongodb://mongo:27017" \
    -e OCTO_System__MongoDbDatabaseName="octo-identity" \
    -e OCTO_Identity__IssuerUri="https://identity.example.com" \
    -p 80:80 \
    octo-identity-services:latest
```

## Kubernetes Deployment

### ConfigMap Example

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: identity-services-config
data:
  appsettings.Production.json: |
    {
      "System": {
        "MongoDbDatabaseName": "octo-identity"
      },
      "Logging": {
        "LogLevel": {
          "Default": "Information"
        }
      }
    }
```

### Secret Example

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: identity-services-secrets
type: Opaque
stringData:
  OCTO_System__MongoDbConnectionString: "mongodb://mongo:27017"
  OCTO_Identity__SigningCertificatePassword: "secret"
```

### Deployment Example

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: identity-services
spec:
  replicas: 2
  selector:
    matchLabels:
      app: identity-services
  template:
    metadata:
      labels:
        app: identity-services
    spec:
      containers:
      - name: identity-services
        image: meshmakers/octo-mesh-identity-services:latest
        ports:
        - containerPort: 80
        envFrom:
        - secretRef:
            name: identity-services-secrets
        volumeMounts:
        - name: config
          mountPath: /app/appsettings.Production.json
          subPath: appsettings.Production.json
        - name: signing-cert
          mountPath: /app/certs
          readOnly: true
      volumes:
      - name: config
        configMap:
          name: identity-services-config
      - name: signing-cert
        secret:
          secretName: signing-certificate
```

## Logging

### NLog Configuration

Logging is configured via `nlog.config`:

```xml
<?xml version="1.0" encoding="utf-8" ?>
<nlog xmlns="http://www.nlog-project.org/schemas/NLog.xsd"
      xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">

    <targets>
        <target name="console" xsi:type="Console"
                layout="${longdate}|${level:uppercase=true}|${logger}|${message} ${exception:format=tostring}" />
    </targets>

    <rules>
        <logger name="*" minlevel="Info" writeTo="console" />
    </rules>
</nlog>
```

### Credentials in logs

The JSON layout serializes message-template arguments by reflection (`includeEventProperties="true"`).
To keep credentials out of those properties, `Program.cs` registers an NLog object transformation for
OpenIddict request/response messages (they render through OpenIddict's redacting `ToString()`), and API
request DTOs in `Controllers/Api` redact password, code, secret and token members in `ToString()`.
Lowering `OCTO_LOG_LEVEL_ROOT` to `Info` or even `Trace` therefore no longer writes access, ID or refresh
tokens, client secrets, passwords or 2FA codes to the log. The DTO redaction covers `ToString()` output only;
a credential-bearing DTO passed as a message-template argument would still be reflected into the JSON
event properties, so such DTOs must not be logged that way.

### Token values in logs

OpenIddict writes issued tokens at **Trace/Debug** as plain message arguments, not as message objects: EventId 6013
(`A new '{Type}' JSON Web Token was successfully created: {Payload}.`) carried the complete signed access token,
other events carry `{Token}` or `{ReferenceId}`. The object transformation does not see strings, so
`CredentialLogRedaction` (the `ILoggerFactory` decorator, every provider, see `docs/authentication.md`) also masks:

- **JWT-shaped values** (JWS `eyJ….….…`, JWE with five segments) and **ASP.NET Core Data Protection payloads**
  (`CfDJ8…`) in every structured string value and in the formatted message of any log state;
- the value of every argument named `Token`, `AccessToken`, `RefreshToken`, `IdToken`, `IdentityToken`,
  `ReferenceId`, `AuthorizationCode`, `DeviceCode`, `UserCode`, `SubjectToken`, `ActorToken`, `ClientAssertion`
  or `ClientSecret` (case-insensitive), whatever its shape (opaque reference tokens);
- `{Payload}` in `OpenIddict.*` categories.

The log line stays, with `***` in place of the value, so `OCTO_LOG_LEVEL_ROOT=Trace` (or `ReconfigureLogLevel`) is
safe for token issuance. Not covered: exception texts (`exception.message` / `exception.stacktrace`); IdentityModel
keeps token content out of them unless `IdentityModelEventSource.ShowPII` is on, which this service sets in the
Development environment only.

### Runtime Log Level Changes

Log levels can be changed at runtime via the API:

```http
POST /{tenantId}/v1/diagnostics/reconfigureLogLevel?minLogLevel=Debug&maxLogLevel=Error
# Example: POST /octosystem/v1/diagnostics/reconfigureLogLevel?minLogLevel=Debug&maxLogLevel=Error
```

## Health Checks

The service exposes health check endpoints via the Observability package:

```
GET /health        # Overall health
GET /health/ready  # Readiness probe
GET /health/live   # Liveness probe
```

### Kubernetes Probes

```yaml
livenessProbe:
  httpGet:
    path: /health/live
    port: 80
  initialDelaySeconds: 10
  periodSeconds: 30

readinessProbe:
  httpGet:
    path: /health/ready
    port: 80
  initialDelaySeconds: 5
  periodSeconds: 10
```

## CI/CD Pipeline

### Azure Pipelines

The project includes Azure DevOps pipeline configuration in `azure-pipelines.yml`:

**Triggers:**
- `dev/*` branches
- `test/*` branches
- `main` branch

**Build Steps:**
1. Restore NuGet packages
2. Build solution (compiles the `System.Identity` CK model without publishing it)
3. Run tests
4. Validate and publish the `System.Identity` CK model — `main` to the private
   catalog, `r*` tags to the private and the public one, never replacing a
   published version; other branches validate only
5. Build Docker image
6. Push to container registry
7. Publish Construction Kit artifacts

### Construction Kit Artifacts

The pipeline publishes CK model artifacts for use by other services:

```yaml
constructionKitLibraryPaths:
  - 'src/Persistence.IdentityCkModel/bin/$(buildConfiguration)/$(artifactsFrameworkVersion)/octo-ck-libraries/Persistence.IdentityCkModel'
```

## TLS Considerations

The service runs behind an ingress controller that terminates TLS. The application:

1. Runs HTTP internally
2. Forces HTTPS scheme in requests for correct discovery document URLs

```csharp
app.Use((context, next) =>
{
    context.Request.Scheme = "https";
    return next();
});
```

Ensure your ingress controller is configured for TLS termination and sets appropriate headers (`X-Forwarded-Proto`).
