---
description: "Background: authentication architecture - dynamic providers, cross-tenant flows, tokens, client mirroring, DCR, resource indicators"
background: true
---

# Authentication Architecture

## Overview

Octo Identity Services implements a dynamic authentication framework that supports multiple identity provider types. Providers can be configured at runtime through the database, enabling flexible authentication without code deployment.

The OAuth2/OIDC protocol stack is **OpenIddict 7.9** (migrated from Duende IdentityServer). Endpoint paths, discovery, JWKS, and token/claims shapes are kept Duende-compatible; the remaining discovery-document differences are documented in [openiddict-discovery-diff.md](openiddict-discovery-diff.md). Cookie authentication uses the schemes defined in `OctoAuthSchemes` (`src/Authentication/`): `Identity.Application` (tenant-scoped) and `Identity.External`.

## Supported Identity Providers

### OAuth 2.0 Providers

| Provider | Handler | Configuration |
|----------|---------|---------------|
| Google | `GoogleHandler` | ClientId, ClientSecret |
| Facebook | `FacebookHandler` | ClientId, ClientSecret |
| Microsoft Account | `MicrosoftAccountHandler` | ClientId, ClientSecret |

### OpenID Connect Providers

| Provider | Handler | Configuration |
|----------|---------|---------------|
| Azure Entra ID | `OpenIdConnectHandler` | ClientId, ClientSecret, TenantId |

### LDAP Providers

| Provider | Handler | Configuration |
|----------|---------|---------------|
| OpenLDAP | `OpenLdapAuthenticationHandler` | Host, Port, UseTls, UserBaseDn, UserNameAttribute |
| Microsoft AD | `MicrosoftAdAuthenticationHandler` | Host, Port, UseTls, Name |

## Dynamic Authentication Framework

### Core Components

Located in `src/Authentication/DynamicAuth/`:

```
DynamicAuth/
├── IDynamicAuthSchemeService.cs      # Interface for scheme management
├── DynamicAuthSchemeService.cs       # Runtime scheme registration
├── IAuthSchemeCreatorFactory.cs      # Factory interface
├── AuthSchemeCreatorFactory.cs       # Resolves scheme creators via DI
├── IAuthSchemeCreator.cs             # Creates schemes for specific providers
├── IDynamicAuthOptionsBuilder.cs     # Options builder interface
├── DynamicAuthOptionsBuilder.cs      # Base options builder
├── OAuthDynamicAuthOptionsBuilder.cs # OAuth-specific options
└── OpenIdDynamicAuthOptionsBuilder.cs# OIDC-specific options
```

### Multi-Tenant Scheme Isolation

Authentication schemes are **tenant-prefixed** using the format `{tenantId}:{providerName}` so that all tenants' schemes coexist safely in the singleton `IAuthenticationSchemeProvider`. For example, if tenant `octosystem` has a Google provider and tenant `meshtest` has its own Google provider with different credentials, the registered scheme names are `octosystem:Google` and `meshtest:Google` respectively.

Key design decisions:
- **Scheme name**: `{tenantId}:{providerName}` — the colon separator is safe (not used in tenant IDs or provider names)
- **Display name**: Unchanged — users see "Google", "Microsoft", etc.
- **Options cache**: Since ASP.NET Core keys options by scheme name, different tenants' OAuth credentials are automatically isolated
- **Frontend**: Receives the full prefixed scheme name in the `Scheme` field and passes it back unchanged for challenge/login calls

### Initialization Flow

```
Application Startup
        │
        ▼
DynamicAuthSchemeServiceInitializer.InitializeAsync() [Order: 50]
        │
        ├── ConfigureAsync(systemTenantId)
        │
        ├── GetChildTenantsAsync() — load all child tenants
        │
        └── For each child tenant:
                └── ConfigureAsync(tenant.TenantId)
        │
        ▼
DynamicAuthSchemeService.ConfigureAsync(tenantId)
        │
        ├── Remove only schemes with prefix "{tenantId}:"
        │
        ├── Load providers directly from tenant's database
        │   (via ISystemContext.FindTenantRepositoryAsync, bypassing HTTP-scoped store)
        │
        └── For each enabled provider:
                ├── Create scheme with name "{tenantId}:{providerName}"
                └── Register scheme in IAuthenticationSchemeProvider
```

### Service Registration

In `Program.cs`:

```csharp
builder.Services.AddDynamicAuthentication()
    .AddGoogle()
    .AddFacebook()
    .AddMicrosoft()
    .AddAzureEntraId()
    .AddOpenLdapAuthentication()
    .AddMicrosoftAdAuthentication();
```

Each `.Add*()` extension registers:
- The `IAuthSchemeCreator<TProvider>` implementation
- The options builder for that provider type
- Any additional dependencies (e.g., `ILdapConnectionFactory` for LDAP)

## Authentication Flows

### Local Login Flow

```
User submits login form
        │
        ▼
POST /Account/Login
        │
        ▼
SignInManager.PasswordSignInAsync()
        │
        ├── Success ──► Raise UserLoginSuccessEvent ──► Redirect to returnUrl
        │
        └── Failure ──► Raise UserLoginFailureEvent ──► Show error
```

### Sign-In Attempts: Atomic Counting and Rate Limits

Passwords, second-factor codes and recovery codes cannot be guessed faster than the lockout allows — neither with
parallel requests nor through a child tenant.

**Atomic failure counting.** `OctoUserManager` (registered as the `UserManager<RtUser>`) overrides
`AccessFailedAsync` and `ResetAccessFailedCountAsync`: the counter and the lockout end are changed in **one MongoDB
transaction** that reads the stored user and writes it back (`IAtomicUserLockoutStore` on `OctoUserStore`), retried on
write conflicts (`MongoWriteRetry.ExecuteTransactionWithRetryAsync`). The framework version incremented the caller's
in-memory copy and replaced the whole document, so N parallel wrong attempts counted about once. The arithmetic is the
framework's: 5 failures (`Lockout.MaxFailedAccessAttempts`) set a 5-minute lockout (`DefaultLockoutTimeSpan`) and restart
the count; a successful sign-in resets the stored counter, whatever the caller's copy says. The store copies the stored
values back onto the caller's instance, because `SignInManager` checks `IsLockedOutAsync` on it right after.
Every such write is a version-matched replace (expected `rtVersion`), so it advances the stored user's version: a profile or
admin update that read the user *before* a failure, lockout or reset is refused with a concurrency failure and re-reads
instead of restoring the old counter or lifting the lockout.

**Recovery codes are single-use under concurrency.** `OctoUserStore.RedeemCodeAsync` finds and removes the code in the
same transaction; two parallel requests with the same code redeem it once.

**Cross-tenant passwords count against the source user.** When the local password check of a child tenant fails and
`CrossTenantAuthenticationService` tries the parent tenants, a wrong password counts against the parent-tenant user it was
tried on (same arithmetic, in that tenant's database), a correct one resets the counter (only when that user has no
second factor; otherwise the verified code resets it), and a locked-out parent user is not verified at all.
Cross-tenant second-factor codes already counted against the source user; that counting is atomic now too.

**Rate limits** (`ISignInRateLimiter` / `SignInRateLimiter`, asked by `AuthApiController`) on `login`, `ldap-login`,
`login-2fa`, `login-2fa-email`, `send-2fa-email` and `login-recovery`:

| Limit | Default | Key |
|-------|---------|-----|
| Attempts per client address | 60 per sliding minute | right-most `X-Forwarded-For` entry (the address the ingress saw), else the TCP peer |
| Concurrent attempts per account | 1 (parallel attempts are refused) | `login`: the user name; `ldap-login`: scheme + user name; second factor / recovery: the user of the two-factor cookie, or the source user of a pending cross-tenant challenge |
| Attempts per account | 10 per sliding minute | as above |

A refused attempt is answered `429` with `Retry-After: 60` and a body `{ success: false, errorMessage, message }`
("Too many sign-in attempts. Please wait a minute and try again."); the SPA shows `message`. The user-name key is the same
for every tenant, so guessing a parent user's password through several child tenants shares one budget. The limits are in
memory per pod: with N identity pods an account can be tried N times in parallel at most, which the atomic counter still
counts. Settings: `Identity:SignInRateLimit` (see `configuration.md`).

Tests: `SignInAttemptConcurrencyTests` (real MongoDB: parallel failures all counted, threshold reached in parallel locks the
user out, reset of a stale copy, parallel recovery-code redemption succeeds once, parallel wrong TOTP codes over HTTP, lockout
through a child tenant, 429 per account and per client), `SignInRateLimiterTests`, `CrossTenantAuthenticationServiceTests`.

### Administrator Revokes All Sessions of a User

`POST {tenant}/v1/users/{userName}/revokeSessions` (policy `IdentityUserAdministrationWritePolicy`: `UserManagement` in that
tenant) ends everything of the user **in that tenant**: the security stamp is rotated, all OAuth tokens (refresh tokens,
codes) and authorizations of the subject are revoked, and the server-side browser sessions (`RtServerSideSession`,
`OctoTicketStore`) are deleted. Answer: `{ userName, subject, securityStampRotated, revokedTokens, revokedAuthorizations,
removedSessions }`.

`POST {tenant}/v1/users/revokeSessions?scope=shadowUsers&dryRun=true` does the same for every cross-tenant shadow user
(`xt_…`) of the tenant. **Dry run by default**: nothing changes, the answer carries the counts (`users`, `tokens`,
`authorizations`, `sessions`) and the first 100 user names; `dryRun=false` applies and returns the applied counts. Dry run
and apply use **one** selection: every token and authorization of the subject that is not revoked yet (`valid`,
`redeemed`, `inactive`, …) plus its browser sessions — so the dry run reports exactly what the apply revokes; entries that
are already `revoked` are counted by neither (the single-user call uses the same selection). Only
`scope=shadowUsers` exists (400 otherwise). Run it per tenant (octo-cli, child tenants via token exchange) — used at the
rollout to end sessions created before the second-factor rule.

Every call writes one `Information` audit log line (tenant, the user name or counts, and the caller — never a token
value and never the subject or a user id). The caller is read from the access token claims by `AuditActor`: subject
(`sub`, kept for the audit record, never logged), user name (`preferred_username`,
else `name`, else the identity name), client id (`client_id` only, by the shared rule `RtLoggableCaller`; `none` when
absent or not loggable, never `azp`) and the caller's `tenant_id` (`none` when absent); a
client-credentials caller is recorded as `client <id>`. No other claim value is logged. Limit:
issued JWT access tokens are not stored and stay valid until they expire (resource servers do not introspect); refresh
tokens, browser sessions and remembered consents stop working at once. Logic: `IUserSessionRevocationService`; tests:
`UserSessionRevocationTests`.

### Password Change Ends Existing Sessions

Every REST password change (`change-password`, `set-password`, administrator `ResetPassword`, token
`reset-password`) rotates the user's security stamp and revokes all refresh tokens and authorizations the
user holds **in that tenant**. A client presenting an old refresh token gets `invalid_grant` and the user
signs in again with the new password; other users and the same user in another tenant are not affected.
One audit log line records tenant, user name, acting user and path (no password or token value, never the subject or
a user id). The acting
user of the administrator `ResetPassword` is the caller's user name, for a client-credentials token
`client <id>` (before, every non-cookie caller was recorded as `(anonymous reset token)`, which now
only the token `reset-password` path writes). The logic lives in `IUserCredentialChangeService`, which any new
password path must call.

**Revoked before and after the password write.** The password (user store) and the tokens (OpenIddict token
and authorization stores) are separate writes in the tenant database without a shared transaction. A service that
stopped between them used to leave the new password active and the old refresh tokens redeemable (redemption checks
only `CanSignIn`, not the security stamp). `OctoUserManager` therefore revokes the user's tokens and authorizations in
`ChangePasswordAsync`, `ResetPasswordAsync` and `AddPasswordAsync` **before** it stores the new password, once the
request is known to be valid (current password or reset token verified, new password accepted by the policy); the
helper above revokes once more after the write. A stop between the two writes leaves no token that existed before the
change; the residual window is a sign-in with the old password in the milliseconds between the first revocation and
the password write. A request refused before the write (wrong current password, invalid or forged reset token, policy
violation) revokes nothing, so nobody can end another user's sessions with a bogus reset token. If the store write
itself fails after the first revocation (`ConcurrencyFailure` of a concurrent user write, a user validator), the old
password stays and the sessions stay ended; the user signs in again. If the first revocation fails,
nothing is stored and the request fails. One transaction over both stores was not chosen: each store opens its own
session, and sharing one would mean an ambient session through the user store and both OpenIddict stores (decision
OD-6: ordering/compensation, no outbox).

### No Credential Values in Request URLs

A URL ends up in the ASP.NET Core request log (`Request starting/finished …`, written before any controller
code runs), in traces (`url.path`, `url.query`) and in ingress/proxy access logs. Therefore:

- The administrator reset `POST {tenant}/v1/users/ResetPassword` takes `{ "userName", "password" }` only in the
  JSON body. A request with a `password` query parameter is refused with `400` (problem details: *"Credentials
  are no longer accepted as URL query parameters … update octo-cli, the OctoMesh SDK or Refinery Studio"*) before
  model binding, so nothing is changed. The refusal lives in one resource filter, `RefuseCredentialInQueryAttribute`.
- Client and API resource secrets are named by their stored hash in the body: `POST …/apiSecrets/{client|apiResource}/{id}/delete`
  and `…/lookup` with `{ "valueEncrypted": "…" }`. The path variants (`DELETE` / `GET …/{base64(hash)}`) stay for one
  release for older clients and log a WARN without the value.
- `CredentialLogRedaction` decorates the `ILoggerFactory` (every provider) and masks, in the structured values of
  every log line, the values of the query parameters `password`, `newPassword`, `secret`, `secretValue`,
  `clientSecret` and the value segment of `…/apiSecrets/{client|apiResource}/{id}/{value}` with `***`, so a
  request of an outdated client does not write the credential either. The request DTOs override `ToString()`, so
  the ASP.NET Core TRACE log of the action arguments carries no password.
- The same decorator masks token values at every level: JWT- and Data-Protection-shaped values in any
  string value or formatted message, and arguments named like a token (`Token`, `ReferenceId`, `AccessToken`, …;
  `Payload` in OpenIddict categories). OpenIddict's Trace event 6013 ("A new … JSON Web Token was successfully
  created") stays in the log with `***` instead of the token. Details: `docs/configuration.md` § Token values in logs.

### External Provider Flow (OAuth/OIDC)

```
User clicks provider button
        │
        ▼
GET /ExternalLogin/{provider}/Challenge
        │
        ├── Validate returnUrl
        ├── Configure authentication properties
        └── Issue Challenge to provider
        │
        ▼
┌─────────────────────────────┐
│   External Provider         │
│   (Google, Azure AD, etc.)  │
└─────────────────────────────┘
        │
        ▼
GET /ExternalLogin/{provider}/Callback
        │
        ├── Read identity from IdentityConstants.ExternalScheme
        ├── GetExternalLoginInfoAsync()
        │       └── Returns: LoginProvider, ProviderKey, Claims
        ├── Find existing user by external login (provider + key)
        ├── If not found: Find user by email (account linking)
        ├── If not found: Create user (with duplicate prevention)
        │       ├── Re-check email uniqueness before insert
        │       └── Handle unique index violation gracefully
        ├── Link external login to user
        ├── SignInAsync() (writes the tenant-scoped Identity.Application cookie)
        └── SignOutAsync(ExternalScheme) ──► Cleanup
        │
        ▼
Redirect to original returnUrl
```

#### External Login Security Model

External login user creation follows a strict security model:

1. **No automatic account linking by email**: External logins (OAuth/LDAP) **never** auto-link to existing local users by email. This prevents privilege escalation where an attacker could register a Google/Microsoft account with the same email as an existing local user and inherit their roles and permissions.

2. **Dedicated external user accounts**: Each external provider login creates its own dedicated user account with a provider-prefixed username (e.g., `Google_user@example.com`). The external user starts with no roles and must be granted permissions explicitly by an administrator.

3. **Provider key matching only**: Returning users are identified exclusively via `FindByLoginAsync(provider, providerKey)`, which matches the external provider's unique user identifier. This ensures that only the same person from the same provider can access the same account.

4. **Duplicate e-mail rule does not apply**: the user administration refuses a second user with an e-mail address another user already has (on create). External-login and LDAP auto-provisioning deliberately keep creating the dedicated account even when a local user has the address — refusing it would lock the external user out, linking it is the escalation of point 1. Cross-tenant shadow users follow the same rule. Changing this needs a product decision.

5. **Separate database indexes**: The User CK model defines separate `Ascending` indexes on `NormalizedEmail` and `NormalizedUserName` for efficient lookups.

6. **Provider-name character safety**: The generated username embeds the provider's configured `Name` (`{Name}_{email}`). ASP.NET Identity's `UserValidator` only accepts a limited character set, so a provider named with spaces or other special characters (e.g. `Microsoft Entra ID`) would make `UserManager.CreateAsync` fail with `InvalidUserName`, surfacing to the end user as **"Failed to create user account"** *after* an otherwise successful external login. Two defenses:
   - **At configuration time**: `IdentityProvidersController` (the single write path used by the Studio UI, `octo-cli` and the MCP server) rejects a provider `Name` that is not `^[A-Za-z0-9._-]+$` with a `400 Bad Request`, so the problem is caught when the provider is created/updated.
   - **At login time**: `AuthApiController.CreateUserFromExternalProvider` additionally sanitizes the provider label (`SanitizeUserNameComponent`) down to letters/digits/`. _ -` as a safety net for providers that were configured before this validation existed.

### LDAP Authentication Flow

```
User submits LDAP login form
        │
        ▼
POST /ExternalLogin/{ldapProvider}
        │
        ▼
LdapAuthenticationHandler.HandleAuthenticateAsync()
        │
        ├── Extract credentials from form
        ├── Create LDAP connection via factory
        ├── Execute search query
        ├── Verify credentials
        ├── Extract user attributes
        ├── Get group membership (LdapGroupHandler)
        └── Return ExternalLoginInfo with claims
        │
        ▼
Continue with External Provider Flow (Callback)
```

### Device Authorization Flow (RFC 8628)

The device authorization flow is designed for devices with limited input capabilities (CLI tools, smart TVs, etc.). The Octo CLI uses this flow for user authentication.

```
CLI initiates device authorization
        │
        ▼
POST /connect/deviceauthorization
        │
        ├── OidcTenantResolutionMiddleware reads acr_values=tenant:{tenantId}, marks the
        │   device_code with the tenant ({tenantId}:{device_code}) and rewrites
        │   verification_uri to the SPA page /{tenantId}/device (with ?userCode= for
        │   verification_uri_complete)
        ├── Returns: device_code (tenant-marked), user_code, verification_uri
        └── CLI displays user_code and verification URL
        │
        ▼
User opens verification URL in browser
        │
        ▼
GET /{tenantId}/device?userCode={userCode}
        │
        ├── Angular SPA loads device-code component
        ├── If userCode in URL params, auto-navigates to confirm
        └── Otherwise, user enters code manually
        │
        ▼
GET /connect/deviceverification?user_code={userCode}&acr_values=tenant:{tenantId}
        │   (OpenIddict end-user verification endpoint, DeviceVerificationController;
        │    tenant = the hint the page sends, i.e. its /{tenantId} route)
        ├── Validates the user code
        ├── Returns: client info, scopes requested, target tenant (tenantId) and the
        │   signed-in account (accountUserName, accountEmail)
        └── User reviews permissions, tenant and account
        │
        ▼
POST /connect/deviceverification (form-encoded allow/deny incl. acr_values=tenant:{tenantId},
        │   driven by the SPA's ConsentApiService device methods)
        ├── Grants or denies authorization
        └── Shows success/error message
        │
        ▼
CLI polls: POST /connect/token (grant_type=device_code, device_code as received)
        │   OidcTenantResolutionMiddleware takes the tenant from the device_code marker and
        │   strips it before OpenIddict reads the form
        ├── Pending: authorization_pending error
        ├── Denied: access_denied error
        └── Approved: Returns access_token (no refresh_token)
```

The former `DeviceApiController` (`/api/device/*`) now only holds the DTOs — the flow runs through
`/connect/deviceverification`. Code redemption re-validates the user and re-resolves roles in
`TokenEndpointController`.

**Important Notes**:

1. **No Refresh Token**: The device flow does not request `offline_access` scope by default. The returned access token must be used directly. When the token expires, the user must re-authenticate.

2. **URL Parameters**: The device authorization URL supports passing `userCode` as a query parameter (`?userCode=123456`). When present, the Angular SPA automatically navigates to the confirmation page.

3. **Tenant and account on the confirmation**: RFC 8628 §5.4 asks the server to show what the user
   authorizes, so a request that is not theirs is recognisable. With an existing parent session the cross-tenant
   hand-off signs the user into a child tenant silently and lands directly on the Allow dialog; the dialog therefore
   names the tenant the device code is bound to and the signed-in account next to client, user code and scopes.

4. **CSRF protection of the verification POST**: `DeviceVerificationController` carries
   `[IgnoreAntiforgeryToken]` (the SPA posts a form via XHR). It relies on the tenant-scoped application cookie
   (`.AspNetCore.Identity.Application.{tenant}`) not being sent on cross-site POSTs: `ConfigureApplicationCookie` sets
   `Cookie.SameSite = Lax` **explicitly** (the `CookiePolicyOptions.MinimumSameSitePolicy = None` in `Program.cs` never
   lowers it). Only the OIDC session-check cookie (`idsrv.session.{tenant}`, `SessionCheckCookie`) stays `SameSite=None`
   for the check-session iframe / silent renew. Tests: `DeviceConfirmationContextTests`.

5. **Tenant resolution without server-side state — safe with several replicas**: the device flow keeps no
   code → tenant mapping in process memory, so identity can run with more than one replica (test-2 runs two) and may restart in the middle of a device login.
   - *Verification*: the Angular device page runs under `/{tenantId}/device` and sends `acr_values=tenant:{tenantId}`
     on every `GET`/`POST /connect/deviceverification`. OpenIddict validates the user code in **that** tenant's token
     store only; a code of another tenant is an unknown code there ("Invalid or expired device code"), nothing about
     other tenants is looked up or revealed. Without a hint the system tenant applies (system-tenant device logins).
   - *Token poll*: `/connect/deviceauthorization` returns the device code as `{tenantId}:{device_code}`
     (`OidcTenantMarker`). On `/connect/token` the middleware takes the tenant from the prefix and replaces the form
     value with OpenIddict's own code. RFC 8628 makes the device code opaque, so clients pass it back unchanged —
     octo-cli/octo-sdk need no change. The prefix is not signed on purpose: it only selects the tenant, and a changed
     prefix fails closed like a changed marker (see "Why the marker is not signed" below): `invalid_client` (401) when
     the client does not authenticate in that tenant, `invalid_grant` when it does, because that tenant's store does not
     hold the code. Only the `invalid_grant` case of the device code is covered by a test. A code without a marker
     (issued earlier) falls back to `acr_values`, else to the system tenant.
   - *Clean-up*: nothing extra is stored. Device and user codes live in the tenant's token store (`RtOAuthToken`) with
     the client's `DeviceCodeLifetime` and are pruned by `TokenCleanupHostService` as before.
   - Authorization codes, refresh tokens and PAR request_uris carry their tenant the same way — see
     "OIDC Endpoint Tenant Resolution" below.
   - Tests: `DeviceFlowReplicaTests` (two hosts over one database; host recreated between authorization and approval;
     foreign user code; changed marker; system tenant), `OidcTenantMarkerTests`, `OidcTenantResolutionMiddlewareTests`.

6. **CLI Integration**: The `octo-cli` tool's `AuthenticationService` handles both scenarios:
   - With refresh token: Attempts token refresh before expiration
   - Without refresh token: Uses access token directly

## Scheme Creation Patterns

All scheme creators accept an optional `schemeNameOverride` parameter. When provided (e.g., a tenant-prefixed name like `octosystem:Google`), the scheme is registered under that name instead of the provider's `Name` property. The display name remains unchanged.

### Who May Manage API Secrets

API secrets are the credentials of OAuth clients (client credentials grant) and API resources (introspection).
Creating, rotating and deleting them needs the tenant role `SecretManagement` (role `660000000000000000000060`,
System.Identity.Bootstrap 1.7.0) in the caller's token, on every path:

| Path | Check |
|------|-------|
| REST `POST/PUT apiSecrets/{client\|apiResource}/…`, `POST …/delete`, deprecated `DELETE …/{secretValue}` | `IdentitySecretAdministrationPolicy` |
| REST `POST clients`, `PUT clients/{id}` with a `clientSecret` in the body | the same policy, evaluated in the action |
| REST `POST clients/{clientId}/mirrors/{childTenantId}/secret` (per-tenant mirror secret) | the same policy, plus the subtree filter |
| CK methods `Client.AddSecret-1`, `Client.UpdateSecret-1`, `Client.RemoveSecret-1`, `ApiResource.AddSecret-1`, `ApiResource.UpdateSecret-1`, `ApiResource.RemoveSecret-1` (on the bus behind `Methods:Identity:EnablePasswordMethods`; the REST write endpoints above are their facades) | the same requirement on the forwarded principal; the gateway checks the declared roles `TenantManagement`/`UserManagement`/`SecretManagement` |
| Internal: `CreateIdentityDataCommandRequest` (communication controller's pipeline service accounts, bus), client mirror sync | service-to-service, no user principal; unchanged |

Reading the secret list (description, expiry, stored one-way hash, never a clear text) keeps
`IdentityTenantAdministrationReadPolicy`.

Who holds `SecretManagement`: the one-time grant `SecretManagementAdminGrant` gave it, per tenant and once
(marker `SecretManagementAdminGrant` in the tenant configuration), to every **local** user holding both
`AdminPanelManagement` and `TenantManagement` at that moment; the first administrator of a new tenant gets it at setup.
Since decision Gerald 2026-11-02 `TenantOwners` carries it as well: the once-per-tenant step
`TenantOwnersSecretManagementGrant` (marker `TenantOwnersSecretManagementGrant`, runs in every tenant setup, existing
and new) adds the `AssignedRole` edge TenantOwners → SecretManagement and appends `SecretManagement` to the
`MappedRoleIds` of every external tenant user mapping whose source tenant is the system tenant (octosystem) that
carries `TenantManagement` and is not a TenantOwners member. Members inherit the role from the group, **including
clients that are members of TenantOwners**. Mappings of other source tenants, users, clients and other groups are not
changed. New administrators are TenantOwners members, not holders of direct roles: the first administrator of a tenant
(setup) and mappings created by `ProvisionCurrentUser` or by `POST` admin provisioning with `TenantManagement`
(fallback to the direct role list when the tenant has no usable TenantOwners group). Moving existing direct role
assignments to the group is a separate, switchable migration. Because administrators added elsewhere can still
lack the role, the requirement is staged:
`IdentityApiAuthorization:SecretManagementRoleEnforcement` defaults to `Warn` (previous roles still pass, logged) and
goes to `Enforce` per cluster after the precheck (`docs/rollout-identity-rest-role-enforcement.md` § `SecretManagement` for API secret writes).

#### Admin role migration

Existing tenant admins hold their roles directly. `IdentityApiAuthorization:AdminRoleMigration`
(`OCTO_IDENTITYAPIAUTHORIZATION__ADMINROLEMIGRATION`, Helm `services.identity.adminRoleMigration`) moves them to
`TenantOwners` membership: `Off` (default) does nothing, `DryRun` logs per tenant which subject ids would join the
group and which direct roles would be removed (ids and role names only) and writes nothing, `Apply` does it. It runs
in the tenant setup after the SecretManagement grants, has no run-once marker (the mode is the switch) and is
idempotent. Users, `xt_` shadow users and external tenant user mappings that hold `TenantManagement` and
`UserManagement` directly join the group; of their direct roles only those that `TenantOwners` carries are removed
(for a mapping: the ids in `MappedRoleIds`), every other role stays. Clients and groups are never migrated. A tenant
whose `TenantOwners` group is missing or does not carry `TenantManagement` and `UserManagement` is skipped, because
the move would remove access. Changes role data: per cluster, `DryRun` first, `Apply` only with the go of the
cluster owner.

### Client Secrets of External Providers

Since `System.Identity-2.25.0` the `ClientSecret` of Google, Microsoft, Facebook and Azure Entra ID
providers is a CK `Secret` attribute (concept in `octo-construction-kit-engine/docs/`): stored
as an `enc:v2:<kid>:…` envelope, never projected by an API, preserved on blueprint re-apply and left
out of `ExportRt`.

- **Reading:** `IIdentityProviderSecretReader` (`Authentication/Secrets/`) is the only place that turns
  it into plaintext, through `ISecretAttributeProtector.Unprotect` with a `SecretAccessContext`
  (tenant, CK type, attribute, service `identity`) — every call counts `octo.secrets.decrypt`. It
  accepts all stored forms: `enc:v2`, legacy clear text (before the encrypt sweep, counted as a
  plaintext read and warned about without the value) and `enc:v1`. The scheme creators receive the
  tenant id as a third `Create` argument for the counter. Nothing logs the value.
- **Key ring:** `AddRuntimeEngine()` binds `SecretEncryption` (`OCTO_SECRETENCRYPTION__KEYS__k1`,
  `__ACTIVEKEYID`, `__LEGACYV1KEY`). Without keys the service starts; legacy clear-text secrets still
  work, writing a new secret throws `SecretEncryptionNotConfiguredException`, and an encrypted one
  is treated like an unknown key id (see below).
- **Unknown key id:** an envelope whose key id is not in the key ring (e.g. after a
  cross-environment restore, or no key ring at all) is kept stored and treated as "not set":
  `IIdentityProviderSecretReader.GetClientSecretState` reports `KeyMissing` from the key id alone
  (`ISecretAttributeProtector.IsKnownKeyId`, no decrypt), `GetClientSecret` returns `null` with an
  error log (key id and provider, never the value), `DynamicAuthSchemeService` skips that provider
  with an error log, and the REST API reports `clientSecretIsSet: false`. It becomes readable again
  once the key is added to the ring; otherwise the secret has to be re-entered.
- **Undecryptable secret:** `DynamicAuthSchemeService` skips only that provider (a damaged value, or
  legacy clear text while `SecretEncryption:StrictMode` is on) and logs the exception type;
  the tenant's other sign-in methods keep working. The secret has to be re-entered.
- **Writing:** `IdentityProvidersController` / `IdentityProviderEntityMapping.ToEntity()` map a non-empty input to
  `RtSecretValue.Pending`, which the engine encrypts on write (there are no placeholder semantics —
  `<...>` / `TODO_SET_*` are ordinary values); null/"" leave the attribute absent, and
  `IdentityProviderStore` carries the stored envelope over on replace (the engine does the same).

- **Rollout:** pilot runbook for test-2 (preconditions, verification, rollback):
  `rollout-identity-secret-phase3-test2.md`.

### OAuth Provider Pattern

```csharp
public class GoogleAuthSchemeCreator : IAuthSchemeCreator<RtGoogleIdentityProvider>
{
    public AuthenticationScheme Create(RtGoogleIdentityProvider provider, string? schemeNameOverride = null,
        string? tenantId = null)
    {
        var schemeName = schemeNameOverride ?? provider.Name;
        var options = _builder.CreateOptions(schemeName);
        options.ClientId = provider.ClientId;
        // Secret value type: counted decrypt via ISecretAttributeProtector
        options.ClientSecret = _secretReader.GetClientSecret(provider, tenantId) ?? string.Empty;

        return new AuthenticationScheme(
            schemeName,
            provider.DisplayName ?? provider.Name,
            typeof(GoogleHandler)
        );
    }
}
```

### OIDC Provider Pattern (Azure Entra ID)

```csharp
public class AzureEntraIdAuthSchemeCreator : IAuthSchemeCreator<RtAzureEntraIdIdentityProvider>
{
    public AuthenticationScheme Create(RtAzureEntraIdIdentityProvider provider, string? schemeNameOverride = null,
        string? tenantId = null)
    {
        var schemeName = schemeNameOverride ?? provider.Name;
        var options = _builder.CreateOptions(schemeName);
        options.Authority = $"https://login.microsoftonline.com/{provider.TenantId}";
        options.ClientId = provider.ClientId;
        options.ClientSecret = _secretReader.GetClientSecret(provider, tenantId);
        options.CallbackPath = "/auth/signin-callback";

        // Configure metadata discovery
        options.ConfigurationManager = new ConfigurationManager<OpenIdConnectConfiguration>(
            $"{options.Authority}/.well-known/openid-configuration",
            new OpenIdConnectConfigurationRetriever(),
            new HttpDocumentRetriever()
        );

        return new AuthenticationScheme(
            schemeName,
            provider.DisplayName ?? provider.Name,
            typeof(OpenIdConnectHandler)
        );
    }
}
```

### LDAP Provider Pattern

```csharp
public class OpenLdapSchemeCreator : IAuthSchemeCreator<RtOpenLdapIdentityProvider>
{
    public AuthenticationScheme Create(RtOpenLdapIdentityProvider provider, string? schemeNameOverride = null)
    {
        var schemeName = schemeNameOverride ?? provider.Name;
        var options = _builder.CreateOptions(schemeName);
        options.Host = provider.Host;
        options.Port = provider.Port;
        options.UseTls = provider.UseTls;
        options.UserBaseDn = provider.UserBaseDn;
        options.UserNameAttribute = provider.UserNameAttribute;

        return new AuthenticationScheme(
            schemeName,
            provider.DisplayName ?? provider.Name,
            typeof(OpenLdapAuthenticationHandler)
        );
    }
}
```

## Claims and Roles Synchronization

External providers (OAuth/OIDC, Microsoft Entra ID, LDAP / Active Directory) may include role or group claims. On every
login `LoginGroupAssignmentService.SyncExternalGroupClaimsAsync` adds the user to the OctoMesh group of the same name,
but never to a group whose effective roles (own and nested member groups) contain a platform role such as
`TenantManagement` (e.g. `TenantOwners`); app roles and custom roles sync. It only adds memberships. Details:
`docs/login-and-providers.md`, "AD Group-to-OctoMesh Group Synchronization".

## LDAP Connection Architecture

### Components

- `ILdapConnectionFactory` - Creates LDAP connections
- `ILdapConnection` - LDAP operations interface
- `LdapConnection` - Implementation using Novell.Directory.Ldap
- `LdapGroupHandler` - Extracts group membership

### Claim Mapping

LDAP attributes are mapped to standard claims:

| LDAP Attribute | Claim Type |
|----------------|------------|
| `cn` / `displayName` | `ClaimTypes.Name` |
| `objectGUID` | `ClaimTypes.NameIdentifier` |
| `mail` | `ClaimTypes.Email` |
| `givenName` | `ClaimTypes.GivenName` |
| `sn` | `ClaimTypes.Surname` |
| `memberOf` | `ClaimTypes.Role` |

## Runtime Reconfiguration

Identity providers can be updated at runtime:

1. Admin updates provider via System API
2. `IdentityProviderUpdate` event is published with the tenant ID
3. `IdentityProviderUpdateConsumer` receives event
4. `DynamicAuthSchemeService.ConfigureAsync(tenantId)` is called
5. Only schemes for that specific tenant (prefix `{tenantId}:`) are removed and re-added
6. Other tenants' schemes are unaffected

No server restart required.

## Cross-Tenant Authentication

### Overview

Cross-tenant authentication enables users from a parent tenant to log in to child tenants without requiring separate user accounts. The Identity Service validates credentials against parent tenant databases internally — this is **not** OIDC federation but an internal credential-delegation mechanism.

### Key Components

| Component | Location | Purpose |
|-----------|----------|---------|
| `RtOctoTenantIdentityProvider` | CK Model | Configures a parent-tenant auth link |
| `RtExternalTenantUserMapping` | CK Model | Maps parent-tenant user to child-tenant roles |
| `ICrossTenantAuthenticationService` | `IdentityServerPersistence/Services/` | Validates credentials across tenant hierarchy |
| `IExternalTenantUserMappingStore` | `IdentityServerPersistence/SystemStores/` | CRUD for cross-tenant user mappings; `FindBySourceUserAsync` tolerates duplicates (oldest `RtId` wins, WARN once per request scope); effective roles are the union over all matching mappings |
| `ExternalTenantUserMappingsController` | `TenantApi/v1/Controllers/` | REST API for managing mappings; a mapping is unique per (source tenant, source user): creating a second one (here and in `AdminProvisioningController`) answers `409 problem+json`, code `ExternalTenantUserMappingAlreadyExists`, update the existing mapping's roles instead. Create checks the source (`403 SourceTenantNotPermitted`) and takes optional `groupIds` (`400 UnknownGroup`), see *Granting a Sibling-Tenant User With Groups* |

### Tenant Hierarchy

The **tenant registry** decides who is an ancestor of whom: the registry rows of the system database
(`RtEntity_SystemTenant`), each stamped with its logical parent (`parentTenantId`; a row without one is a direct child
of the system tenant). `RtOctoTenantIdentityProvider` entries are a tenant's **opt-in**, not the trust source:
- Each child tenant can have one or more `OctoTenantIdentityProvider` pointing to parent tenants
- Authentication walks **up** the hierarchy (child → parent → grandparent) along these providers
- Every tenant the walk reaches must also be a **registry ancestor** of the child; a provider pointing anywhere else
  widens nothing (see *Registry Decides Cross-Tenant Ancestry* below)
- A user in "octosystem" (root) can access all descendant tenants
- Lateral access (sibling-to-sibling) is not permitted, unless the source tenant permits the target on its allow-list
  (see *Source Tenant Permits Sibling-Tenant Grants* below)

### Registry Decides Cross-Tenant Ancestry

Previously the providers alone decided ancestry — and a tenant's own administrator writes them. Pointing an
OctoTenant provider (or an admin-provisioning mapping, which creates one) at **any** tenant of the cluster made that
tenant an "ancestor": its user directory became searchable through `adminProvisioning/{target}/sourceUsers`, its users
could switch into the target (token exchange, cross-tenant token) and log in there with their password.

Now every cross-tenant path asks `ICrossTenantAncestryGuard` (`IdentityServerPersistence/Services/CrossTenantAncestryGuard.cs`),
which walks the registry through the shared `ITenantRegistry` snapshot (one registry read per request, miss refresh for
new tenants):

| Path | Rule |
|------|------|
| `GET adminProvisioning/{target}/sourceUsers` | only tenants that the target's providers reach **and** the registry confirms as ancestors |
| Tenant switch: token exchange (RFC 8693), `POST auth/cross-tenant-token`, and the other `ValidateCrossTenantAccessAsync` callers | the source must be reachable through the target's providers **and** a registry ancestor; the `xt_` sibling-shadow step (concept step 1a) is unchanged — the shadow's home tenant is judged, and it is a registry ancestor. A non-ancestor source passes only with a grant in the target that its tenant permits (below) |
| Cross-tenant password login | a tenant the provider walk reaches is asked for the password only when it is a registry ancestor of the login tenant; otherwise it is skipped (no password check, no lockout counting of a stranger's users) and not walked beyond |
| `POST adminProvisioning/{target}` and `…/withGroups` | a `SourceTenantId` that is no registry ancestor of the target → `403 problem+json`, code `CrossTenantSourceNotAncestor`, nothing written; a `SourceUserId` the source tenant has no user for → `400` (`METHOD_VALIDATION_FAILED`, field `sourceUserId`), nothing written |
| `POST`/`PUT identityProviders` with an OctoTenant provider | a `ParentTenantId` that is no registry ancestor of the tenant → `400 problem+json`, code `OctoTenantParentNotAncestor`, nothing written. A `PUT` that only disables a stored provider (same parent, `isEnabled: false`) is always allowed, so such a provider can be switched off; `DELETE` is unchecked |

The registry confirms; it does not widen: a registry ancestor the target has no provider for is still no source.

**Login page.** Under `Enforce`, `GET {tenant}/api/auth/login-context` offers only the OctoTenant providers
whose parent is a registry ancestor (`IOctoTenantLoginProviders`, same guard, one registry read per page); a "Login via
<sibling>" button would only lead into a refused switch. Under `Warn` every enabled provider is offered and the guard
logs the non-ancestor ones (operation `login page provider list`). When `POST {source}/api/auth/cross-tenant-token`
refuses because the registry does not confirm the source, it answers `403 problem+json` with code
`CrossTenantSourceNotAncestor`; the login page shows the reason at once ("This tenant does not accept sign-in from
<source>", `LOGIN.ERROR_CROSS_TENANT_NOT_ALLOWED`) instead of sending the user through the source tenant's login. Every
other refusal keeps the plain `403` (e.g. a missing second factor), and `401` (no session in the source) still
sends the user to the source tenant's login once.

**Staged by `IdentityApiAuthorization:CrossTenantAncestry`** (env `OCTO_IDENTITYAPIAUTHORIZATION__CROSSTENANTANCESTRY`,
Helm `services.identity.crossTenantAncestry`):

- `Warn` (default): every path behaves as earlier; each use of a provider-only ancestor is logged as a warning
  with both tenant ids and the path — `Cross-tenant ancestry not confirmed by the tenant registry, allowed by
  CrossTenantAncestry=Warn: {ClaimedAncestorTenantId} is not an ancestor of {TenantId} ({Operation}). This would be
  denied with CrossTenantAncestry=Enforce`.
- `Enforce`: the rules of the table apply. Switch per cluster after the inventory of non-ancestor providers and mappings
  (comments) is reviewed and the Warn log stays empty; that switch is a security decision of the maintainers.

A registry row written before the parent field existed (no `parentTenantId`) makes its tenant a direct child of the
system tenant; under `Enforce` its real parent is then no ancestor. Such tenants show up in the Warn log and the
inventory; give their registry rows the parent before enforcing. Admitting users of a tenant **outside** the ancestor chain needs that tenant's permission.

### Source Tenant Permits Sibling-Tenant Grants

A tenant S that is **no** registry ancestor of T lets T's administrators find one of its users (exact user name or
e-mail, `POST {T}/v1/ExternalTenantUserMappings/sourceUserLookup`) and grant that user access to T only when S's
administrators have put T on S's allow-list:

```
GET {S}/v1/CrossTenantGrantPermissions            → { "targetTenantIds": ["customer-a"] }
PUT {S}/v1/CrossTenantGrantPermissions  { "targetTenantIds": ["customer-a", "customer-b"] }
```

- **Default: nobody.** Every tenant — existing tenants after the upgrade included — starts with an empty list; nothing
  changes until an S administrator writes it.
- **Who:** scope `octo_api`, roles `UserManagement` and `TenantManagement`, and a token issued for S itself
  (`IdentityCrossTenantGrantPermissionsPolicy`). T's administrators get `403`; no route reveals which tenants S permits.
  A non-permitted T gets the same `404 SourceUserNotFound` as for a tenant that does not exist.
- **Withdrawal:** removing T stops T's lookups and new grants with the next request; grants that already exist are
  refused at T's next token exchange (`access_denied`; deletion and the last effective role, see
  *Removing a Sibling-Tenant Grant*).
- **Audit:** every change is written into S's event log, category `Identity.CrossTenantGrantPermissionsChanged`
  (details `actorTenantId`, `actorName`, `sourceTenantId`, `permittedTargetTenantIds`, `addedTargetTenantIds`,
  `removedTargetTenantIds`); a `PUT` that leaves the list unchanged writes no event. See *Cross-Tenant Grant Audit Events*.
- **Concurrent edits:** `GET` and `PUT` answer an `ETag`; a `PUT` with a stale `If-Match` gets `412` and
  changes nothing. Without `If-Match` the answer is `428` once `Identity:CrossTenantGrantPermissions:RequireIfMatch` is
  on (default off during the client rollout). An unchanged `PUT` writes nothing.
- **Storage:** tenant configuration row `CrossTenantGrantPermissions` in S's database — no CK model change. Details:
  `docs/CONCEPT-SIBLING-TENANT-GRANTS.md` §6.

### Cross-Tenant Login Flow

```
User submits credentials at child tenant login
        │
        ▼
Try local authentication (existing SignInManager flow)
        │
        ├── Success ──► Normal local login
        │
        └── Failure ──► Check for OctoTenantIdentityProvider
                │
                ▼
        CrossTenantAuthenticationService.AuthenticateAsync()
                │
                ├── Walk up tenant hierarchy
                ├── For each parent: find user by username
                ├── Validate password via IPasswordHasher
                ├── Check lockout status
                ├── Max depth limit (10 levels)
                ├── Circular reference detection
                │
                ├── Not found in any parent ──► Login failed
                │
                ├── Found, source user has 2FA ──► requiresTwoFactor
                │       (no session yet; login-2fa / login-2fa-email / login-recovery
                │        verify the SOURCE user's code, then continue below)
                │
                └── Found ──► Find/create ExternalTenantUserMapping
                        │
                        ▼
                Create local session with:
                  - Mapped roles from ExternalTenantUserMapping
                  - "home_tenant_id" claim in token
                  - Username prefixed with "xt_" (cross-tenant)
```

### Cross-Tenant Auto-Login Flow (Token-Based with Redirect)

When a user clicks "LOGIN VIA OCTOSYSTEM" on a child tenant's login page, the UI first attempts a token-based cross-tenant login. If the user has no active session in the parent tenant, the UI redirects to the parent tenant's login page where all authentication methods (Google, Microsoft, Azure Entra ID, LDAP, password) are available. After authenticating there, the user is redirected back and the token flow completes automatically.

```
User clicks "LOGIN VIA OCTOSYSTEM" on child tenant login page
        │
        ▼
POST /{parentTenantId}/api/auth/cross-tenant-token
  (browser sends parent tenant's scoped cookie automatically)
        │
        ├── 401/403 (no parent session)
        │       │
        │       ▼
        │   Redirect to /{parentTenantId}/login
        │     ?returnUrl=/{childTenantId}/login?returnUrl={orig}&crossTenantAutoLogin={parentTenantId}
        │       │
        │       ▼
        │   User authenticates at parent tenant (any method: Google, LDAP, password, etc.)
        │       │
        │       ▼
        │   Parent tenant redirects back to /{childTenantId}/login
        │     ?returnUrl={orig}&crossTenantAutoLogin={parentTenantId}
        │       │
        │       ▼
        │   Login component detects crossTenantAutoLogin query param
        │       │
        │       ▼
        │   Auto-triggers token flow (same as success path below)
        │
        └── 200 { token: "..." } (DataProtection-encrypted, 60s expiry)
                │
                ▼
POST /{childTenantId}/api/auth/cross-tenant-login
  (exchanges token for a session in the child tenant)
        │
        ├── Token invalid/expired ──► Show error
        ├── Target tenant mismatch ──► Show error
        │
        └── Token valid ──► Find/create local xt_ user
                ├── Sign in via SignInManager (writes child-scoped cookie)
                └── Redirect to ReturnUrl or /{childTenantId}/manage
```

**Token payload** (DataProtection-encrypted with purpose `CrossTenantLogin`):
- `SourceTenantId`: The parent tenant that issued the token
- `SourceUserId`: The authenticated user's ID in the parent tenant
- `TargetTenantId`: The child tenant this token is valid for
- `Timestamp`: Token creation time (tokens expire after 60 seconds)

**Edge cases:**
- No parent session (401): Redirects to parent login page; after auth, redirects back with `crossTenantAutoLogin` param for automatic token exchange
- Loop prevention: `crossTenantAutoLogin` param is stripped from the URL immediately; on failure after redirect, an error message is shown without retrying
- Expired token (>60s): Returns error; user can click the button again
- Target tenant mismatch: Returns error (token was issued for a different tenant)
- No cross-tenant mapping: the login creates the shadow user without a mapping (before, `FindOrCreateCrossTenantUserAsync` wrote an empty one with no roles and no groups)
- Self-registration gate: when the `OctoTenantIdentityProvider` has `AllowSelfRegistration=false` and the person has no local shadow user yet, the login is denied — **unless** an `ExternalTenantUserMapping` exists in the target tenant for the source user or for the bound source or home identity of the crossing, matched by `SourceTenantId` + `SourceUserId` (never by a user name, so a renamed `xt_` source does not pass on another user's mapping). A mapping created by an admin (e.g. via `provisionCurrentUser`) is explicit provisioning, not self-registration, so the first login is allowed to create the shadow user. The same rule applies to the cross-tenant **password** login path in `AuthApiController.Login` and  to the tenant switch (`tenant-switch`) before it creates a shadow user. No login path and not the tenant switch writes a mapping (the token exchange): the shadow user is created without one, so a mapping always stems from an admin action and only such a mapping lets a person past `AllowSelfRegistration=false`.

### Second Factor Across Tenant Boundaries

**Rule:** a user who has two-factor authentication enabled in the source tenant — or whose `xt_` name chain unwinds
to an identity that has it — gets no session and no token in another tenant without second-factor evidence. Before
the second-factor check every cross-tenant path checked only the password (or the source session) and the opt-in second factor could
be skipped through any child tenant.

**Evidence** is the `amr` value `mfa` (`SecondFactorEvidence`, `IdentityServerPersistence/Services/`). ASP.NET Core
Identity stamps it on the session when a sign-in completed a second factor (`amr=pwd` for a password-only sign-in),
`AuthorizeController` copies the session's `amr` into access tokens, and `DeviceVerificationController` now does the
same for device-flow tokens (it used to force `amr=pwd`). Sessions and tokens issued in the target tenant on verified
evidence carry `amr=mfa` on, so a further hop (grandchild tenant, chained exchange) can rely on it. Whether the source
user needs a second factor is decided by `CrossTenantAuthenticationService` (`CrossTenantAuthResult.SourceUserRequiresSecondFactor`:
the user's own `TwoFactorEnabled`, or that of any tier of its `xt_` chain — a shadow user never has 2FA of its own).

| Entry point | Without evidence | How the second factor is proven |
| --- | --- | --- |
| Password login `POST /{B}/api/auth/login` (cross-tenant fallback) | `requiresTwoFactor: true`, no session | The same SPA 2FA step: `login-2fa` (TOTP), `login-2fa-email`, `login-recovery` on `/{B}/…` verify the code of the **source** user in the **source** tenant (`ICrossTenantSecondFactorVerifier`: a `UserManager` over the source tenant's repository — same token providers, time window, recovery-code redemption). A wrong code counts against the source user's lockout; a valid one resets it. The pending state is a data-protected cookie `.AspNetCore.Octo.CrossTenantTwoFactor` (5 min, bound to tenant B, same cookie policy as the framework's two-factor cookie). The B session then carries `amr=mfa`. |
| `POST /{A}/api/auth/cross-tenant-token` | `403` (the SPA sends the user to A's login, which asks for the second factor) | The A session must carry `amr=mfa`; the token payload records `SecondFactorVerified`. |
| `POST /{B}/api/auth/cross-tenant-login` | `Success=false` | Re-checked at redemption: 2FA enabled after the token was minted is caught. |
| `POST /{B}/api/auth/tenant-switch` | `Success=false` | The B session must carry `amr=mfa`. |
| Cross-tenant device approval (`/connect/deviceverification`) | `access_denied` ("Cross-tenant access denied") | The approving session must carry `amr=mfa`. |
| RFC 8693 token exchange | `403 access_denied`, `error_description` starts with `second_factor_required` | The subject token must carry `amr=mfa`; the exchanged token gets `amr=["token_exchange","mfa"]`. |

**No usable second factor:** a source user with two-factor enabled but no authenticator key (e.g. in a tenant cloned with ExportRt/ImportRt under `System.Identity` 2.27.0 — since 2.28.0 `ImportRt` refuses users —, after a restore from another environment, or after an import of edited user data) gets `secondFactorSetupRequired: true` and no session, on this path and on the local `POST /{tenant}/api/auth/login`. Only an authenticator key counts as usable. Recovery: a user administrator switches the second factor off with `POST /{tenant}/v1/users/{userName}/disableTwoFactor` or the method `User.DisableTwoFactor-1` (removes the authenticator key and recovery codes, rotates the security stamp, revokes the refresh tokens); the user then signs in with the password and enrols again. A generic GraphQL or ImportRt write of `TwoFactorEnabled` is refused.

Users without 2FA are unaffected. Not covered by the cross-tenant rule: a session that a "remember this machine"
cookie skipped the second factor for, and external-provider sign-ins (Google, Entra ID, …), carry no `amr=mfa`; a 2FA
user signed in that way is refused at the boundary (fail closed) and signs in once more with the second factor.
"Remember this machine" is not offered for the source user's second factor on a child tenant.

**Hardening.**
- *Single-use challenge:* the cross-tenant challenge cookie carries a nonce; completing it (success, lockout, user gone),
  a logout and a successful local sign-in mark the nonce used (`ICrossTenantChallengeReplayGuard`, in process memory for
  the 5-minute cookie lifetime) and delete the cookie, so a copy of the cookie is void too. A challenge without a nonce
  (issued before this change) is void. With several identity pods a copy could still be replayed once on another pod; it
  would still need a valid second factor of the source user.
- *Fail-closed chain:* a gap in a shadow user's `xt_` chain — a tier user that no longer exists (root user renamed or
  deleted), a chain the resolver cannot unwind (deleted tenant, ambiguous prefix), an unreadable tier — now requires the
  second factor instead of adding nothing.
- *Server-only evidence:* `OctoUserStore.GetClaimsAsync` never returns a stored `amr` claim, so nothing that can write
  `RtUser.Claims` (an import, another service) can mint `amr=mfa`; the evidence comes only from the sign-in itself.
- *No cross-tenant provisioning on the device endpoint:* `DeviceVerificationController` used to provision a
  shadow user when the approving session's subject did not exist in the device code's tenant. The branch was unreachable
  (the session cookie is scoped to that tenant) and was removed; such an approval is now refused with `access_denied` and a
  warning. Cross-tenant device logins use a session in the child tenant (cross-tenant login) or the token exchange. The
  approval keeps passing the session's `amr` on, so a 2FA user's device token still carries `amr=mfa`.

**The evidence survives session refresh.** The security-stamp validator rebuilds the cookie principal from the
user every 30 minutes (`SecurityStampValidatorOptions.ValidationInterval`) and used to drop `amr`: after the first
revalidation every new token said `amr=pwd` and a 2FA user was refused at the boundaries above. `SessionClaimPreservation`
(registered as `OnRefreshingPrincipal`) copies the sign-in claims `amr`, `idp` and `sid` from the verified principal onto the
rebuilt one; user claims (roles, tenant) are still re-resolved. The refresh-token grant already kept `amr` (the stored
principal carries it, `TokenEndpointController.CopySessionClaims`); that is now pinned by a test. Tests:
`SecondFactorEvidenceRefreshTests` (the factory's `SecurityStampClock` steps 31 minutes ahead; session, new token and
`cross-tenant-token` after the revalidation; refresh grant), `SessionClaimPreservationTests`.

**Locked-out or disabled source users cross no boundary.** `ValidateCrossTenantAccessAsync` — called on every
crossing (cross-tenant-token, cross-tenant-login, tenant-switch, token exchange, completion of
the cross-tenant second factor) — refuses a source user that is locked out (`LockoutEnabled` and `LockoutEnd` in the future)
or that the sign-in rules refuse (`IdentityOptions.SignIn`: confirmed e-mail / phone / account, the rules
`SignInManager.CanSignInAsync` applies on the token endpoint; `RtUser` has no separate "disabled" flag). A shadow user is
judged with every tier of its `xt_` chain: locking the home user stops its shadows from crossing further. An existing
session, a cross-tenant token minted before the lock and an access token all stop working at the boundary. A chain tier whose
tenant cannot be read blocks nothing here (it already requires the second factor).

**A shadow user's e-mail is confirmed only when the home user's is.** Invariant: a shadow user's e-mail
counts as confirmed only when the home-tenant user's e-mail is confirmed; e-mail domain group rules apply to a
cross-tenant first login only then. `CrossTenantAuthResult.EmailConfirmed` carries the home user's flag (for an `xt_`
source: the home user at the end of its chain, same address only, fail closed to `false`);
`CrossTenantUserProvisioningService` stores it on a new shadow user and syncs it on every login (before, every shadow user
was created with `EmailConfirmed = true`, so an unverified home e-mail joined the rule targets of a self-registering Octo
tenant provider). Memberships granted before the fix stay. Second factor: the cross-tenant challenge reads the
**source** user (`ICrossTenantSecondFactorVerifier.GetOptionsAsync` -> `IsEmailConfirmedAsync` of the home user in its
tenant), never the shadow user, so `canUseEmailCode` is offered only for a confirmed home e-mail - unchanged by this rule;
a shadow user has no password and therefore no local 2FA challenge of its own. With `SignIn.RequireConfirmedEmail` set, a
shadow user of an unconfirmed home e-mail is refused like its home user (off by default). The home user's flag stays
bound to its address: `PUT /users/{userName}` (`UserMapping.ApplyTo`) resets `EmailConfirmed` when the normalized
address changes, so an administrator's change to an unverified address never carries a confirmation over. Entry points
that create a shadow user: the password login and its 2FA step and `cross-tenant-login` (all through
`AuthApiController.SignInCrossTenantUserAsync`, the only caller of the first-login group assignment), the tenant switch
and the token exchange (`TenantExchangeProcessor`); the last two take the same flag but assign no groups. When the home
user cannot be read, a warn line names the tenant and the reason, never a user name. Tests:
`CrossTenantShadowUserEmailConfirmationTests` (HTTP, real child tenant with a self-registering Octo tenant provider, a
default group and an e-mail domain rule; password login with and without 2FA, cross-tenant token, a stale flag on an
existing shadow user, an administrator's address change), `UserMappingTests`, `CrossTenantAuthenticationServiceTests`,
`CrossTenantUserProvisioningServiceTests`.

Tests: `tests/IdentityServices.IntegrationTests/Api/Auth/CrossTenantSecondFactorTests.cs` (real child tenant, real 2FA
enrollment, real authorization-code tokens; every entry point above, with and without 2FA), plus unit tests in
`CrossTenantAuthenticationServiceTests` and `CrossTenantLoginTests`.

### Cross-Tenant Shadow User Roles and Identity

**Effective roles are computed at token time, never copied onto the shadow user.** Every token
issuance and refresh redemption, the token exchange and the tenant switch read them through
`ICrossTenantUserProvisioningService.GetRolesOfSessionUserAsync` with the session's verified
`CrossTenantBinding` (`CrossTenantBindingVerifier`) → `IGroupRoleResolver.ResolveEffectiveUserRoleIdsAsync`:

```
effective roles(shadow user U in tenant B, verified binding S) =
      direct AssignedRole edges of U                       (manual assignments)
    ∪ roles of groups U is a member of
    ∪ for every ExternalTenantUserMapping M in B whose (SourceTenantId, SourceUserId)
      is S's bound source or S's bound home identity:
          M.MappedRoleIds
        ∪ roles of groups M is a member of                  (e.g. TenantOwners)
```

A mapping is selected by the ids bound at the verified crossing, never by U's name: a stored rename
of U or of a user of another tenant cannot hand U the mappings of the identity its name now spells.
A mapping an admin created for the home identity applies whichever tier the person arrived
through (the parent's shadow user, the home user). A mapping of an intermediate tier of a longer
chain (`xt_c_xt_b_xt_a_gerald` in tenant d: tier b) applies to no session: only the source and the
home identity are bound by id.

**Without a session there is no mapping role.** `OctoUserStore.GetRolesAsync` and `IsInRoleAsync`
know no session, so for a shadow user they return its direct and group roles only (fail closed). A
shadow user's identity is its `xt_` name; no stored source id links it to a mapping. Visible
effects: the user roles of the tenant API (`GET users/{userName}/roles`) and the profile of the
manage API show no mapping role of a shadow user; the other-holder check of `RoleChangeGuard` (`WouldLeaveNoAdministratorAsync`: delete,
merge, removed direct role) counts a shadow user as an administrator only through its direct and
group roles, so it may refuse a change a mapped administrator would have covered. The role-change
graph (`RoleGraph`) does the same: it counts no mapping role of a shadow user as a holder. A change
that takes the last user holding `UserManagement` directly or through a group is refused as
`last-administrator` even while a mapping grants it, a mapping-only tenant keeps its last
administrator mapping, and the sole-administrator exception stays closed while any mapping grants
`UserManagement`. The graph still selects the mappings a shadow user's name chain names, only to
recognise a self-grant of a shadow caller (a refusal). Delegation tokens of a shadow user carry no mapping role. The
caller's own rights are not affected: `RoleChangeGuard` reads the caller's roles from the token,
which carries the session's mapping roles.

The name chain still unwinds the `xt_` prefixes (`CrossTenantShadowUserName.GetSourceChain`) for
`allowed_tenants`, `home_tenant_id`, the shadow user reuse across login paths and the binding check:
`xt_tenant-c_xt_meshmakers_gerald` → `(tenant-c, xt_meshmakers_gerald)`, `(meshmakers, gerald)`.

**Tenant ids may contain `_`** (`TenantContext.ValidateTenantIdFormat`), so the name alone is
ambiguous: `xt_evil_xt_meshmakers_gerald` is also the shadow of the ordinary user
`meshmakers_gerald` of tenant `evil_xt`. A split at the first `_` would hand that user gerald's
mappings (and gerald's shadow user). The chain is therefore unwound by
`ICrossTenantShadowUserChainResolver`, which splits each tier only after a prefix that is a
**registered** tenant id (`ISystemContext.IsTenantRegisteredAsync`) and stops — fail closed — when
no registered tenant fits (deleted tenant) or more than one does (`a` and `a_b` both exist). This
also makes the mappings of users from underscore tenants resolve at all. **Every** consumer of the
convention uses this resolver — `CrossTenantBindingVerifier`, `CrossTenantUserProvisioningService`,
`AllowedTenantsResolver`, `TenantExchangeProcessor` and the `home_tenant_id` claim
(`OctoTokenClaimsService`). On an ambiguous or unregistered prefix each fails closed:

| Consumer | Fail-closed behaviour |
| --- | --- |
| Session binding (`CrossTenantBindingVerifier`) | the session is not verified: no mapping role, `allowed_tenants` = login tenant |
| `FindCrossTenantUserAsync` | the candidate is not treated as the same person |
| `allowed_tenants` | the chain ends there: login tenant + tiers proven so far (+ their mapped descendants) |
| Token exchange | no home-tenant candidate; only the immediate source identity is judged |
| `home_tenant_id` | the claim is omitted; consumers fall back to `tenant_id` (user treated as local) |

Normal logins are never affected: the login tenant itself is always allowed, and a well-formed
shadow name of a registered tenant unwinds exactly as before.

**Why tenant ids are not restricted instead.** Forbidding `xt` / `xt_*` (or `_` altogether) in tenant
ids would have to live in the engine (`TenantContext.ValidateTenantIdFormat`, octo-construction-kit-engine)
and would still leave existing underscore tenants ambiguous. The registry-aware split makes it
unnecessary: a tier is only accepted when **exactly one** registered tenant id fits, so a name cannot
unwind into a tenant that does not exist, and a collision between two existing tenants (`a` and `a_b`)
grants nothing instead of the wrong identity. Creating a tenant whose id makes an existing name
ambiguous therefore only *removes* access derived from that name (fail closed) — it never adds any.

Consequences:

- A role a blueprint adds to `TenantOwners` (`IdentityAssociationMigration.EnsureTenantOwnersGroupAsync`)
  or to any group the mapping is in reaches cross-tenant owners on their next token — no manual
  group edit. Previously only groups containing the **user** counted, and `MappedRoleIds` (a
  snapshot of the roles that existed at tenant creation) was copied onto the user at login.
- Removing a mapping from a group, a role from a group, or a role from `MappedRoleIds` takes the
  role away on the next token. Manually assigned direct roles and direct group memberships of the
  shadow user are untouched.
- Roles copied onto shadow users by the former `SyncMappedRolesAsync` are ordinary direct
  `AssignedRole` edges and stay until an admin removes them (they cannot be told apart from manual
  assignments).

**One shadow user per person.** The source identity depends on the login path: the password login
unwinds to the home tenant (`xt_meshmakers_gerald`), a tenant switch or auto-login starts at the
parent's shadow user (`xt_tenant-c_xt_meshmakers_gerald`). `FindCrossTenantUserAsync` returns the
exactly named shadow user if it exists; otherwise any shadow user whose chain unwinds to the same
home identity (case-insensitive) and that has **no password** — shortest chain first. Only when
none exists is a new one created. Legacy duplicates keep working unchanged: each login path still
finds its own exactly named user, and both now receive the mapping roles.

**Reserved prefix.** Because the name chain is trusted as identity, `xt_` is reserved:
`UsersController` rejects creating a user with it and renaming a user into it, `IdentityProvidersController`
rejects provider names `xt` / `xt_*` (JIT names are `{provider}_{email}`), and the JIT login moves a
legacy provider with such a name out of the namespace (`External_xt…`). Only
`CrossTenantUserProvisioningService` creates `xt_` users.

**No passwords for shadow users.** A shadow user authenticates in its home tenant; a local password
would add a second way into the tenant that bypasses the home tenant's login, MFA and account
lifecycle (and `FindCrossTenantUserAsync` would stop treating the user as the person's shadow user).
`ShadowUserPasswordValidator` is registered as an Identity password validator, so every
`UserManager` path that stores a password fails for `xt_` users — create with password, the admin
`POST users/ResetPassword` (answered up front with `400`), self-service `manage/change-password` and
`manage/set-password` (answered up front with `Success=false`), and the e-mail
`auth/reset-password`. The message is "Cross-tenant users (user names starting with 'xt_') sign in
through their home tenant and cannot have a password."

#### Cleanup of rights-less shadow users

Previously the token exchange created the caller's `xt_` user in the target tenant before it decided, and kept it when
the exchange was refused. Those left-overs have no right and cannot act. `IdentityApiAuthorization:ShadowUserCleanup`
(`OCTO_IDENTITYAPIAUTHORIZATION__SHADOWUSERCLEANUP`, Helm `services.identity.shadowUserCleanup`) removes them:

| Mode | Effect |
|------|--------|
| `Off` (default) | Nothing is read or written. |
| `DryRun` | Per tenant: one log line per candidate (`candidate userName=… created=… emptyMappings=… oauthTokens=… oauthAuthorizations=…`), one per kept `xt_` user with its reasons (`kept userName=… reasons=…`), and a summary line; writes nothing. The log lines name users by name, never by rtId (a user's rtId is its subject); the event log entries of `Apply` keep the rtId. |
| `Apply` | The same plan, then each candidate is re-checked and, in this order, (1) its OAuth tokens and authorizations are revoked through the OpenIddict stores, (2) its empty mappings are deleted, (3) the user is deleted through the identity user store (`IUserStore.DeleteAsync`, no raw user delete); one information event `[Identity.ShadowUserDeleted]` per deleted user in the tenant's event log, naming the deleted mapping ids and the number of revoked tokens and authorizations. |

The run starts once per process, two minutes after the application has started (`ShadowUserCleanupHostService`), in the
background: it never blocks or fails the identity start-up. It covers the system tenant and every registered tenant
(`ShadowUserCleanupJob`, rule in `ShadowUserCleanupPlanner`). A user is a **candidate only when all rules hold**; every rule
that fails is a skip reason:

- the user name starts with `xt_` (other users are not looked at);
- `role` — no `AssignedRole`; `group` — no `GroupMember`; `association:<id>` — no other association in either direction;
- `mapping` — no external tenant user mapping in this tenant for any identity of its name chain **that grants a role**
  (a mapping whose `{SourceTenantId}_{SourceUserName}` ends the user name; needs no registry and errs towards keeping).
  **Rule A** (2026-11-07): a mapping grants a role when its `MappedRoleIds` is not empty, or when it is a
  `GroupMember` of a group that holds a role directly or through its `ChildGroup` groups (the same walk as
  `GroupRoleResolver` at token time, depth 10). An empty mapping — the left-over that the token exchange (in earlier versions)
  and the interactive sign-in and tenant switch (in earlier versions) wrote together with the shadow user — keeps nobody: it is
  listed with the candidate and deleted together with it. An empty mapping a kept `xt_` user depends on stays: its
  nearest tier (the mapping whose `xt_{SourceTenantId}_{SourceUserName}` is the whole user name — the sibling grant of
  its tenant switch), and every mapping of its chain when it has neither a nearest-tier nor a role-granting mapping (then
  that mapping is its only explicit provisioning). A deeper tier of a longer kept chain adds nothing to that user (no role,
  and its own mapping already provisions it), so it does not protect the mapping: in test-2 a demo tenant,
  `tenant-b/xt_octosystem_<n>` belongs to the candidate `xt_tenant-b_xt_octosystem_<n>`, not to the
  kept `xt_tenant-c_xt_tenant-b_xt_octosystem_<n>` with its own mapping `tenant-c/…` (DryRun 2);
- `chain-source` — no mapping in any tenant uses the user as its source (source tenant = this tenant, source user name =
  the user name or source user id = its rtId);
- `direct-use:<kind>` — no password, two-factor, external login, user token or claim.

OAuth tokens and authorizations never keep a user (rule A): revoked, redeemed or expired ones are history, and a still
valid one of a user who cannot obtain any role cannot carry a role either. `Apply` revokes them together with the user.

A failing tenant is logged and the others continue. If the mappings of any tenant cannot be read, an `Apply` run deletes
nothing (it runs as `DryRun`), because the chain-source rule cannot be decided. With several identity replicas each runs
the job; the per-user re-check and the idempotent plan (a second `Apply` finds nothing) keep the result the same.

**Runbook per cluster** (changes identity data; each cluster needs the go of the cluster owner):

1. Make sure the cluster runs identity with the change that decides first and then creates the user (refused exchanges create no `xt_` user any more).
2. Read-only inventory with `scripts/identity-secret-management-role-check.sh` for the baseline count of
   rights-less `xt_` users.
3. Set `services.identity.shadowUserCleanup: DryRun`, deploy, wait ≥ 2 minutes, collect the `ShadowUserCleanup DryRun`
   log lines of one identity pod. The candidate count should match the baseline of users whose mappings grant no role;
   every difference is explained by a skip reason. (test-2, 2026-11-07: 27 baseline users, of which 18 hold
   TenantOwners through their mapping and stay; expected 9 candidates.)
4. Gerald reviews the DryRun list.
5. Set `Apply`, deploy, check the `ShadowUserCleanup Apply … deleted` lines and the summary.
6. Set the value back to unset/`Off` and deploy, so the next start does not run again.
7. Re-run the read-only inventory: 0 rights-less `xt_` users; again one week later.

### Tenant Switch Flow

A user signed in to tenant B as a cross-tenant shadow user can re-establish the B session from one of their own
source identities without re-entering credentials. **The source identity is always the caller's own**: it is
the tier of the signed-in user's `xt_` name chain that lives in `SourceTenantId`; the request may name only that tenant
and, optionally, repeat that tier's user id — any other `SourceUserId` is refused (`Success=false`, a
`Tenant Switch Failure` audit entry). Previously the source user was taken from the request body, so any user with
a B session could sign in as the shadow of any user of an ancestor tenant. A local (non-shadow) B user has no source
identity and cannot switch. The second-factor rule above applies. No client in the platform calls this endpoint today
(the SPA uses cross-tenant-token / cross-tenant-login, non-interactive clients the token exchange).

```
GET /{tenantId}/api/auth/accessible-tenants
        │
        └── Returns child tenants where user has role mappings
        │
        ▼
POST /{targetTenantId}/api/auth/tenant-switch
        │
        ├── Source identity = the caller's own xt_ chain tier in SourceTenantId (never the body's user)
        ├── Validate source tenant is ancestor of target
        ├── Find user in source tenant
        ├── Source user has 2FA ──► session must carry amr=mfa
        ├── Return mapped roles for target tenant
        │
        ├── Access denied ──► 200 { success: false }
        │
        └── Access granted ──► 200 { success: true, roles: [...] }
```

### Cross-Tenant Token Exchange (RFC 8693)

For **non-interactive** clients (the MCP server), the browser tenant-switch flow above is replaced by
an OAuth 2.0 Token Exchange grant. It lets an already-authenticated user obtain a **target-tenant (B)
access token** from their current **home-tenant (A) access token** — no browser, no credential prompt —
with roles **re-resolved in B**.

```
POST /connect/token
  grant_type=urn:ietf:params:oauth:grant-type:token-exchange
  subject_token={A access token}
  subject_token_type=urn:ietf:params:oauth:token-type:access_token
  acr_values=tenant:{B}
  client_id=octo-mcpServices-device
        │
        ├── OidcTenantResolutionMiddleware reads acr_values=tenant:B and wires B's repo into
        │   HttpContext.Items (same branch as client_credentials)
        ▼
  TokenEndpointController → TenantExchangeProcessor (src/IdentityServices/OpenIddict/;
  RFC 8693 is a first-class OpenIddict flow — replaces the Duende TenantExchangeGrantValidator)
        ├── (a) Validate subject_token → extract A sub, tenant_id=A, username
        ├── (b) Read target B from acr_values; assert HttpContext tenant == B (fail closed → invalid_target)
        ├── (c) ValidateCrossTenantAccessAsync(B, A, subA) → null ⇒ unauthorized_client
        ├── (c2) source user has 2FA and subject token has no amr=mfa ⇒ access_denied
        │       (error_description starts with second_factor_required)
        ├── (d) FindOrCreateCrossTenantUserAsync(result, B) → B-shadow user (xt_A_user)
        │       (dual-candidate source selection preserved)
        └── Build the principal with subject = B-shadow user's RtId
        │
        ▼
  OpenIddict mints the token for the B-shadow sub → OctoTokenClaimsService / OctoUserStore stamp
  tenant_id=B + B's allowed_tenants + B-resolved roles automatically (same claim path as a login)
```

**Security linchpin.** The issued token runs on the **B-shadow user's** `sub` (`xt_{A}_{user}`),
**never** the A user with a swapped `tenant_id`. Because the per-tenant profile / role stores key off
that subject, the token carries B-resolved roles (the subset granted by B's
`RtExternalTenantUserMapping`), so A's roles cannot leak into B. A naive re-scope of the A token would
be a privilege escalation and is rejected by design. This is pinned by the
`Exchange_ResolvesBSubsetRoles_NotParentFullRoles` integration test.

**v1 issues no exchanged refresh token** — B access tokens are short-lived and re-exchanged from the
still-valid A token on expiry, sidestepping cross-tenant refresh-token binding (A stays the single
long-lived credential / root of trust).

**Audit.** `TokenExchangeSuccessEvent` / `TokenExchangeFailureEvent` carry
`{sourceUserId, sourceTenantId, targetTenantId, shadowRtId/reason}`.
Failure events are persisted to the runtime event log by `IIdentityAuditService` (which replaced the
Duende `IEventService`/`OctoEventSink`); success events are log-only — behavior unchanged.

**Client enablement.** The `octo-mcpServices-device` client (rtId 660…034) carries the token-exchange
grant in its `AllowedGrantTypes` via the `System.Identity.Bootstrap` blueprint. This is additive client
config — no CK schema change. The MCP server performs ALL exchanges with the device client, regardless
of how the user originally logged in (device flow or a DCR-registered client) — the subject_token is
validated context-free with `ValidateAudience=false`, so it is not bound to the exchanging client. The
interim `octo-mcpServices-interactive` client (rtId 660…035) was removed again in blueprint 1.1.5:
interactive MCP clients self-register via Dynamic Client Registration (`octo-dcr-*`), and nothing
ever consumed the static client (its fixed `:8976` loopback redirects never matched Claude Code's
random-port callbacks).

**octo-cli (blueprint 1.8.0).** The `octo-cli` client (rtId 660…31, public, no secret) carries
the token-exchange grant next to `device_code`, so an operator signed in to the root tenant can
exchange that token for a child-tenant token (`acr_values=tenant:{child}`, `client_id=octo-cli`) instead
of presenting the root token to a child route. Child tenants get the grant from their own seeded
`octo-cli` and from the `AutoProvisionInChildTenants` mirror (which copies `AllowedGrantTypes`).

*Existing tenants.* The seed alone does not reach a tenant that already has the client:
`Client.AllowedGrantTypes` is `TenantOwned`, so the blueprint import keeps the stored value and
the 1.8.0 apply logs `updated=0` for it. Identity therefore runs a one-time, additive step per tenant at
every start (`OctoCliTokenExchangeGrant`, called from `SetupTenantAsync` after the blueprint apply and the
client-mirror provisioning): it appends the token-exchange URN to `AllowedGrantTypes` of the `octo-cli`
client and changes nothing else (no other grant, attribute or client). It logs one line per tenant
(`… octo-cli token-exchange grant: tenant=… result=Added|AlreadyPresent|ClientMissing|AlreadyDone`)
and records a run-once marker (tenant configuration `OctoCliTokenExchangeGrant`) once the client was handled,
so a grant an administrator removes later stays removed. A tenant without an `octo-cli` client records no
marker and is retried on the next setup. Root and child tenants both run the step; a child whose
`octo-cli` is a mirror ends with the grant even when its parent is not fixed yet (the step runs after the
mirror copy). Mirrors are re-synced from the root on every identity start, on every client update and by the periodic
mirror reconciliation (below).

**Ancestry is not authority — provisioning is a required operator step.** The exchange proves that the
caller's tenant is an ancestor of the target; it grants no role. The roles of the issued token are those
of the B-shadow user in B: an explicit `ExternalTenantUserMapping` (roles or groups), a group membership
or a direct role. For an operator this means **`octo-cli ProvisionCurrentUser -ttid {child}` once per child
tenant, also for newly created tenants**; there is no implicit admin role for ancestor users (decision
2026-10-17). Nested tenants work the same way from any context of the operator: when `ProvisionCurrentUser`
runs with a token of an intermediate tenant (subject = shadow `xt_…`), identity writes the mapping for the
operator's home identity, so the exchange from the home token and from the intermediate tenant both succeed
. A caller that is an ancestor user but holds no role in the target is refused at the exchange:

```
HTTP 403
{ "error": "access_denied",
  "error_description": "tenant_not_provisioned: the user holds no role in tenant '{child}'; ..." }
```

Clients match on `error=access_denied` plus the `tenant_not_provisioned` prefix of the description (a stable
marker; the text after it may change). A caller whose tenant is not an ancestor still gets
`unauthorized_client`, an invalid subject token `invalid_grant`. Exchanged tokens never carry a refresh
token — re-exchange from the root token. Every refusal is persisted as a `Token Exchange Failure` audit event.

**A refused exchange writes nothing into the target tenant.** The exchange decides before it
creates: when the caller has no B-shadow user yet, the roles its mappings in B would grant (directly or
through the mapping's groups) are resolved first, without writing. No role → the refusal above, and B keeps
no `xt_` user, no mapping and no association. At least one role → the shadow user is created on this first
accepted exchange. An existing shadow user is used as before (a role-less one is refused and left as it is).
Previously the shadow user was created first and kept on refusal — every tenant switch into a tenant
without rights (`octo-cli -tid`, Studio tenant switch) left a role-less `xt_` user behind.

*Behaviour change for administrators:* waiting for a refused user's `xt_` user to appear and granting it a
role directly is no longer the way to let a new cross-tenant user in. Grant through the mapping instead:
Refinery Studio, *General → Child tenants → {tenant} → Provisioning → Add Cross-Tenant User* (an
`ExternalTenantUserMapping` that is a member of the chosen groups), `CreateExternalTenantUserMapping`, or
`ProvisionCurrentUser -ttid` for the operator. The user's first exchange afterwards creates the `xt_` user
with exactly the granted roles. A direct role on an existing shadow user keeps working. Tests:
`TenantExchangeIntegrationTests.Exchange_RepeatedAfterEmptyMappingWasAutoCreated_StaysRefused`,
`Exchange_ForNotProvisionedTenant_LeavesNoMapping_AndLaterProvisioningIsACreate`,
`Exchange_MappingWithOnlyStaleRoleIds_IsRefused_AndCreatesNoShadowUser`,
`Exchange_UserAddedAsCrossTenantUserWithGroups_GetsExactlyTheGroupsRolesOnTheFirstExchange`,
`Exchange_AfterDirectRoleGrantToTheShadowUser_Succeeds`.

#### Only access tokens are subject tokens

Both `subject_token` consumers — the token exchange (`TenantExchangeProcessor`) and the on-behalf-of grant
(`OnBehalfOfProcessor`) — validate with `SubjectTokenValidation.ForAccessToken`: signature, issuer, lifetime **and** the JWT
header `typ` = `at+jwt` (RFC 9068; OpenIddict writes access tokens that way, id_tokens with `typ: JWT`). An id_token of a
client with `AlwaysIncludeUserClaimsInIdToken` carries `sub`, `tenant_id` and `amr` like an access token and travels in
places access tokens do not (e.g. `id_token_hint`). For the RFC 8693 exchange OpenIddict already refuses it before the
processor runs ("The specified token is not an access token", verified over HTTP for a declared `access_token`, a declared
`id_token` and no declared type); the processor check is defence in depth. The on-behalf-of grant is a custom flow
OpenIddict does not validate, so there the processor check is the only one. The audience stays unchecked (platform
convention). Tests: `CrossTenantSecondFactorTests.TokenExchange_IdTokenAsSubjectToken_IsRefused`,
`TenantExchangeSubjectTokenTypeTests`, `OnBehalfOfProcessorTests.IdTokenAsSubjectToken_IsRejectedAsInvalidGrant`.

### Granting a Sibling-Tenant User With Groups

An administrator of T grants one user of S with chosen T groups through the tenant-scoped mapping route — the same route
for a registry-ancestor source and for a sibling source. Contract: `docs/CONCEPT-SIBLING-TENANT-GRANTS.md` §2.2 and §8.

```
POST {T}/v1/ExternalTenantUserMappings
{ "sourceTenantId": "meshmakers", "sourceUserId": "<id from the lookup>", "sourceUserName": "alice",
  "roleIds": null, "groupIds": ["<T group id>"] }
```

| Step | Rule |
|------|------|
| Source gate (`ISourceTenantGrantAdmission`) | S is a **registry** ancestor of T, or S permits T (`ISourceTenantGrantPolicy`, the allow-list); and a user with `sourceUserId` exists in S. For a non-ancestor S the user must also be no `xt_` shadow user and may sign in (not locked out, sign-in rules). Every refusal answers the same `403 problem+json`, code `SourceTenantNotPermitted`. `CrossTenantAncestry=Warn` does not widen this route |
| User name | the mapping stores — and its audit events name — the user name of S's user record and the registry's spelling of S; the request's `sourceUserName` is not used (a free-text name never reaches any event log) |
| Duplicate | a mapping for (S, user) exists → `409`, code `ExternalTenantUserMappingAlreadyExists` (unchanged) |
| Groups | every `groupIds` entry must be a group of T; otherwise `400`, code `UnknownGroup`, extension `unknownGroupIds`, **nothing** stored. The mapping and its `GroupMember` edges are written in one transaction |
| Role-change guard | the effective roles of the groups count as granted, like direct `roleIds`: a built-in role the caller does not hold is refused (`403`, `role-not-held`) |
| No login provider | a grant never creates an `RtOctoTenantIdentityProvider` in T: T's login page offers no "Login via S". The sibling user reaches T by tenant switch / token exchange from an S session |

**Exchange gate.** `CrossTenantAuthenticationService.ValidateCrossTenantAccessAsync` (token exchange and every other
caller) admits a source that is no registry ancestor of T only when T holds a mapping for (S, user) **and** S permits T at
that moment. Withdrawn permission with a mapping in place → the exchange answers `access_denied` with the description
prefix `grant_not_permitted` (`TenantExchangeProcessor.GrantNotPermittedMarker`); no mapping → `unauthorized_client` as
before (a removed grant answers `access_denied`, see below). Either way nothing is written into T. On the first admitted exchange the `xt_{S}_{user}` shadow user is
created with exactly the roles of the mapping's groups and its direct roles — nothing from S, nothing else in T. Ancestor
sources keep their rules (provider opt-in and registry).

### Removing a Sibling-Tenant Grant

An administrator of T who removes a sibling user's grant can rely on that user getting **no new T token**. The gate
(`ValidateCrossTenantAccessAsync`, every tenant-switch caller) judges the grant at every exchange, nothing is cached:

| Change in T or S | Next exchange into T |
|------------------|----------------------|
| `DELETE {T}/v1/ExternalTenantUserMappings/{rtId}` or `DELETE {parent}/v1/AdminProvisioning/{T}/{rtId}` | `access_denied`, description prefix `tenant_not_provisioned` |
| the mapping stays, but is member of no group any more and has no direct `roleIds` | `access_denied`, `tenant_not_provisioned` |
| the mapping's groups grant no role any more (roles removed from the group, nested groups included) | `access_denied`, `tenant_not_provisioned` |
| S removes T from its allow-list (`PUT {S}/v1/CrossTenantGrantPermissions`) while the mapping exists | `access_denied`, prefix `grant_not_permitted` |

- **Effective role of the grant.** A sibling user passes only while the mapping itself grants a role that exists in T:
  its direct `roleIds` and the roles of all its groups taken together. Removing one of two groups keeps the roles of the
  other; only when nothing is left is the user refused. A direct `roleIds` entry of a role that was deleted later grants
  nothing (the id stays in the list, the gate ignores it).
- **What the refused user is told.** The description keeps the `tenant_not_provisioned` prefix, but for a removed or
  role-less sibling grant it says that the grant from the source tenant was removed or grants no role and that an
  administrator of T must grant access again — a new grant (`POST {T}/v1/ExternalTenantUserMappings` with groups), not
  `ProvisionCurrentUser -ttid`, which serves registry-ancestor sources only.
- **The mapping is the grant.** A role or group a T administrator attached directly to the `xt_` shadow user adds to the
  grant while the grant holds; it does **not** keep the sibling user in T once the mapping is deleted or grants nothing.
  Such direct edges are neither removed nor honoured then (no write on the shadow user); for a registry-ancestor source
  they keep counting as before (`Exchange_AfterDirectRoleGrantToTheShadowUser_Succeeds`). Nothing is materialised on the
  shadow user from the mapping (roles are resolved at token time), so there is nothing else to strip.
- **No edge stays behind.** Deleting a mapping (`DeleteOptions.Erase`) removes its `GroupMember` edges with it; a group
  lists no member that no longer exists. Re-granting the same user afterwards is a plain create (no `409`) and yields the
  new groups' roles only; the existing shadow user is used again.
- **Tokens already issued.** An access token from an earlier exchange is self-contained and stays valid until its `exp`.
  Exchanged tokens carry **no refresh token** (`offline_access` is removed) and live as long as the exchanging client's
  `AccessTokenLifetime` (seeded default 3600 s = 1 h; check the client, e.g. `octo-cli`, `octo-mcpServices-device`). So
  the removal is complete at the latest one access-token lifetime after it. A session that needs T again re-exchanges
  and is refused.
- **Left-over shadow user.** The role-less `xt_` user stays in T; the cleanup removes it.
- **Audit.** The removal is `Identity.CrossTenantGrantRemoved` (T, and S when S admits T); every refused exchange from
  the sibling source is `Identity.CrossTenantExchangeRefused` in T and S with `reason` = `grant was removed from target
  tenant`, `grant has no effective role in target tenant` or `source tenant does not permit the target tenant`, next to
  the `Token Exchange Failure` event in T.
- Tests: `SiblingTenantGrantTests` (revocation region; the membership, group-role and dead-role cases give the shadow
  user a direct role, so only the grant check refuses), `CrossTenantGrantAuditTests.ExchangeAfterTheGrantWasDeleted_*`,
  `CrossTenantSecondFactorTests.TokenExchange_AfterTheGrantIsDeleted_*` (HTTP, child tenant as source: proves the token
  lifetime only — no refresh token, `exp` = `expires_in`, issued token still valid after the deletion, next exchange
  `access_denied`).

The admin-provisioning routes (`POST adminProvisioning/{target}`, `…/withGroups`, routed via a parent tenant) are
unchanged: registry ancestors only, and `withGroups` still skips unknown group ids.

### Cross-Tenant Grant Audit Events

Every lookup, grant change and exchange that concerns a user of another tenant is written into the runtime event log of
**both** tenants involved: the target tenant T (where the grant lives, the request tenant) and the source tenant S (where
the user lives). So the administrator of each tenant sees it in their own event log. Contract:
`docs/CONCEPT-SIBLING-TENANT-GRANTS.md` §7.

| Category | When | Written to | Level |
|----------|------|-----------|-------|
| `Identity.CrossTenantLookup` | `POST ExternalTenantUserMappings/sourceUserLookup`, detail `outcome` = `hit` / `miss` | T and S; a lookup naming a tenant that does not exist only in T | Information |
| `Identity.CrossTenantGrantCreated` | `POST ExternalTenantUserMappings` succeeded (and the `AdminProvisioning` creates, see below) | T; S only when S admits T (below) | Information |
| `Identity.CrossTenantGrantChanged` | `PUT ExternalTenantUserMappings/{rtId}` succeeded (roles; groups at the time) | T; S only when S admits T (below) | Information |
| `Identity.CrossTenantGrantRemoved` | `DELETE ExternalTenantUserMappings/{rtId}` or `DELETE AdminProvisioning/{targetTenantId}/{mappingRtId}` succeeded (groups before the removal) | T; S only when S admits T (below) | Information |
| `Identity.CrossTenantFirstExchange` | a token exchange created the `xt_` shadow user in T with roles (any source tenant) | T and S | Information |
| `Identity.CrossTenantExchangeRefused` | a token exchange from a **sibling** source (S no registry ancestor of T) was refused | T and S | Warning |
| `Identity.CrossTenantGrantPermissionsChanged` | S changed the list of target tenants it permits | S | Information |

Details (key/value, `details` of the event): `actorTenantId` and `actorName` (who acted: the administrator of T by user
name or client id; for exchanges the source user), `sourceTenantId`, `targetTenantId`, `mappingId`, `sourceUserId`,
`sourceUserName`, `groupNames` and `roleIds` / `roles` (comma-separated), `shadowUserName` (first exchange), `outcome`
(lookup) and `reason` (refused exchange). An event goes to S only when S is a registered tenant other than T. A grant
event (`GrantCreated` / `GrantChanged` / `GrantRemoved`) additionally goes to S only when S *admits* T — S is a registry
ancestor of T or permits T through the source-tenant grant policy; the source tenant and user name of a mapping are
input of T's administrator, so any other tenant named there receives nothing. A failed decision keeps the
event in T only.

Never written: the identifier typed for a lookup miss (not even hashed — the log line of the lookup carries a hash
prefix), e-mail addresses, tokens, passwords or secrets. A refused exchange from an ancestor source keeps only the
existing `Token Exchange Failure` error event in T; that failure event is also still written for a sibling source, next to
`Identity.CrossTenantExchangeRefused`. The ancestor flows of `AdminProvisioning/{targetTenantId}` (routed via the caller's
tenant) write the same grant events into T and the ancestor source S: `POST` and `POST withGroups` → `GrantCreated`,
`DELETE {mappingRtId}` → `GrantRemoved`, `provisionCurrentUser` → `GrantCreated` (outcome `created`) or `GrantChanged`
(outcome `repaired`; `already-provisioned` writes nothing).

Writing an event never breaks the request: `IIdentityAuditService.StoreInfoAsync` / `StoreWarningAsync` (explicit
tenant, event name = category, optional details) log a failed write and return. Implementation:
`CrossTenantAudit/CrossTenantGrantAuditRecorder.cs` (also the `ISourceUserLookupAuditSink`).

**How an administrator reads them.** GraphQL on the tenant (`/{tenant}/graphql`, as an administrator of that tenant), all
cross-tenant events at once:

```graphql
{
  runtime {
    systemNotificationEvent(
      fieldFilter: [{ attributePath: "category", operator: LIKE, comparisonValue: "Identity.CrossTenant*" }]
    ) {
      totalCount
      items {
        rtId
        message
        level
        category
        details { key value }
      }
    }
  }
}
```

One kind: `operator: EQUALS, comparisonValue: "Identity.CrossTenantGrantCreated"`. From the CLI, save the query as
`xt-audit.graphql` and run `octo-cli -c GraphQl -tid <tenant> -f xt-audit.graphql` (the response JSON is the only output, so
it pipes into `jq`).

Tests: `CrossTenantGrantAuditTests` (exactly one event in T and one in S per action, absent S only in T, no e-mail /
token / password, a failing event store breaks neither lookup, grant nor exchange) and `IdentityAuditServiceTests`
(failure auditing unchanged, explicit-tenant events).

### Delegation / On-Behalf-Of

A **service account** (a machine-to-machine `Client`) can obtain an access token that runs on a
**user's** identity, so work it performs on that user's behalf is attributable to the user and bounded
by what *both* parties may do. This is the non-interactive counterpart of "act as this user" — it is
**not** an impersonation grant: the service account can never exceed its own authority.

```
POST /connect/token
  grant_type=urn:meshmakers:params:oauth:grant-type:on-behalf-of
  client_id={service account}          ← authenticated with its own client credentials
  client_secret={...}
  subject_token={the user's access token}
  subject_token_type=urn:ietf:params:oauth:token-type:access_token
  acr_values=tenant:{tenantId}
        │
        ├── OidcTenantResolutionMiddleware reads acr_values=tenant:{tenantId} and wires that
        │   tenant's repository into HttpContext.Items (same branch shape as client_credentials)
        ▼
  TokenEndpointController → OnBehalfOfProcessor (OpenIddict custom flow, AllowCustomFlow)
        ├── (a) Reject offline_access → invalid_scope (a refreshed token could not re-evaluate
        │       the intersection; see "Refresh tokens are rejected" below)
        ├── (b) Validate subject_token out-of-context (signature + issuer + lifetime,
        │       ValidateAudience=false) → extract sub + tenant_id
        ├── (c) Same-tenant gate: acr_values tenant == HttpContext tenant == subject_token tenant_id,
        │       else fail closed → invalid_target
        ├── (d) IDelegatedIdentityResolver.ResolveAsync(client_id, sub)
        │        ├── service-account roles: IClientRoleStore.GetEffectiveRoleNamesAsync
        │        ├── user roles:            OctoUserStore.GetRolesAsync (IUserRoleStore<RtUser>)
        │        └── effective = INTERSECTION (case-insensitive on role names)
        └── DelegationOutcome(userSubjectId, tenantId, effectiveRoleNames)
        │
        ▼
  TokenEndpointController.HandleOnBehalfOfAsync:
        populates the USER's claims (IOctoTokenClaimsService.PopulateUserClaimsAsync), then
        OnBehalfOfProcessor.ApplyDelegationClaims strips the naturally resolved role claims,
        emits the intersection as `role` and `act` = the service account's client_id;
        amr = "delegation", offline_access scope removed
```

**The intersection is the whole point.** The delegated token carries
`role = serviceAccountRoles ∩ userRoles`. A broadly privileged service account acting for a
low-privilege user gets the user's narrow set; a narrow service account acting for an administrator
gets the service account's narrow set. Both sides are resolved with the platform's normal effective-role
machinery, so **group-inherited roles (including nested groups) count on both sides**.

**Why the role replacement has to intervene.** The token is issued for the *user's* `sub`, and
`PopulateUserClaimsAsync` resolves that user's **full** role set — exactly as for a login. Left in
place, those claims would make the intersection a no-op and the grant a placebo that hands out the
user's full authority. `OnBehalfOfProcessor.ApplyDelegationClaims` therefore **replaces** every
`role` claim on the issued identity with the intersection. This is pinned by
`tests/IdentityServices.UnitTests/Services/DelegationClaimCompositionTests.cs`.

**Empty intersection ⇒ a token with no roles.** This is a successful grant, not an error: the token is
issued, carries `act` and `sub` but no `role` claim, and every role-gated consumer therefore fails
closed. Keeping the failure at the authorization boundary (where it is diagnosable) is deliberate;
turning a role misconfiguration into an opaque token-endpoint error is not.

**`act` claim.** Carries the service account's `client_id` as a flat string (RFC 8693 models `act` as a
nested object; the flat form is what the consuming pipelines need — widening it later is a breaking
change for consumers). It is added unconditionally to `IssuedClaims`, the same mechanism that gets
`tenant_id` / `allowed_tenants` into tokens although neither appears in the `octoAPI` ApiResource's
user claims — its access-token destination comes from `OctoClaimsDestinations`, so **no blueprint
or resource-claim change is required** for it.

**Own grant-type URN — deliberately not the RFC 8693 token-exchange one.** The grant type is the
per-client opt-in surface (`AllowedGrantTypes` → grant-type permission), so a shared URN would also
share the opt-in — and the RFC 8693 URN already belongs to the cross-tenant exchange.
The only client carrying `urn:ietf:params:oauth:grant-type:token-exchange` today is
`octo-mcpServices-device`, a **public client with no secret** (`RequireClientSecret: false`, empty
`Secrets`) — under a shared URN that secretless client could mint delegated tokens. Separate URNs keep
the two capabilities as separate, individually auditable `AllowedGrantTypes` entries.

**Same tenant only (v1).** The tenant in `acr_values`, the `tenant_id` of the `subject_token` and the
tenant the request was wired to must all match (case-insensitively); any divergence is rejected with
`invalid_target`. Cross-tenant delegation (v2) would have to answer which tenant's role catalogue the
intersection is taken in and how the service account proves reach into the other tenant. To move a
user identity across tenants today, use the cross-tenant **token exchange** grant above.

**Client enablement.** The calling client must list
`urn:meshmakers:params:oauth:grant-type:on-behalf-of` in its `AllowedGrantTypes` —
`ClientPermissionsMapper` turns that into the custom-flow grant permission, and OpenIddict rejects
the request before the token controller runs otherwise. Seeding the actual pipeline service account (client,
secret and roles) is the service-account client work — the delegation grant ships the grant only.

**Refresh tokens are rejected, not merely discouraged.** A delegation request that carries
`offline_access` among its scopes is refused with `invalid_scope`, and the rejection is persisted
to the runtime event log as a delegation-failure audit entry. Delegated tokens are short-lived and re-minted from the still-valid user
token instead.

*Why it has to be a hard refusal.* The role intersection is computed **at issuance**, inside
`OnBehalfOfProcessor`. A later `grant_type=refresh_token` request rebuilds the access token from the
**stored principal** and, by design, never re-enters this processor — there is no `subject_token` to
re-validate and no hook to recompute anything. The intersection would therefore be frozen at first
issuance, and a role revoked on **either** side (service account or user) would keep working for the
refresh token's whole lifetime — exactly the authority creep the intersection exists to prevent. A
documented warning is not an invariant, so the grant enforces it by construction.

*Two layers enforce it.* The processor refuses an explicit `offline_access` request with an
explained `invalid_scope` (an unexplained missing `refresh_token` in the response would cost the
integrator an afternoon of guessing), and `HandleOnBehalfOfAsync` additionally removes the
`offline_access` scope from the issued principal, so OpenIddict never mints a refresh token even if a
future change lets the scope slip through. Relying instead on `AllowOfflineAccess=false` on every
delegating client would be a seeding convention, not an invariant — any operator can flip it back on.
Pinned by `tests/IdentityServices.UnitTests/Services/OnBehalfOfProcessorTests.cs`.

**Error mapping:**

| Condition | OAuth error |
|---|---|
| No authenticated client on the request | `invalid_client` |
| `offline_access` among the requested scopes | `invalid_scope` |
| Missing `subject_token`, wrong `subject_token_type`, missing `acr_values` | `invalid_request` |
| `subject_token` invalid/expired, or lacking `sub` / `tenant_id` | `invalid_grant` |
| Request tenant ≠ `acr_values` tenant, or `subject_token` tenant ≠ requested tenant | `invalid_target` |
| Service account not provisioned in the tenant | `invalid_client` |
| Subject does not resolve to a user in the tenant | `invalid_grant` |
| Empty role intersection | *no error* — token issued without `role` claims |

**Audit.** A delegation failure is persisted to the runtime event log by `IIdentityAuditService` as a
"Delegation Failure" entry carrying `{actorClientId, userSubjectId, tenantId, reason}`; success is
log-only, matching the audit behaviour of the other grants. (The Duende-era `DelegationSuccessEvent` /
`DelegationFailureEvent` pair and the `OctoEventSink` that expanded their structured fields were
removed with the OpenIddict migration.) A successful grant with **zero** effective roles is still
logged as a success carrying `effectiveRoleCount = 0`.

**Key files:**

| File | Purpose |
|---|---|
| `src/IdentityServerPersistence/Services/IDelegatedIdentityResolver.cs` | Result / denial-reason contract |
| `src/IdentityServerPersistence/Services/DelegatedIdentityResolver.cs` | The protocol-free intersection policy |
| `src/IdentityServices/Services/DelegationConstants.cs` | Grant URN, `act` claim type |
| `src/IdentityServices/OpenIddict/OnBehalfOfProcessor.cs` | Protocol adapter + `ApplyDelegationClaims` (role replacement) |
| `src/IdentityServices/Controllers/Protocol/TokenEndpointController.cs` | `HandleOnBehalfOfAsync` — issues the delegated principal |
| `src/IdentityServices/Middleware/OidcTenantResolutionMiddleware.cs` | `acr_values` → tenant for the new grant |

### CK Model Types

**OctoTenantIdentityProvider** (derives from IdentityProvider):
- `ParentTenantId` (String) — The tenant ID of the parent tenant

**ExternalTenantUserMapping** (derives from Entity):
- `SourceTenantId` (String) — The tenant where the user resides
- `SourceUserId` (String) — The user's RtId in the source tenant
- `SourceUserName` (String) — Display name
- `MappedRoleIds` (StringArray, optional) — Roles assigned in the child tenant

### Identity CK Model Installation

The Identity CK model and default roles are installed in **all** tenants (not just the system tenant). This ensures:
- Cross-tenant user mappings can be stored in any tenant
- Default roles are available for role mapping in every tenant

### Token Claims

Cross-tenant users receive a `home_tenant_id` claim in their tokens, indicating which tenant owns their actual user account.

#### Tenant Generation (`tenant_gen`)

Every access token that names a tenant in `tenant_id` also names the **generation** of that tenant in `tenant_gen`.
A tenant id can be used again: when tenant `X` is deleted and a new tenant `X` is created, an access token of the old
tenant would otherwise still pass every `tenant_id` check until it expires (security item).

| Aspect | Rule |
|---|---|
| Meaning | The creation cycle of the tenant in `tenant_id`. A new creation of the id gives a new value; a restore over the existing tenant keeps it. |
| Source | `TenantLifecycleRecord.CreatedUtc` of the tenant (`ITenantLifecycleStore.GetAsync`, system database; the tenant setup inserts the record when a creation cycle starts, the delete removes it once settled). Identity reads the store directly at issuance. |
| Format | Unix milliseconds as a decimal **string**, invariant culture, e.g. `"1763193600123"`. `CreatedUtc` is normalised to UTC (`Utc` as is, `Local` converted, `Unspecified` taken as UTC — the rule of `CkMethodTenantLifecycleGeneration` in octo-common-services) and truncated to the millisecond (never rounded). |
| Grants | All that issue an access token: authorization code, device code, refresh token, client credentials, RFC 8693 token exchange (OpenIddict issues it as the "issued token"), on-behalf-of, impersonation; a cross-tenant login or an exchange gets the generation of the target tenant in `tenant_id`. |
| Refresh | Read again from the lifecycle record at issuance, never copied from the stored principal. |
| Destination | Access token only — never the id token (also not for `AlwaysIncludeUserClaimsInIdToken` clients), never userinfo, never the principal stored in a code or refresh token (the stored grant has its own private claim, see *Grants of an earlier tenant* below). |
| No generation | No lifecycle record, or `CreatedUtc` unset (legacy tenants, a system tenant without a record): no claim, the token is issued. |
| Lookup failure | The token request fails with `server_error` (HTTP 5xx); no token is issued without the claim for a tenant that may have one. The read runs **before** OpenIddict redeems the authorization code, device code or refresh token, so the client can retry with the same value. The ERROR log names the tenant and the exception type, never a token or secret. |
| Cost | One lifecycle read per token request, and one per issued authorization code or approved device code (a failure there issues the grant without a generation instead of refusing); nothing on token validation. |

Implementation: `OctoTenantGenerationClaimHandler` (`src/IdentityServices/OpenIddict/`), three OpenIddict
`ProcessSignInContext` handlers:

- `Lookup` — token endpoint only, right after `ValidateSignInDemand` and before `RedeemTokenEntry`: reads the record for
  the `tenant_id` of the principal `TokenEndpointController` built, and refuses with `server_error` before anything is
  redeemed.
- `StampAccessToken` — after `PrepareAccessTokenPrincipal` (`RequireAccessTokenGenerated`): adds the claim to the
  access-token principal.
- `StampIssuedToken` — after `PrepareIssuedTokenPrincipal` (`RequireIssuedTokenGenerated`, issued token type access
  token): adds the claim to the token an RFC 8693 exchange issues. OpenIddict 7.6 sets `GenerateAccessToken=false` for an
  exchange, so a stamp on the access-token principal alone would miss it.

An exchange that requests another token type (refresh or id token) issues no access token and is not looked up.

Tests:

- `OctoTenantGenerationClaimHandlerTests` (unit): value and precision, handler order against OpenIddict, every grant
  type incl. the issued-token path, destination, refresh, no claim, failure before redemption.
- `TenantGenerationClaimHttpTests` (real token endpoint): client credentials, authorization code + refresh, device code,
  id token, userinfo, read counts, no record, failure, and a failed read that leaves the authorization code valid for
  the retry. The record is arranged with `Helpers/TestTenantLifecycleStore`.
- `ImpersonationHttpGoldenTests.Impersonation_AccessTokenCarriesTheTenantGeneration` and
  `CrossTenantSecondFactorTests.TokenExchange_ExchangedAccessToken_CarriesTheGenerationOfTheTargetTenant` (a real
  exchange into a child tenant).
- On-behalf-of and cross-tenant login use the same handlers; their cases are unit tests.

#### Grants of an earlier tenant

`tenant_gen` is read fresh at issuance, so without a further check an old credential turned into a new token stamped
with the **new** generation: a token-exchange or on-behalf-of `subject_token`, or a refresh token, authorization code or
device code, issued for tenant `X` before `X` was deleted and created again, would have bought an access token that
resource services accept. Identity therefore checks the generation of the credential itself before it issues anything.

| Grant | Generation checked | Against | On refusal |
|---|---|---|---|
| RFC 8693 token exchange | `tenant_gen` of the `subject_token` | current generation of the subject token's `tenant_id` (the source tenant) | `invalid_grant`, before the shadow user is looked up or created; failure audit event |
| On-behalf-of (also through an actor, `requested_client_id`) | `tenant_gen` of the `subject_token` | current generation of its `tenant_id` | `invalid_grant`, before the actor check and the role resolution; delegation failure audit event |
| Refresh token, authorization code, device code | the private claim `octo_grant_tenant_gen` of the stored grant | current generation of the stored `tenant_id` | `invalid_grant`, before any user lookup and before OpenIddict redeems the grant: a refused refresh token is not rotated, a refused code stays as it is |

- **Stored grants carry the generation.** Refresh tokens, authorization codes and device codes issued from this version
  on store the generation read at issuance as the private claim `octo_grant_tenant_gen`
  (`OctoClaimTypes.GrantTenantGeneration`) of their (encrypted) principal. It has no destination: never an access
  token, id token or userinfo claim. Stamped by `OctoTenantGenerationClaimHandler.StampAuthorizationCode`,
  `StampRefreshToken` and `StampDeviceCode` (after `PrepareAuthorizationCodePrincipal`, `PrepareRefreshTokenPrincipal`,
  `PrepareDeviceCodePrincipal`); the device authorization request (no user, no tenant) stores none, the end-user
  verification that approves the code does. Issuing a code reads the lifecycle record once; when it cannot be read the
  code is issued without a generation (WARN log) instead of failing the sign-in, and counts as `missing` on redemption.
- **One option for resource services and identity.** The check is the evaluator of octo-common-services (
  `ITenantGenerationCheck`, `octo-common-services/docs/tenant-generation-check.md`) behind `IGrantTenantGenerationGuard`
  (`src/IdentityServices/OpenIddict/GrantTenantGenerationGuard.cs`), with the same option
  `TenantAuthorization:TenantGenerationEnforcement` (`Disabled` / `LogOnly` / `Enforce`, default `LogOnly`), the same
  30 s cache (invalidated by the tenant events) and the same metric.

| Mode | `match` | `mismatch` | `missing` | `not_checked` | `lookup_failed` |
|---|---|---|---|---|---|
| `Disabled` | no check, no metric | | | | |
| `LogOnly` (default) | allowed | allowed, WARN log (rate-limited), counted | allowed, counted | allowed | allowed, counted |
| `Enforce` | allowed | `invalid_grant` | `invalid_grant` | allowed | `server_error` |

- **Not checked:** the system tenant (`System:SystemTenantId`, which carries `tenant_gen` locally) is never refused;
  a tenant without lifecycle record or `CreatedUtc` is `not_checked` and allowed.
- **Missing:** subject tokens issued earlier and refresh tokens, codes and device codes issued before this version
  carry no generation. In `LogOnly` they keep working (counted as `missing`); in `Enforce` they are refused, so their users
  sign in again. A refresh in `LogOnly` stores the current generation on the rotated refresh token, so active sessions
  migrate by themselves.
- **A mismatch is not laundered in `LogOnly`:** a refresh token whose stored generation is a `mismatch` is let through in
  `LogOnly`, but the rotated refresh token keeps the **old** value (transaction property set by `TokenEndpointController`),
  so it is refused as soon as the environment enforces. A `missing` value is migrated to the current generation instead
  (above): it cannot be told apart from a grant of the same tenant issued before this version. Residual risk, accepted: a
  refresh token from before this version that belongs to an earlier tenant (only possible when an old dump is restored into
  the recreated tenant; a plain delete drops the token entries with the database) becomes valid once it is refreshed in
  `LogOnly`.
- **Metric:** `octo.tenant_auth.generation_checks` on meter `Meshmakers.Octo.TenantAuthorization` with `transport=grant`
  and `grant_type` = `token_exchange`, `on_behalf_of`, `refresh_token`, `authorization_code` or `device_code`;
  `client_id` is the client the checked token or grant was issued to (the subject token's `client_id`, the redeeming
  client for stored grants). Never tenant, user, `sub`, `tenant_gen` or a token value. The response
  (`error_description`) names no tenant and no value.
- **Before `Enforce`:** identity must run this version on the environment first. The gate of an environment
  must also account for the longest refresh-token lifetime: `missing` with `transport=grant` and
  `grant_type=refresh_token` must reach zero, or the switch accepts that users with older refresh tokens sign in again.

Tests: `GrantTenantGenerationGuardTests` (unit, real evaluator: match, mismatch, missing in `LogOnly` / `Enforce`, not
checked, system tenant, lookup failure per grant type, metric labels; token exchange and on-behalf-of with genuinely
signed subject tokens, incl. the actor variant and a numeric `tenant_gen`), `OctoTenantGenerationGrantStampTests`
(stamp order, private claim, carry-over, failure), `GrantTenantGenerationHttpTests` (real token endpoint, a recreated
tenant: refresh token and code refused and not redeemed, fresh sign-in works, missing in `Enforce` / `LogOnly`,
`LogOnly` counted and the rotated refresh token keeps the old value, token exchange refused without a shadow user and
allowed in `LogOnly`).

#### Identity's own API: the tenant check runs on bearer tokens

`TenantAuthorizationMiddleware` (octo-common-services) only checks a principal whose `Identity.AuthenticationType` is
`Bearer`, which keeps cookie principals out. The label comes from `TokenValidationParameters.AuthenticationType`, and the
JWT bearer handler leaves the framework default `AuthenticationTypes.Federation` unless the host sets it. Identity did
not, so the route-tenant check and the `tenant_gen` check (`transport=http`) never ran on a bearer call of identity's
tenant API; foreign tokens were stopped only by the role and own-tenant requirements of that API.
`ConfigureJwtBearerOptions` now sets the label to `Bearer` (as octo-mcp-service does).

Identity keeps the library defaults, `UserTokenEnforcement=Enforce` and `ServiceTokenEnforcement=Enforce`: a user or
service token issued for another tenant is answered 403 on a tenant route of identity (allow-list
`TenantAuthorization:CrossTenantServiceClientIds` and endpoints marked `IAllowParentTenantAdministration` as in every
service). The identity API tests already assumed this: the test host labels its bearer principals `Bearer`
(`TestAuthHandler.RealBearerPrincipalHeader`, e.g. `SourceUserLookupTests.TokenOfAnotherTenant_IsRefused`). Fallback per
environment: `OCTO_TENANTAUTHORIZATION__USERTOKENENFORCEMENT=LogOnly` / `OCTO_TENANTAUTHORIZATION__SERVICETOKENENFORCEMENT=LogOnly`
(only logs "would be denied"). `TenantGenerationEnforcement` keeps its own default (`LogOnly`). Tests:
`GrantTenantGenerationGuardTests.JwtBearer_LabelsTheIdentityBearer_SoTheTenantAuthorizationMiddlewareChecksIt`,
`GrantTenantGenerationHttpTests.IdentityRunsTheUserAndServiceTokenTenantCheckWithTheLibraryDefaults_AndTheConfigurationCanLowerIt`.

**Consumers.** Resource services compare `tenant_gen` with the current generation of the tenant from that version on
(`TenantAuthorizationMiddleware` and the CK method caller rule in octo-common-services, option
`TenantAuthorization:TenantGenerationEnforcement`, first released in `LogOnly`). Identity must be rolled out first:
tokens issued before carry no claim and are counted as `missing` until they expire.

### Tenant-Aware Login Redirects

When `/connect/authorize` determines the user isn't authenticated (or consent is required), the passthrough `AuthorizeController` (`Controllers/Protocol/`) issues the login/consent redirect **directly with the correct tenant prefix**, e.g. `/{tenantId}/login?ReturnUrl=...`. The tenant comes from `acr_values=tenant:{tenantId}` (resolved by `OidcTenantResolutionMiddleware`).

The former `TenantLoginRedirectMiddleware` — which intercepted Duende IdentityServer's hard-coded 302 redirects to `/{systemTenantId}/login` and rewrote the tenant prefix — was **deleted** in the OpenIddict migration: since the redirects are now built by our own controller, there is nothing to rewrite.

**Without `acr_values`:** The `OidcTenantResolutionMiddleware` redirects to `/tenant-discovery?returnUrl={authorizeUrl}` where the user can enter their email/username to discover their tenant. After tenant selection, the flow restarts with `acr_values` appended. A `octo_last_tenant` cookie shortcuts this on repeat visits.

**Configuration:** The system tenant ID comes from `IOptions<OctoSystemConfiguration>`. A server-side redirect in `Program.cs` routes the root path `/` to `/{systemTenantId}/login`.

### Auto-Creation of OctoTenantIdentityProvider

When a child tenant has a `ParentTenantId` set on its `RtTenant` record, the `RtOctoTenantIdentityProvider` is automatically created:

- **New tenants**: During `SetupTenantAsync`, after CK model import and role creation
- **Existing tenants**: Via the `OctoTenantIdentityProviderMigration` (migration version 8→9)

Both mechanisms are idempotent — they check for an existing provider before creating one.

## Per-Tenant Identity Data Provisioning

### Problem

The identity service resolves clients, API scopes, API resources, and identity resources from the **current tenant's database**. When a user accesses a child tenant (e.g., `meshtest`), the OAuth flow calls `/{tenantId}/connect/authorize` which looks up the client in that tenant's MongoDB. If the client doesn't exist there, the flow fails.

### Solution

Identity data is automatically provisioned to **all tenants** (not just the system tenant) during service startup:

**Identity Service** (`DefaultConfigurationCreatorService`):
- Creates identity resources (`openid`, `profile`, `email`, `role`), API scopes, API resources, and clients (`octo-cli`, swagger, `octo-data-refinery-studio`) directly in each child tenant's database during `SetupTenantAsync`
- Uses the child tenant's repository for direct writes (not via the message bus)

**Other Services** (Asset Repository, Communication Controller, Bot, Reporting):
- Send their client, scope, and resource definitions to the Identity Service via `CreateIdentityDataCommandRequest` messages on the Distribution Event Hub
- The `DefaultConfigurationCreatorServiceStandardized` base class sends these messages for **every tenant** during startup
- The `CreateIdentityDataCommandRequestConsumer` in the Identity Service creates the data in the correct tenant's database

### Data Created Per Tenant

| Entity Type | Created By | Examples |
|-------------|-----------|----------|
| Identity Resources | Identity Service | `openid`, `profile`, `email`, `role` |
| Identity API Scopes | Identity Service | `identityAPI.full_access`, `identityAPI.read_only` |
| Identity Clients | Identity Service | `octo-cli`, `octo-idenityServices-swagger`, `octo-data-refinery-studio`* |
| Asset Repo Clients | Asset Repository Service | `octo-assetRepositoryServices`, swagger client |
| Communication Clients | Communication Controller | swagger client |
| Bot Clients | Bot Service | `octo-botServices`, swagger client |
| Reporting Clients | Reporting Service | `octo-reportingServices`, swagger client |

*\* Only provisioned when `RefineryStudioUrl` is configured in `OctoIdentityServicesOptions`.*

### Refinery Studio Client

The `octo-data-refinery-studio` client is a public SPA (no client secret) using Authorization Code + PKCE. Unlike other service clients, the Refinery Studio has no .NET backend that auto-provisions itself. The identity service provisions this client directly when `RefineryStudioUrl` is configured:

- **Environment variable**: `OCTO_IDENTITY__RefineryStudioUrl=https://studio.example.com`
- **Grant type**: Authorization Code with PKCE
- **Scopes**: `openid`, `profile`, `email`, `role`, `assetSystemAPI.full_access`, `identityAPI.full_access`, `botAPI.full_access`, `communicationSystemAPI.full_access`, `communicationTenantAPI.full_access`, `reportingSystemAPI.full_access`, `reportingTenantAPI.full_access`
- **Offline access**: Enabled (refresh tokens)
- **Front-channel logout**: `{RefineryStudioUrl}/logout/callback`

### Version Tracking

- **System tenant**: Uses a configuration version key to avoid re-sending data on every restart
- **Child tenants**: Always ensures data exists (the consumer is idempotent — creates if missing, replaces if existing)

## Per-Tenant Cookie Scoping

### Problem

Without cookie scoping, all tenants share a single `Identity.Application` auth cookie at path `/`. When a user logs into tenant "acme", the cookie is sent for all tenant routes. Navigating to `/octosystem/manage` sends the same cookie, but `UserManager` looks up the user in octosystem's database — user not found — 404.

### Solution: TenantCookieManager

A custom `ICookieManager` (`src/IdentityServices/Cookies/TenantCookieManager.cs`) wraps `ChunkingCookieManager` and appends `.{tenantId}` (lowercased) to scoped cookie names based on `HttpContext.Items["tenantId"]`.

Cookie schemes are defined in `OctoAuthSchemes` (`src/Authentication/`): `Identity.Application` (the tenant-scoped session cookie) and `Identity.External` (external-login handshake). The Duende-era `idsrv` / `idsrv.session` / `idsrv.external` cookies **no longer exist** since the OpenIddict migration.

**Scoped cookies** (tenant suffix added):
- `.AspNetCore.Identity.Application` → `.AspNetCore.Identity.Application.acme`

**Global cookies** (unchanged):
- `Identity.External` — written at `/signin-google` (no tenant in URL)
- `Identity.TwoFactorUserId`, `Identity.TwoFactorRememberMe` — short-lived, single login flow

### Server-Side Session Tickets

Auth cookies carry only a short **server-side session key** (hundreds of bytes) rather than the full encrypted ticket (~3 KB per tenant). The ticket itself is stored server-side in MongoDB per tenant via the CK runtime (`RtServerSideSession`). This was introduced to fix cookie-bloat on OAuth loopback-callback servers (e.g., the CLI device-auth flow and backend OIDC clients) that rejected responses containing several large per-tenant cookies.

Since the OpenIddict migration, the store is `OctoTicketStore : ITicketStore` (`src/IdentityServices/OpenIddict/`) — standard ASP.NET Core machinery. It persists data-protected tickets in the same per-tenant `RtServerSideSession` CK type (new serialization; the Duende `ServerSideSessionStore` was deleted). The `sid` claim is stamped at session creation. Expired sessions are swept by `TokenCleanupHostService` (system tenant + all child tenants).

`TenantCookieManager` naming convention (`.AspNetCore.Identity.Application.{tenantId}`) is **unchanged** — browsers and clients see the same cookie name as before.

Session lifetime is controlled by `ExpireTimeSpan = 7 days` sliding on `ConfigureApplicationCookie`. Both the browser cookie and the server-side record share this window, so sliding expiry (activity extends the session) behaves identically to the old full-ticket approach from a user perspective. Logout and inactivity expiry semantics are unchanged: explicit logout removes the session record immediately; an expired record is treated as missing on the next request, causing re-authentication.

### OIDC Endpoint Tenant Resolution

OIDC endpoints (`/connect/*`) don't include a `{tenantId}` route segment. The `OidcTenantResolutionMiddleware` resolves the tenant before authentication:

| Endpoint | Tenant Source |
|----------|--------------|
| `/connect/par` | `acr_values=tenant:{tenantId}` from form body (RFC 9126 Pushed Authorization Request); marks the returned `request_uri` with the tenant (`urn:ietf:params:oauth:request_uri:{tenantId}:{reference}`), or with the discovery scope of a scope-only PAR (`…:tenant_scope.{scopeTenantId}:{reference}`) |
| `/connect/authorize` | Tenant marker of `request_uri` (stripped before OpenIddict reads the query); fallback `acr_values=tenant:{tenantId}` from query string; marks the issued `code` with the tenant in redirects (`response_mode=query`/`fragment`) and in 200 HTML responses (`response_mode=form_post`) |
| `/connect/token` (authorization_code) | Tenant marker of the code (`{tenantId}:{code}`), stripped before OpenIddict reads the form; an unmarked code (issued earlier) uses the system tenant |
| `/connect/token` (refresh_token) | Tenant marker of the refresh token (wins over `acr_values`), stripped before OpenIddict reads the form; an unmarked token (issued earlier) uses `acr_values=tenant:{tenantId}`, else the system tenant. Every token response that carries a refresh token marks it with the tenant |
| `/connect/token` (device_code) | Tenant marker of the device code (`{tenantId}:{code}`, `OidcTenantMarker`), stripped before OpenIddict reads the form; fallback `acr_values=tenant:{tenantId}`, else system tenant. No in-process state |
| `/connect/token` (client_credentials, token exchange) | `acr_values=tenant:{tenantId}` from form body — **required**; without it the client lookup falls back to the system tenant, so tenant-registered clients fail with `invalid_client`, and a **mirrored** client id is refused outright with `invalid_request` (see below) |
| `/connect/deviceauthorization` | `acr_values=tenant:{tenantId}` from the form body; marks the returned `device_code` with the tenant and rewrites `verification_uri` to the SPA page `/{tenantId}/device` (with `?userCode=`); nothing is stored |
| `/connect/deviceverification` | Tenant hint `acr_values=tenant:{tenantId}` the device page sends (query on GET, form body on POST); without it the system tenant. The user code is validated in that tenant's token store only |
| `/connect/endsession` | `id_token_hint` JWT payload → `tenant_id` claim; fallback to `acr_values` |
| `/connect/revocation`, `/connect/introspect` | Tenant marker of the `token` form field (a refresh token), stripped before OpenIddict reads the form; else the bearer token's `tenant_id` claim |
| `/connect/userinfo` | Bearer token's `tenant_id` claim |

**Safe with several replicas and across restarts.** The middleware holds **no process-local state**.
Every value a later request sends back — device code, authorization code, refresh token, PAR `request_uri` — carries
its tenant (`OidcTenantMarker`): the middleware adds the marker on the response that hands the value to the client and
removes it from the request before OpenIddict reads it, so OpenIddict only ever sees its own values. Any replica, and a
restarted process, resolves the tenant from the request alone. Previously authorization codes, refresh tokens and PAR
`request_uri`s were mapped to their tenant in a static in-process dictionary; with two replicas the token request of an
app whose OIDC client lives in a sub-tenant often landed on the replica without the entry, the client was looked up in
the system tenant and the request failed with `401 invalid_client` (login loop back to tenant discovery, test-2,
2026-11-12).

- **Why the marker is not signed.** It only selects the tenant OpenIddict works in, so a changed marker fails closed in
  one of two ways. When the client does not exist in the tenant named by the marker, or does not authenticate there (a
  confidential client of the same id with another secret), a code or refresh token is answered with `invalid_client`
  (401): client authentication runs against the marker's tenant and fails before the grant is looked up. When the client
  authenticates there, the answer is `invalid_grant` (or `invalid_request` for a `request_uri`), like any unknown value:
  codes, refresh tokens and PAR request tokens are persisted per tenant (`RtOAuthToken`), and the marker's tenant store
  does not hold the value. A value can never resolve to another tenant.
- **Why not look the token up in the stores.** Codes and refresh tokens are encrypted, self-contained tokens; their store
  id is only readable after decryption, so the tenant would have to be found by scanning every tenant database. A shared
  collection was not needed either — every key can be carried by the value itself.
- **Clean-up.** Nothing extra is stored: the tenant lives exactly as long as the value. Codes, refresh tokens and request
  tokens are pruned by `TokenCleanupHostService` as before.
- **Clients.** Codes, refresh tokens and `request_uri`s are opaque to clients (RFC 6749, RFC 9126); Studio, apps,
  octo-cli/octo-sdk and services pass them back unchanged. The `request_uri` stays a `urn:ietf:params:oauth:request_uri:`
  URN. Clients without `acr_values` on refresh (octo-sdk without a configured tenant, services) now keep their session on
  any replica and after a restart.
- **Values issued before the marker** carry no marker and keep the old fallback: `acr_values` where the grant honours it,
  otherwise the system tenant (a value of another tenant is unknown there and rejected).
- **Rollout and rollback.** Pods older than the marker do not understand the marker: a marked code, refresh token or
  `request_uri` sent to an old pod fails. A code or refresh token fails in the two ways of a changed marker:
  `invalid_client` (401) when the client does not exist or does not authenticate in the tenant the old pod falls back to
  (`acr_values` where the grant honours it, otherwise the system tenant), because client authentication fails there
  first, and `invalid_grant` when it authenticates there, because that tenant's store does not hold the marked value. A
  marked `request_uri` names no tenant the old pod can read, so it sends the browser to tenant discovery first and
  answers `invalid_request` once a tenant is chosen. Deploy this version with a single replica and the `Recreate`
  strategy first, so old and new pods never serve side by side; enable several replicas (or `RollingUpdate`) only after
  every pod runs this version. A rollback below this version makes the refresh tokens issued since the update unusable;
  those users sign in again (accepted). Previously every restart dropped the in-memory map anyway, so sub-tenant flows
  already broke on every rollout.
- **Pushed Authorization Request (PAR, RFC 9126).** The client POSTs the authorization parameters (including
  `acr_values=tenant:{tenantId}`) to `/connect/par` and gets a `request_uri`; the follow-up `/connect/authorize` carries
  only `request_uri`. PAR is used automatically by `Microsoft.AspNetCore.Authentication.OpenIdConnect` (.NET 9+) because
  OpenIddict advertises `pushed_authorization_request_endpoint`. The discovery redirect and the login/consent
  continuation URLs of `AuthorizeController` keep the marked `request_uri` (the query as the client sent it,
  `OidcTenantResolutionMiddleware.ContinuationQueryString`), so the authorize call after the login resolves the tenant
  on any replica; only OpenIddict sees the unmarked value.
- **`response_mode=fragment`**: the code in the fragment is marked; a `code` query parameter of the registered redirect
  URI is left alone.
- **`response_mode=form_post`** (server-side OIDC clients such as the Asset Repository GraphQL Playground): the code is
  marked in the hidden `<input name='code'>` field.
- Tests: `OidcTenantResolutionReplicaTests` (two hosts over one database and a host restart: authorization code issued on
  A and redeemed on B for a sub-tenant client; PAR created on A and used on B, also through the login continuation; refresh without `acr_values` after a
  restart; changed markers rejected; revocation of a marked refresh token; no static state in the middleware),
  `DeviceFlowReplicaTests`, `OidcTenantMarkerTests`, `OidcTenantResolutionMiddlewareTests`.

The middleware runs after routing, before the OpenIddict endpoints handle the request:

```
UseRouting()
→ inline middleware (re-resolve tenant from route values)
→ UseOidcTenantResolution()
→ authentication / OpenIddict server endpoints (passthrough protocol controllers)
```

### tenant_id Claim

`OctoTokenClaimsService` (`src/IdentityServices/OpenIddict/`) adds a `tenant_id` claim to identity tokens. This claim is used by `OidcTenantResolutionMiddleware` to extract the tenant from `id_token_hint` during logout (`/connect/endsession`).

### OIDC Session Management (check_session_iframe)

Logout propagation to other tabs and SPAs works via OIDC Session Management (Duende parity —
OpenIddict has no built-in support): the server-side session issues a browser-readable
`idsrv.session[.tenant]` cookie (`SessionCheckCookie`, managed by `OctoTicketStore`), authorize
responses carry a `session_state` hash (`OctoSessionStateHandler`), and RPs poll the
`/connect/checksession` iframe (`CheckSessionController`), which recomputes the hash from the
cookie. A logout deletes the cookie, the iframe answers `changed`, and polling clients
(angular-oauth2-oidc with `sessionChecksEnabled: true`) end their session. The hash formula in
handler and iframe script must stay in sync.

### Claim Destinations

`OctoClaimsDestinations.ForClient(bool alwaysIncludeUserClaimsInIdToken)` decides which claims flow into the access token vs. the id token. For clients with `AlwaysIncludeUserClaimsInIdToken = true` (e.g. Refinery Studio), the user claims (`role`, `tenant_id`, `allowed_tenants`, `home_tenant_id`, `name`, `preferred_username`, `email`, `family_name`, `given_name`) are additionally emitted into the id token — SPAs based on angular-oauth2-oidc read the user identity from id-token claims and enter a login redirect loop if they are missing.

**Client-credentials tokens.** The `tenant_id` claim has a single producer, the user claims
path, which a `client_credentials` token never reaches because it has no subject — so such a token
carried no `tenant_id` at all, which is why the backend tenant gates skipped them entirely, letting
any client-credentials client of this authority address any tenant.
`ClientCredentialsTenantProcessor` (`IdentityServices/OpenIddict/`) now decides the issuing tenant and
`TokenEndpointController.HandleClientCredentialsAsync` stamps it onto the issued identity: the tenant
from `acr_values=tenant:{tenantId}` when present, otherwise the system tenant (the directory the
client store actually resolved the client from). It is stamped before the roles, so a client without
roles gets it too, and `OctoClaimsDestinations` routes it into the **access** token. Pinned on the
wire by the golden baseline (`client-credentials-access-token.json`). Consumers narrow their exemption
behind `TenantAuthorizationOptions.ServiceTokenEnforcement` in octo-common-services — default
`Enforce`, i.e. a service token addressing a foreign tenant is answered with 403.
Setting `LogOnly` restores the migration behaviour: unchanged request outcomes plus an audit line
per foreign-tenant access.

**Ambiguous tenant binding is refused, not guessed.** The "otherwise the system tenant"
half of the rule above rested on the idea that the directory which resolved the client is also the
tenant the client belongs to. Client mirroring breaks that: `AutoProvisionInChildTenants` provisions
the **same** `ClientId` with the **same** secret into every child tenant, so for a mirrored client id
"found in the system tenant" says nothing about where the caller belongs — a caller holding a child
tenant's credentials could omit `acr_values` and receive a system-tenant token, making every
"is the caller in the system tenant" gate satisfiable with a service token.

`ClientCredentialsTenantProcessor` therefore decides the binding **server-side** before any claim is
composed, from state the caller cannot influence:

| Signal | Source | Verdict |
|---|---|---|
| `RtClient.AutoProvisionInChildTenants` | the resolved client record | ambiguous — declared fleet credential |
| `RtClient.ProvisionedByParentTenantId` | the resolved client record | ambiguous — the record *is* a mirror |
| `RtClientMirror` rows for the client id | system tenant | ambiguous — mirrors already materialized |
| none of the above | — | unambiguous — system tenant stamped, as before |

An ambiguous request is answered with `invalid_request` and the description
*"acr_values=tenant:{tenantId} is required for this client: its client id exists in more than one
tenant, so the issuing tenant cannot be determined from the request."*, and is audited as a
"Client Credentials Tenant Ambiguity" entry which `IIdentityAuditService` persists to the runtime
event log (carrying the client id and the machine-readable reason). A failure of the mirror lookup itself **fails
closed** — falling back to "system" there would reopen the hole. The probe runs only on the
no-`acr_values` path, so callers that name their tenant (mesh adapter, AI services, octo-cli, the
token-exchange and on-behalf-of grants) are untouched, as are unmirrored clients that omit it.

⚠️ **Residual risk.** A mirror shares the parent's secret, so whoever holds a mirror's credentials
also holds the parent's and can request the system tenant *explicitly*. No check at the token
endpoint can tell those callers apart; the credential is instance-wide by construction of the
mirroring feature. The processor logs a warning whenever a mirroring source obtains a system-tenant
token, and system-route authorization must not treat `tenant_id == systemTenant` on a
client-credentials token as proof of provenance on its own. A real fix requires per-tenant mirror
secrets — **started with per-tenant mirror secrets, see below; still open.**

### Per-Tenant Mirror Secrets — step 1 of 2

Every mirror of a **confidential** parent client now additionally carries its **own** generated
secret, marked `Description = "octo:mirror-own-secret"`. Possession of it proves exactly one tenant,
which is what the residual risk above needs. Public clients — which is every mirrored client in the
shipped `System.Identity.Bootstrap` seed, plus every `octo-dcr-*` registration — are mirrored
unchanged and get no secret.

**Distribution.** Stored secrets are SHA-256 hashed and unrecoverable, so a secret that is never
handed out is a credential nobody can use. It is therefore issued on demand and returned exactly
once:

```
POST {parentTenantId}/v1/clients/{clientId}/mirrors/{childTenantId}/secret
→ 200 { "clientId": "...", "childTenantId": "...", "secret": "<plaintext, shown once>" }
→ 400 the parent client is public — nothing to issue
→ 404 no mirror is tracked for that pair
```

Requires `IdentityApiFullAccess` in the **parent** tenant. Calling it again rotates and retires the
previous value. Parent → child is legitimate delegation; the escalation being closed is the opposite
direction. Nothing recoverable is persisted, and no endpoint reads a mirror secret back.

🔴 **The own secret is preserved** across re-provisioning and across parent-side secret rotation.
Both paths rewrite the mirror from the parent's state, so without preservation every service restart
would silently invalidate every per-tenant credential issued so far.

⚠️ **The gap is not closed yet.** The inherited copy of the parent secret is *still accepted*,
because live fleet credentials authenticate with it against child tenants today — `ci-deploy` /
`ci-deploy-{cluster}` (the workload-deployment pipeline, one Vault credential pair per cluster),
`octo-ai-adapter` (`McpTokenIssuer`) and `claude-agent`. Removing it in the same step would break
every workload rollout on every cluster. **Until the follow-up step removes the inherited secret,
`tenant_id == systemTenant` on a client-credentials token remains unproven and system-route authorization stays
blocked.** The migration sequence and the open end-state decision are in
`docs/CONCEPT-PER-TENANT-MIRROR-SECRETS.md`.

Tests: `tests/IdentityServerPersistence.UnitTests/Services/ClientMirrorOwnSecretTests.cs` (own secret
distinct from the parent's, public client untouched, preservation across re-provisioning and parent
rotation, no sibling-tenant secret leak, no secret in the rendered log output, and an explicit
assertion that the inherited secret is *still* there),
`ClientMirrorSecretsTests.cs` (hash convention pinned against published SHA-256 digests — a
divergence would store rotated secrets in a shape the token endpoint cannot match) and
`tests/IdentityServices.IntegrationTests/Persistence/ClientMirrorProvisioningIntegrationTests.cs`
(the same over real MongoDB, plus rotation retiring the previous value).

**Integrator note.** If a `client_credentials` request that used to work now returns
`invalid_request`, add `acr_values=tenant:{tenantId}` to the token request — for example:

```bash
curl -s https://connect.example.com/connect/token \
  -d grant_type=client_credentials \
  -d client_id=<client-id> \
  -d client_secret=<secret> \
  -d scope=octo_api \
  -d acr_values=tenant:<tenantId>
```

### Client Mirroring — What It Is For, and What a Mirrored Credential Proves

Mirroring (`AutoProvisionInChildTenants`) is a **deliberate design property, not a defect**. A client
is described **once**, in one tenant, and thereby made available to that tenant's children.
Maintaining the same client per tenant instead would be a substantial configuration burden — every
redirect URI, scope, grant type and lifetime, repeated and kept in step across every tenant on the
instance, with a new tenant silently missing whatever was forgotten.

**Today it is used for OAuth clients — the interactive ones — not for authentication.** Every
client that carries the flag in the shipped `System.Identity.Bootstrap` seed
(`octo-data-refinery-studio`, `octo-cli`, the three Swagger clients, `octo-mcpServices-device`) and
every `octo-dcr-*` dynamic registration is a **public client with no secret at all**. What mirroring
distributes for them is a *login surface* — where users may sign in and where they get redirected
back to — not a credential. None of them can obtain a `client_credentials` token.

**Roles are not mirrored.** `ClientMirrorProvisioningService` copies `RtClient` *attributes*; it
touches no `AssignedRole` edge and no group membership. A mirrored client therefore arrives in the
child tenant **authenticated but without any rights**, until somebody grants it roles *there*
(`PUT {tenantId}/v1/clients/{clientId}/roles/{roleName}`, or `octo-cli AddClientToRole`; only with built-in
roles the granting administrator holds). That is the
real boundary downwards, and it is the one to reason about: the mirror can prove who it is, and can
do nothing until the child tenant says what it may do.

🔴 **What a mirrored credential does *not* prove, while the inherited secret is still accepted.**
A confidential mirror carries both the copy of its parent's secret and (since per-tenant mirror secrets) one of its
own. As long as the inherited copy is valid, holding a *child's* credentials is indistinguishable
from holding the *parent's* — so **a `tenant_id` claim on a client-credentials token does not
establish which tenant the caller came from.** It records which tenant the token was *issued for*,
not which tenant the caller belongs to.

Consequences for anyone writing authorization:

- **Do not authorize on the tenant claim of a service token.** In particular, `tenant_id ==
  systemTenant` is not proof of system-tenant provenance — that is why the system-route hardening
  (**system-route authorization**) is blocked on this and must not be built on the claim alone.
- **Authorize service tokens on roles instead** — the roles assigned to that client **in the tenant
  being addressed**. Those are per-tenant by construction (they are not mirrored, see above), so they
  say what this caller may do *here*, which is the question authorization actually asks.
- The claim remains correct and useful for *routing* and for the tenant gate's "is this token even
  addressed at this tenant" check. It is provenance that it cannot carry.

This is measured, not assumed: **The mirror-secret telemetry** records which of the two secrets each caller actually
uses (below). Once the inherited copy is gone, the tenant claim on a client-credentials token becomes
provenance and system-route authorization unblocks.

### Mirror Reconciliation: a Removed Parent Secret Reaches Every Mirror

A mirror holds copies of the parent client's secrets. The copy after a parent change (REST secret endpoints,
`Client.AddSecret` / `Client.RemoveSecret`, client update) runs after the parent write committed and is best effort:
if it fails (child database unreachable, timeout, crash), the removed secret stays valid in the child tenants. Before
Previously only the next identity start repaired that.

Every identity replica now runs a reconciliation every `Identity:ClientMirrorReconciliationInterval` seconds
(default 300, `docs/configuration.md`): for every tracked mirror it reads the child mirror, then the parent client,
and rewrites the mirror when any client attribute differs (secrets including their expiry and the mirror's own
secret, claims, flags, lifetimes, URIs). A mirror whose parent client is missing in two consecutive passes is
removed; a missing mirror is re-created only while its tracking row exists. Every writer of a mirror (immediate
sync, start-up provisioning, mirror secret rotation, the reconciliation on every replica) writes with the version it
read and retries on a conflict, so a newer write always wins and a slow pass never restores a removed secret or a
superseded mirror secret. Mirrors also copy the expiry of a
parent secret now, so an expired parent secret is expired in the child tenants too.

Bound: a parent secret that was removed, added, rotated or expired is accepted or refused in every reachable child
tenant like in the parent within about one interval. No secret value or hash is logged; the meter
`Meshmakers.Octo.Identity` counts reconciled mirrors (`identity.client_mirror.reconciled`).

### Which Mirror Secret Was Used? — step 3 of the migration

Step 4 — dropping the inherited secret from every mirror — is only defensible once it is *known* that
nobody authenticates with it any more, and earlier split the secrets there was nothing to tell
apart. `MirrorSecretUsageTelemetry` (`IdentityServices/OpenIddict/`) is that measurement.

**Where it hangs.** Under Duende this decorated `ISecretsListValidator`, the one service that saw the
presented credential and the client's whole secret list together. OpenIddict has no such service:
client authentication runs through `OpenIddictApplicationManager.ValidateClientSecretAsync`, so
`OctoApplicationManager` is now that place — it already owns the legacy-hash comparison and is the
only code that knows *which* stored `RtSecretRecord` matched. It calls the telemetry after the match;
nothing is accepted or rejected that would not have been before, and a failed authentication is
silent. The classification is then the marker on the matched record: `octo:mirror-own-secret` means
the caller holds the mirror's own secret, anything else means it matched an inherited one.

🔴 **The move came with a fix that is load-bearing on its own.** OpenIddict's application model
carries exactly **one** client secret, and `OpenIddictApplicationStore.GetClientSecretAsync` can only
project the *first* stored record. Duende validated against the whole list.
`OctoApplicationManager.ValidateClientSecretAsync(RtClient, secret, ct)` therefore iterates the stored
records itself — without it, whichever of a mirror's two secrets happened to be second would silently
stop authenticating, and which one that is depends on list order. The same applies to any client
mid-rotation.

Cost on the authentication hot path is bounded by design — **no store lookup and no new allocation
for anyone else**. The marker travels on the `RtSecretRecord` the manager already read, so the
decision is a string comparison over ≤2 records. A credential that is not a shared secret (private key
JWT, mTLS) never reaches this path at all — under Duende that had to be guarded explicitly, because
misreporting one as inherited use would have blocked step 4 forever.

Each use is recorded as:

```
MirrorSecretUsage secretKind=inherited clientId=ci-deploy tenantId=customer-a
```

with `MirrorSecretKind` / `ClientId` / `TenantId` as structured fields and event id `50650`.
Inherited use is logged at **Warning**, own use at Information — the inherited count is the number
that has to reach zero. Per environment (Dash0 dataset = cluster name, via the Dash0 UI or the
`mcp__dash0__sql` tool):

```sql
SELECT count() FROM logs
WHERE resource_attributes['k8s.container.name'] = 'identity'
  AND body LIKE '%MirrorSecretUsage%' AND body LIKE '%secretKind=inherited%'
```

answers *“does anybody still authenticate with the inherited secret?”*; grouping the same lines by
`clientId` / `tenantId` names who and where, which is the migration list for step 2.

🔴 **No secret material is ever written** — not the credential, not the stored hash, not a prefix of
either. Only the client id, the tenant and the literal `own` / `inherited`.

⚠️ **Blind spot, and it is a precondition rather than a false clean bill.** Mirror-ness is inferred
from the *presence* of an own secret, because reading `ProvisionedByParentTenantId` from a freshly
loaded record would be a database round trip
on every token request. A mirror that has no own secret yet — a public parent, or a confidential one
whose provisioning loop has not run shipped — produces no record. Step 4 must not be
executed in that state anyway: every mirror holding its own secret is already the first row of the
migration table in `docs/CONCEPT-PER-TENANT-MIRROR-SECRETS.md`. **A zero inherited-use count is only
evidence once that precondition is verified per environment.**

Tests: `tests/IdentityServices.UnitTests/Services/MirrorSecretUsageTelemetryTests.cs` (both
classifications over the real `OctoApplicationManager` and real SHA-256 matching against real
`RtClient` records, the second-stored-secret regression, an expired record, no record for an ordinary
client or for a non-marker description, unchanged failure path, unresolved tenant marked rather than
guessed, a measurement failure not failing the authentication, no secret material in the *rendered*
log) and
`tests/IdentityServices.IntegrationTests/Persistence/ClientMirrorProvisioningIntegrationTests.cs`
(`MirrorSecretUsage_DistinguishesInheritedFromOwn_ThroughTheRealStoredRecords` — a mirror provisioned
into real MongoDB, read back through the repository and authenticated with **both** credentials
through the production manager, so a provisioning change that dropped `Description` cannot make the
measurement silently read zero).

### Key Behaviors

| Scenario | Behavior |
|----------|----------|
| External login (`/signin-google`) | External cookie remains global; auth cookie scoped at callback |
| Tenant switch | New tenant-scoped cookie written; old tenant cookie unaffected |
| Concurrent sessions | Each tenant has its own cookie; user can be logged into multiple tenants |
| `/connect/authorize` without `acr_values` | Redirects to `/tenant-discovery` for email-first tenant lookup |
| `/connect/endsession` without `id_token_hint` | No tenant; user appears unauthenticated |
| Existing global cookies after deploy | Not found by TenantCookieManager; users re-login (one-time) |

### Key Files

| File | Purpose |
|------|---------|
| `src/IdentityServices/Cookies/TenantCookieManager.cs` | Cookie name scoping by tenant |
| `src/IdentityServices/Middleware/OidcTenantResolutionMiddleware.cs` | Tenant resolution for `/connect/*` endpoints |
| `src/Authentication/OctoAuthSchemes.cs` | Cookie scheme definitions (`Identity.Application`, `Identity.External`) |
| `src/IdentityServices/OpenIddict/OctoTokenClaimsService.cs` | Adds `tenant_id`, `allowed_tenants`, `home_tenant_id`, roles, `aud` to tokens |
| `src/IdentityServices/OpenIddict/OctoTicketStore.cs` | Server-side session tickets (`RtServerSideSession`) |

## Group-Based Role Inheritance

### Overview

Groups provide an organizational unit for role management. Instead of assigning roles directly to each user, roles can be assigned to groups. Users who are members of a group inherit all roles assigned to that group. Groups can also contain other groups (nested groups), enabling hierarchical role inheritance.

All group relationships are stored as **CK associations** (not denormalized StringArray attributes), which is the idiomatic Octo CK approach for entity relationships.

### Data Model

The `RtGroup` CK type has:
- **Attributes**: `GroupName` / `NormalizedGroupName` (display/lookup), `GroupDescription` (optional)
- **Associations**:
  - `AssignedRole` → `RtRole`: Roles assigned to the group (N:N)
  - `GroupMember` → `RtUser`: Internal user members (N:N)
  - `GroupMember` → `RtExternalTenantUserMapping`: External tenant user members (N:N)
  - `ChildGroup` → `RtGroup`: Nested child groups (N:N)

The `RtUser` CK type also uses:
- `AssignedRole` → `RtRole`: Directly assigned roles (N:N)

### Role Resolution

During token issuance, `OctoUserStore.GetRolesAsync()` resolves both direct and group-inherited roles:

1. Query the user's outbound `AssignedRole` associations for directly assigned role IDs
2. Call `IGroupRoleResolver.ResolveEffectiveRoleIdsAsync(userRtId)`:
   - Load all groups and check `GroupMember` associations to find groups containing the user
   - Recursively follow `ChildGroup` associations to collect all `AssignedRole` targets from parent groups
   - Use a visited set and max depth (10) to prevent circular traversal
3. Merge both sets and resolve role IDs to role names
4. All resolved role names are included as JWT `role` claims

### Default TenantOwners Group

Every tenant is provisioned with a `TenantOwners` group that has all default roles assigned (via `AssignedRole` associations). This provides a convenient way to grant full permissions: add a user to `TenantOwners` instead of assigning 10+ roles individually.

### Key Components

| Component | Location | Purpose |
|-----------|----------|---------|
| `IdentityAssociationConstants` | `IdentityServerPersistence/` | Association role ID constants (`AssignedRoleId`, `GroupMemberId`, `ChildGroupId`) |
| `IGroupStore` / `GroupStore` | `IdentityServerPersistence/SystemStores/` | CRUD + association-based relationship management for groups |
| `IGroupRoleResolver` / `GroupRoleResolver` | `IdentityServerPersistence/Services/` | Resolves effective role IDs from group memberships via associations |
| `GroupsController` | `IdentityServices/TenantApi/v1/Controllers/` | REST API for group management |
| `IdentityAssociationMigration` | `IdentityServerPersistence/Services/Migrations/` | Converts StringArray relationships to associations; creates TenantOwners group |

## Multi-Tenant Token Validation

### Overview

Access tokens contain `allowed_tenants` claims that list all tenants a user is authorized to access. Backend middleware validates the route tenant against these claims, ensuring tokens are only valid for authorized tenants.

### Architecture

```
Token Issuance (Login)
        │
        ▼
OctoTokenClaimsService (src/IdentityServices/OpenIddict/)
        │
        ▼
AllowedTenantsResolver.ResolveAsync()
        │
        ├── Always include the login tenant
        ├── For cross-tenant users (xt_): include home tenant
        ├── Get all child tenants from system context
        ├── For each child: check RtExternalTenantUserMapping
        └── Walk up ancestor chain via OctoTenantIdentityProvider.ParentTenantId
        │
        ▼
Access token includes: allowed_tenants: ["tenant1", "tenant2", ...]
```

### Key Components

| Component | Location | Purpose |
|-----------|----------|---------|
| `IAllowedTenantsResolver` | `IdentityServerPersistence/Services/` | Resolves allowed tenants for a user |
| `AllowedTenantsResolver` | `IdentityServerPersistence/Services/` | Default implementation using cross-tenant mappings |
| `OctoTokenClaimsService` | `IdentityServices/OpenIddict/` | Stamps `tenant_id`, `allowed_tenants`, `home_tenant_id`, roles, `aud` on issued tokens |
| `TenantAuthorizationMiddleware` | `octo-common-services` | Validates route tenant against claims |

### AllowedTenantsResolver Algorithm

1. **Always include the login tenant** (the tenant the user authenticated against)
2. **Cross-tenant users** (`xt_{homeTenant}_{username}`): include the home tenant of every tier, split
   against the tenant registry (`ICrossTenantShadowUserChainResolver`); an ambiguous or
   unregistered prefix ends the chain (fail closed)
3. **Walk up ancestor chain**: Starting from the login tenant, query `RtOctoTenantIdentityProvider.ParentTenantId`, add each ancestor (max depth: 10, with circular reference protection)
4. **BFS down through descendants**: Starting from the source tenant (with original username) and login tenant (with login username), check child tenants for `ExternalTenantUserMapping` matching `SourceTenantId` + `SourceUserName`
5. **Follow the xt_ username chain**: When a child match is found, the user's username in the child tenant follows the pattern `xt_{parentTenantId}_{parentUsername}`. This propagated username is used to check further descendants.

This ensures cascading tenant hierarchies work correctly. Example: `octosystem → meshtest → subtenant1`:
- Mapping in meshtest: `sourceTenantId=octosystem, sourceUserName=admin`
- Mapping in subtenant1: `sourceTenantId=meshtest, sourceUserName=xt_octosystem_admin`
- User "admin" logging into octosystem → BFS finds meshtest (sourceUserName=admin), then subtenant1 (sourceUserName=xt_octosystem_admin)
- User "xt_octosystem_admin" logging into meshtest → BFS finds subtenant1 (sourceUserName=xt_octosystem_admin), ancestors add octosystem
- User logging into subtenant1 → ancestors add meshtest and octosystem

**Cost and caching:**
- Results are cached in `IMemoryCache` for 45 s (`CacheTtl`): the tenant registry list and every mapping probe
  (tenant, source tenant, source user → bool), negative results included, failures not.
- A mapping probe opens the child tenant's repository with `ISystemContext.GetRegisteredTenantRepository(OctoTenant)`
  from the cached registry entry. Unlike `FindTenantRepositoryAsync`, this does no I/O (no system-tenant existence
  probe with `listDatabases`/`listCollections`, no admin session, no system CK auto-import); a cache miss costs one
  query per child tenant.
- The probes of one BFS tier run with a parallelism of 8 (`MaxParallelProbes`); the matches are consumed in registry
  order, so the traversal — which parent claims a child first and thereby decides the `xt_` shadow user name of its
  descendants — is deterministic.

**Cross-tenant login, switch and exchange:** `CrossTenantAuthenticationService` only knows tenant ids
(password login walks the parent providers, `ValidateCrossTenantAccessAsync` and the `tenant_exchange` lookups walk
the provider graph and open the source tenant), so it used `FindTenantRepositoryAsync` per hop — the same 7–9
round trips. It now opens every tenant through `ITenantRegistry.TryGetRepositoryAsync(tenantId)`
(`TenantRegistry`): the registry list is read once per 45 s (`IMemoryCache`, shared with `AllowedTenantsResolver`)
and `GetRegisteredTenantRepository` builds the repository from the entry without I/O. The system tenant is not a
registry entry; its database name comes from the system context.
- **Fail closed:** a tenant id that is not in the registry yields no repository, so user lookups return `null`, the
  provider list is empty and the ancestor proof fails — nobody gains access through an unknown or unregistered
  tenant. A failing registry read is handled like any failed lookup (logged, `null`/empty).
- **Freshness:** a tenant created within the last 45 s is found because an unknown id triggers one registry re-read,
  at most once per 5 s (`TenantRegistry.MissRefreshInterval`), so a flood of unknown ids cannot amplify into a flood of
  registry reads. A tenant deleted within the TTL is still resolvable until the snapshot expires; its database is
  gone, so the lookup finds nothing.
- Sessions are now disposed after each lookup.

### TenantAuthorizationMiddleware

Placed after `UseAuthentication()` + `UseAuthorization()` in each service's pipeline:

- **Skips unauthenticated requests** (let auth middleware handle 401)
- **Skips client-credentials tokens** (no `sub` claim = service-to-service calls)
- **Skips requests without a route tenant** (system endpoints)
- **Denies access if no `allowed_tenants` claims** (old tokens before this feature)
- **Validates route tenant** against allowed list (case-insensitive comparison)

### Token Claims

```json
{
  "sub": "user-id",
  "tenant_id": "meshtest",
  "allowed_tenants": ["meshtest", "acme", "octosystem"],
  "home_tenant_id": "octosystem"
}
```

### Frontend Integration

The `AuthorizeService` in `@meshmakers/shared-auth`:
- Parses `allowed_tenants` from the access token JWT payload
- Exposes `allowedTenants` signal and `isTenantAllowed(tenantId)` method
- The tenant list data source filters tenants by `allowed_tenants`
- The HTTP error interceptor shows a user-friendly message on 403 responses

### Performance

The resolver runs **only at token issuance time** (login, token refresh), not per-request. The number of tenants is typically small (< 100), making the per-tenant mapping query acceptable.

## Dynamic Client Registration (RFC 7591)

Spec-compliant interactive MCP clients (e.g. Claude Code) require **RFC 7591 Dynamic Client
Registration** — they self-register a client at a `registration_endpoint` and do not accept a
pre-registered `client_id`. A hand-rolled `POST /connect/register` endpoint supports this. It is
**enabled by default** (`OCTO_IDENTITY__DYNAMICCLIENTREGISTRATION__ENABLED`, default `true`); set it to
`false` to disable per deployment, in which case the endpoint returns 404 and `registration_endpoint`
is not advertised in discovery. Default-on is acceptable because the gate below is strict (loopback-only
redirects → no phishing vector) and a registration alone grants no token.

**Endpoint:** `POST /connect/register` (anonymous, per-IP rate-limited). Runs in the **system tenant**
context. Returns 201 (created) / 200 (existing re-issued) / 400 (`invalid_redirect_uri` /
`invalid_client_metadata`) / 403 (per-tenant cap) / 404 (disabled).

**Security gate** (`DynamicClientRegistrationService`): registration is open (Claude Code sends no
initial access token) but hard-constrained — **loopback redirect URIs only** (`127.0.0.1` / `[::1]` /
`localhost`, http), **PKCE required**, **public client** (`token_endpoint_auth_method=none`, no secret),
grant fixed to `authorization_code` (+`refresh_token`), and a **server-fixed scope allow-list** (client
scopes are ignored). Per-IP rate limit + per-tenant cap + bounded TTL bound abuse.

**Loopback port (RFC 8252 §7.3):** a native client listens on a new ephemeral port at each launch. The
authorize endpoint therefore accepts any port on a loopback redirect URI that registration stored (entries with
the `dynamic` source, in the system tenant and in every mirror); scheme, host, path and query must still match
exactly. Every other redirect URI keeps the exact comparison (`OctoApplicationManager.ValidateRedirectUriAsync`).

**Tenant model — reuses the shipped tenant-specific auth, no new machinery:**
- The client is created in the **system tenant** with `DynamicRegistration=true` and
  `AutoProvisionInChildTenants=true`, then mirrored into every tenant (via
  `ClientMirrorProvisioningService`), including nested tenants. A registration provisions only its own
  mirrors before returning. Provisioning is best effort per tenant so a tenant that is unavailable does not
  block registration for other tenants. A retry with the same redirect-URI set (the port of a loopback URI
  that registration stored ignored) reuses the persisted client and attempts to repair any incomplete mirrors.
- The client is tenant-agnostic; the **user's** `allowed_tenants` (not the client) grants tenant access.
  A DCR client sends `/connect/authorize` with no `acr_values`, so **§9 Email-First Tenant-Discovery**
  resolves the tenant; the mirrored client is found in whatever tenant the user selects. Switching
  tenants afterwards is the usual token + per-call tenant selection, not a new login.

**Lifecycle:** `DynamicRegistrationExpiresAt` (registration + `ClientTtlDays`, default 90d) bounds
lifetime. An expired dynamic client is not resolved for protocol purposes — `OpenIddictApplicationStore`
applies the same enabled + DCR-TTL gate that `ClientStore.FindClientByIdAsync` applied under Duende
(immediate enforcement → `unauthorized_client`) — and `TokenCleanupHostService` erases expired dynamic clients +
their mirrors each cleanup interval. `PreBlueprintCleanupMigration` never sweeps a
`DynamicRegistration=true` client. Registrations with an identical redirect-URI set — the port of a loopback
URI that registration stored does not count — are **deduped** (the existing non-expired client is re-issued) to
avoid per-launch accumulation. Reuse follows the authorize check: a client whose redirect URIs an administrator
edited is reused only on its stored port.

**Management-surface exposure:** `ClientsController.CreateClientDto` emits `DynamicRegistration` +
`DynamicRegistrationExpiresAt` read-only on the shared `ClientDto` (SDK ≥ the bump that added it), so
Studio / octo-cli / MCP tools can mark dynamic clients. `ApplyToClient` never reads them back —
accepting them would let a caller move an ordinary client into (or a dynamic client out of) the
DCR TTL lifecycle, bypassing the hard gate.

**Scopeless authorize requests are defaulted:** some interactive MCP clients (observed with Claude
Code) send `GET /connect/authorize` without a `scope` parameter even though the protected-resource
metadata advertises `scopes_supported`; without a default, such a request would yield no usable
scopes (under Duende it was hard-rejected with "scope is missing").
`DcrDefaultScopeMiddleware` (registered before the OpenIddict endpoints handle the request) injects the server-fixed DCR
scope set (`DynamicClientRegistration.AllowedScopes`) into the query string when an `octo-dcr-*`
client omits `scope` — permitted by RFC 6749 §3.3 (server-defined default scope) and grants nothing
the client could not have requested, since DCR scopes are server-fixed at registration anyway.
Non-DCR clients are never touched.

See `docs/CONCEPT-MCP-DYNAMIC-CLIENT-REGISTRATION.md` for the full design and phasing.

## Authorize Error Page

When `/connect/authorize` fails validation, the browser is redirected to
`{tenantId}/error?errorId=<opaque>`. The `errorId` is a self-contained DataProtection-protected
payload — it carries the error, not a database key — and is resolved through
`IOctoInteractionService.GetErrorContext` (`src/IdentityServices/OpenIddict/Interaction/`), which is a
non-destructive read, so the page survives a reload and is multi-pod safe (no server-side message
store).

`GET {tenantId}/api/auth/error-context?errorId=…` (`AuthApiController.GetErrorContext`, anonymous)
resolves it and classifies the failure into `ErrorContextDto.Kind`:

| Kind | Condition | What the page says |
|---|---|---|
| `unknown` | No id, or the id no longer resolves | Generic text; nothing is looked up |
| `clientNotRegistered` | `ClientId` is set but no **enabled** client of that id exists in the route tenant | The application is not registered, or not enabled, for this workspace |
| `invalidRedirectUri` | Client is known and the failure names `redirect_uri` | The application sent a return address not registered for it here |
| `generic` | Anything else | The protocol error's own wording |

Two rules this endpoint deliberately follows:

- **The back-link comes only from the registered client's `ClientUri`, never from the failed request's
  `redirect_uri`.** The cases that land here are exactly "this client could not be validated" and "this
  redirect_uri is not registered", so rendering the caller-supplied address as a link would make the
  identity domain an open redirect and a phishing surface. The error payload deliberately never
  carries the caller-supplied `redirect_uri` — that omission is load-bearing, do not change it. A
  disabled client is not offered as a destination either.
- **Classification comes from the client lookup, not from matching the English description.**
  `unauthorized_client` is emitted for unrelated causes too. The lookup stays inside the route tenant;
  whether the same client exists in another tenant is never revealed, and the wording merges
  "not registered" with "not enabled" because the enabled-filtering lookup cannot tell them apart.

The SPA (`features/error/error.component.ts`) calls the endpoint only when an `errorId` is present and
falls back to the pre-existing `?error=`/`?errorDescription=` query parameters — which the external-login
callback still produces — whenever it is absent or the call fails. Raw OAuth codes, descriptions and
server or exception texts never reach the page (it is unauthenticated); known codes and sentences map to a
translated sentence, anything else to the generic one. Only the support id (activity id, else request id,
else the opaque `errorId`) is shown, in a copyable field.

## Resource Indicators (RFC 8707)

Clients that discover this authority through RFC 9728 protected-resource metadata — today the
interactive MCP clients (Claude Code) talking to `octo-mcp-service` — send a `resource` parameter
naming the API they want the token for, on `/connect/authorize`, `/connect/par` and
`/connect/token` (including the silent refresh).

The parameter is validated against the **requesting tenant's API resources**, not against a static
list. `OctoResourceValidationHandlers` (`IdentityServices/OpenIddict/`) replaces OpenIddict's three
built-in `ValidateResources` handlers and resolves each indicator through
`IOpenIddictResourceStore<RtApiResource>` → `OpenIddictResourceStore`
(`IdentityServerPersistence/SystemStores/OpenIddict/`) → `IOctoResourceStore`. An indicator is
accepted when it is statically registered (`RegisterResources(...)`, unused today), or names an
**enabled** `RtApiResource` of that tenant that carries at least one of the **requested scopes**;
a request without a `scope` parameter (refresh renewal) is judged on registration alone. Anything
else is rejected with `invalid_target` / OpenIddict's ID2190 wording.

A **trailing slash is insignificant** in that comparison — the blueprint seeds the MCP resource
with one, the MCP metadata advertises it without — but nothing else is normalized.

There is **no cache and no invalidation event**: entity caching is off process-wide, so a resource
created or disabled through the TenantApi or a blueprint apply takes effect on the next request.

OpenIddict's companion check `ValidateResourcePermissions` (ID2192) is removed along with them: it
looks for a per-client `rsrc:{resource}` permission, and `RtClient` has no allowed-resources field
that `ClientPermissionsMapper` could project one from, so it could only ever reject. The rule it
would have enforced — a client reaches an API resource through its scopes — is the scope relation
above.

🔴 The indicator does **not** shape the issued token. Audiences come from the granted scopes
(`OctoTokenClaimsService.ResolveAudiencesAsync`), the pre-migration format pinned by the golden
baseline. If that ever changes, the per-client resource allow-list becomes load-bearing again.

Full rationale, the OpenIddict 8.x upgrade path and the measured before/after baseline:
`docs/CONCEPT-RESOURCE-INDICATORS.md`.


## Security Considerations

### Scheme Isolation
Authentication schemes are tenant-prefixed (`{tenantId}:{providerName}`) so each tenant's identity providers are isolated in the singleton `IAuthenticationSchemeProvider`. The `AuthApiController` filters schemes by tenant prefix, ensuring that only the current tenant's providers are shown on the login page. External authentication uses a temporary cookie scheme (`IdentityConstants.ExternalScheme`) that is cleared after processing.

### Claim Validation
External claims are validated against configured Octo users. Unknown users can be auto-provisioned if configured.

### Group Synchronization
Only roles that exist in Octo are mapped. External roles without Octo equivalents are ignored.

### Token Protection
OAuth state parameters are encrypted using ASP.NET Data Protection API.

### TLS Support
LDAP connections support TLS encryption via the `UseTls` configuration option.

### Return URL Validation
All return URLs are validated to prevent open redirect attacks.
