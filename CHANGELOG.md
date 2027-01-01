# Changelog

Notable changes of the OctoMesh identity services. The CK model `System.Identity` keeps its own changelog in
`src/Persistence.IdentityCkModel/ConstructionKit/`.

New entries are fragments in `changelog.d/` (see `AGENTS.md`, "Rules"); a release collects them into a section
`## r<version> — <date>` above this one. Everything below `## Before r3.5.115` is the history written before the
switch and stays as it was.

## r3.6.3 — 2026-12-30

### Changed

- **Base image**: the Dockerfile builds and runs on `meshmakers/dotnet_sdk-node` and `meshmakers/dotnet_aspnetcore-runtime-node` `1.6.1.0-net11` (previously `1.6.0.0-net11`).

- AB#11827: the CI pipeline pins the template alias of the release pull request step to `tpl-v1.24.0` (was `tpl-v1.22.0`), so a release tag opens a release pull request only with fragments that are on main and not yet deleted by an open release pull request (octo-pipeline-templates #101).

## r3.6.1 — 2026-12-27

### Changed

- **Messaging without MassTransit**: the identity services run on the hub package `Meshmakers.Octo.Common.DistributionEventHub` (Wolverine for events, RabbitMQ.Client for commands such as `create-identity-data`; same wire format, exchange and queue names, so replicas of this release and of the release before it exchange events and commands on one broker). The rolling-update tests and the client mirror provisioning use the hub's own abstractions instead of MassTransit observers and send endpoints.

## r3.5.117 — 2026-12-21

### Changed

- **Changelog fragments**: new entries of this file are written as one file per change in `changelog.d/` instead of lines under `## Unreleased`, so parallel pull requests no longer conflict on `CHANGELOG.md`. The former `## Unreleased` section is now `## Before r3.5.115` with its text unchanged. CI validates the fragments; the release train opens one release pull request per release tag that collects them into `## r<version> — <date>` and deletes them. The rule is in `AGENTS.md`.

## Before r3.5.115

- Test (AB#9629, M1): the identity integration tests share their child tenants per test class instead of setting a new
  tenant up per test (at most three per class; a test that changes what applies to the whole tenant keeps its own,
  named in an `AB#9629: own tenant - <reason>` comment), set the system tenant up once per class, and the implicit
  "Sequential" collection is split: every class is its own collection unless it shares process-wide state, named at its
  `CollectionDefinition`. The client-mirror tests give a client created after the shared child its mirror through the
  production provisioning service or the REST facade and keep one test per class on the original setup path (four
  tests renamed for it: three `...FromTheChildSetup...` in `ClientMirrorReconciliationTests`,
  `ClientSetMirrorRolesMethodTests` and `ClientMirrorRestMethodFacadeTests`, one `...InItsSetup...` in
  `ClientMirrorRolesIntegrationTests`). A shared tenant's "nothing written" checks count before and after or look at
  the test's own data only; no assertion is relaxed. Test code and `docs/testing.md` only; no product behaviour change.
- Test (AB#9629, M2): test classes that built a derived web host per test share one host per configuration and class
  (`CustomWebApplicationFactory.SharedWithWebHostBuilder`, key = every configuration difference); the substitutes and
  captures the host is built with are shared per class and reset by each test, a per-test data permission evaluator goes
  through `SwitchableDataPermissionEvaluator`. Tests that replace a service for themselves keep a host of their own. The
  test hosts set the MongoDB heartbeat to its minimum (500 ms, `OctoSystemConfiguration.HeartbeatIntervalMs` of
  octo-construction-kit-engine-mongodb), so a disposed host is no longer kept reachable by the driver's 10 s heartbeat
  timer. Test code and `docs/testing.md` only; no product behaviour change.
- Test (AB#9629, M3): `ClientMirrorRestMethodFacadeTests` (30 tests, the longest serial class of the suite) is split
  into five classes by topic - `ClientMirrorRestMethodFacadeTests`, `ClientMirrorStaleRemovalFacadeTests`,
  `ClientMirrorStaleRemovalRefusalFacadeTests`, `ClientMirrorOutOfSubtreeReconciliationFacadeTests` and
  `ClientMirrorOutOfSubtreeAncestorAndMigrationFacadeTests` - over a common `ClientMirrorRestMethodFacadeTestBase`, each
  its own collection with its own hosts, so they run in parallel; no test removed, assertions unchanged.
  `AdminProvisioningRestMethodFacadeTests` is split the same way: its role-grant tests moved to
  `AdminProvisioningRoleGrantFacadeTests`, both over `AdminProvisioningRestMethodFacadeTestBase`. `TenantExchangeIntegrationTests`
  and `ClientMirrorOutOfSubtreeRolesIntegrationTests` share their tenants per class; a test that needs a tenant of its
  own says why in an `AB#9629: own tenant - <reason>` comment. Test code and docs only; no product behaviour change.
- Test (AB#9629): a test that creates a tenant and then calls a shared test host waits until that host's tenant registry
  knows the tenant (`CustomWebApplicationFactory.WaitUntilTenantKnownAsync`). Each host keeps its own registry snapshot
  and re-reads it on a miss only after 5 s, so a shared host that had read the registry for the previous test refused a
  mapping create in CI with `SOURCE_TENANT_NOT_PERMITTED`. Applies to `AdminProvisioningRestMethodFacadeTestBase`,
  `ClientMirrorReconciliationTests`, `ClientSetMirrorRolesMethodTests`, `CrossTenantGrantAuditTests` and
  `GroupRoleChangeGuardTests`; regression test `SharedHostTenantRegistryTests`. The two source tenant refusal tests
  (`CreateMapping_KeepsTheCrossTenantChecks_OfTheRestCreate`, `GrantNamingANonPermittedSourceTenant_IsRefused_...`)
  first assert that their host knows both tenants, so the refusal is the rule's and not an unknown tenant's.
  `BootstrapTenantReaderUpgradeIntegrationTests` and `BootstrapAgentHostScopeUpgradeIntegrationTests` (new on main)
  leave the implicit "Sequential" collection as well and mark their own tenants; `docs/testing.md` describes how run time, host creations and tenant setups are measured.
  No assertion relaxed; test code and docs only.
- Fix (AB#10878): a Data Protection key-ring read in a system tenant without an Available `System.Identity` CK model
  (not imported yet, or its import is running) fails with an `InvalidOperationException` that names the cause instead
  of the raw `CkCacheException` for `System.Identity/DataProtectionKey`. Still fail-closed: never an empty key ring
  (ASP.NET would create a new key), never a write; the model check runs only after the type miss. Diagnostics only - a
  production system tenant has the model before the first read. The integration test host imports `System.Identity` and
  `System.Notification` into its system tenant before the host starts, as an installed system has them, so a host no
  longer logs a `KeyRingProvider` error at start (about 100 per suite run).
- New (security, AB#11225, Feature AB#11219): System.Identity.Bootstrap **1.17.0** seeds the API scope
  `octo_agent_host` (660…19, not in the discovery document) in every tenant on the service-managed update and attaches it
  to the `octoAPI` resource only (never to `mcpApi`). The Communication Controller gives it to the agent host workload
  clients instead of `octo_api`; the AI service accepts it only on the agent host channel, every other platform API
  refuses it. No client of the blueprint allows it. **Rollout:** identity before the Communication Controller that
  grants the scope. Docs: `docs/client-credentials.md`.
- New (security, AB#11224, Feature AB#11219): System.Identity.Bootstrap **1.16.0** seeds the read-only role
  `TenantReader` (660…66, well-known) in every tenant on the service-managed update. It is a member of the reader set of
  the runtime read rule and of the communication controller's read endpoints; it carries no data permission, so it grants
  no write or delete and no read of a type an enforced data policy reserves (System.Identity stays with UserManagement).
  `TenantOwners` holds it (seed edge), so tenant administrators grant it; nobody else gets it on upgrade. No CK change.
  **Operators:** an administrator token issued before the re-import gets 403 `role-not-held [TenantReader]` when adding a
  member to `TenantOwners` or provisioning an admin until it is refreshed. Docs: `docs/role-guards.md`.
- New (AB#8537): the identity sign-in pages use the Deep Sea theme of Refinery Studio in dark (default) and light mode.
  The ClientApp compiles its theme from `@meshmakers/octo-theme` 3.5.1080 (public npm release, AB#8539); the LCARS style and the Kendo Default theme
  are gone, the account pages keep their classes in a temporary shim until AB#8538 (AB#8540). Login and tenant discovery
  render on one flat card with the Octo mark, a system | light | dark theme switch, Google and Microsoft buttons per
  their brand guidelines and translated, sentence-case texts in en and de (AB#8542). The EN/DE switch sits in the card
  foot next to the theme switch, so the keyboard reaches the username field first; the empty username field gets the
  focus when the login form appears; its selected language reads at ≥ 4.5:1 in both modes. The OEM colours write the Deep Sea
  accent tokens instead of `--octo-mint`. Sign-in logic is unchanged. Docs: `docs/angular-clientapp.md`.
- New (AB#8541): the sign-in pages load Montserrat, Roboto and Roboto Mono from the identity service
  (`@meshmakers/octo-theme/fonts`, OFL licences under `/licenses`) instead of Google Fonts, so no request with the
  user's IP address goes to Google before sign-in.
- New (AB#8543): two-factor login, LDAP login, forgot password and reset password use the same Deep Sea sign-in card.
  Failures show inline, screen-reader-announced messages: known API sentences become translated texts that say what
  to do next (retry, use a recovery code, request a new link), the rate limit (429) has its own text, and any other
  server text is shown unchanged (`core/utils/server-message.ts`). Sign-in logic is unchanged.
- New (AB#8544): the logout confirmation, the logged-out page and the error page use the Deep Sea sign-in card with
  one clear way back (to the application or to sign-in). The error page explains known OAuth errors and external
  sign-in failures in one translated sentence, never puts raw server or exception text into the page (anything
  unknown gets the generic sentence), and offers the error id for support in a copyable field when one is present. Logout and single logout are unchanged.
- Fix (AB#10983): browsers no longer fill a saved e-mail address into the user code field of the device code page.

- New (security, AB#10818): a provisioning service client (`ClientProvisioning`) may give a client it provisioned itself
  a role from the allow list `Identity:ClientProvisioning:AllowedRoleNames` with `Client.AddRole` (System.Identity
  3.11.0). Empty list (the default) = no role; platform roles never; every other client, role and token is refused
  before a role is read. Narrows the AB#10092 rule "a provisioned client never gets a role" by exactly this case.
  **Operators:** set the list to `AgentSessionReporter` where agent hosts enrol (AI service). Docs:
  `docs/identity-methods.md`, `docs/configuration.md`.
- Fix (security): client mirrors of a child that left its provider's subtree (by a path the tenant move does not
  guard, a restore or a stale row) are no longer re-created or widened. The mirror reconciliation and the sync after a
  client change write nothing widening there (no insert, no added secret, role, scope, grant type, URI or CORS origin,
  no longer lifetime) and pass on every narrowing change of the provider client: disabling it disables the mirror,
  flags towards less access, removed scopes, grant types, redirect and post-logout URIs and CORS origins, shorter
  token, code, refresh and session lifetimes (never a longer one), and a secret the provider no longer holds
  is removed (a rotation removes the old secret and does not add the new one).
  Each such mirror is reported with a Warning per pass and counted by `identity.client_mirror.reconciled` with the new
  label value `outcome=out_of_subtree`; its tracking row is dropped once the mirror is gone in the child, and a mirror
  deleted by the child's administrator is not re-created. A subtree that cannot be read is never treated as inside: no
  widening write and nothing deleted, the next pass decides. No role is added to or adopted by such a mirror; a managed
  role the provider's `MirrorRoleNames` no longer names is removed from it by `Client.SetMirrorRoles-1`, the sync and
  the reconciliation (hand-set roles stay), and the child's CORS policy is invalidated after a narrowing write also
  when a later write of the same pass fails. The
  backfill `Client.ProvisionMirrors-1` and dynamic client registration check every listed child against the provider's
  subtree and write nothing into a child outside it (or when the subtree cannot be read). The
  provider can remove a stale mirror with `Client.RemoveMirror-1` while it tracks exactly that client and child (only
  clients carrying its mirror marker are erased; audit detail `staleOutOfSubtree`); without that row the call stays
  `OUT_OF_SCOPE`; the REST route (`DELETE {tenant}/v1/clients/{clientId}/mirrors/{childTenantId}`) keeps its target
  scope filter, which passes exactly such a tracked pair of the caller's own tenant on to the method. Deleting the
  provider's client keeps removing all its tracked mirrors. Tenant ids of mirrors are
  trimmed and lower-cased on every entry and row write, and the identity migration 23 -> 24
  (`ClientMirrorTenantIdMigration`) lower-cases the existing `System.Identity/ClientMirror` rows and merges the rows
  that then collide (their role tracking merged, declined roles stay declined), so a row stored in another spelling
  can be removed, rotated and cleaned up on tenant delete; a row it cannot write is logged and not retried, and stays
  fail-closed (the subtree check compares its normalized child). No CK
  model change. Docs: `docs/client-mirroring.md`.
- Fix (security): the image runs on the base image `meshmakers/dotnet_aspnetcore-runtime-node:1.5.0.0` (.NET shared runtime 10.0.16) instead of 1.4.0.0 (runtime 10.0.15 or lower, GHSA-jhxf-6qff-p2jg, AB#10860).
- Fix (audit): a REST refusal of the role change guard (self-grant, role-not-held, last-administrator, with its detail)
  writes the `Identity.RoleChangeRefused` record at level Warning instead of Error, the same level as the
  `Identity.Method` event of a refused method call. The tenant is unchanged (request tenant, system event log without
  one). Real failures stay Error. Docs: `docs/role-guards.md`.
- Fix (security): a cross-tenant shadow user's e-mail counts as confirmed only when the home-tenant user's
  e-mail is confirmed. Before, every shadow user was created with `EmailConfirmed = true`, so a home user with an
  unverified address of a rule's domain joined the e-mail domain rule targets of a child tenant through a
  self-registering Octo tenant provider. `CrossTenantAuthResult.EmailConfirmed` carries the home user's flag (for an
  `xt_` source the home user at the end of its chain decides, same address only; a chain that cannot be unwound or read
  gives `false`); `CrossTenantUserProvisioningService` stores it on new shadow users and syncs it on every later login
  like the address, so existing shadow users created with `true` lose it on their next login (memberships granted
  earlier stay). The provider's default group still applies. The cross-tenant second factor already read the home
  user's confirmation and is unchanged. `PUT /users/{userName}` resets `EmailConfirmed` when the normalized
  address changes (a case-only change keeps it), so a confirmation never moves to an address an administrator set.
  The two warn lines of an unreadable home user name the tenant and the reason only, never a user name. Tests:
  `CrossTenantShadowUserEmailConfirmationTests` (password login, cross-tenant token, a stale flag, an administrator's
  address change), `UserMappingTests`, `CrossTenantAuthenticationServiceTests`,
  `CrossTenantUserProvisioningServiceTests`.
- Fix (security): no identity log line names a subject (`sub`) any more - the user's id is no log field. The
  lines of consent, grants, logout, device authorization, grant redemption, authorize, JWT validation, the identity API
  role and tenant checks, the secret-management warn lines, delegation, agent exchange, confirm token, token exchange,
  cross-tenant sign-in and second factor, mapping admission and repair, password change, second-factor switch-off and
  session revocation name the event, the tenant and the client (through the engine's `RtLoggableCaller` where the
  client comes from a token), never the subject; external login lines no longer name the external provider's user id.
  `AuditActor` reads the client by the shared rule (`client_id` only, no `azp` fallback) and logs a missing client or
  tenant as `none` (was `-`). `AuditActor.Actor` and the acting user of the credential-change lines fall back to `(unknown)` instead of the
  subject. Forensic records of these events belong in an audit store, not in the log. A user's rtId is its subject, so
  no log line names one either: the role-change lines (`RoleChangeLogText`) name the caller's client and `a user`, the
  sole-administrator reduction line counts the removed holders, the administrator and file-role grant lines count users
  (user edges without id), the shadow-user cleanup, preferred-channel, verified-identifier binding, user creation,
  tenant switch and home-identity provisioning lines name users by name, the token exchange and duplicate-mapping lines
  name the source tenant only, the scratch-tenant revoke line names the caller's client (the marker and the stored events
  keep the revoker), the caller name of the cross-tenant grant permission and mapping endpoints falls back to the client,
  never to `sub` (`CallerNameText`), the external-login Debug line lists claim types without values, and the exception
  messages of a missing binding user, a missing user or user token of the user store and a failed security-stamp
  rotation carry no user id. The role-change lines never carry a user member's rtId (a group membership change of a user
  says `a user member`), and role names, targets and paths in them are sanitized with the engine's rule
  (`RtLoggableCaller.Roles` / `IsLoggable`), so a role name with line breaks or quotes cannot forge a line. An
  administrator's `User.ResetPassword` / `User.DisableTwoFactor` whose user cannot be resolved is logged as
  `client <id>` (or `(unknown)`), no longer as an anonymous reset token. Audit records keep the subject. Tests:
  `AuditActorTests`, `UserSessionRevocationTests`, `NoSubjectInLogTests`, `RoleChangeGuardAppRoleTests`,
  `RoleChangeGuardSoleAdministratorTests`, `UserResetPasswordActingUserTests`, `PreferredChannelServiceTests`,
  `ExternalTenantUserMappingLookupTests`, `ShadowUserCleanupIntegrationTests`,
  `TenantAdministratorFileRoleGrantIntegrationTests`, `ScratchTenantCreatorGrantIntegrationTests`.

- Fix (security): identity no longer writes the start of the incoming `Authorization` header into the log.
  The bearer handler of identity's own API (`ConfigureJwtBearerOptions`, `OnMessageReceived`) wrote its first 20
  characters at Debug, and a header of 20 characters or fewer (a short `Basic` credential) completely. It now writes one
  Debug line with only whether the header is present and its scheme name, taken from a fixed list (`Bearer`, `Basic`,
  `DPoP`, `Digest`, `Negotiate`, `NTLM`; `unrecognized` for anything else, `none` without a header), so no part of a
  credential can reach a log line. A unit test pins it for `Authorization`, `Proxy-Authorization`, `Cookie` and
  `X-Api-Key`, and for an unknown first word (`unrecognized`). Docs: `docs/openiddict-protocol.md`,
  `docs/credential-security.md`.

- Fix (security, AB#10683): identity no longer writes phone OTP codes into the service log. When a tenant has no
  Registered Signal channel and `SignalBridge:ApiUrl` is not set, the phone OTP send now fails closed
  (`OtpDeliveryUnavailableException`, `phone/start` answers `503`) instead of logging the code at Warning through
  the removed `LoggingOtpDeliveryChannel`. Local development can opt into `SignalBridge:DevelopmentOtpOutboxPath`
  (Development environment only, default off), which writes the code into a local file, never into a log line.
  The Signal channel's log lines and exception messages no longer carry the phone number, and
  `CredentialLogRedaction` masks the values named `Code`, `Otp`, `OtpCode`, `OneTimeCode`, `VerificationCode`.
  Docs: `docs/login-and-providers.md`.

- Fix: `GET {tenant}/v1/Users/{userName}` (and its `roles` and `directRoles`) answers 404 for every unknown user,
  also for a plain name, an e-mail-like name and a user that was merged away; before, every unknown identifier
  that was not a 24-hex ObjectId answered 500. `UserManager.FindByIdAsync` and `RoleManager.FindByIdAsync` now
  return null for an id that is not an ObjectId instead of throwing.

- Fix (authorization, behaviour change): an external tenant user mapping's role ids must name roles of the tenant.
  `ExternalTenantUserMapping.CreateMapping` / `UpdateMapping` (REST `POST` / `PUT externalTenantUserMappings`) refuse a
  role id that names no role - a role name in place of the id, a malformed id, an empty id or an unknown ObjectId - with
  `METHOD_VALIDATION_FAILED` on `roleIds` (REST 400) before the role change guard, and store nothing; the same fail-closed
  rule as admin provisioning. The parameter `invalidIndexes` names the positions of the refused entries. Before, an
  unknown ObjectId was stored (it granted nothing), and a role id that was no ObjectId failed with 500. A client that
  reads a mapping and writes its role list back gets 400 when a role was deleted since: deleting a role does not
  remove it from the mappings, so drop the entries at `invalidIndexes` and send the list again. Docs: `docs/identity-methods.md`, `docs/identity-rest-facades.md`.

- Fix (authorization data): a system administrator is provisioned into a new child tenant deterministically again.
  The infrastructure migration 9→10 gave `TenantOwners` every role of the tenant; run by a second identity
  replica after the Bootstrap apply, it added `ClientProvisioning` and `AiBudgetAdmin`, and every `ProvisionCurrentUser`
  was refused (`role-not-held`). The migration now grants only the seed-defined roles (`TenantOwnersSeedRoles`); every
  child tenant setup takes `ClientProvisioning`/`AiBudgetAdmin` off `TenantOwners` (warning log; the system tenant is only
  reported); every admin provisioning call runs the same repair on its target first, and a provisioning that would give
  the mapping one of the two roles through any group is refused (role-not-held), also for a holder. The grant rule is
  otherwise unchanged. New read-only check `scripts/identity-tenantowners-excluded-roles-check.sh`.
  Docs: `docs/role-guards.md`.

- Fix (security): the only user administrator of a tenant may grant themselves app and custom roles (never a
  platform role or a role named like one), directly or through a group, while they are the only effective holder of
  `UserManagement`, sign in as a local user (no `act`, no client, no `xt_`) and no administrator was removed in the last
  24 h. Every change that shrinks the set of user administrators now writes `Identity.AdministratorSetReduced` (tenant
  configuration row `AdministratorSetReductions`) before it is applied; when that write fails, the change is refused. A
  refused self-grant carries `detail` (`other-administrator`, `not-local-user`, `platform-role`, `sole-admin-window`) in
  the REST problem, in the method failure parameters (also `User.AddRole`/`SetRoles`) and in the audit; a client granting
  roles to its own client gets `not-local-user` as well. Also fixed: deleting
  or merging away the last user who holds `UserManagement` only through a group, nested group or mapping is now refused
  (`409 last-administrator`). Docs: `docs/role-guards.md`.

- Security: System.Identity.Bootstrap 1.15.0 adds `System.Identity/OAuthToken`, `System.Identity/OAuthAuthorization` and
  `System.Identity/VerifiedExternalIdentifier` to the targets of `IdentityAdministrationPolicy` (660…51). The
  three types derive from System/Entity, so no target covered them and every caller read OAuth token payloads, OAuth
  authorizations and the verified phone, e-mail and Entra ID bindings of users, also under Enforce. The version bump
  makes every existing tenant re-import the seed, which extends the (seed-owned) target list; the enforcement mode is
  tenant-owned and stays as the tenant set it. New tenants are still seeded in AuditOnly; the switch of 660…51 and
  660…57 to Enforce stays per tenant. Under Enforce only the permission `identity.administration` (role
  `UserManagement`; `ClientProvisioning` for the clients through 660…57) reads identity entities on GraphQL and the generic
  MCP query tools: `TenantManagement` alone does not. The identity REST reads (`IdentityTenantAdministrationReadPolicy`,
  `TenantManagement` or `UserManagement`) and the MCP tools built on them (`get_clients`, `get_identity_providers`, …) are
  not narrowed by the policy. The identity service (client
  credentials with the stored secret hash, authorization code, refresh, device flow, the verified identifier lookup)
  reads without a caller context and is not affected (`IdentityPolicyEnforcePlatformPathsHttpTests`); the mesh
  adapter's caller binding opens its session without a caller context too. With the matching engine and asset
  repository releases, the stored secret values of clients and API resources are no longer returned by GraphQL or the MCP read
  tools; the REST `apiSecrets` list still returns them as the reference for update and delete (open point).
- New (security): System.Identity.Bootstrap 1.14.0 seeds the built-in role `WorkloadDeployment`
  (660…65), the narrow role of the CD clients, in the system tenant and every child tenant, and assigns it to the group
  `TenantOwners`. System.Communication 4.26.0 (communication controller) accepts it only on
  `DeployableWorkload.SetChartVersion-1` and `Deploy-1`. It is a platform role (only a holder grants it) and not on the mirror
  deny-list, so an administrator puts it on a CD client's mirror list with `Client.SetMirrorRoles-1`. The version bump makes
  every existing tenant re-import the seed; role assignments, `SubjectIds` and `RoleClaims` stay. The System.Identity CK model
  is unchanged (3.10.0). Granting `TenantOwners` (member add, admin provisioning) now needs a token that carries
  `WorkloadDeployment`: an administrator's token issued before the re-import is refused with `role-not-held` until it is
  renewed. Docs: `docs/role-guards.md`, `docs/client-mirroring.md`.

- AB#10427 New (security): a service client provisions and revokes its own clients with least privilege. The new platform
  role `ClientProvisioning` (System.Identity 3.10.0, Bootstrap 1.13.0) admits `Client.CreateClient`, `Client.UpdateClient`
  and `Client.DeleteClient` only for `client_credentials` clients with a configured client id prefix
  (`Identity:ClientProvisioning:AllowedClientIdPrefixes`, empty by default = nothing), without roles, URIs, offline access or
  mirrors, owned by the caller (`Client.ProvisionedByClientId`), with the caller's own client-credentials token (no `act`).
  `accessTokenLifetime` (60-3600 s) sets the per-client access-token lifetime for every caller; default unchanged. The role
  is not in TenantOwners and granted to nobody on upgrade; it is assigned explicitly to the provisioning client through a
  system path. **Operators:** the new data policy `ClientProvisioningPolicy` (660…57) ships in AuditOnly like
  `IdentityAdministrationPolicy` (660…51); switch both to Enforce together, or the provisioning client is refused on the
  clients (fail closed). With policies enforced a holder can read every client of the tenant (secret hashes, no clear
  text). Details:
  `docs/identity-methods.md`, "Client provisioning by a service client".

- Fix: Dynamic client registration now provisions only the registered client's mirrors, including in
  nested tenants. A retry with the same redirect URIs reuses the registration and repairs incomplete
  provisioning.
- Fix: Loopback redirect URIs of dynamically registered clients accept any port (RFC 8252 §7.3), at the authorize
  endpoint and when a registration is reused. A native client that picks a new port at each login now reuses its
  registration instead of adding a client per login.

- AB#10306 Fix (tests): server errors of the integration test hosts are visible. Every error (log level Error and
  above) of a test host, `WithWebHostBuilder` hosts included, goes to the standard error stream and, with
  `OCTO_TEST_HOST_ERROR_LOG_DIR` set, to one file per test process (secrets redacted, entries cut at 8000 characters, no
  bodies or headers). CI sets the variable, prints the files when the test job ends (also on a green run) and publishes them in the artifact
  `hang-evidence-<attempt>` (`host-errors/`) of a failed run. Details: `docs/CONCEPT-IDENTITY-API-INTEGRATION-TESTS.md`.

- AB#10130 Fix (security): the role change guard judges a granted role by the name the token carries. A custom or app role
  whose name is a platform role's (e.g. a second `UserManagement` a blueprint seed adds without `rtWellKnownName`) must be
  held like the platform role, on every path (user, client, group roles, group membership, mappings, admin provisioning).
  A role name more than one role of the tenant carries is refused (`role-not-held`), by name and by rtId; group and
  mapping changes are judged by rtId instead of a second name lookup. **Behaviour change:** granting a duplicated role
  name is refused until the duplicate is renamed; with an unreadable platform role seed custom roles must be held too.
  Details: `docs/role-guards.md`, "App roles and platform roles".
- AB#10232 Fix (security): e-mail domain group rules apply only to an e-mail the identity provider verified. An
  external login stores `EmailConfirmed` from the provider's verification instead of from the presence of an e-mail:
  OAuth / OpenID Connect `email_verified` = `true` on the `email` claim (Google's userinfo value is now mapped), Microsoft
  Entra ID also the optional claim `xms_edov` = `true`, LDAP / Active Directory verified by configuration. A new user
  whose e-mail is not verified joins no rule target; the provider's default group still applies. Before, anyone who could
  sign up through a self-registering provider with an arbitrary e-mail joined the group of a matching rule. Existing
  memberships stay. **Behaviour change:** new users from Entra ID without `xms_edov` (add it to the app registration's
  token configuration) or with an e-mail taken from `upn` / `preferred_username`, from Facebook and from Microsoft
  personal accounts no longer join e-mail domain rule targets, and their `EmailConfirmed` is false (so the e-mail code is
  not offered to them as a second factor until they confirm the address). Details: `docs/login-and-providers.md`.
- AB#10248 Fix (security): cross-tenant admin provisioning grants only the built-in roles the caller holds.
  `ExternalTenantUserMapping.ProvisionAdmin-1`, `ProvisionAdminWithGroups-1` and `ProvisionCurrentUser-1` (REST
  `POST adminProvisioning/{targetTenantId}`, `…/withGroups`, `…/provisionCurrentUser`) resolve every granted role in the
  target tenant (mapped role ids, `TenantOwners` when they contain `TenantManagement`, the effective roles of the chosen
  groups including nested groups, every role `ProvisionCurrentUser` gives on create or repair) and judge them with the
  grant rule of the role change guard before any write (new `IRoleChangeGuard.EvaluateGrantOfRolesAsync`). A refusal is
  `METHOD_FORBIDDEN` with `reason=role-not-held` (REST 403) and nothing is written. Before, a caller with only
  `UserManagement` could give a mapping `TenantOwners` or make itself owner of a child tenant.
  **Behaviour change:** a role id the target tenant does not know is now refused with `METHOD_VALIDATION_FAILED` on
  `roleIds` (REST 400) instead of being stored. Callers that held only `TenantManagement` and `UserManagement` need every
  built-in role they grant (a `TenantOwners` member has them). The groups the provisioned person's first login joins in
  the target (the default group of each enabled Octo tenant provider for the source tenant, every e-mail domain rule
  target) count as granted too: their effective roles, resolved in the target, are judged the same way on all three
  methods and every target, and when the target is the call's own tenant the mapping check of `CreateMapping` (write data
  permission and the role change guard per group) runs as well. Before, a `UserManagement`-only administrator refused by
  `CreateMapping` could provision the same person into its own tenant and let the first login join such a group.
- AB#10255 Fix (security): cross-tenant admin provisioning refuses a granted role whose name another role of the target
  tenant carries (`role-not-held` with the name, REST 403), as the other grant paths do. Before, a caller with
  `TenantManagement` but without `UserManagement` could map a custom role named like an app role of the target, and the
  token carried the app role's name. `IRoleChangeGuard.EvaluateGrantOfRolesAsync` takes the role list of the roles' own
  tenant for this check. **Behaviour change:** `ProvisionCurrentUser` into a tenant with two roles of one name is refused.
- AB#10233 Fix (security): creating or updating an explicit cross-tenant user mapping (`ExternalTenantUserMapping.CreateMapping`
  / `UpdateMapping` and the REST facades `POST` / `PUT externalTenantUserMappings`) also needs what adding a member to every
  group the mapped person's first login joins needs: the default group of each enabled Octo tenant provider for the
  mapping's source tenant and the target group of every e-mail domain rule (all rules, not only those matching the source
  user's e-mail today). Write data permission and the role change guard; a refusal is `METHOD_FORBIDDEN` (`role-not-held`
  or `data-permission`), REST 403, nothing stored. Before, a mapping admitted its person through a provider with
  self-registration off into those groups without judging the writer. Behaviour change: an administrator who lacks a
  built-in role of a rule target or such a default group can no longer create or edit mappings in that tenant. Admin
  provisioning (`ProvisionAdmin*`, `ProvisionCurrentUser`) judges the same groups (AB#10248 entry). Details:
  `docs/identity-methods.md`, "Automatic group assignments".
- AB#9256 Fix: a REST client secret add or remove (`POST system/v1/apiSecrets/client/{clientId}`, `.../delete` and the legacy
  `DELETE`) that keeps losing against concurrent writes answers `409` again, as before the method facade (#313), instead of
  `400`. `Client.AddSecret-1` / `RemoveSecret-1` answer it with the platform code `METHOD_HANDLER_FAILED` and the parameter
  `reason` = `concurrent-change` (no new error code, so no Major of System.Identity); every other answer is unchanged.
- AB#9904 Fix: e-mail domain patterns and identity provider names are unique per tenant, as documented, and an e-mail domain
  rule must point at an existing group. Create and update (`EmailDomainGroupRule.*` / `IdentityProvider.*` methods and their
  REST facades) compare the pattern / name with every other rule / provider of the tenant, ignoring case:
  `EMAIL_DOMAIN_GROUP_RULE_ALREADY_EXISTS` / `IDENTITY_PROVIDER_ALREADY_EXISTS`, REST 409. A target group that does not
  exist is `METHOD_VALIDATION_FAILED` on `targetGroupRtId`, REST 400. REST behaviour change: these writes used to be
  accepted and stored. No CK model change (the collections keep their non-unique indexes; two concurrent writes of the same
  new value can still both pass). Existing duplicates stay until an administrator removes them.
- AB#9903 Fix: admin provisioning (`ExternalTenantUserMapping.ProvisionAdmin` / `ProvisionAdminWithGroups` and the REST
  facades `POST adminProvisioning/{target}` and `…/withGroups`) refuses a `sourceUserId` the source tenant has no user for
  (also one that is no object id): `METHOD_VALIDATION_FAILED` on `sourceUserId`, REST 400, no mapping written. REST
  behaviour change: these calls used to answer 201 and store a mapping that granted nobody access. No new error code.
- AB#10148 Test (security): a role assignment stored twice (group or client -> role, as found on a production tenant) is
  revoked completely by `GroupStore.SetRoleIdsAsync` and `ClientRoleStore.RemoveRoleAsync`; the role is no longer
  effective, also not for a member client of the group (`AssociationDuplicateRevokeIntegrationTests`). The fix is in the
  engine packages (a delete removes every stored copy, unique association index): this service needs the
  octo-construction-kit-engine and engine-mongodb releases of AB#10148; no code change here.
- AB#10134 Fix: a role or group claim of an external login (OAuth/OIDC, Entra ID, LDAP / AD) no longer adds the user to a
  group whose effective roles (own and nested member groups) contain a platform role, e.g. `TenantOwners`; such a group is
  skipped with a warning, and an unreadable role or nesting skips it too. This includes the viewer roles of the seed
  (`DashboardViewer`, `ReportingViewer`, `FileViewer`, `StreamDataReader`): mappings onto groups that carry them stop
  syncing. App roles of installed blueprints and custom roles
  still sync; a custom role named like a platform role, in any case, counts as one. The sync only adds memberships, so
  operators should review the existing members of groups that carry platform roles (e.g. `TenantOwners`) and the existing
  provider default groups, e-mail domain rule targets and self-registering providers (a rule written after such a
  provider is not judged against it, see `docs/identity-methods.md`). Details: `docs/login-and-providers.md`, "AD Group-to-OctoMesh
  Group Synchronization".
- AB#10121 Fix: the default group of an identity provider and the target group of an e-mail domain rule can only be set to a
  group whose membership the administrator could change themselves. Setting the default group of an identity provider or the target group of an e-mail domain rule (methods and REST facades) runs the role
  change guard of a member added to that group (a built-in role the caller does not hold is `METHOD_FORBIDDEN` `role-not-held`,
  REST 403) and needs write data permission on it; clearing it or deleting the provider needs write on the group it leaves.
  Every create or update that names the group runs these checks, also one that keeps the group (the pattern, self-registration
  or authority decide who joins), and the group must exist (`METHOD_VALIDATION_FAILED` "not found", REST 400).
  Details: `docs/identity-methods.md`, "Automatic group assignments".
- AB#10134 Fix: creating or updating an identity provider that admits new users (enabled, self-registration on) also
  runs the write check and the role change guard for the target group of every e-mail domain rule, because its new users
  join them through the unverified e-mail the provider sends; this holds also when the provider has no default group
  (`METHOD_FORBIDDEN` `role-not-held` or `data-permission`, REST 403). A provider with self-registration off is not
  affected. Details: `docs/identity-methods.md`, "Automatic group assignments".
- AB#9361 Fix: e-mail domain group rules respect the data permission of their target group. Create and update (`EmailDomainGroupRule.*` methods and
  the `emailDomainGroupRules` REST facades) need write on the target group, update to another group and delete need write on
  the group the rule leaves: unreadable group `METHOD_VALIDATION_FAILED` (REST 400), read-only `METHOD_FORBIDDEN` (REST 403).
  Without an enforcing data policy nothing changes. Details: `docs/identity-methods.md`.
- AB#9360 Docs: System.Identity 3.9.1 corrects the description of `allowSelfRegistration` of `IdentityProvider.UpdateIdentityProvider-1`
  (an omitted value keeps the stored one).
- AB#9803 New: `scripts/identity-association-duplicate-cleanup.sh --attributes-null-equals-empty` (opt-in). A
  duplicate group whose copies differ only in `attributes` being `null` vs `{}` (empty, no keys) counts as identical:
  the oldest `{}` copy (current format) is kept, the others are deleted with the usual backup and re-checks. Any other
  difference still refuses; without the option nothing changes. The plan output has a new `reason` column
  (`identical` / `null-equals-empty`). Runbook in `docs/tenant-provisioning.md`.
- AB#8967 Docs: `docs/authentication.md` names both answers to a changed OIDC tenant marker. A code or refresh token
  whose client does not exist or does not authenticate in the marker's tenant fails with `invalid_client` (401), because
  client authentication fails first; when the client authenticates there it fails with `invalid_grant`
  (`invalid_request` for a `request_uri`). Both are fail-closed; the `invalid_client` case is now covered by integration
  tests. No behaviour change.
- AB#10127 Fix: declared client roles on the identity bus path (`DistClientDto.AssignedRoleNames`, the pipeline service accounts of the
  communication controller from blueprint apply, tenant load, workload deploy and the user-initiated reconcile) no longer reach platform
  roles. `DeclaredRolePolicy` refuses every platform role outside the baseline `CommunicationManagement`, `StreamDataReader` and
  `FileManagement`, by name (whichever same-named role the store returns) and by entity; a name that resolves to several roles grants
  nothing, unless it is a baseline name and its baseline platform role is among them (then exactly that role is granted).
  Refusals are logged and counted (`identity.service_account.declared_role.refused`), and the declarative sync removes an edge to a refused
  platform role, also in a pass whose declaration has an unknown or ambiguous name (judged on the edge's own target role). App roles and custom roles pass unchanged. Fail-closed: the bus message names no initiating principal, so a declaring
  principal that holds a platform role gets no exception. The baseline roles a pipeline service account gets on the
  bus path go through the same rule, so a seeded role that only shares a baseline role's lookup key is not granted.
  `IPlatformRoleCatalog` gains `IsPlatformRoleName` and `IsSeedReadable`; `IsPlatformRole` also counts a seed rtId whose
  well-known name was cleared.

- AB#6062 Fix: a re-registration of a bus client keeps the operator's `AutoProvisionInChildTenants` and
  `MirrorRoleNames` (before, the replace reset both), and it no longer enables a client an administrator disabled
  (before, every re-registration, e.g. at each start of the registering service, wrote `Enabled = true`).
- AB#6062 New: edges-only identity data for agent clients (a `DistClientDto` asking for scope `octo_agent`, or naming an
  existing client with that scope, e.g. `system-ai-builder-agent`): it only adds the `MayActAs` edge from the AI
  service's client and never creates or changes the agent client; the allowed actor comes from identity's own
  configuration `Identity:AiServiceClientId` (default `octo-ai-adapter`) and must be an existing confidential, non-agent
  client; any other shape is refused and logged. Whether the named client is an agent client is decided by the stored
  client only: a request asking for `octo_agent` for an existing client without that scope is refused and adds no edge.
  Docs: `docs/cross-tenant-authentication.md`, "The AI service's MayActAs edge to the System Builder".
- AB#6062 Fix: MCP's agent exchange of a run or confirm token refuses the token once its actor (the subject's
  `client_id`) is disabled or gone, not only when its `MayActAs` edge is removed. `octo_run` and `octo_proposal` stay
  refused on every grant type but client_credentials/on-behalf-of (`octo_run`) and on-behalf-of (`octo_proposal`), now
  one rule (`AgentRunConstants.GrantMayCarryRun`/`GrantMayCarryProposal`). Every on-behalf-of, also a plain one without
  `octo_run`, refuses a locked-out user (documented).
- AB#8480 New: confirm tokens. On-behalf-of through an agent client accepts `octo_proposal=<proposal id>:<sha256>`
  instead of `octo_run` and issues a five-minute token on the user (`act` = the agent, roles = agent and user
  intersected, scope `octo_agent` only, no refresh token); never together with `octo_run`, never on another request,
  never a `subject_token` of on-behalf-of. MCP's agent exchange keeps the claim. Run tokens now live 15 minutes (set on
  every run token, not the presenting client's lifetime), and on-behalf-of refuses a locked-out user. Docs:
  `docs/cross-tenant-authentication.md`, "Confirm tokens".
- AB#5550 New: MCP's agent exchange accepts a run-scoped delegated token (on-behalf-of through an agent client with
  `octo_run`) and issues a five-minute `octo_api` token on the user: `act` = the agent client, `octo_run`, roles = agent
  client ∩ user recomputed at the exchange, `amr=agent_exchange`, no refresh token. The actor must still hold the
  `MayActAs` edge, the agent client must be an agent client of the tenant and the user must be able to sign in. A subject
  carrying `octo_run` without `octo_agent` is refused by every token exchange (no second hop). Docs:
  `docs/cross-tenant-authentication.md`, "Agent exchange of a run-scoped delegated token".
- AB#8459 New: run-scoped agent tokens. The token request parameter `octo_run` names an agent run and is copied into
  the access token. It is accepted only on `client_credentials` of an agent client and on on-behalf-of through an agent
  client by an actor with a `MayActAs` edge; that delegation (refused before) now issues a token on the user with the
  agent-and-user role intersection, `act` = the agent, `octo_run` and no scope but `octo_agent`. Every other request
  with `octo_run`, a malformed or repeated value, a delegation through an agent without `octo_run` or with another
  scope, and a run token presented as `subject_token` again are refused. Docs: `docs/cross-tenant-authentication.md`,
  "Run-scoped agent tokens".
- AB#9854 Fix: a service-account token exchange whose gate cannot read its state (the tenant registry or a tenant
  database throws) answers `temporarily_unavailable` with HTTP 503 instead of `access_denied` with HTTP 400. The mesh
  adapter's cross-tenant guard took the 400 for a refusal of the target, so a consolidation with `onRefused: Report`
  dropped every company during an identity store outage and succeeded; it now fails. An allow-list that cannot be
  read still counts as not permitted (`grant_not_permitted`, 400). Every real refusal (not
  provisioned, not permitted, shadow client invalid, mirrored client, ambiguous subject) stays `access_denied` with
  HTTP 400.
- AB#9729 New: agent token exchange. An agent's service-account client gets the new API scope `octo_agent`
  (System.Identity.Bootstrap 1.12.0, entity 660…18, attached to the MCP resource indicator only, never to octoAPI), so its
  token opens no platform API. The RFC 8693 exchange turns it into a five-minute `octo_api` token for the agent client
  (`act` = the agent client id, `amr=agent_exchange`, no refresh token) only when it is presented by the confidential,
  exchange-only client `octo-mcpServices-agent-exchange` of the agent's own tenant and the agent client is enabled. Every
  other way is refused: another tenant, the public MCP device client, a shadow client of the service-account exchange
  (AB#9777 no longer carries an agent token into a parent, sibling or child tenant), any other client, a public client
  of that id, a user subject with `octo_agent`, a subject that is no agent token, and a second exchange of the issued
  token (it carries `act`). The service-account gate also refuses every subject client registered with `octo_agent`
  (`AgentClient`), so a token the agent requested without any scope cannot take that path either; every refusal is
  audited. Details: `docs/cross-tenant-authentication.md`, "Agent token exchange".

- AB#9803 New: duplicate association check and cleanup. `scripts/identity-association-duplicate-check.sh` (read-only)
  reports every group of `RtAssociation` documents with the same origin, role and target per tenant database (all
  associations, not only the seed): count, `_id`s oldest first with their ObjectId creation time, and whether the copies
  are identical; one bounded aggregation per tenant (`$group`/`$match`/`$sort`/`$limit`, `allowDiskUse: false`,
  `maxTimeMS`, secondaryPreferred), guard against deletes and output stages. `scripts/identity-association-duplicate-cleanup.sh`
  keeps the oldest copy per group of one tenant and deletes the others by `_id`: dry run by default, `--apply` writes a
  local backup of every document first, deletes only documents equal to their backup line, and refuses on stale input, differing copies, an unwritable or incomplete
  backup or more than `--max-delete`, then re-checks. Shared MongoDB access in `scripts/lib/identity-mongo.sh`.
  A revoke deleted only one of two copies, so the grant stayed. Details: `docs/tenant-provisioning.md`.
- AB#9803 New: read-only seed check `scripts/identity-bootstrap-seed-check.sh`. Lists per tenant database whether the 41
  entities and 23 associations of System.Identity.Bootstrap 1.10.0 exist exactly once, with their CK type, and whether a
  seed client carries `provisionedByParentTenantId` of a tenant outside the tenant's ancestors - the traces concurrent
  tenant seed imports on a shared import command could leave. mongosh in the MongoDB pod, read operations only (write
  guard), password on stdin only; `BootstrapSeedCheckManifestTests` keeps the embedded list equal to the seed files.
  Details: `docs/tenant-provisioning.md`.
- AB#9803 Test: `ConcurrentTenantSeedImportIntegrationTests` runs the real `DefaultConfigurationInitializationService` over
  six fresh child tenants (setup in parallel through one creator service) and checks that every tenant holds exactly the
  System.Identity.Bootstrap seed and all its associations and that no "Duplicate RtId" warning is logged. It failed with
  the engine that shared one import command between concurrent tenant imports and passes with the engine that takes one
  command per import (octo-construction-kit-engine, same work item); this repository's code is unchanged.

- AB#9325 Test: the System.Identity major-upgrade integration test installs the published 2.30.0 through the service
  path (`ImportCkModelAsync(CkModelId)` from the in-memory test catalog `TestCkModelCatalog`) instead of the caller
  import, which the engine will refuse for every `System`/`System.*` model (`CK_SERVICE_MANAGED_MODEL`). Test code
  only; it passes with the current and the refusing engine.

### Security

- **Mirrored clients get the roles their original lists (System.Identity 3.9.0).** A confidential client-credentials
  client carries `MirrorRoleNames`; identity assigns exactly these roles to every tracked mirror in every child tenant (nested and
  new tenants included) after each mirror convergence (tenant setup, `ReRunTenantSetup`, `Client.ProvisionMirrorInTenant-1`,
  `Client.ProvisionMirrors-1`, update of the original, the periodic reconciliation), idempotently. New method
  `Client.SetMirrorRoles-1` (`roleNames`, `dryRun`): `TenantManagement` with a token of the original's tenant or one of its ancestors;
  every added name must be a role of the original's tenant (`MIRROR_ROLE_NOT_FOUND`; a child-only role is never listed, and a child
  grants a name only as the same role the original's tenant knows, else `roleRefused`); `TenantManagement`,
  `UserManagement`, `SecretManagement`, `AdminPanelManagement` and `AiBudgetAdmin` are never mirrored (`MIRROR_ROLE_NOT_ALLOWED`);
  public clients are refused (`CLIENT_NOT_CONFIDENTIAL`); the role change guard applies (role not held, self-grant). Identity
  removes only the roles it manages, adopts a listed role a mirror already holds, leaves hand-set roles alone, records a role a
  tenant administrator removed as declined and does not add it again (a re-created mirror is granted again), and never serves an
  untracked copy of the client. Every grant, removal, adoption and decline is an event in the child tenant. A missing role is a
  WARN; a failed write never fails a tenant setup and is retried by the next pass. With the default empty list nothing changes.
  ⚠️ The inherited parent secret is still accepted by every mirror, so one leaked secret of such a client holds the mirrored role
  in every tenant: keep lists short (prefer a narrow deploy role). See `docs/client-mirroring.md`, `docs/identity-methods.md`.

- **Every token of an agent client carries `octo_agent` (AB#6054).** A client whose allowed scopes contain
  `octo_agent` gets tokens only through `client_credentials`; `octo_agent` is added when the request names no scope;
  any other grant type is refused with `unauthorized_client` and any other scope with `invalid_scope`. Together with
  the `403 AgentTokenNotAccepted` of octo-common-services an agent token reaches no OctoMesh API but the MCP agent
  endpoint. Tests: `AgentTokenExchangeHttpTests`. Docs: `docs/cross-tenant-authentication.md`.

- **Token exchange for service-account subjects (AB#9777).** A client-credentials token of tenant T can be exchanged
  into T's registry parent, sibling (same parent, not the system tenant) or child U, presented by U's own public shadow
  client `xt_{T}_{clientId}` (token-exchange grant only). The issued token is client-shaped for the shadow client
  (`tenant_id=U`, U's `tenant_gen`, exactly the shadow client's roles in U, `act` = the source client, 5 minutes, no
  refresh). Refused: the system tenant, other relations, mirrored or disabled subject clients, `act` subjects, `xt_` or
  ambiguous names, unprovisioned or over-capable shadow clients and, for a parent or sibling, a U that T's allow-list
  does not permit. User exchanges are unchanged. See `docs/cross-tenant-authentication.md`.

- **New platform role `AiBudgetAdmin` (System.Identity.Bootstrap 1.11.0).** Seeded with rtId 660…63 in the
  system tenant and every child tenant (re-import through the version bump). The AI service accepts it only in a token
  of the system tenant to set a tenant's monthly LLM spend cap (`system/v1/aiSpendCaps`, octo-cli `SetAiSpendCap`); a
  holder in a child tenant is refused there. Not assigned to TenantOwners. The setup step `AiBudgetAdminGrant` grants it
  once to the human administrators of the system tenant (same rule and mechanism as the SecretManagement grant, now
  shared as `AdministratorRoleOneTimeGrant`; marker `AiBudgetAdminGrant`; never in a child tenant, never to a group or
  client); without it nobody could hold the role, because the role-change guard lets only a holder grant a platform role.
  Further people get it from a holder with `AddUserToRole`.
- **New API scope `ai.llm.invoke` for the AI service's central-key LLM gateway (System.Identity.Bootstrap 1.10.0).** The
  blueprint seeds the scope in the system tenant and every child tenant and attaches it to `octoAPI`, the audience the AI
  service validates; existing tenants get it with the re-import the version bump triggers. No client of the blueprint
  allows it, so neither a user login nor Refinery Studio, octo-cli, the swagger or the MCP clients can obtain it. The
  pipeline service accounts (Communication Controller) and the AI service's client-credentials client grant it in their
  own registration. The scope alone does not open the gateway: it also needs the central key, `KeySource=CentralKey` and a
  cap for the tenant. Details: `docs/client-credentials.md`.
- **Only the identity service writes identity data (System.Identity 3.6.0).** Every root type of the model declares
  `writeAccess: { channels: [ System.Identity/IdentityService ] }` (inherited by the resources and identity providers), and no service
  opens a session on that channel. Before, a caller with nothing but the `octo_api` scope could create, update or delete roles (a
  rename changed the rights of every holder), groups, clients (secrets, scopes, redirect URIs), identity providers, data policies
  (enforcement mode) and data permissions through the generic GraphQL mutations, the caller path of `ImportRt` and adapter write nodes,
  without the roles, guards, validation and cache refresh of the REST API and the methods. These writes are now refused by the engine
  (message 144) before anything is written; generic reads are unchanged. Not affected: the REST API and the CK methods, blueprint seeds,
  the system path of `ImportRt`, tenant restores and mesh adapter nodes configured with `identity: System` (system session; deploying
  such a pipeline needs `UserManagement`). **Behaviour change:** an import a user starts through the API (`ImportRt`, caller
  path) that contains identity entities is refused as a whole; use a blueprint or the REST API for them. **Rollout gate:** the model
  needs engine 3.5.71 or newer (`minEngineVersion`); every service of an environment must run it before this identity build, an older
  engine refuses the model. Details: `docs/ck-model.md`.
- **Every REST facade of an identity method checks the target's data permission, as the GraphQL gateway does.** Under an enforcing data
  policy on groups, clients or users, the REST group role and membership endpoints, the client role and overlay URI endpoints, the user role
  endpoints, the user merge (target user) and the administrator password reset wrote a target the caller may not read or write, while the
  same method over GraphQL refused it (CWE-863: the REST facade dispatches in-process, where no gateway runs). The handlers now evaluate
  the target themselves with the gateway's answers: not readable = `404` (`METHOD_TARGET_NOT_FOUND`), readable but not writable = `403`
  problem `METHOD_FORBIDDEN` (`data-permission`), nothing changed. Intended REST change, listed per endpoint in
  `docs/identity-rest-facades.md`; the GraphQL answers do not change, and nothing changes without an enforcing policy (open by default).
  The static methods behind a REST facade - the `ExternalTenantUserMapping` methods (admin provisioning, the mapping create),
  `User.CreateUser` (`POST users`) and `Client.CleanOverlayEntries` (`DELETE clients/cleanOverlayEntries`) - check the caller's `Write`
  permission on their declaring type, as the gateway does for static methods: same `404` / `403` answers, nothing written.
- **The client mirror backfill and the mirror secret rotation keep the cross-tenant and role rules on every transport.**
  `Client.ProvisionMirrors` refuses a call tenant outside the caller's tenant subtree (`METHOD_FORBIDDEN`, `tenant-out-of-scope`), as
  `ProvisionMirrorInTenant` does for a named child; an allow-listed cross-tenant service client can no longer backfill the children of a
  tenant outside its own subtree. `Client.RotateMirrorSecret` stages `IdentityApiAuthorization:RoleEnforcement=Warn` only for its REST
  facade; over the bus or the GraphQL gateway a caller without `SecretManagement` is refused.
- **A group created with initial roles passes the role change guard.** `POST groups` (and the new `Group.CreateGroup` method) refuse an initial
  built-in role the caller does not hold (`403` problem `role-not-held`, audited, nothing created), as `PUT groups/{group}/roles` does. Before, a
  caller could create a group with such a role and join it later. Intended REST change.

### Changed

- **NuGet dependencies updated within the .NET 10 line.** OpenIddict 7.6 to 7.9 (server and validation fixes, among them an audience
  check of client assertions and the authorization entry check of the validation stack, neither of which this service's
  configuration uses; token, cookie and signing behaviour is unchanged), `System.Security.Cryptography.Pkcs` and `.Xml` 10.0.15, QRCoder
  1.9, NLog.Web 6.3 and the test packages (FluentAssertions, Testcontainers, xunit, coverlet). Held: Novell.Directory.Ldap 4.1 (changes
  the LDAP connect path, no test covers it) and every 11.x package.
- **Create, update and delete of identity providers, e-mail domain group rules, data permissions and policies and clients, and the update
  and delete of external tenant user mappings, run CK methods (System.Identity 3.8.0).** The REST write endpoints of
  `IdentityProvidersController`, `EmailDomainGroupRulesController`, `DataPermissionsController` (create, delete, policy create and delete),
  `ClientsController` (create, update, delete) and `ExternalTenantUserMappingsController` (update, delete) are facades of the new
  `IdentityProvider.CreateIdentityProvider/UpdateIdentityProvider/DeleteIdentityProvider` (declared on the abstract base, inherited by the seven
  provider types; the concrete type of the call is the provider type), `EmailDomainGroupRule.CreateEmailDomainGroupRule/Update.../Delete...`,
  `DataPermission.CreateDataPermission/DeleteDataPermission/CreatePolicy`, `DataPolicy.DeleteDataPolicy`, `Client.CreateClient/UpdateClient/
  DeleteClient` and `ExternalTenantUserMapping.UpdateMapping/DeleteMapping` methods; generic writes of these types are refused since 3.6.0, so the
  methods are the GraphQL path. Secrets stay write-only: the `clientSecret` parameters are `sensitive` (never logged, never in a result or an
  audit event), the provider secret is stored encrypted, the client secret as a hash; the provider and client create/update are gated like the
  other secret methods (`Methods:Identity:EnablePasswordMethods`, local only for their REST facade while it is off). `Client.CreateClient` sets
  the protocol defaults of a new client on the server. Roles equal the REST policies; a client secret still needs `SecretManagement`. Intended
  REST changes (parity table in `docs/identity-rest-facades.md`): an unknown id on update or delete is `404` (provider and rule update inserted
  before, deletes answered `200`); a duplicate data permission is `409` and an unknown permission or policy `404` (both were unhandled `500`); a
  provider update on another provider type is `404`; an unexpected client write failure carries a fixed message instead of the exception text.
  `DataPermission.DeleteDataPermission` also deletes the bound policies, so it needs the write permission on each of them (as `CreatePolicy`
  needs it on `DataPolicy`): one the caller may not write or see refuses the whole delete with `METHOD_FORBIDDEN` (`data-permission`, REST
  `403`) and nothing is deleted. `IdentityProvider.UpdateIdentityProvider` without `allowSelfRegistration` keeps the stored value (a create
  without it still defaults to true, as the REST DTO).

- **CI: a stalled Test step names the test and the MongoDB state (AB#6723).** The Test step runs with `--blame-hang
  --blame-hang-timeout 8m --blame-hang-dump-type none`, `xunit.runner.json` reports tests longer than 2 min, a filtered
  `$currentOp` summary of the Testcontainers MongoDB is printed on a failed job, and `Sequence_*.xml` plus the samples
  are published as artifact `hang-evidence-<attempt>`. The Test step no longer retries (a retry could hide red tests). Where to
  look: `docs/testing.md`, "Hang evidence in CI".

- **Create, update and delete of roles, groups, API scopes and API resources run CK methods (System.Identity 3.7.0).** The REST write endpoints of
  `RolesController`, `GroupsController` (create, update, delete), `ApiScopesController` and `ApiResourcesController` are facades of the new
  `Role.CreateRole/UpdateRole/DeleteRole`, `Group.CreateGroup/UpdateGroup/DeleteGroup`, `ApiScope.CreateApiScope/UpdateApiScope/DeleteApiScope` and
  `ApiResource.CreateApiResource/UpdateApiResource/DeleteApiResource` methods (in-process, one `Identity.Method` event per call); the same methods
  are the GraphQL path, since generic writes of these types are refused. Routes, bodies and status codes are unchanged except the intended changes
  in the parity table of `docs/identity-rest-facades.md`: a group create with an unknown role id is `404` and creates nothing (was `500` with a
  half-created group); a rename of an API scope or resource onto another one's name is `409` (was a duplicate); a blank scope name is `400` (was an
  unhandled `500`); unexpected failures carry a fixed message instead of the exception text; under an enforcing data policy a caller who may not write
  the type or the target is refused (`404` / `403`). Known limitation: the stored API resource secret hashes stay readable through generic GraphQL
  until the next major (`access: Hidden` is a Major).

- **The REST client mirror endpoints run the client mirror methods, the REST admin provisioning writes and the mapping create run
  static `ExternalTenantUserMapping` methods (System.Identity 3.5.0).** `POST clients/{clientId}/mirrors/provisionInExistingTenants`,
  `…/provisionInTenant`, `…/{childTenantId}/secret`, `DELETE …/mirrors/{childTenantId}` and `PATCH clients/{clientId}/autoProvisionInChildTenants` are
  facades of the new `Client.ProvisionMirrors`, `ProvisionMirrorInTenant`, `RotateMirrorSecret`, `RemoveMirror` and `SetMirrorAutoProvision`;
  `POST adminProvisioning/{target}`, `…/withGroups`, `…/provisionCurrentUser`, `DELETE adminProvisioning/{target}/{mappingRtId}` and
  `POST externalTenantUserMappings` are facades of the new static `ExternalTenantUserMapping.ProvisionAdmin`, `ProvisionAdminWithGroups`,
  `ProvisionCurrentUser`, `RemoveAdminProvisioning` and `CreateMapping`. One implementation, one `Identity.Method` audit event per call, in-process
  outside the request. The target-tenant rule of the REST filter (the child or target tenant must lie in the caller's tenant subtree) now also holds
  for a GraphQL caller; the mirror service keeps its own parent-subtree check. The mirror secret rotation is registered local only while
  `Methods:Identity:EnablePasswordMethods` is off; its secret is never logged, audited or traced. Routes, bodies and status codes stay. Intended REST
  changes, each with its reason (parity tables in `docs/identity-rest-facades.md`):
  - with an **enforcing data policy** on clients (open by default), a parent client the caller cannot read answers like an unknown one (`404`), one
    they may read but not write `403` (`METHOD_FORBIDDEN`, `data-permission`), and nothing changes in either tenant (REST ignored the data policy:
    CWE-863);
  - rotating or deleting the mirror of a parent client that no longer exists answers `404` (the delete removed the orphaned tracking row before):
    the method target is the parent client; the reconciliation job removes such rows;
  - the backfill is bound by the method timeout of 300 s (`504` after it; provisioning done so far stays, a re-run finishes it);
  - `provisionCurrentUser` writes the user name stored in the caller's tenant instead of the token's name claim (the method caller carries no
    profile claims; the stored name is the one the token exchange matches);
  - the cross-tenant grant audit events (`Identity.CrossTenantGrant*`) name the caller (`actorName`) by the user name stored for its subject in
    its token tenant instead of the token's name claim (the same value for tokens this service issues; the method caller carries no profile
    claims and a name parameter would be caller-controlled); a service caller stays its client id, and a subject without a stored user is
    recorded as the subject with a WARN line;
  - provisioning into a child tenant still mirrors every flagged client of the parent, also flagged clients the caller cannot read under an
    enforcing client data policy (their own flag asks for the mirrors); the answer and the audit carry only counts and the named client;
  - a `withGroups` group id that is no object id is skipped like an unknown group id (an unhandled `500` before);
  - an unexpected failure answers the `500` problem `METHOD_HANDLER_FAILED` without the exception text; under `RoleEnforcement=Warn` a caller
    without the role is refused by the method, as for the other facades;
  - the target-tenant rule keeps the staging of the REST filter for REST calls (`RoleEnforcement=Warn` logs and allows a target outside the
    caller's subtree, as before), but a call over the bus or GraphQL is refused in either mode: a new path without existing callers to surface.
  `CreateMapping` does not yet replace the generic GraphQL create of `ExternalTenantUserMapping`: that flag is a Major on the existing type and is
  planned for the next System.Identity major. **Client impact:** none for callers with the documented roles and tenants under the default
  configuration.

- **The REST secret write endpoints run the secret methods, the REST data-permission grant, revoke and enforcement-mode
  endpoints run the `DataPermission` / `DataPolicy` methods (System.Identity 3.4.0).** `POST`, `PUT`,
  `POST …/delete` and the deprecated `DELETE …/{secretValue}` of `apiSecrets/client/{clientId}` and
  `apiSecrets/apiResource/{name}` are facades of `Client.AddSecret`, the new `Client.UpdateSecret`, `Client.RemoveSecret` and the new
  `ApiResource.AddSecret` / `UpdateSecret` / `RemoveSecret`; `POST/DELETE dataPermissions/{permissionId}/roles/{roleName}` and
  `PUT dataPermissions/policies/{policyRtId}/enforcementMode` are facades of `DataPermission.GrantToRole`,
  `DataPermission.RevokeFromRole` and the new `DataPolicy.SetEnforcementMode`. One implementation, one `Identity.Method` audit event
  per call (the enforcement switch names the old and the new mode); the method runs in-process outside the request. The secret
  handlers are registered **local only** while `Methods:Identity:EnablePasswordMethods` is off, so the REST endpoints keep working on
  every cluster, GraphQL still answers `METHOD_HANDLER_NOT_AVAILABLE` there and no secret reaches the broker. Routes, bodies and
  status codes stay (the add still answers the clear text once plus the stored hash; the secret reads stay REST reads). Intended REST
  changes, each with its reason (parity tables in `docs/identity-rest-facades.md`):
  - adding a secret to a **public client** (`RequireClientSecret` false) or with an **expiration in the past**, adding or
    updating a secret with the reserved description `octo:mirror-own-secret` and updating a mirror's own secret, answer `400` and store nothing (the secret could never be
    used, or the mirror sync would treat it as a mirror's own credential; the methods refused it from the start);
  - with an **enforcing data policy** on clients, API resources, data permissions, data policies or roles (open by default): an owner,
    permission or policy the caller cannot read answers like an unknown one (`404`), one they may read but not write answers `403`
    (`METHOD_FORBIDDEN`, `data-permission`), revoking a permission from a role the caller cannot read while that role holds it
    answers `403` without a change, and switching the enforcement mode also needs the right to write the policy's data permission
    (REST changed it regardless of the data policy: CWE-863);
  - an unknown data permission, role or data policy and a malformed policy id answer `404` (an unhandled `500` before);
  - an unexpected failure of a secret write answers `400` with a fixed message instead of the exception text; for `Client.AddSecret` and
    `Client.RemoveSecret`, a write that loses 20 times against concurrent writers is such a failure (`409` before): a new error code on
    those existing methods would be a Major (row M8); the new methods answer `409` as before (`CONCURRENT_CHANGE`);
  - an update or remove also finds the secret by its clear text, not only by the stored value; an update keeps the secret's `Type`
    (`SharedSecret`) instead of clearing it.
  The enforcement switch also clears the cached policy table of the identity replica that served the call, so the new mode applies
  there at once. **Lag:** other identity replicas and every other service that enforces data policies (asset repository, mesh adapter,
  report and bot services) still pick the new mode up only when their cached policy table expires (TTL 60 s,
  `DataPermissionResolver`); there is no invalidation event, as before with REST - up to one minute after the switch they may still
  apply the old mode. **Client impact:** none for callers of confidential clients with valid ids under the default
  configuration; REST is not deprecated by this change.

- **The REST group role and membership endpoints run the `Group` methods, the REST client role and overlay endpoints run new
  `Client` methods (System.Identity 3.3.0).** `PUT groups/{g}/roles`, `PUT/DELETE groups/{g}/members/users|clients|groups/{id}`,
  `PUT clients/{id}/roles`, `PUT/DELETE clients/{id}/roles/{role}`, `POST clients/{id}/overlayUris` and
  `DELETE clients/cleanOverlayEntries` are facades of `Group.SetRoles`, `Group.AddMember`, `Group.RemoveMember`, the new
  `Group.AddChildGroup` / `Group.RemoveChildGroup`, and the new `Client.SetRoles`, `Client.AddRole`, `Client.RemoveRole`,
  `Client.ApplyOverlayUris` and static `Client.CleanOverlayEntries`. One implementation, one guard set, one `Identity.Method` audit event
  per call; the method runs in-process outside the request. Routes, bodies and status codes stay; where a method answers differently
  the facade maps it back to today's answer. Intended REST changes, each because today's behaviour was a bug (parity tables in
  `docs/identity-rest-facades.md`):
  - `PUT groups/{g}/roles` with an unknown role id and adding a user that does not exist to a group answer `404` and change
    nothing (both were an unhandled engine error, `500`); a member or child group id that is no object id
    answers `404` (add, remove child group) or `200` (remove user) instead of an unhandled `500`;
  - with an enforcing data policy on users, clients, groups or roles, a member or role the caller may not read is treated as unknown
    when added, and removing one the group or client holds (also by dropping it in `PUT .../roles`) answers `403`
    (`METHOD_FORBIDDEN`, `data-permission`) without a change
    (REST changed it regardless of the data policy);
  - an unexpected failure no longer returns the exception text (overlay and clean keep `400`, with a fixed message);
  - a caller admitted only by `RoleEnforcement=Warn` (not the default) is refused, as for the user facades.
  **Client impact:** none for callers that pass valid ids under the default configuration; REST is not deprecated by this change.

### Fixed

- **The integration test suite no longer fills its MongoDB with the databases of finished fixtures.** Every disposed class
  fixture and web factory now drops its system database and the databases of every tenant it created, in the background
  (`tests/IdentityServices.IntegrationTests/Fixtures/FixtureDatabaseCleanup.cs`). Before, all of them stayed in the shared test
  container until the end of the run (598 databases, about 100,000 WiredTiger files and 12.7 GB mongod memory locally), and on
  the CI agents the tenant setups of later tests stalled until they were cancelled. Test infrastructure only, no service change.
  Details: `docs/testing.md`, "Disposed fixtures drop their databases".
- **The identity provider methods work through the GraphQL gateway.** `IdentityProvider.CreateIdentityProvider`,
  `UpdateIdentityProvider` and `DeleteIdentityProvider` answered `METHOD_VALIDATION_FAILED` (`ckTypeId`, `not-supported`) or
  `METHOD_TARGET_NOT_FOUND` for every call through the GraphQL gateway (octo-cli, MCP service): the gateway sends the CK type id of the
  concrete type with its element version (`System.Identity/OpenLdapIdentityProvider-1`), the handlers knew only the version-less form of
  the REST facades. `IdentityProviderMethodSupport.ProviderTypeOf` now matches the version-less id and ignores an element version of any
  number (a tenant may hold a newer System.Identity than the service embeds), as it already ignored a model version. Tests call the methods
  with the gateway's form for an OpenID Connect (Azure Entra ID) and an LDAP provider and compare the result with the REST facade.

- **Sign-in and token refresh work with several identity replicas and across restarts (AB#7892).** Authorization codes,
  refresh tokens and PAR `request_uri`s were mapped to their tenant in a static in-process dictionary. With two replicas
  (test-2, AB#8402) the token request of an app whose OIDC client lives in a sub-tenant (Energy Community) often hit the
  replica without the entry; the client was looked up in the system tenant and `POST /connect/token` answered
  `401 invalid_client`, the app looped back to tenant discovery. After a restart, clients refreshing without `acr_values`
  fell back to the system tenant the same way. Now every such value carries its tenant (`OidcTenantMarker`,
  `{tenantId}:{value}`; inside the URN for `request_uri`), like the device code since AB#7891: marked on the response,
  stripped before OpenIddict reads the request. The marker only selects the tenant token store, so a changed marker is
  rejected like an unknown value (`invalid_grant`). Nothing extra is stored; `TokenToTenantMap` is gone.
  `/connect/revocation` and `/connect/introspect` resolve the tenant of a marked refresh token too (before, revoking the
  refresh token of a sub-tenant public client without a bearer header failed with `invalid_client`).
  **Client impact:** none — codes, refresh tokens and `request_uri`s are opaque and passed back unchanged; their values
  are longer by the tenant prefix. Values issued before the update keep the old fallback (`acr_values`, else system
  tenant). **Operator note:** deploy with a single replica and the `Recreate` strategy first; enable more than one replica only
  after every pod runs this version (old pods reject marked values). A rollback below this version makes refresh tokens
  issued since the update unusable; those users sign in again.

### Added

- **Identity refuses token exchange, on-behalf-of, refresh tokens, authorization codes and device codes of an earlier
  tenant with the same id (AB#9017, Security, AB#8970).** Refresh tokens, authorization codes and device codes now store
  the tenant generation read at issuance as a private claim of the stored grant (`octo_grant_tenant_gen`, never in a token
  or userinfo). On redemption, and for the `subject_token` of a token exchange or on-behalf-of request (its `tenant_gen`),
  identity compares that value with the tenant's current generation through the AB#8999 check of octo-common-services.
  The option is the one of the resource services, `TenantAuthorization:TenantGenerationEnforcement`
  (`OCTO_TENANTAUTHORIZATION__TENANTGENERATIONENFORCEMENT`): `LogOnly` (default) only logs and counts
  (`octo.tenant_auth.generation_checks`, `transport=grant`, `grant_type`), `Enforce` answers `invalid_grant` for a
  mismatch or a missing value (`server_error` when the generation cannot be read); the system tenant and tenants without
  a generation are never refused. A refused grant is not redeemed (a refresh token is not rotated) and a refused exchange
  creates no shadow user. Issuing an authorization code or approving a device code now reads the tenant lifecycle record
  once (a failed read issues the grant without a generation instead of failing the sign-in). **Client impact:** none in `LogOnly`; in `Enforce` users with a refresh token issued before this version sign in
  again. **Rollout:** identity with this version on an environment before AB#9000 switches it to `Enforce`. Details:
  `docs/authentication.md` § Grants of an earlier tenant.

- **Identity's own API now runs the platform tenant check on bearer tokens (AB#9017, Security).** The JWT bearer
  handler labelled validated identities `AuthenticationTypes.Federation`, and `TenantAuthorizationMiddleware` only checks
  identities labelled `Bearer`, so the route-tenant check (and the `tenant_gen` check of AB#8999) never ran on a bearer
  request to identity; only the role and own-tenant requirements of the identity API stopped foreign tokens.
  `ConfigureJwtBearerOptions` now sets `TokenValidationParameters.AuthenticationType = "Bearer"`, like octo-mcp-service.
  Identity uses the library defaults, `UserTokenEnforcement=Enforce` and `ServiceTokenEnforcement=Enforce`: a user or
  service token of another tenant on a tenant route of identity is answered 403 (exceptions as everywhere:
  `TenantAuthorization:CrossTenantServiceClientIds`, endpoints marked for parent-tenant administration). The identity API
  tests already expected this (the test host labels its bearer principals `Bearer`). **Client impact:** a caller that
  used a foreign-tenant token against identity gets 403; such a caller must use a token of the route tenant (token
  exchange). **Fallback:** `OCTO_TENANTAUTHORIZATION__USERTOKENENFORCEMENT=LogOnly` /
  `OCTO_TENANTAUTHORIZATION__SERVICETOKENENFORCEMENT=LogOnly` on identity only logs "would be denied".

- **Every access token names the generation of its tenant: claim `tenant_gen` (AB#8997, Security, AB#8970).** The value is
  the `CreatedUtc` of the tenant's lifecycle record (system database) as Unix milliseconds, a decimal string such as
  `"1763193600123"`. Identity stamps it on the access tokens of every grant — authorization code, device code, refresh
  token (read again at each refresh), client credentials, token exchange, on-behalf-of, impersonation and cross-tenant
  login — and never on id tokens or userinfo. A tenant without a lifecycle record or without `CreatedUtc` gets no claim;
  when the record cannot be read the token request fails with `server_error` instead of issuing a token without it
  (before the code or refresh token is redeemed, so a retry works).
  Resource services use it from AB#8999 on to refuse tokens of a deleted tenant presented to a new tenant with the same
  id. **Client impact:** one more claim in the access token, nothing else. **Rollout:** identity before the services
  that check the claim. Details: `docs/authentication.md` § Tenant Generation.

- **Every pipeline service account holds `StreamDataReader` (AB#8581).** The asset repository gates stream-data reads on a
  StreamData role (AB#8559). The Communication Controller adds `StreamDataReader` to declarative service accounts on reconcile
  (AB#8563), but not to legacy accounts (created before CK 3.32.0, no `AssignedRoleNames`). Identity now grants the role to every
  `octo-pipeline-sa-*` client the same way it grants `FileManagement`: in the identity-data command that creates or touches the
  account, and at every tenant setup (identity start, tenant create, full tenant update). The grant is additive — a legacy account
  keeps every role it had — a declarative account holds the role once, only clients with the exact prefix are touched and only when
  the role is seeded. Both baseline roles now come from one list (`PipelineServiceAccountBaselineRoles`); the former
  `PipelineServiceAccountFileRoleGrant` / `PipelineServiceAccountFileRoleLock` are `PipelineServiceAccountRoleGrant` /
  `PipelineServiceAccountRoleLock`. The REST/CLI proof report of AB#6542 still covers `FileManagement` only.
  Known gap, unchanged from AB#6467 and now also for `StreamDataReader`: the client-id prefix is the only trust check, so a
  client administrator can obtain the baseline roles for a client it creates under the prefix without holding them (AB#8618).

  **Operator note:** the manual `octo-cli -c AddClientToRole … StreamDataReader` step for legacy pipeline service accounts before a
  tenant switches the stream-data gate to `Enforce` is **no longer needed**. Once identity with this change runs, the next identity
  start (or tenant setup, or workload deploy) grants the role.

### Deprecated

- **Identity wave 2 of the REST write endpoints.** The 60 write endpoints that are facades of the group, client role and overlay,
  secret, client mirror, data permission, admin provisioning and CRUD methods (System.Identity 3.3.0 to 3.8.0) are deprecated in
  wave `IdentityWave2`: every response carries `Link: <…/identityService/methods#<anchor>>; rel="deprecation"`, the OpenAPI
  operations are `deprecated`, and `octo.rest.deprecated.calls` counts the calls per endpoint template and client id. The
  `Deprecation` header follows once `restDeprecation.waves.IdentityWave2.since` is set at the first production delivery; there is
  no `Sunset` header and no sunset date. Response headers only; routes, bodies and status codes are unchanged. The endpoint list
  and the endpoints that stay REST (reads, secret lookups, cross-tenant lookups) with the reasons: `docs/identity-rest-facades.md`,
  "Deprecation of the identity wave 2 endpoints".
- **Identity wave 1 of the REST user endpoints (AB#8415).** `PUT users/{userName}/roles`,
  `PUT`/`DELETE users/{userName}/roles/{roleName}` and `POST users/{userName}/merge` are deprecated in favour of the methods
  `User.SetRoles`, `User.AddRole`, `User.RemoveRole` and `User.Merge` (GraphQL `systemIdentityUsers { … }`). Every response
  carries `Link: <method documentation>; rel="deprecation"`, the OpenAPI operations are `deprecated: true` and every call is
  counted on `octo.rest.deprecated.calls` (endpoint template, client id, status class). The dates are configuration, not code
  (`RestDeprecation:Waves:IdentityUsers1:Since|Sunset`, Helm `restDeprecation.waves.IdentityUsers1.since|sunset`): **deprecated
  since 2026-11-08** (first production delivery of r3.5.68, the first release with this change), **sunset date to be announced**
  (Gerald 2026-11-11: no fixed compatibility window; the sunset date is decided once the migration functions are implemented, so
  no `Sunset` value is configured and no `Sunset` header is sent until then). `since` is set for all clusters in
  `octo-mesh-deployment` and takes effect with each cluster's next deploy; until then a cluster sends no `Deprecation` header. The endpoints are removed only after the sunset and only when the call counts show that
  the clients have switched. Behaviour, routes, bodies and status codes are unchanged. `POST users` and
  `POST users/ResetPassword` are not part of this wave; they have a wave of their own (next entry).
- **Identity password wave of the REST user endpoints (AB#8860).** `POST users` and `POST users/ResetPassword` are deprecated
  in favour of the methods `User.CreateUser` and `User.ResetPassword` (GraphQL `systemIdentityUsers { … }`, SDK
  `RtUserMethodClient.CreateUserAsync` / `ResetPasswordAsync`). Same mechanics as wave 1: `Link` header to the method
  documentation (`…/identityService/methods#usercreateuser`, `#userresetpassword`), OpenAPI `deprecated: true`, counter
  `octo.rest.deprecated.calls`; no header or label carries the user name, e-mail or password. Own wave, because it starts with
  another release: `RestDeprecation:Waves:IdentityUsersPassword:Since|Sunset` (Helm
  `restDeprecation.waves.IdentityUsersPassword.since|sunset`). `since` = delivery day of the release with AB#8418, set by Ops at
  rollout; sunset to be announced, as for wave 1. Without configured dates the endpoints answer exactly as before. The REST
  reset still sends the password-reset e-mail; the method sends none until AB#7775.

### Fixed

- **The self-grant refusal reads correctly for clients (AB#8583).** The `title` of the REST `403 self-grant` problem said
  "You cannot grant additional roles to your own user." also to client-credentials callers (AB#8569). It now reads "You cannot grant additional roles to yourself." for users and clients. The code `self-grant` and the method error
  (`METHOD_FORBIDDEN`, `reason=self-grant`) are unchanged.

- **`AddClientToGroup -cid <clientId>` works with the client id (AB#8571).** `PUT`/`DELETE {tenant}/v1/groups/{group}/members/clients/{client}`
  passed the value straight into an rtId parse, so the OAuth client id — what octo-cli documents and sends — answered `500`; only the client's
  rtId worked. Both now work: the rtId of an existing client wins, otherwise the value is looked up as client id (so a client id that looks like an
  rtId works too). An unknown client id or rtId answers `404` with a message instead of `500` and writes nothing. `DELETE` with the rtId of a deleted client still removes its leftover edge. `Group.AddMember` / `Group.RemoveMember` resolve clients the same
  way (shared `GroupClientMemberResolver`). The role change guard judges the resolved client as before.

- **A client can no longer grant roles to itself (AB#8569).** The `self-grant` rule of the role change guard only knew user sessions, so a
  client-credentials client holding `UserManagement` (e.g. through `TenantOwners`) could add itself to a group carrying an app role such as
  `EnergyCommunityOperators` and gain `EnergyCommunityManagement` with its own token. A client-credentials caller is now "self" for its own client,
  with the semantics of the user path: direct client roles (`PUT clients/{id}/roles`, `PUT clients/{id}/roles/{roleName}`), its own group membership
  (REST and `Group.AddMember`), a role added to a group its client is in, directly or through a parent group (REST and `Group.SetRoles`), and a group nested into
  such a group answer `403 self-grant` (`METHOD_FORBIDDEN`, `reason=self-grant`), with the same WARN log and `Identity.RoleChangeRefused` event. A user
  session that carries the client's id as `client_id` is not that client. Removing its own rights, grants to other principals (AB#8564), `role-not-held` for
  platform roles and service-internal provisioning over the bus are unchanged. A scratch-tenant creator client can no longer give itself an app role.

- **Tenant owners can assign the roles their tenant's blueprints seed (AB#8564).** The role change guard of AB#7914/AB#7927/AB#7928
  refused every built-in role the caller did not hold, so a tenant owner could not give a client or user `EnergyCommunityManagement`,
  `EnergyCommunityReporting`, `MeterReporter` or `MeshmakersAccounting`, neither directly nor through group membership or nesting
  (`403 role-not-held`). A caller holding `UserManagement` may now grant **app roles** (built-in roles of a blueprint other than
  `System.Identity.Bootstrap`) without holding them. **Platform roles**, the 17 roles of the Bootstrap seed, keep the protection; a group
  that carries both needs only its platform roles held. The platform set is read from the embedded Bootstrap blueprint (no hand-kept list;
  fail closed when it cannot be read). Callers without `UserManagement`, `self-grant`, `last-administrator` and the data-policy protection of
  AB#5859 are unchanged. Refusals are logged as before; an allowed app-role grant is logged at INFO with caller, target and roles.

### Changed

- **AB#8529** — the first tenant administrator of a tenant without the `TenantOwners` group (direct-role fallback of
  `UserManagementService.CreateAdminUserAsync`) also gets the role `DataModelManagement`, which the asset repository now
  requires for importing CK models, catalog imports, `FixAll`, blueprint install/update/uninstall and catalog refresh.
  `TenantOwners` already carries the role; no seed change.

- **The cross-tenant allow-list answers with the SDK's `CrossTenantGrantPermissionsDto` (AB#8521).** octo-sdk #102 (AB#8346)
  added the DTO to `Communication.Contracts`; the controller-local class of the same name made the build fail (CS0104). The
  `GET`/`PUT CrossTenantGrantPermissions` answers now use the SDK type; the `PUT` body binds to the server-side
  `CrossTenantGrantPermissionsPutBody`, because the SDK DTO defaults the list to `[]` and a body without
  `targetTenantIds` must stay a `400` instead of clearing the list. JSON, ETag/`If-Match`, `412` and `428` are unchanged.
- **One password-policy describer for every REST facade (AB#8415, follow-up of AB#8414).** `UsersController` rebuilds the
  `failedDetails` of a `PASSWORD_POLICY_VIOLATION` with `PasswordPolicyErrorDescriber`, as the account page does; codes and
  descriptions are unchanged.

- **Device-code sign-in works across identity replicas and restarts (AB#7891).** The device flow no longer keeps a
  `device_code`/`user_code` → tenant mapping in process memory (the static `TokenToTenantMap` of
  `OidcTenantResolutionMiddleware`). The device page sends its tenant as `acr_values=tenant:{tenantId}` to
  `/connect/deviceverification`, and the issued `device_code` carries its tenant (`{tenantId}:{code}`), which the
  middleware strips again on `/connect/token`. Before, every second redeem on test-2 (two identity replicas) failed with
  `invalid_grant` and the Allow page could land in the system tenant. No change for octo-cli/octo-sdk (the device code
  is opaque to clients); device codes issued by an older identity before the rollout fail once and need a new
  `login -i`. Documented in `docs/authentication.md` (Device Authorization Flow, note 5).

- **Removing a sibling-tenant grant cuts the user's access at the next token exchange (AB#8344).** For a source tenant
  that is no registry ancestor of T, the exchange gate now also requires that the mapping itself grants a role in T (its
  direct roles or its groups' roles); a role attached directly to the `xt_` shadow user no longer keeps a sibling user in T
  once the mapping is deleted or grants nothing. The next exchange after a deleted grant, a removed last group or emptied
  group roles answers `access_denied` with the prefix `tenant_not_provisioned` (before: `unauthorized_client` after a
  deletion, or admitted through a direct role of the shadow user); a withdrawn permission keeps `grant_not_permitted`. Each
  refusal is audited in T and S (`Identity.CrossTenantExchangeRefused`, `reason`); its description tells the user that an
  administrator of T must grant access again (not `ProvisionCurrentUser -ttid`, which serves ancestor sources only). A direct
  `roleIds` entry of a deleted role grants nothing. Already issued exchanged tokens stay
  valid until `exp` (no refresh token; the client's `AccessTokenLifetime`, default 1 h). Ancestor sources are unchanged.
  See `docs/authentication.md`, "Removing a Sibling-Tenant Grant".

- **REST role and merge endpoints run the `User` methods (AB#8412).** `PUT users/{userName}/roles`,
  `PUT`/`DELETE users/{userName}/roles/{roleName}` and `POST users/{userName}/merge` are facades of `User.SetRoles-1`,
  `User.AddRole-1`, `User.RemoveRole-1` and `User.Merge-1`: the controller resolves the user (and the role ids / names) and
  calls the method in-process through the dispatcher (AB#8411, nothing on the bus); the role change guard, the role
  difference and the merge exist once, in the handlers. Routes, request and response shapes and status codes are unchanged.
  Behaviour changes for REST callers:
  - every call writes one `Identity.Method` audit event (success and refusal; `rolesBefore`/`rolesAfter`, merge details);
    a guard refusal keeps the `Identity.RoleChangeRefused` record and the WARN log of AB#7914;
  - merge: the caller needs write access to the source user (data permissions, AB#7035) — not readable answers `404`
    "Source user … not found", not writable `403` problem `METHOD_FORBIDDEN` (only with enforcing data-permission policies);
  - merge: a failed login or delete step answers `400` as before, but the `failedDetails` carry only the error `code`
    (no `description`); an unexpected failure answers `500` with the message "Merging the users failed." instead of the
    exception text; the source user name is trimmed;
  - role endpoints: an unexpected failure answers `500` problem details (`METHOD_HANDLER_FAILED`);
  - with `IdentityApiAuthorization:RoleEnforcement=Warn` (not the default) a caller without `UserManagement` is now
    refused (`403`) by the method instead of being let through with a warning.
  The endpoints work whatever `Methods:Identity:EnablePasswordMethods` says (no secret). See `docs/identity-rest-facades.md`, section
  "REST facades of the role and merge endpoints", for the parity table.

- **REST user create and administrator password reset run the `User` methods (AB#8413).** `POST users` and
  `POST users/ResetPassword` are facades of `User.CreateUser-1` and `User.ResetPassword-1`, called in-process through the
  dispatcher. With `Methods:Identity:EnablePasswordMethods=false` (the production gate until B0) the two handlers are registered
  local only (not announced, no queue): REST keeps working, GraphQL still answers `METHOD_HANDLER_NOT_AVAILABLE`, and no password
  reaches the broker. The switch now governs the bus offering only (`docs/configuration.md`). Routes, request and response shapes and
  status codes are unchanged; the query-parameter form of ResetPassword stays refused (AB#8008). Behaviour changes for REST callers:
  - **an administrator reset lifts the lockout** (`LockoutEnd` cleared, `AccessFailedCount` 0), as the method does;
  - every call writes one `Identity.Method` audit event (create: `userName`, `withPassword`; reset: `lockoutLifted`); the
    "Password changed" log line of a reset names the path `MethodResetPassword` (was `AdminResetPassword`) and the acting user
    by the user name of its `sub` (a client-credentials caller stays `client <id>`);
  - create trims the user name and the e-mail address and stores a blank e-mail as `null`;
  - an unexpected failure answers `500` with "Creation of user failed." / "Reset of password failed." instead of the exception text;
  - with `IdentityApiAuthorization:RoleEnforcement=Warn` (not the default) a caller without `UserManagement` is now refused (`403`);
  - create with `resetPasswordOnLogin: true`: the flag is a second write after the method stored the user; when that write fails the
    endpoint answers `500` "The user was created, but ResetPasswordOnLogin could not be set." instead of `200` (the user exists without
    the flag; CodeRabbit follow-up of #269).
  The password-reset notification is still sent once per reset (by the facade until AB#7775 moves it into the method). See
  `docs/identity-rest-facades.md`, section "REST facades of create user and password reset", for the parity table.

- **Account pages change and set passwords through `User` methods; new `User.SetPassword-1` (AB#8414, System.Identity
  3.2.0).** `POST {tenant}/api/manage/change-password` and `POST {tenant}/api/manage/set-password` (the identity account SPA,
  session cookie, same origin) are facades of `User.ChangePassword-1` and the new `User.SetPassword-1` (self only, first local
  password of a user with external logins only; `PASSWORD_ALREADY_SET` when the user has one). They call the method in-process
  through `IIdentityMethodFacade.InvokeForAccountOwnerAsync`: the caller is the cookie's user with no role and the base scope
  `octo_api` only, so the declaration admits it through `allowSelf` on its own user and nothing else; a bearer token still never
  reaches these endpoints. With `Methods:Identity:EnablePasswordMethods=false` both handlers are registered local only (no queue,
  not announced): the account pages keep working, GraphQL answers `METHOD_HANDLER_NOT_AVAILABLE`, no password reaches the broker.
  The endpoints are facades without deprecation (Odin, 2026-11-07). Routes, request and response shapes and status codes are
  unchanged (`200` with `PasswordResultDto`; policy errors keep their descriptions). Behaviour changes for the account page:
  - change-password: a **wrong current password counts as a failed sign-in** (lockout counter, AB#7854) and a **locked-out user
    is refused** ("The account is locked out. Try again later."); before, neither was checked;
  - every call writes one `Identity.Method` audit event; the "Password changed" log line names the path `MethodChangePassword` /
    `MethodSetPassword` (was `ChangePassword` / `SetPassword`);
  - an unexpected failure (handler failed, timeout) answers `500` with `Success=false` and the generic message instead of an
    unhandled exception;
  - after a success the session cookie is re-issued from the stored user, i.e. with the new security stamp.
  See `docs/identity-rest-facades.md`, section "Account pages run the password methods".

### Added

- **Sibling-tenant users granted with chosen groups (AB#8343).** `POST {T}/v1/ExternalTenantUserMappings` takes optional
  `groupIds` (groups of T; an unknown id answers `400` problem `UnknownGroup` with `unknownGroupIds`, nothing stored) and
  checks the source: a registry ancestor of T, or a tenant whose allow-list permits T (AB#8345), and a user with that id
  must exist there (for a sibling also: no `xt_` user, may sign in). Every refusal answers one `403` problem
  `SourceTenantNotPermitted`. The stored user name — and the one in the grant audit events — is taken from the source
  tenant's user record, never from the request's `sourceUserName`. The groups' roles go through the role-change guard
  (AB#7927) like direct roles. No OctoTenant login provider is created. The tenant-switch gate
  (`ValidateCrossTenantAccessAsync`, token exchange and the other switch paths) admits a non-ancestor source only when T
  holds a mapping for the user and the source permits T at that moment; the first exchange creates the `xt_` user with
  exactly the mapping's group and direct roles. A withdrawn permission answers the exchange with `access_denied` /
  `grant_not_permitted`. **Behaviour change:** the route used to store any source tenant and user id unchecked; a mapping
  for an unrelated tenant or an unknown user is now refused (`403`), also under `CrossTenantAncestry=Warn`. Contract:
  `docs/CONCEPT-SIBLING-TENANT-GRANTS.md` §2.2, §8; `docs/authentication.md`, *Granting a Sibling-Tenant User With Groups*.

- **Cleanup of rights-less `xt_` shadow users (AB#8305).** `IdentityApiAuthorization:ShadowUserCleanup`
  (`OCTO_IDENTITYAPIAUTHORIZATION__SHADOWUSERCLEANUP`, Helm `services.identity.shadowUserCleanup`) = `Off` (default) /
  `DryRun` / `Apply`. Two minutes after the start, identity checks every `xt_` user of the system tenant and of every
  registered tenant once: a user without role, group, any other association, role-granting mapping of its name chain in
  the tenant, mapping elsewhere that uses it as source, and without password, two-factor, external login, user token or
  claim is a candidate. **Rule A:** a mapping keeps its user only when it grants a role (non-empty `MappedRoleIds`, or a
  member of a group that holds a role, nested groups included); an empty mapping is deleted together with its user, and
  OAuth tokens/authorizations (valid or not) keep nobody and are revoked with the user. `DryRun` logs every candidate
  (tenant, rtId, user name, creation date, empty mappings, OAuth counts), the skip reasons of every other `xt_` user and a
  summary per tenant, and writes nothing; `Apply` re-checks each candidate, revokes its tokens and authorizations, deletes
  its empty mappings and the user through the identity user store, with one `Identity.ShadowUserDeleted` event per user
  (naming the deleted mapping ids) in the tenant's event log. Off reads nothing. A
  failing tenant does not stop the others, the run never blocks the start-up, and an Apply whose mapping read fails in any
  tenant runs as DryRun. Runbook in `docs/authentication.md`.
  **Chained names:** an empty mapping is kept for a kept `xt_` user only when that user depends on it — its nearest tier
  (`xt_{SourceTenantId}_{SourceUserName}` = the whole name), or all of its chain mappings when it has neither a nearest-tier
  nor a role-granting mapping. Before, any kept user whose longer chain merely ended with the mapping's tier protected it,
  so `xt_accountingmanagement_xt_octosystem_<n>` in test-2 `gastrodemo`/`handelsdemo` was a candidate with
  `emptyMappings=none` (the kept `xt_karlplus_xt_accountingmanagement_…` matched the same mapping) and Apply would have
  left its empty mapping behind.
- **Concurrent edits of the cross-tenant allow-list cannot overwrite each other (AB#8432, security).**
  `GET`/`PUT CrossTenantGrantPermissions` answer an `ETag` (strong, derived from the normalized list only). A `PUT` with
  a stale `If-Match` answers `412` (problem code `CrossTenantGrantPermissionsChanged`, current tag in `ETag`) and writes
  nothing; read, compare and write run in one MongoDB transaction, so parallel `PUT`s with the same tag have exactly one
  winner. A `PUT` without `If-Match` answers `428` (`IfMatchRequired`) when the new option
  `Identity:CrossTenantGrantPermissions:RequireIfMatch` (env `OCTO_IDENTITY__CROSSTENANTGRANTPERMISSIONS__REQUIREIFMATCH`)
  is on; it is **off by default** during the client rollout, so Refinery Studio (AB#8430), octo-frontend-libraries and
  octo-sdk callers without `If-Match` keep working (last writer wins, as before). A `PUT` that leaves the list unchanged
  now writes nothing at all — not even `changedBy`/`changedAtUtc` (Ariadne's review of #275) — and records no event.
  The identity CORS policy exposes the `ETag` header to browser clients. Contract and rollout order:
  `docs/CONCEPT-SIBLING-TENANT-GRANTS.md` §6.1.

- **Source tenant decides which tenants may look up and grant its users (AB#8345, security).** `GET/PUT
  {S}/v1/CrossTenantGrantPermissions` (`{ "targetTenantIds": [...] }`) keeps the allow-list of a source tenant S;
  only S's administrators (`UserManagement` and `TenantManagement`, token issued for S —
  `IdentityCrossTenantGrantPermissionsPolicy`) read or change it, T's administrators get `403`. The new production
  `ISourceTenantGrantPolicy` (`AllowListSourceTenantGrantPolicy`) permits T exactly when T is on S's list, read on every
  call (removal acts with the next request) and fails closed. Every change is written into S's event log
  (`Identity.CrossTenantGrantPermissionsChanged`, AB#8342 audit API). Default for every tenant, existing ones included: empty
  list = nobody, so behaviour is unchanged after the upgrade. Stored as the tenant configuration row
  `CrossTenantGrantPermissions` in S — **no CK change**. A sibling lookup from a permitted T now finds the user; from
  any other tenant it answers the same `404` as for a non-existent tenant. See `docs/CONCEPT-SIBLING-TENANT-GRANTS.md`
  §6, `docs/authentication.md`, `docs/system-api.md`.
- **Cross-tenant grant audit events in both tenants (AB#8342, security).** Lookups, grant create / change / removal through
  `ExternalTenantUserMappings` and `AdminProvisioning`, the first token exchange into a tenant and refused exchanges from a sibling source are written
  into the runtime event log of the target tenant T **and** the source tenant S (categories `Identity.CrossTenantLookup`,
  `Identity.CrossTenantGrantCreated`, `…GrantChanged`, `…GrantRemoved`, `…FirstExchange`, `…ExchangeRefused`; a lookup naming
  a non-existent tenant only in T). Details name actor, source and target tenant, mapping id, groups and roles — never the
  identifier of a missed lookup, an e-mail address, a token or a password. `IIdentityAuditService` gains `StoreInfoAsync` /
  `StoreWarningAsync` for an explicit tenant; failure auditing is unchanged, and a failed audit write never breaks the request.
  Replaces the no-op `ISourceUserLookupAuditSink` of AB#8341. No CK change (existing `System.Notification` `category` /
  `details`). See `docs/authentication.md` → "Cross-Tenant Grant Audit Events".
- **Exact source user lookup for sibling-tenant grants (AB#8341, security).** `POST
  {T}/v1/ExternalTenantUserMappings/sourceUserLookup` (policy `IdentityUserAdministrationWritePolicy` in T) finds exactly
  one user of a source tenant S by exact user name or exact e-mail and returns id, user name and display name — no
  e-mail, no listing, no prefix/substring/wildcard/regex/operator semantics. Every negative case (S absent or empty,
  S neither a registry ancestor of T nor permitting T, no or more than one match, `xt_` shadow user, locked-out or
  sign-in-blocked user, empty identifier) answers the same `404` problem `SourceUserNotFound`; the queries run in every
  case, so the timing does not tell the cases apart. Until AB#8345 the permission decision is
  `DenyNonAncestorsSourceTenantGrantPolicy`: only registry ancestors are found. Limited per caller and target tenant by
  `Identity:SourceUserLookupRateLimit` (default 20 per 10 minutes) → `429` `SourceUserLookupRateLimited` with
  `Retry-After` and `retryAfterSeconds`. The identifier is never logged in clear; audit hook
  `ISourceUserLookupAuditSink` (no-op until AB#8342). See `docs/CONCEPT-SIBLING-TENANT-GRANTS.md`, `docs/configuration.md`.

### Documentation

- **Contract for sibling-tenant user lookup and grants (AB#8340).** `docs/CONCEPT-SIBLING-TENANT-GRANTS.md` fixes the
  routes, DTOs, problem codes, the uniform-404 rule, the lookup rate limit, the audit events and the revocation
  semantics for granting a user of a non-ancestor tenant access to a target tenant (Feature AB#8313). No behaviour
  change yet; the routes are implemented by AB#8341–AB#8345.

### Fixed

- **An interactive cross-tenant login or a tenant switch no longer writes an `ExternalTenantUserMapping` (AB#8439).**
  `AuthApiController.SignInCrossTenantUserAsync` (password login on the child tenant, `cross-tenant-login`, completion of
  the cross-tenant 2FA challenge) and `tenant-switch` created a bare mapping (no roles, no group) together with a new
  `xt_` shadow user, as the token exchange did until AB#7088. That mapping counted as explicit provisioning
  (`IsExplicitlyProvisionedAsync`), so `AllowSelfRegistration=false` let the person in on every later login once the
  shadow user was gone, and it kept the shadow user out of the AB#8305 cleanup. Now only an admin action (mapping API,
  `ProvisionCurrentUser`, Add Cross-Tenant User) creates a mapping. The tenant switch also applies the self-registration
  gate of the login before it creates a shadow user (it had none). Behaviour changes:
  - admin-created mappings and existing shadow users work as before (roles, groups, explicit provisioning);
  - a person who enters a child tenant only by self-registration (`AllowSelfRegistration=true`) gets the shadow user and
    the first-login groups, but no mapping; the child tenant therefore no longer appears in that person's
    `allowed_tenants` of the parent tenant (tenant picker, e-mail-first discovery) — a selection hint only, not an
    authorization; signing in to the child tenant directly is unchanged;
  - existing bare mappings stay until they are cleaned up (AB#8305).
  Tests: `CrossTenantLoginMappingTests` (integration), `CrossTenantLoginTests` (unit).

- **Grant audit events no longer reach a tenant that does not admit the target (AB#8436, security).** A mapping names its
  source tenant and user name as T's administrator sends them, so since AB#8342 an administrator of any tenant could write
  `Identity.CrossTenantGrantCreated` / `GrantChanged` / `GrantRemoved` events with free text into (and flood) the event log
  of any other registered tenant. The grant event now goes to S only when S is a registry ancestor of T or permits T
  (`ISourceTenantGrantPolicy`); otherwise it is recorded in T only. The mapping routes accept and refuse exactly as before
  (the create gate is AB#8343).
- **The read-only role-check script works through the Rancher proxy (AB#8431).**
  `scripts/identity-secret-management-role-check.sh` passed its JavaScript with `mongosh --eval` inside the `kubectl exec`
  request; through Rancher the 5.5 KB inventory step returned an nginx error page. The JavaScript now travels on stdin
  (after the password line) to a short in-pod runner that runs it from a private temporary file and removes it. Still
  read-only (`secondaryPreferred`, no token exchange); output and exit codes unchanged.
- **`User.ResetPassword` with a caller whose subject is not an object id (AB#8413).** The handler looked the acting user up by
  the `sub` claim and failed with `METHOD_HANDLER_FAILED`; it now skips the lookup, like `User.Merge`.
- **`User.Merge` with a caller whose subject is not an object id (AB#8412).** The handler looked the acting user up by the
  `sub` claim and failed with `METHOD_HANDLER_FAILED` when it was no object id; it now skips the lookup (the actor is
  logged with subject and client).
- **The login page no longer offers parent tenants the tenant registry does not back, and names a refused tenant switch
  (AB#8367).** Under `IdentityApiAuthorization:CrossTenantAncestry=Enforce` the login page lists only OctoTenant
  identity providers whose parent is a registry ancestor (under `Warn` all, with the AB#8339 warning).
  `POST auth/cross-tenant-token` answers a registry refusal with `403 problem+json`, code
  `CrossTenantSourceNotAncestor`, and the login page shows "This tenant does not accept sign-in from <source>" at once
  instead of a generic error after a detour through the source tenant's login. See `docs/authentication.md`.
- **The tenant registry, not a tenant's own identity providers, decides cross-tenant ancestry (AB#8339, security).**
  A tenant administrator could point an OctoTenant identity provider — or an admin-provisioning mapping, which creates
  one — at any tenant of the cluster and so read that tenant's user directory (`adminProvisioning/{target}/sourceUsers`)
  and let its users switch or log in. The provisioning source users, the tenant switch / token exchange gate and the
  cross-tenant password login now accept only tenants the tenant registry confirms as ancestors; the
  `xt_` sibling-shadow path is unchanged. Creating a mapping from a non-ancestor source answers `403`
  (`CrossTenantSourceNotAncestor`), an OctoTenant provider with a non-ancestor parent `400`
  (`OctoTenantParentNotAncestor`). **Staged:** new switch `IdentityApiAuthorization:CrossTenantAncestry`
  (`OCTO_IDENTITYAPIAUTHORIZATION__CROSSTENANTANCESTRY`, Helm `services.identity.crossTenantAncestry`) = `Warn`
  (default — behaviour as before, every provider-only ancestor logged with both tenant ids) / `Enforce`. Switch to
  `Enforce` per cluster after the inventory and the Warn log are reviewed. See `docs/authentication.md`,
  *Registry Decides Cross-Tenant Ancestry*.
- **Token exchange no longer leaves an `xt_` shadow user in a tenant it refuses (AB#8304).** The exchange
  now decides before it creates: a caller without a shadow user in the target tenant gets one only when the
  tenant's `ExternalTenantUserMapping`s grant it at least one role (directly or through the mapping's groups);
  otherwise it is refused with `access_denied` / `tenant_not_provisioned` and nothing is written. Existing
  shadow users behave as before. **Behaviour change:** a new cross-tenant user is let in through a mapping
  (Studio *Add Cross-Tenant User*, `CreateExternalTenantUserMapping`, `ProvisionCurrentUser -ttid`), no longer
  by granting a role to a left-over `xt_` user. Existing role-less `xt_` users are cleaned up separately
  (AB#8305). See `docs/authentication.md`.
- **Deleting an `AdminProvisioning` mapping no longer fails when its audit group read fails (AB#8437).**
  `DELETE AdminProvisioning/{targetTenantId}/{mappingRtId}` read the mapping's group names for the
  `Identity.CrossTenantGrantRemoved` event inside the delete transaction and unguarded, so a failing read answered `500`.
  The read now runs in a session of its own and is guarded: a failure is logged, the event is recorded without groups and
  the mapping is deleted. Concept §7 now states that the `AdminProvisioning` routes write grant events (as built in AB#8342).
