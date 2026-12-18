---
description: "Identity CK method declarations and host, User.ChangePassword/ResetPassword, role, group, child-group, client role/overlay and client-secret methods"
applies_to: "src/IdentityServices/Methods/**, **/Services/{SelfService,SecretManagement}/**, *DataPermission*.cs"
---

# Identity CK methods

## CK method host of the identity service and `User.ChangePassword`

The identity service hosts CK methods as a remote handler (bus transport, SDK `Meshmakers.Octo.Services.Methods`). All of it lives in
`src/IdentityServices/Methods/`; a later handler story (`User.ResetPassword` is the second one, section below) adds a handler class and **one row** to
`IdentityMethodHost.Handlers` (method id constant of `SystemIdentityCkIds`, handler type, `CarriesSecret`, `b => b.Handle<T>(id)`) - nothing else.

- **Host setup** (`IdentityMethodHost`, called once from `Program.cs` after `AddOctoIdentityPersistence`): `AddCkMethodHandlers("IdentityService", ...)`,
  `AddCkMethodHandlerDiscovery()` in the event hub configuration, and `AddCkMethodCallerTokenValidation()` with the authority of this service
  (`Identity:AuthorityUrl`, issuer with trailing slash; `Methods:Token` can override; Development accepts the self-signed local authority). The host
  validates the forwarded access token before the handler runs (a call without a valid token is `METHOD_FORBIDDEN`) and hands the validated caller
  as `context.CallerPrincipal`. Without any selected handler nothing is hosted (no queue, no announcement, no token validation requirement); the role methods
  carry no secret and are always selected, so the host runs in every configuration and only the password methods wait for the switch.
- **Production gate `Methods:Identity:EnablePasswordMethods`** (default **false**, env `OCTO_Methods__Identity__EnablePasswordMethods`, Helm value
  `services.identity.methods.enablePasswordMethods` in the octo-helm-core `octo-mesh` chart, set per cluster in octo-mesh-deployment
  `clusters/<c>/values-octo-mesh.yaml` (on in test-2, staging-1, prod-1 and prod-2 since 2026-11-10/11, startup log `EnablePasswordMethods=True`)): decided by Gerald 2026-10-23, no method carrying a password or secret on staging-1, prod-1,
  prod-2 before B0 (restricted broker user). **The switch controls the bus only**. Off: handlers whose registration has
  `CarriesSecret = true` are not offered on the bus, the service announces no password method and the gateway (GraphQL) answers
  `METHOD_HANDLER_NOT_AVAILABLE`; the rows with `ServesRestFacade = true` (`User.CreateUser`, `User.ResetPassword`, also
  `User.ChangePassword`, `User.SetPassword`) are registered **local only** (`HandleLocalOnly`, `IdentityMethodHost.SelectLocalOnlyHandlers`: no
  announcement, no queue) so their REST facades `POST users`, `POST users/ResetPassword`, `api/manage/change-password` and `set-password` keep
  working in-process; the client secret methods stay unregistered. A GraphQL call of a method that is off is refused by the asset-repo
  gateway before the send (common-services dispatcher: no live handler in the registry = `METHOD_HANDLER_NOT_AVAILABLE` /
  `no-live-handler`, nothing on the broker, no `S-FAULT`); with an asset-repo on an older common-services package one non-persistent
  send still reached RabbitMQ and came back unroutable. On (local, test-2 with
  test accounts): all offered on the bus (and called in-process by the facades).
  `IdentityMethodDeclarationsIntegrationTests.EveryHandlerRegistration_FlagsASecretCarryingMethod_AsTheModelDeclaresIt` compares every
  `CarriesSecret` with the compiled model (a sensitive parameter or result), so a new handler cannot pass the gate by a forgotten flag.
  The switch is read while the service collection is built: restart the service after changing it.
- **Startup validation tenant.** The SDK (octo-common-services) normalizes the tenant id of the start-up validation to the lower case CK
  cache key, so a default installation (`SystemTenantId` = `OctoSystem`) validates its methods without configuration; `IdentityMethodHost` sets no
  `Methods:ValidationTenantIds` any more (the workaround was removed). Needs the common-services package or newer.
  `TheStartupValidation_NeedsNoIdentityWorkaround_WithTheDefaultConfiguration` pins that the host adds nothing. On a rolling upgrade the System.Identity model of
  the system tenant must already be the embedded version when the validation runs; the identity setup imports it first.
  Since a later common-services release the validation loads (or waits for) the CK cache of the validation tenant within `Methods:CacheLoadTimeout`
  instead of skipping an unloaded tenant; a test that fakes `ICkCacheService` must answer `IsTenantLoaded` with `true` for the lower-case key
  (`TheStartupValidation_LooksTheMethodUpInTheLowerCaseCacheOfTheDefaultSystemTenant`), otherwise the source throws "cache not loaded".
- **Tenant on the bus.** A handler has no HTTP request, but every store resolves its tenant through `IMultiTenancyResolverService`. The handler calls
  `IMethodTenantAccessor.BindAsync(context.TenantId)` **before** it resolves `UserManager`, the stores or `IUserCredentialChangeService` from its scope
  (it takes `IServiceProvider` for exactly that reason); `MethodTenantResolverService` answers with the bound tenant and falls back to the HTTP
  resolution when none is bound (HTTP requests are unchanged). Never resolve a store in a handler constructor.
- **`User.ChangePassword`** (`UserChangePasswordHandler`): self only. The declared authorization (`allowSelf`, no role) also admits an administrator for any
  target (default-deny rule of the SDK), so the handler requires `CallerPrincipal.SubjectId == TargetRtId` itself and answers `METHOD_FORBIDDEN`
  (`reason=not-self`) **before** any lookup: identical for an existing and a missing target, for another user, for an administrator and for a service
  token (administrators use `ResetPassword`). Order: tenant, user, shadow user (`SHADOW_USER_PASSWORD_NOT_ALLOWED`), lockout (`USER_LOCKED_OUT`),
  `UserManager.ChangePasswordAsync` (wrong current password = `CURRENT_PASSWORD_INVALID`, counted with the atomic lockout counter;
  policy failure = `PASSWORD_POLICY_VIOLATION` with one detail per failed rule, code only e.g. `PasswordTooShort`, never a value), counter reset, then
  `IUserCredentialChangeService.OnPasswordChangedAsync(..., PasswordChangePath.MethodChangePassword, ...)` (security stamp, revocation of all refresh
  tokens and authorizations of the user in this tenant, log line). A failing revocation throws, the caller gets `METHOD_HANDLER_FAILED`.
  REST: `ManageApiController.ChangePassword` is its facade (`docs/identity-rest-facades.md`, section "Account pages run the password methods").
- **Audit.** `IdentityMethodAuditWriter` writes one event per call (success and failure) into the event log of the tenant (category `Identity.Method`,
  details `methodId`, `invocationId`, `outcome` (`SUCCESS` or the error code), `targetRtId`, `callerSubject`; no parameter, no hash, no token). It is
  not `IIdentityAuditService` (that one reads the tenant from the HTTP request and persists failures only). The gateway-side one-per-invocation record
  `Method.Invocation` (`ICkMethodAuditRecorder`) is written where a call is dispatched (the SDK's remote host does not run the pipeline); it is a different category.
- **Secrets.** `currentPassword` / `newPassword` are only passed to `UserManager`; the generated parameter record prints `***`. Never log or audit the
  parameters or `context.Parameters`.
- **Tests:** `Api/Methods/UserChangePasswordMethodTests` (real MongoDB and identity host with the switch on; the bus side (endpoints, announcement) is removed in the test host
  because it has no broker): success with new/old sign-in and revocation, wrong current password, lockout, policy, other user / missing target / service token
  / administrator, shadow user, forged caller without a valid token, method without handler; `Methods/IdentityMethodHostTests` (switch default and
  selection, audit). A valid-token call through the real bus is verified on the local stack (see the PR).

## User role methods `SetRoles`, `AddRole`, `RemoveRole`

`UserSetRolesHandler`, `UserAddRoleHandler`, `UserRemoveRoleHandler` (`src/IdentityServices/Methods/`, shared flow in `UserRoleMethodHandlerBase<T>`) replace
or change the **direct** roles of a user (the `AssignedRole` association; roles inherited from groups are never read or written, as in REST). The rule is
**REST parity, never more**; the guards of `UsersController` (`PUT users/{u}/roles`, `PUT/DELETE users/{u}/roles/{r}`) are, and the handlers implement exactly this list:

| Guard of REST | In the method |
|---------------|---------------|
| write policy: scope `octo_api` (not `octo_api.read_only`) and tenant role `UserManagement` (`IdentityUserAdministrationWritePolicy`, `RoleEnforcement=Enforce`) | gateway checks the declared role; the handler checks scope + role again on the validated `CallerPrincipal` (forged bus message) -> `METHOD_FORBIDDEN`, `reason=role-required`. Warn mode of REST is not copied |
| user must exist (404) | `METHOD_TARGET_NOT_FOUND` (also for a target that is no object id and for an unknown tenant) |
| role must exist, by name, case-insensitive (404) | `ROLE_NOT_FOUND` with parameter `roleName` |
| AddRole of an assigned role (400) | `ROLE_ALREADY_ASSIGNED` |
| RemoveRole of a role that is not assigned (400) | `ROLE_NOT_ASSIGNED` |
| client-credentials tokens are judged by their client roles | a service token with `UserManagement` is allowed |

REST and the methods share the escalation rules of `IRoleChangeGuard` (next section); before it REST had no other rule and the methods copied that.
`SetRoles` takes role **names**, REST takes ids; both resolve every role first (one unknown role changes nothing) and write only the difference (REST used to remove all direct roles first).

Audit: the `Identity.Method` event of every call (success and every refusal, `IdentityMethodAuditWriter`) additionally carries `rolesBefore` and `rolesAfter`
(direct role names, sorted, comma separated; absent when the caller was refused before the target was read). Role methods are not behind
`Methods:Identity:EnablePasswordMethods` (`CarriesSecret = false`; the model-vs-registration test guards the flag). Tests: `Api/Methods/UserRoleMethodTests`
(every guard, case/duplicates, empty list, audit, forged caller, hosting), `UserRoleMethodParityTests` (REST and method side by side per guard, the
documented difference, self grant), `IdentityMethodHostTests`. The integration test factory removes the bus side of the method host
(`CkMethodHandlerStartupService`, heartbeat) because the test host has no broker.

## `User.ResetPassword`

`UserResetPasswordHandler` (`src/IdentityServices/Methods/`, one row in `IdentityMethodHost.Handlers`, `CarriesSecret = true`: offered on the
bus only with `Methods:Identity:EnablePasswordMethods`, off = `METHOD_HANDLER_NOT_AVAILABLE` for the gateway; `ServesRestFacade = true`: local
only while the switch is off, for the REST facade `POST users/ResetPassword`). A user administrator (`UserManagement`) sets a new password
without the current one.

- **Caller.** The SDK evaluates the declared role before the handler; the handler checks `CallerPrincipal.Roles` for `UserManagement` again
  (defense in depth, `METHOD_FORBIDDEN` / `missing-role`) **before** the tenant is bound or the target is looked up, so an unauthorized caller gets the same answer
  for an existing and a missing target and `METHOD_TARGET_NOT_FOUND` is only seen by an authorized one. Service tokens with the role are allowed
  (actor `client <id>`, the `AuditActor` form; a user caller is named by the user name looked up from `sub`). A user without the role cannot reset their own password with it (`ChangePassword` is for that).
- **Order.** role, tenant, user, shadow user (`SHADOW_USER_PASSWORD_NOT_ALLOWED`), remember `IsLockedOutAsync`, `GeneratePasswordResetTokenAsync` +
  `ResetPasswordAsync` (policy failure = `PASSWORD_POLICY_VIOLATION`, codes only, **nothing else changes, the lockout stays**), then
  `SetLockoutEndDateAsync(user, null)` + `ResetAccessFailedCountAsync(user)` through `UserManager` (guarded, versioned store write; never write the user
  entity directly), then `IUserCredentialChangeService.OnPasswordChangedAsync(..., PasswordChangePath.MethodResetPassword, <caller user name>)` (security
  stamp, revocation of refresh tokens and authorizations; throws on failure = `METHOD_HANDLER_FAILED`).
- **REST difference** (`UsersController.ResetPassword`; body-only, see "No credential values in request URLs" in `docs/credential-security.md`): REST does **not** lift the lockout and e-mails a second reset token; the method lifts
  the lockout and sends **no** e-mail (adds the notification).
- **Audit.** `IdentityMethodAuditWriter.RecordAsync(..., extraDetails)`: one `Identity.Method` event per call in a `finally` (success, every failure, and an
  exception as `METHOD_HANDLER_FAILED`), details as `ChangePassword` plus `lockoutLifted` (`true` only when the user was locked out at call time and the call succeeded).
- **Tests:** `Api/Methods/UserResetPasswordMethodTests` (real MongoDB; event repository and logger captured: locked-out user end to end, counter-only user,
  service token, missing role for existing and missing target, unknown target, policy violation, shadow user, failing revocation, forged caller on the host;
  password canary never in audit events or logs), `IdentityMethodHostTests` (switch, audit details).

## Group and data-permission methods

`Group.AddMember`, `Group.RemoveMember`, `Group.SetRoles`, `DataPermission.GrantToRole`, `DataPermission.RevokeFromRole` (declared in System.Identity 2.29.0,
no model change). Five handlers in `src/IdentityServices/Methods/` (`GroupMemberMethodHandlerBase<T>` with `GroupAddMemberHandler` / `GroupRemoveMemberHandler`,
`GroupSetRolesHandler`, `DataPermissionRoleMethodHandlerBase<T>` with `DataPermissionGrantToRoleHandler` / `DataPermissionRevokeFromRoleHandler`) and five rows in
`IdentityMethodHost.Handlers`, all `CarriesSecret = false` (hosted whatever `EnablePasswordMethods` says). Shared flow in `IdentityAdminMethodHandlerBase<T>`
(caller rule, target id, tenant binding, one `Identity.Method` event per call in a `finally`); `IdentityMethodCallerRules.IsAdministrator` is the same rule the
user role handlers use (scope `octo_api` + role `UserManagement` on the **validated** principal, `METHOD_FORBIDDEN` / `role-required` otherwise).

| Rule | REST (`GroupsController`, `DataPermissionsController`) | Method |
|------|------|------|
| Caller | `IdentityUserAdministrationWritePolicy` | the same, repeated on the validated principal; forged bus caller rejected by the host |
| Target | 404 for an unknown group (data permission: unhandled exception) | `METHOD_TARGET_NOT_FOUND` |
| Guard | `IRoleChangeGuard.EvaluateAsync(caller, RoleGraphChange.MemberAdded / MemberRemoved / GroupRoles)`: `self-grant`, `role-not-held`, `last-administrator` (403 / 409 problem) | the same call with the same change records; refusal = `METHOD_FORBIDDEN` + parameter `reason` (+ `roleNames`), audited with `reason` |
| Client removal | no guard (a client gives nothing to anybody); records the scratch tenant revocation before the removal | the same, same `IScratchTenantGrantService.RecordRevocationAsync` |
| Data permission grant / revoke | no guard (data access, not roles) | none either |
| Unknown or duplicate member / role | engine error 500 / silent no-op | typed errors `MEMBER_NOT_FOUND`, `MEMBER_ALREADY_IN_GROUP`, `MEMBER_NOT_IN_GROUP`, `ROLE_NOT_FOUND`, `PERMISSION_ALREADY_GRANTED`, `PERMISSION_NOT_GRANTED` (stricter, never more) |

- **Member ids.** `memberKind` User or Client; `memberId` is the rtId (as in the REST route); for a client the OAuth client id is accepted too. `Group.SetRoles`
  takes role **names** (the model's parameter) and resolves them to the role ids the guard judges (`GroupRoles(groupId, roleIds)`); all names are checked first
  (one unknown role changes nothing).
- **Referenced entities.** The target is checked by the gateway (`dataAccess: Write`). Members and roles the method touches besides the target are checked
  with `IRtDataPermissionEvaluator` (`IdentityMethodCall.EvaluateAsync`, the caller's `RtSecurityContext` from the validated principal): not visible = `MEMBER_NOT_FOUND` /
  `ROLE_NOT_FOUND`; `DataPermission.GrantToRole` additionally needs `Write` on the role (the grant is stored on it), refusal = `METHOD_FORBIDDEN` / `reason` = `data-permission`.
  Without enforcing policies on those types (the default) every check is open, as in REST.
- **Data permission methods check their target themselves.** The REST endpoints are facades that call in-process, where no gateway checks
  `dataAccess`. `DataPermission.GrantToRole` / `RevokeFromRole` (and `DataPolicy.SetEnforcementMode`, next section) therefore evaluate the target permission
  (policy) for `Write` first (`IdentityMethodCall.CheckTargetWritableAsync`): not visible = `METHOD_TARGET_NOT_FOUND`, readable but not writable = `METHOD_FORBIDDEN` /
  `data-permission`. **Revoking from a role the caller cannot read** while the role holds the permission is `METHOD_FORBIDDEN` / `data-permission`, not
  `ROLE_NOT_FOUND`: the grant is visible through the permission (REST lists `grantedRoleNames`), a success without a change would mislead, and a change behind
  the caller's back is what the check prevents (CWE-863); a role that holds no grant still answers `ROLE_NOT_FOUND`. `METHOD_FORBIDDEN` is a platform code,
  so no declared error list changes (no M8).
- **Audit.** `Identity.Method` event per call (success, every refusal, exception as `METHOD_HANDLER_FAILED`): group methods add `memberKind`, `memberId`, `rolesBefore` /
  `rolesAfter` (role names, `SetRoles`) and `reason` / `roleNames` of a guard refusal; data permission methods add `permissionId` and `roleName`. Identifiers only.
- **Nothing is revoked.** A group change shows in the next token (`OctoTokenClaimsService` reads the effective roles, groups included), as with REST.
- **Tests:** `Api/Methods/GroupMethodTests` (all operations, every refusal, caller theory, forged caller, audit, evaluator), `GroupMethodParityTests` (REST and method side
  by side per guard), `DataPermissionMethodTests` (operations, errors, caller theory, forged caller, REST parity, audit, evaluator), `Methods/IdentityMethodHostTests`
  (selection). The last-administrator tests clear the administrators of the shared test database first, like `GroupRoleChangeGuardTests`.

## Child group methods `Group.AddChildGroup`, `Group.RemoveChildGroup` (System.Identity 3.3.0)

Nested groups (`ChildGroup` association). Own methods, not a third `GroupMemberKind` value: the cycle refusal needs its own error code, and
an error code added to `Group.AddMember-1` is a Major. Handlers in `Methods/GroupChildGroupHandlers.cs` (`GroupChildGroupHandlerBase<T>` on
`IdentityAdminMethodHandlerBase<T>`: caller `UserManagement`, one `Identity.Method` event per call with `memberKind` `Group` and `memberId`).

- **Parameter** `childGroupId` (rtId). Not an object id, not existing, or not readable by the caller = `CHILD_GROUP_NOT_FOUND`.
- **AddChildGroup** order (as the REST endpoint): group, child group, a group in itself (`GROUP_CYCLE`, parameter `cycle` = `self`), already a
  member (`CHILD_GROUP_ALREADY_IN_GROUP`), a cycle - the group reachable from the child through its child groups, depth-first
  (`GroupGraph.WouldCreateCycleAsync`; `GROUP_CYCLE`, `cycle` = `descendant`), the role change guard (`RoleGraphChange.MemberAdded` with
  `GroupMemberKind.Group`), write.
- **RemoveChildGroup**: not a member = `CHILD_GROUP_NOT_IN_GROUP`; a member the caller cannot read = `METHOD_FORBIDDEN` (`data-permission`); guard
  `MemberRemoved`; the edge to a group that no longer exists is still removed. `Group.RemoveMember` refuses an unreadable member of the group the same way.
- `execution`: timeout 30 s, not idempotent (a repeated call answers the typed error). REST facades: `docs/identity-rest-facades.md`.

## Client role and overlay methods (System.Identity 3.3.0)

`Client.SetRoles-1`, `Client.AddRole-1`, `Client.RemoveRole-1`, `Client.ApplyOverlayUris-1` and the static `Client.CleanOverlayEntries-1`.
Roles `TenantManagement` or `UserManagement` (the REST policy `IdentityTenantAdministrationWritePolicy` of `ClientsController`),
`dataAccess: Write`; the handlers repeat the rule on the validated principal (`IdentityMethodCallerRules.IsTenantAdministrator`). No secret:
hosted whatever `EnablePasswordMethods` says.

| Method | Parameters | Result | Errors | Idempotent / timeout |
|---|---|---|---|---|
| `SetRoles` | `roleNames` (complete list) | - | `ROLE_NOT_FOUND` | yes / 30 s |
| `AddRole` | `roleName` | - | `ROLE_NOT_FOUND` | yes (a role held directly is a success without a write) / 30 s |
| `RemoveRole` | `roleName` | - | `ROLE_NOT_FOUND` | yes (a role not held is a success) / 30 s |
| `ApplyOverlayUris` | `overlayName`, optional `redirectUris`, `postLogoutRedirectUris`, `allowedCorsOrigins` | `ClientOverlayUrisResult` (added / skipped per list) | `INVALID_OVERLAY_NAME`, `NO_OVERLAY_URIS`, `CONCURRENT_CHANGE` | yes (a re-run adds and writes nothing) / 30 s |
| `CleanOverlayEntries` (static) | optional `overlayName` | `ClientOverlayCleanResult` (clients affected, entries removed, one `ClientOverlayCleanEntry` per changed client) | `INVALID_OVERLAY_NAME`, `CONCURRENT_CHANGE` | yes / 60 s |

- **Roles** (`Methods/ClientRoleHandlers.cs`, `ClientRoleMethodHandlerBase<T>`): only the direct roles (`AssignedRole`) are read and written,
  only the difference is written (`IClientRoleStore.ApplyRoleChangesAsync`), so a kept role is never written again. A role that is unknown or
  not readable is `ROLE_NOT_FOUND` and nothing changes; removing a held role the caller cannot read (`RemoveRole`, or dropping it in
  `SetRoles`; `Group.SetRoles` the same) is `METHOD_FORBIDDEN` (`data-permission`). `rolesAfter` in the audit is read back from the store after the write. Every added role runs `IRoleChangeGuard.EvaluateClientGrantAsync`: a built-in role the
  caller does not hold (`role-not-held`) and any role for a client-credentials caller's own client (`self-grant`) are refused with
  `METHOD_FORBIDDEN` - the same answer as `User.AddRole`. Removals are never judged. Audit: `clientId`, `rolesBefore`, `rolesAfter`.
- **Overlay URIs** (`Methods/ClientOverlayHandlers.cs`, rules in `ClientOverlayUris`): an overlay URI is written with
  `Source = "overlay:<overlayName>"`; a URI already in the list (any source, ordinal) is skipped; blanks are ignored. Every write is one
  version-checked read-modify-write through `IOctoClientStore.MutateAsync`; nothing is written when nothing changes. `ApplyOverlayUris`
  publishes the CORS client refresh after every successful call; `CleanOverlayEntries` once when anything was removed. Audit details are
  counts and the overlay name, never a URI.
- **Result records** (`records/ck-clientOverlayResults.yaml`, attributes `attributes/clientOverlayResult-attributes.yaml`, `RuntimeState`): the
  shape of the REST responses, flattened per list.
- REST facades and parity tables: `docs/identity-rest-facades.md`. Tests: `Api/TenantApi/ClientRestMethodFacadeTests`,
  `Methods/IdentityMethodHostTests`, the `ClientsController*` unit tests.

## `DataPolicy.SetEnforcementMode` (System.Identity 3.4.0)

`DataPolicySetEnforcementModeHandler` (`Methods/DataPermissionRoleMethodHandlerBase.cs`, one row in `IdentityMethodHost.Handlers`, `CarriesSecret = false`) switches a
data policy between `Enforce` and `AuditOnly` (parameter `enforcementMode`, enum `DataPolicyEnforcementMode`). Caller rule of REST
(`IdentityUserAdministrationWritePolicy`: `octo_api` + `UserManagement`), target = the policy rtId, evaluated for `Write` first (see above), then the data permission the policy is bound to (`PolicyPermission`; the mode decides
whether that permission is enforced at all, so switching it is a change of the permission too). The mode the policy
already has is a success without a write. The write goes through `IDataPermissionStore.SetPolicyEnforcementModeAsync`, as REST did; after every successful call
(also when the mode was already set) the handler invalidates the cached policy table of this process (`IDataPermissionResolver.Invalidate`), so the identity replica that served the call applies the
new mode at once. Other identity replicas and every other service that evaluates data policies (asset repository, mesh adapter, report and bot services)
pick it up only when their cached table expires (TTL 60 s, no invalidation event): up to one minute after the switch they may still apply the old mode. The mode changes
data visibility tenant-wide, so the `Identity.Method` event carries `enforcementModeBefore` and `enforcementModeAfter`. REST facade:
`PUT dataPermissions/policies/{policyRtId}/enforcementMode`. Tests: `Api/TenantApi/DataPermissionRestMethodFacadeTests` (REST and method switch to Enforce give the
same fail-closed read verdict).

## Secret methods `Client.AddSecret`, `Client.UpdateSecret`, `Client.RemoveSecret`, `ApiResource.AddSecret`, `ApiResource.UpdateSecret`, `ApiResource.RemoveSecret`

`ClientAddSecretHandler` and `ClientRemoveSecretHandler` (declared in System.Identity 2.29.0), `ClientUpdateSecretHandler`, `ApiResourceAddSecretHandler`,
`ApiResourceUpdateSecretHandler` and `ApiResourceRemoveSecretHandler` (System.Identity 3.4.0), all in `src/IdentityServices/Methods/ClientSecretHandlers.cs`.
The shared flow is `SecretOwnerMethodHandlerBase<TOwner>` (`ClientSecretMethodHandlerBase.cs`): caller rule, target, **data permission of the owner**,
generate / update / remove, version-checked write, cache event and audit; `ClientSecretMethodHandlerBase` (owner `RtClient`, mirror sync after the write) and
`ApiResourceSecretMethodHandlerBase` (owner `RtApiResource`) only name the owner and its secret list. Six rows in `IdentityMethodHost.Handlers`, all
`CarriesSecret = true` (a `sensitive` result or `secretValue`) and `ServesRestFacade = true`: **offered on the bus only with
`Methods:Identity:EnablePasswordMethods`** (off = `METHOD_HANDLER_NOT_AVAILABLE` for the gateway) and registered **local only** while it is off, because the REST
secret write endpoints of `ApiSecretsController` are their facades (`docs/identity-rest-facades.md`).

- **Update** (`UpdateSecret`): names the secret like `RemoveSecret` (stored value or clear text), replaces description and expiration date of the first match
  (an omitted value is cleared, as the REST `PUT` did), keeps value and `Type`; an expiration in the past is accepted (it retires the secret); the reserved mirror
  description is refused as on `AddSecret`, and so is any update of a mirror's own secret (the record that carries it). Errors `SECRET_NOT_FOUND`, `CONCURRENT_CHANGE`.
- **API resource** (introspection secrets): the same generator, format, rules and audit as the client methods (the owner has no public variant, so no
  `CLIENT_SECRET_NOT_REQUIRED`); audit detail `apiResourceName` instead of `clientId`.
- **Owner data permission.** Before anything is changed the owner is evaluated for `Write` with the caller's roles: not visible =
  `METHOD_TARGET_NOT_FOUND`, readable but not writable = `METHOD_FORBIDDEN` / `data-permission`. Open without an enforcing policy on the owner type.
- **Concurrency.** `CONCURRENT_CHANGE` after 20 lost version-checked writes on the four new methods; `Client.AddSecret` / `Client.RemoveSecret` keep their error list
  (a new code would be a Major, row M8) and answer `METHOD_HANDLER_FAILED` with `reason` = `concurrent-change` in that case,
  which their REST facades map to `409` as before the facade.

| Rule | REST before the facades (`ApiSecretsController`) | Method |
|------|------|------|
| Caller | `IdentitySecretAdministrationPolicy` (`octo_api` + `SecretManagement`, staged: in `Warn` also `TenantManagement`/`UserManagement`) | the same, repeated on the validated principal (`DecideClientSecretCaller`) before the target is read: `METHOD_FORBIDDEN` / `role-required`, identical for an existing and a missing target; forged bus caller rejected by the host |
| Target | client id in the route, 404 | target rtId of the client; unknown, not an object id or unknown tenant = `METHOD_TARGET_NOT_FOUND` |
| Generate | 32 bytes CSPRNG, URL-safe Base64, stored as Base64 SHA-256 | the same (`ClientMirrorSecrets.GenerateSecret`, `OctoSecretHasher.HashSecret`), record `Type = SharedSecret`; the clear text is the result, returned once |
| Public client | accepted | `CLIENT_SECRET_NOT_REQUIRED` (it never authenticates with a secret) |
| Expiration in the past | accepted | `METHOD_VALIDATION_FAILED` (`field=expirationDate`) |
| Remove | by the stored value (Base64 in the route); 404 without the value (since the predicate delete; before it, the delete removed nothing, see below) | by the stored value **or** the clear text (hashed, fixed-time compare); every match removed with `RemoveAll`; no match = `SECRET_NOT_FOUND` without parameters |
| Write | `IOctoClientStore.MutateAsync` (version-checked, mirror sync) + `CorsClientsUpdate` | version-checked read-modify-write of the client (`MutateClientAsync`: read, change, replace with the read `rtVersion`, re-read and re-apply on `RtVersionConflictException`, 20 attempts), so concurrent adds keep every secret and an add never brings a removed secret back; then mirror sync and `CorsClientsUpdate`, both best effort (5 s bound for the publish: a committed change is never reported as failed) |
| Description | free text | `octo:mirror-own-secret` (the marker of a mirror's own secret) = `METHOD_VALIDATION_FAILED` (`field=description`) |

- **Authentication** goes through `OctoApplicationManager` (every unexpired record of the client), so a new secret authenticates at once and a removed one
  fails at once (entity caching is off).
- **Audit:** one `Identity.Method` event per call in a `finally` (success, every refusal, exception = `METHOD_HANDLER_FAILED`), details as the other methods plus
  `clientId`, `secretCount` (records after the write) and, for RemoveSecret, `removedCount`. Never the secret, the hash, `secretValue` or the description.
- **Secrets in logs:** the handlers log nothing. The engine's MongoDB command log at **Debug** (`MongoRepositoryClient`, off by default) renders the update
  command and therefore the stored hash of every client secret write (REST included); the clear text never reaches a log.
- **Tests:** `Api/Methods/ClientSecretMethodTests` (real MongoDB, real token endpoint: add -> stored value is the hash -> client credentials token OK ->
  remove -> token refused; remove by stored value; UserManagement and service token callers; caller theory without role/scope for existing and missing
  target; unknown target; public client; expiration; unknown value without echo; failing store audited; forged caller on the host; canary: the secret and a
  clear-text `secretValue` in no audit event and no log line at any level, the hash in none at Information or above; parallel adds + remove lose no
  update; reserved description; broker down still returns the committed secret), `Methods/IdentityMethodHostTests` (gate and caller rule),
  `Methods/ClientSecretHandlerFailureTests` (an exception is audited once as `METHOD_HANDLER_FAILED`), `Api/TenantApi/SecretRestMethodFacadeTests`
  (every REST write runs its method in-process with one event and nothing on the broker, both switch values; REST and method side by side for add, update,
  expired secret, unknown value, duplicate records and unknown owner, client and API resource; canary of the clear text; `SecretManagementRoleEnforcement=Enforce`
  on both paths; another tenant's token, a caller without the role; an owner the caller cannot read or write).

## Client mirror methods (System.Identity 3.5.0)

Instance methods on the **parent** client: the method runs in the parent tenant, the handler writes into the child tenant through
`IClientMirrorProvisioningService` (`Methods/ClientMirrorHandlers.cs`, shared flow `ClientMirrorMethodHandlerBase<TParameters, TOutcome>`). Roles
`TenantManagement` or `UserManagement` (REST `IdentityTenantAdministrationWritePolicy`), the rotation also `SecretManagement` (REST
`IdentitySecretAdministrationPolicy`, staged by `SecretManagementRoleEnforcement` like the secret methods; `RoleEnforcement=Warn` stages it only for
the REST facade, a bus or GraphQL call without `SecretManagement` is refused); `dataAccess: Write`.

| Method | Parameters | Result | Errors | Idempotent / timeout |
|---|---|---|---|---|
| `ProvisionMirrors` | - | `ClientMirrorBackfillResult` (child tenants considered, newly provisioned, already present) | `AUTO_PROVISION_DISABLED`, `BACKFILL_NOT_STARTED` | yes / 300 s |
| `ProvisionMirrorInTenant` | `childTenantId` | `ClientMirrorProvisionResult` (flagged clients considered, newly provisioned, already present) | `AUTO_PROVISION_DISABLED` | yes / 120 s |
| `RotateMirrorSecret` | `childTenantId` | `String`, **sensitive** (the new secret, once) | `MIRROR_NOT_FOUND`, `CLIENT_SECRET_NOT_REQUIRED` | no / 60 s |
| `RemoveMirror` | `childTenantId` | - | `MIRROR_NOT_FOUND` | no / 60 s |
| `SetMirrorAutoProvision` | `enabled` | - | `CONCURRENT_CHANGE` | yes / 30 s |

- **Order of checks, before any write in either tenant:** caller rule -> target client exists (`METHOD_TARGET_NOT_FOUND`) -> the caller may read
  **and** write the parent client (`IRtDataPermissionEvaluator`: not visible = `METHOD_TARGET_NOT_FOUND`, read only = `METHOD_FORBIDDEN` /
  `data-permission`) -> a named child tenant (for `ProvisionMirrors`: the tenant of the call, whose children it backfills) lies in the subtree of the caller's token tenant (`CrossTenantMethodSupport.CheckTargetTenantAsync`, the
  rule `AdminProvisioningTargetScope` that the REST filter uses; `RoleEnforcement=Warn` stages it only for REST facade calls, a bus
  or GraphQL call is refused in either mode) -> the mirror service checks it again against the parent
  tenant's subtree. A child outside either subtree is `METHOD_FORBIDDEN` with `reason = tenant-out-of-scope`; nothing is written in the child tenant.
- **Caller tenant.** `CkMethodPrincipal.TokenTenantId` (the `tenant_id` claim, set on both transports), else `TenantId` (validated by the bus host);
  none = out of scope (fail closed). Not the tenant of the call: an allow-listed cross-tenant service client is judged by its own tenant.
- **Rotation.** `CarriesSecret = true`, `ServesRestFacade = true`: bus handler only with `EnablePasswordMethods`, else local only for its REST facade. The
  secret is minted and stored as the mirror's own secret (description marker `octo:mirror-own-secret`, so the mirror sync and the reconciliation keep it);
  the clear text is only the result. Audit details never carry it or its hash.
- **Audit:** one `Identity.Method` event per call: `clientId`, `childTenantId`, `enabled` (flag), `newlyProvisioned` (backfill), `reason` on a refusal.
- REST facades and parity table: `docs/identity-rest-facades.md`. Tests: `Api/TenantApi/ClientMirrorRestMethodFacadeTests`, `Api/TenantApi/ClientMirrorStaleRemovalFacadeTests`,
  `Api/TenantApi/ClientMirrorStaleRemovalRefusalFacadeTests`, `Api/TenantApi/ClientMirrorOutOfSubtreeReconciliationFacadeTests`,
  `Api/TenantApi/ClientMirrorOutOfSubtreeAncestorAndMigrationFacadeTests`,
  `Controllers/ClientMirrorControllerTests`, `Methods/IdentityMethodHostTests`, `Persistence/IdentityMethodDeclarationsIntegrationTests`.

## `Client.SetMirrorRoles` (System.Identity 3.9.0)

Instance method on the **original** client: sets `Client.MirrorRoleNames` (the roles identity assigns to every tracked mirror of the
client in its child tenants) and reconciles the existing mirrors (`ClientSetMirrorRolesHandler` in `Methods/ClientMirrorHandlers.cs`, logic
in `IClientMirrorProvisioningService.SetMirrorRolesAsync` and `ClientMirrorRoles.cs`). No REST facade (methods only).
Declared role `TenantManagement` only, `dataAccess: Write`, idempotent, 300 s.

| Parameter | Meaning |
|---|---|
| `roleNames` (StringArray, required) | The complete list; trimmed, distinct (case-insensitive), at most 32 names. Empty clears the list and removes every role identity manages on the mirrors; omitted is `METHOD_VALIDATION_FAILED` (never read as "clear"). |
| `dryRun` (Boolean, optional, omitted = false) | `true`: the same per-tenant plan, nothing is written anywhere (neither the list nor a mirror nor a tracking row). |

Result `ClientMirrorRolesResult`: `roleNames`, `dryRun`, `tenants[]` (`ClientMirrorRoleTenantResult` per tracked mirror: `childTenantId`,
`outcome` = `Applied` / `Planned` / `InSync` / `Skipped` / `Failed`, and the role name lists `added`, `removed`, `alreadyPresent`, `adopted`,
`handSet`, `roleMissing`, `declined`, `roleRefused`). A `Failed` mirror is retried by the periodic mirror reconciliation; the call itself succeeds.

Order of checks, each refusal writes nothing:

1. Caller: scope `octo_api` **and** `TenantManagement` (not `UserManagement` alone; stricter than `Client.AddRole`, because the effect reaches every
   child tenant, also future ones) -> `METHOD_FORBIDDEN` / `role-required`.
2. Target client exists and the caller may read and write it (as the other mirror methods).
3. The tenant of the call lies in the caller's token tenant subtree (`CrossTenantMethodSupport.CheckTargetTenantAsync`, the rule of every mirror
   method): a `TenantManagement` token of the original's tenant **or of one of its ancestor tenants** is admitted; an administrator of a
   child tenant cannot set the list of a parent's client -> `METHOD_FORBIDDEN` / `tenant-out-of-scope`.
4. The target is no mirror (`ProvisionedByParentTenantId` empty) -> else `METHOD_FORBIDDEN` / `mirror-client`.
5. More than 32 names -> `METHOD_VALIDATION_FAILED` (`field` = `roleNames`).
6. Deny-list: `TenantManagement`, `UserManagement`, `SecretManagement`, `AdminPanelManagement`, `AiBudgetAdmin` (any spelling) ->
   `MIRROR_ROLE_NOT_ALLOWED` (parameter `roleNames` = the refused names).
7. A non-empty list on a client that is not confidential client-credentials (`RequireClientSecret` and grant type `client_credentials`) ->
   `CLIENT_NOT_CONFIDENTIAL`. Public clients (Studio, octo-cli) never hand roles to their mirrors.
8. Every name the list **adds** compared with the stored list must be a role of the tenant of the call (the original's tenant) that the caller
   can read -> else `MIRROR_ROLE_NOT_FOUND` (parameter `roleNames` = the unknown names). Fail-closed: the guard of step 9 judges the caller
   only there, so a role that exists only in a child tenant is never listed. The reconciliation backs this up in every child (`roleRefused`:
   a name the original's tenant has no role of, or a built-in role of the child that is not the same built-in role there, is not granted).
9. The role change guard for every name the list **adds** compared with the stored list (`IRoleChangeGuard.EvaluateClientGrantAsync`): a built-in
   role the caller does not hold -> `METHOD_FORBIDDEN` / `role-not-held`; a client-credentials caller extending its own client's list ->
   `METHOD_FORBIDDEN` / `self-grant`.
10. A concurrent change of the client, or a stored list that is no longer the one the guard of step 9 judged against (another
   administrator changed it in between) -> `CONCURRENT_CHANGE`; nothing is written.

A real run reconciles each mirror from the list stored at that moment (read inside the per-mirror lock), a dry run from the
requested list.

Audit: one `Identity.Method` event per call with `clientId`, `roleNames`, `dryRun`, `mirrors`, `failed` and `reason` on a refusal; every grant,
removal, adoption and decline on a mirror is also an information event in the child tenant (and in the system event log), see
`docs/client-mirroring.md` ("Roles mirrored by allow-list"). Never a secret. Tests: `Api/Methods/ClientSetMirrorRolesMethodTests` (real host,
real client-credentials tokens per tenant), `Persistence/ClientMirrorRolesIntegrationTests`, `Services/ClientMirrorRolePlanTests`.

## Admin provisioning and the mapping create (System.Identity 3.5.0)

Static methods on `System.Identity/ExternalTenantUserMapping` (`Methods/AdminProvisioningHandlers.cs`); the provisioning writes are
`AdminProvisioning/AdminProvisioningService.cs` (moved out of `AdminProvisioningController`, created per call from the invocation's services). They
are the Feature's `Tenant.ProvisionAdmin`.

| Method | Parameters | Result | Errors | Roles / timeout |
|---|---|---|---|---|
| `ProvisionAdmin` | `targetTenantId`, `sourceTenantId`, `sourceUserId`, `sourceUserName`, optional `roleIds` | `AdminProvisioningResult` | `TENANT_NOT_FOUND`, `SOURCE_TENANT_NOT_ANCESTOR`, `MAPPING_ALREADY_EXISTS`; a `sourceUserId` the source tenant has no user for is `METHOD_VALIDATION_FAILED` (`field` = `sourceUserId`) | `TenantManagement`, `UserManagement` / 60 s |
| `ProvisionAdminWithGroups` | `targetTenantId`, `sourceTenantId`, `sourceUserId`, `sourceUserName`, optional `groupIds` | `AdminProvisioningResult` | as `ProvisionAdmin` | `TenantManagement`, `UserManagement` / 60 s |
| `ProvisionCurrentUser` | `targetTenantId` | `AdminProvisioningResult` with `outcome` = `created` / `repaired` / `already-provisioned` | `TENANT_NOT_FOUND`, `CALLER_NOT_A_USER`, `HOME_IDENTITY_UNRESOLVED`, `TENANT_INITIALIZING` | `TenantManagement`, `UserManagement` / 90 s, idempotent |
| `RemoveAdminProvisioning` | `targetTenantId`, `mappingRtId` | - | `TENANT_NOT_FOUND`, `MAPPING_NOT_FOUND` | `TenantManagement`, `UserManagement` / 60 s |
| `CreateMapping` | `sourceTenantId`, `sourceUserId`, `sourceUserName`, optional `roleIds`, `groupIds` | `AdminProvisioningResult` | `SOURCE_TENANT_NOT_PERMITTED`, `MAPPING_ALREADY_EXISTS`, `UNKNOWN_GROUP`, `METHOD_VALIDATION_FAILED` (`roleIds`) | `UserManagement` / 60 s |

- **Type data permission first.** After the tenant bind every handler checks the caller's `Write` permission on `ExternalTenantUserMapping`, as
  the gateway does for static methods (not visible = `METHOD_TARGET_NOT_FOUND`, read only = `METHOD_FORBIDDEN` / `data-permission`).
- **Target tenant.** The `ProvisionAdmin*`, `ProvisionCurrentUser` and `RemoveAdminProvisioning` methods run in the caller's tenant and check
  `targetTenantId` against the caller's token tenant subtree before any lookup (`METHOD_FORBIDDEN`, `reason = tenant-out-of-scope`); a caller of the
  system tenant reaches every tenant. Then the rules of the REST endpoints: target exists, source tenant is a registry ancestor of the target
  (`ICrossTenantAncestryGuard`), one mapping per source user (`existingMappingId` names the existing one), the source tenant becomes the target's login
  parent (`OctoTenantIdentityProvider`), a mapping that carries `TenantManagement` joins `TenantOwners`.
- **`ProvisionCurrentUser`** provisions the validated caller (subject + token tenant), never a parameter; a cross-tenant shadow user as its home identity.
  The user name is the one stored in the caller's tenant (the method caller carries no profile claims). A target that is still initializing is retried
  with back-off (10 attempts), then `TENANT_INITIALIZING`.
- **`CreateMapping`** writes into the tenant of the call with the cross-tenant checks of the REST create (`ISourceTenantGrantAdmission`, duplicates,
  groups, `IRoleChangeGuard` with `RoleGraphChange.MappingRoles`); a guard refusal is `METHOD_FORBIDDEN` + `reason` (+ `roleNames`). A role id that
  names no role of the tenant (a role name, a malformed or an unknown id) is `METHOD_VALIDATION_FAILED` on `roleIds` (parameter `invalidIndexes`:
  the positions of the refused entries) before the guard and nothing is stored, as `ProvisionAdmin` does (`MappedRoleIdValidation`); `UpdateMapping` applies the same rule. It does not set
  `replacesGenericCreate` (a Major on the existing type, row M16; next major).
- **Audit:** one `Identity.Method` event per call (`targetTenantId`, `sourceTenantId`, `mappingRtId`, `provisioningOutcome`, `reason`), plus the cross-tenant grant
  events (`Identity.CrossTenantGrantCreated/Changed/Removed`) as before, with the caller's stored user name (a service caller: its client id).
- REST facades and parity table: `docs/identity-rest-facades.md`. Tests: `Api/TenantApi/AdminProvisioningRestMethodFacadeTests`, `Api/TenantApi/AdminProvisioningRoleGrantFacadeTests`, the controller-level
  persistence suites through `ProvisioningMethodTestFacade`, `Controllers/AdminProvisioningDeleteAuditTests`.

## Target data permission in the handlers

Every handler of an instance method that a REST facade calls evaluates its target with `IdentityMethodCall.CheckTargetWritableAsync`
(not readable = `METHOD_TARGET_NOT_FOUND`, read only = `METHOD_FORBIDDEN` / `data-permission`), the check the GraphQL gateway runs before
dispatch: in `IdentityAdminMethodHandlerBase` for all its methods (target type from the registered method id), in `UserRoleMethodHandlerBase`,
`UserResetPasswordHandler`, `ClientApplyOverlayUrisHandler`, `SecretOwnerMethodHandlerBase` and `ClientMirrorMethodHandlerBase`. List of the REST
answers this changed: `docs/identity-rest-facades.md` ("The target's data permission on every facade").

Static methods have no target entity; the gateway checks the caller's `Write` permission on the declaring type. Their handlers check the same
with `IdentityMethodCall.CheckTypeWritableAsync` after the tenant bind (type not visible = `METHOD_TARGET_NOT_FOUND`, read only =
`METHOD_FORBIDDEN` / `data-permission`): the `ExternalTenantUserMapping` methods, `User.CreateUser`, `Client.CleanOverlayEntries` and the
static creates of System.Identity 3.7.0 (`IdentityCreateMethodHandlerBase`).

## Create, update and delete of roles, groups, API scopes and API resources (System.Identity 3.7.0)

Generic writes of the identity types are refused since 3.6.0 (`writeAccess`), so their CRUD runs as methods (`Methods/RoleCrudHandlers.cs`,
`GroupCrudHandlers.cs`, `ResourceCrudHandlers.cs`). The static creates derive from `IdentityCreateMethodHandlerBase` (caller rule, tenant bind,
`CheckTypeWritableAsync`, one audit event with the new rtId as target); update and delete from `IdentityAdminMethodHandlerBase` (target check).

| Method | Parameters | Result | Errors | Roles |
|---|---|---|---|---|
| static `Role.CreateRole` | `name` | rtId | `ROLE_ALREADY_EXISTS` | `UserManagement` |
| `Role.UpdateRole` | `name` | - | `ROLE_ALREADY_EXISTS`; guard `built-in-role` | `UserManagement` |
| `Role.DeleteRole` | - | - | guard `built-in-role` | `UserManagement` |
| static `Group.CreateGroup` | `groupName`, optional `groupDescription`, `roleNames` | rtId | `GROUP_ALREADY_EXISTS`, `ROLE_NOT_FOUND`; guard `role-not-held` | `UserManagement` |
| `Group.UpdateGroup` | `groupName`, optional `groupDescription` (omitted clears it) | - | `GROUP_ALREADY_EXISTS` | `UserManagement` |
| `Group.DeleteGroup` | - | - | guard `last-administrator` | `UserManagement` |
| static `ApiScope.CreateApiScope` / `ApiScope.UpdateApiScope` | `name`, optional `displayName`, `description`, `enabled`, `showInDiscoveryDocument`, `required`, `emphasized` (omitted = false), `userClaims` (omitted = unchanged) | create: rtId | `API_SCOPE_ALREADY_EXISTS` | `TenantManagement`, `UserManagement` |
| `ApiScope.DeleteApiScope` | - | - | - | `TenantManagement`, `UserManagement` |
| static `ApiResource.CreateApiResource` / `ApiResource.UpdateApiResource` | `name`, optional `displayName`, `description`, `enabled`, `showInDiscoveryDocument`, `requireResourceIndicator` (omitted = false), `userClaims`, `scopes` (omitted = unchanged), `allowedAccessTokenSigningAlgorithms` (omitted = server default) | create: rtId | `API_RESOURCE_ALREADY_EXISTS`; update also `CONCURRENT_CHANGE` | `TenantManagement`, `UserManagement` |
| `ApiResource.DeleteApiResource` | - | - | - | `TenantManagement`, `UserManagement` |

Derived fields (`NormalizedName`, `NormalizedGroupName`) are set by the handlers, never by a parameter; API resource secrets change only through the
secret methods and survive an update. The scope and resource methods publish `CorsClientsUpdate` after every write. No method carries a secret, so all
are bus handlers whatever `EnablePasswordMethods` says. REST facades and parity table: `docs/identity-rest-facades.md`. Tests:
`Api/TenantApi/IdentityCrudRestMethodFacadeTests`.

## Create, update and delete of identity providers, e-mail rules, data permissions, clients and mappings (System.Identity 3.8.0)

Handlers in `Methods/IdentityProviderCrudHandlers.cs`, `EmailDomainGroupRuleCrudHandlers.cs`, `MappingCrudHandlers.cs`,
`DataPermissionCrudHandlers.cs` and `ClientCrudHandlers.cs`. Static creates derive from `IdentityCreateMethodHandlerBase`, update and delete from
`IdentityAdminMethodHandlerBase`; `DataPermission.CreatePolicy` (an instance method with a result) runs the same steps itself.

| Method | Parameters | Result | Errors | Roles |
|---|---|---|---|---|
| static `IdentityProvider.CreateIdentityProvider` / `IdentityProvider.UpdateIdentityProvider` | `name`; optional `enabled` (omitted false), `description`, `allowSelfRegistration` (omitted: true on create, the stored value on update), `defaultGroupRtId`, `clientId`, `clientSecret` (sensitive), `tenantId`, `authority`, `host`, `port`, `useTls`, `userBaseDn`, `userNameAttribute`, `parentTenantId` | create: rtId | `IDENTITY_PROVIDER_ALREADY_EXISTS` (another provider of any type has the name, ignoring case), `PARENT_TENANT_NOT_ANCESTOR`, `SECRET_ENCRYPTION_NOT_CONFIGURED` | `TenantManagement`, `UserManagement` |
| `IdentityProvider.DeleteIdentityProvider` | - | - | - | `TenantManagement`, `UserManagement` |
| static `EmailDomainGroupRule.CreateEmailDomainGroupRule` / `UpdateEmailDomainGroupRule` | `emailDomainPattern`, `targetGroupRtId`, optional `description` (omitted clears it) | create: rtId | `EMAIL_DOMAIN_GROUP_RULE_ALREADY_EXISTS` (another rule has the pattern, ignoring case); a `targetGroupRtId` that names no group of the tenant is `METHOD_VALIDATION_FAILED` (`field` = `targetGroupRtId`, "not found", as for an unreadable group) | `TenantManagement`, `UserManagement` |
| `EmailDomainGroupRule.DeleteEmailDomainGroupRule` | - | - | - | `TenantManagement`, `UserManagement` |
| `ExternalTenantUserMapping.UpdateMapping` | optional `roleIds` (omitted clears them) | - | `METHOD_VALIDATION_FAILED` (`roleIds`: an id that names no role), guard `role-not-held`, `self-grant`, ... | `UserManagement` |
| `ExternalTenantUserMapping.DeleteMapping` | - | - | guard | `UserManagement` |
| static `DataPermission.CreateDataPermission` | `permissionId`, optional `description` | rtId | `DATA_PERMISSION_ALREADY_EXISTS` | `UserManagement` |
| `DataPermission.DeleteDataPermission` | - (deletes the policies too; needs `Write` on each, else `METHOD_FORBIDDEN` and nothing is deleted) | - | - | `UserManagement` |
| `DataPermission.CreatePolicy` | `targetCkTypeIds` (not empty), optional `actions`, `scope` (enum `DataPolicyScope`), `enforcementMode` (enum `DataPolicyEnforcementMode`) | policy rtId | - | `UserManagement` |
| `DataPolicy.DeleteDataPolicy` | - | - | - | `UserManagement` |
| static `Client.CreateClient` | `clientId`; optional `enabled`, `clientName`, `clientUri`, `allowedGrantTypes`, `redirectUris`, `postLogoutRedirectUris`, `allowedCorsOrigins`, `allowedScopes` (added to the octo defaults), `allowOfflineAccess`, `requireClientSecret`, `clientSecret` (sensitive), the four logout fields, `autoProvisionInChildTenants`, `accessTokenLifetime` (3.10.0, 60-3600 s) | rtId | `CLIENT_ALREADY_EXISTS` | `TenantManagement`, `UserManagement` (+ `SecretManagement` for `clientSecret`); `ClientProvisioning` (3.10.0, narrowed, section below) |
| `Client.UpdateClient` | the same, all optional (omitted = unchanged; the REST facade passes an empty `allowedScopes` for a body without them, so REST still resets them to the octo defaults) | - | `CONCURRENT_CHANGE` | as create (`ClientProvisioning`: own clients only) |
| `Client.DeleteClient` | - | - | - | `TenantManagement`, `UserManagement`; `ClientProvisioning` (own clients only) |

**Automatic group assignments.** The default group of an identity provider and the target group of an
e-mail domain rule add users at their first login (`LoginGroupAssignmentService`), so setting one changes that group's
members like `Group.AddMember` does. The rules live in `Methods/AutoGroupAssignmentRules.cs`:

- Every write that names the group (create, and every update, also one that keeps the group) runs the role change guard
  for a member added to it (`RoleGraphChange.GroupAutoAssignment`): a built-in role of the group the caller does not hold
  is `METHOD_FORBIDDEN` (`reason` = `role-not-held`, REST 403). An update that keeps the group is guarded too, because the
  other fields decide who joins it (the e-mail domain pattern; self-registration, authority, tenant or client of a
  provider). So a caller who lacks a built-in role of the group cannot edit such a provider or rule at all. First logins
  only, so the caller is never one of the added users.
- Every write that names the group needs write data permission on it: a group the caller cannot read is
  `METHOD_VALIDATION_FAILED` on `defaultGroupRtId` / `targetGroupRtId` ("not found", REST 400), a read-only one
  `METHOD_FORBIDDEN` (`reason` = `data-permission`, REST 403).
- The group must exist: a group id that names no group is `METHOD_VALIDATION_FAILED` ("not found", REST 400), so no
  assignment points at a group the guard could not judge; the guard itself refuses a group it cannot find in the role
  graph (`role-not-held`, e.g. deleted between the two reads). A provider or rule that still names a deleted group can be
  saved again only with an existing group or none; leaving a deleted group (clear, another group, delete) needs no write
  on it. The group id is stored trimmed and in the canonical rtId spelling the checks used.
- Taking the assignment away from a group (another group, cleared, provider or rule deleted) needs write on that group
  (`METHOD_FORBIDDEN`).
- A provider that admits new users (enabled, self-registration on) also feeds every e-mail domain rule: each new user
  joins the target group of every rule whose domain matches the e-mail the provider sends, when the provider reports
  that e-mail as verified (`docs/login-and-providers.md`); a provider can assert that for any address of an
  identity provider its writer controls. Every create or update of such a provider therefore runs the write check and the guard for each existing
  rule target as well (`CheckRuleTargetsAsync`): a target with a built-in role the caller does not hold is
  `METHOD_FORBIDDEN` (`role-not-held`), a target the caller may not write `METHOD_FORBIDDEN` (`data-permission`), even
  when the provider has no default group. A provider with self-registration off admits nobody new and is not affected.
  Limit: a rule written after a self-registering provider is judged only for the rule's writer, not against the
  providers that already exist. Since e-mail domain rules apply only to verified e-mails, an earlier provider feeds the new rule's group only with e-mails its
  identity provider reports as verified (`email_verified`, Entra ID `xms_edov`, LDAP by configuration), so an outsider
  can no longer join with an address they merely typed in; a provider whose identity provider its writer controls can
  still assert any address. Review the self-registering providers (who configured them, which identity provider they
  trust) before adding a rule into a group with built-in roles; binding rules to providers is a follow-up.

- An explicit cross-tenant user mapping admits its person also through an Octo tenant provider with
  self-registration off, and the first login of that person creates a shadow user and adds it to the provider's default
  group and to every e-mail domain rule target whose domain matches the e-mail the source tenant sends at that login. A
  mapping is therefore a deferred member change of those groups: `ExternalTenantUserMapping.CreateMapping` and
  `UpdateMapping` (REST `POST` / `PUT externalTenantUserMappings`) run the write check and the guard for the default group
  of every enabled Octo tenant provider whose parent tenant is the mapping's source tenant and for **every** existing rule
  target (`CheckMappingFirstLoginGroupsAsync`), after the role change guard of the mapped roles. Every rule target counts,
  not only those that match the source user's e-mail today: the e-mail can change in the source tenant before the first
  login (fail closed, as for a self-registering provider). A refusal is `METHOD_FORBIDDEN` (`role-not-held` or
  `data-permission`, REST 403) and stores nothing; a group that does not exist is skipped. So an administrator who lacks
  a built-in role of a rule target or of such a default group can no longer create or edit mappings in that tenant.
  Admin provisioning (`ProvisionAdmin`, `ProvisionAdminWithGroups`, `ProvisionCurrentUser`) grants the same groups and
  judges their roles with the grant rule in the target tenant, plus this check when the target is the call's own tenant;
  see `docs/role-guards.md`, "Cross-tenant admin provisioning".

Nothing is stored on a refusal. Without an enforcing data policy every group is writable; the guard applies always.
The effective roles of a group include those of its nested member groups, so a group that gets a built-in role only
through a nested group is refused the same way. These rules cover the configurations above only; the group sync from
external role claims at login (`LoginGroupAssignmentService.SyncExternalGroupClaimsAsync`) is not guarded by them.

- **Concrete provider type.** The provider methods are declared on the abstract `IdentityProvider`; the handlers read the concrete type from
  `IdentityMethodCall.RequestedCkTypeId` (set by both handler bases from `CkMethodRequest.CkTypeId`) through
  `IdentityProviderMethodSupport.ProviderTypeOf` (version-less match: the element version the GraphQL gateway sends, e.g.
  `System.Identity/OpenLdapIdentityProvider-1`, and a model version are ignored), and check the data permission on that type
  (`IdentityCreateMethodHandlerBase.WrittenTypeOf`, `IdentityAdminMethodHandlerBase.TargetEntityOf`). An update or delete on a provider of
  another type is `METHOD_TARGET_NOT_FOUND`.
- **Secret gate.** `CreateIdentityProvider`, `UpdateIdentityProvider`, `CreateClient` and `UpdateClient` carry a sensitive parameter
  (`CarriesSecret`), so `IdentityMethodHost` offers them on the bus only with `Methods:Identity:EnablePasswordMethods`; their REST facades call
  them local only while it is off. The client secret role check is `SecretOwnerMethodHandlerBase.DecideSecretCaller` (staged by
  `SecretManagementRoleEnforcement`, WARN line under `Warn`).
- **Audit details** (never a secret): `name`, `nameBefore`, `providerType`, `clientSecretSet`, `parentTenantId`, `emailDomainPattern`,
  `targetGroupRtId`, `sourceTenantId`, `permissionId`, `targetCkTypeIds`, `enforcementMode`, `policyRtId`, `clientId`.

REST facades and the parity table: `docs/identity-rest-facades.md`.

## Client provisioning by a service client (System.Identity 3.10.0)

A platform service (e.g. the AI service creating one client per agent host) creates, disables and deletes clients without
the tenant administration roles. The role `ClientProvisioning` (Bootstrap 1.13.0) is declared on `Client.CreateClient`,
`Client.UpdateClient` and `Client.DeleteClient`; the handlers (`Methods/ClientCrudHandlers.cs`, rules in
`Methods/ClientProvisioningRules.cs`) narrow it. **Invariant:** a holder creates only `client_credentials` clients with a
configured client id prefix and without roles, URIs, offline access or child-tenant mirrors, is recorded as their owner, and
updates (enable, disable, secret, name, lifetime) and deletes only those, with its own client-credentials token.

- **Which path.** A caller with `TenantManagement` or `UserManagement` keeps the administrator path unchanged (no owner is
  recorded, the secret needs `SecretManagement`). The provisioning path is taken by a caller with scope `octo_api`, the role
  `ClientProvisioning` and none of the administration roles (`ClientProvisioningRules.IsProvisioner`).
- **Caller.** A client-credentials principal (no `sub`) whose forwarded access token (`CkMethodRequest.CallerAccessToken`,
  validated by the method host) carries no `act` claim, no `sub` and the same `client_id`. An impersonation, service-account
  exchange, agent exchange or user token is refused, and so is a call without a forwarded token (in-process calls carry
  none; the REST endpoints keep `IdentityTenantAdministrationWritePolicy` and do not admit the role):
  `METHOD_FORBIDDEN`, `reason` = `provisioning-service-token-required`.
- **Prefix.** The client id must start with a prefix of `Identity:ClientProvisioning:AllowedClientIdPrefixes` and be longer than
  it (ordinal, case-sensitive). Empty list (the default) = the role admits nothing. A prefix shorter than three characters or
  one that covers `xt_` (cross-tenant shadow clients) or `octo-` (platform clients) is ignored. Otherwise `METHOD_FORBIDDEN`,
  `reason` = `provisioning-prefix-not-allowed` (also for an update or delete of a client without the prefix).
- **Owner.** The create stores the caller's client id in `Client.ProvisionedByClientId`. Update and delete need it to be the
  caller's (`reason` = `provisioning-not-owner`); the update checks it again inside the version-checked write, so a client
  that changes hands in between is not touched. A client an administrator or a blueprint created has no owner and is never
  a provisioner's.
- **Shape.** Refused with `METHOD_VALIDATION_FAILED` naming the parameter: a grant type other than `client_credentials`
  (token exchange, impersonation, on-behalf-of, authorization code, device code, refresh token, password), a scope other than `octo_api` and
  the octo defaults, redirect, post-logout, CORS, client, front- and back-channel URIs, `allowOfflineAccess` = true,
  `requireClientSecret` = false, `autoProvisionInChildTenants` = true and a rename (`clientId` other than the stored one). The
  create needs `clientSecret` (`METHOD_VALIDATION_FAILED` on `clientSecret` otherwise) and sets `RequireClientSecret`, no PKCE, no browser tokens, no offline access, no mirrors and only `client_credentials`.
- **No grants beyond the allow-listed role.** `Client.SetRoles`/`RemoveRole`, `Group.AddMember`, the secret methods and
  the mirror methods keep their roles, so a provisioner cannot give its clients a group, an impersonation edge or a mirror
  (`METHOD_FORBIDDEN`, `role-required`). No method and no REST endpoint a provisioner reaches writes an impersonation
  edge (`MayActAs`).
- **Allow-listed roles (System.Identity 3.11.0, AB#10818, decision F5a).** This narrows the earlier rule "a provisioned
  client never gets a role" (AB#10092) by exactly one method: `Client.AddRole` admits `ClientProvisioning`, and the handler
  (`ClientAddRoleHandler`, rules `ClientProvisioningRules.CheckRoleAssignment`) assigns a role only (1) with the caller's own
  service token, (2) to a client the caller provisioned itself (prefix and `ProvisionedByClientId`, else
  `provisioning-not-owner` / `provisioning-prefix-not-allowed`) and (3) when the role name is on
  `Identity:ClientProvisioning:AllowedRoleNames` (case-insensitive; production content: `AgentSessionReporter` only).
  An empty or missing list assigns nothing (fail-closed); a platform role name on the list (`TenantManagement`,
  `ClientProvisioning`, ...) is ignored. Otherwise `METHOD_FORBIDDEN`, `reason` = `provisioning-role-not-allowed`, also
  for a name several roles carry. All three checks run before any role is read. A provisioner cannot read roles under
  Enforce, so the role of an allowed name is then read without the caller's data permission
  (`IProvisioningRoleLookup`); nothing else is read or written with it. The role change guard's grant rule does not apply
  on this path (the allow list is the operator's decision); a grant to the caller's own client is still `self-grant`.
  The grant stays in identity (audited, `provisionedRole` in the audit details; deleting the client removes it).
- **Secret.** On its own clients the role is the right to set and rotate the secret through `clientSecret` (no
  `SecretManagement`); the secret is stored as a hash and never returned, logged or audited.
- **Data permission.** The seed grants the role `identity.clientProvisioning` (660…56) through `ClientProvisioningPolicy`
  (660…57, `System.Identity/Client`, Read/Write/Delete, AuditOnly like `IdentityAdministrationPolicy`). With policies enforced
  a holder can read every client of the tenant through generic reads (no secret value: hashes only); which clients it may
  change is decided by the handlers.
- **Who holds the role.** Nobody after the upgrade: the seed creates the role, assigns it to no group, user or client
  and no setup step grants it. It is assigned explicitly to the one provisioning service client through a system path
  (the blueprint that seeds that client, or an operator's system import). The role change guard keeps refusing a grant
  through the methods and REST by a caller who does not hold it (platform role, `role-not-held`). Admin provisioning
  (`ProvisionCurrentUser` and its repair) never gives it (`AdminProvisioningService.IsNeverProvisionedRole`, as
  `AiBudgetAdmin`), and `Client.SetMirrorRoles` never mirrors it (`ClientMirrorRoleRules.DeniedRoleNames`).
- **Audit details:** `provisioning` (`true`/`false`), `clientId`, `clientSecretSet`, `reason`, `provisionedRole`.
- **Tests:** `Api/Methods/ClientProvisioningMethodTests` (one test per abuse case: another owner, another or no prefix, an
  unsafe prefix configuration, a rename, every wider shape on create and update, the role, membership, secret and mirror
  methods, `act`, `sub`, user, missing, foreign and malformed tokens, a missing scope; the end-to-end token lifetime and
  revocation test), `Api/Methods/ClientProvisioningRoleMethodTests` (allow-listed role: a role off the list, another
  provisioner's and an administrator's client, a missing and a blank list, a platform role on the list, an ambiguous
  name, a lookup that never sees a name off the list, `act`/`sub`/missing tokens, SetRoles and RemoveRole, provisioning
  without roles unchanged, the administrator path unchanged), `ClientProvisioningRoleSeedTests`.

### Per-client access-token lifetime and revocation

`accessTokenLifetime` (60-3600 s, any caller of `CreateClient`/`UpdateClient`; out of range = `METHOD_VALIDATION_FAILED`)
writes the existing attribute `Client.AccessTokenLifetime`, which the token endpoint reads for every new token
(`OpenIddictApplicationStore.GetSettingsAsync`); omitted keeps the default 3600 s. A disabled client gets no new token at once
(`FindByClientIdAsync` returns no disabled client). An access token already issued is a stateless JWT and stays valid until it
expires - at most the client's access-token lifetime; there is no revocation list. A service that must refuse a revoked client
at once checks its own state on every call (e.g. the enrolment state of the agent host). The end-to-end test issues a 300 s
token, disables the client, sees the next token request refused and the issued token still unexpired.
