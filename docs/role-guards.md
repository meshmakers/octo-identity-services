---
description: "Group-based role inheritance, role change guard (no escalation, last administrator), app and platform roles, first administrator"
applies_to: "**/{Authorization/RoleChange,AdminRoleMigration}/**, {Group*Resolver,GuardedEntityMutation,OctoRoleStore,*GroupStore,RolesController,GroupsController}.cs"
---

# Role inheritance and role change guards

## Group-Based Role Inheritance

Groups are organizational units that can be assigned roles. Users become group members and inherit all roles from their groups. Groups can be nested (groups within groups) for hierarchical role inheritance.

All group relationships (role assignments, user members, external user members, nested groups) are stored as **CK associations**, not as denormalized StringArray attributes. This is the idiomatic Octo CK approach for entity relationships.

**Association Roles** (defined in `ConstructionKit/associations/identity-associations.yaml`):
- `AssignedRole`: Links User or Group → Role (N:N)
- `GroupMember`: Links Group → User or ExternalTenantUserMapping (N:N)
- `ChildGroup`: Links parent Group → child Group (N:N)

Key components:
- **`RtGroup`**: CK type (`ck-group.yaml`) with attributes: `GroupName`, `NormalizedGroupName`, `GroupDescription`. Relationships via associations: `AssignedRole` → Role, `GroupMember` → User/ExternalTenantUserMapping, `ChildGroup` → Group
- **`IdentityAssociationConstants`**: Central constants for association role IDs (`AssignedRoleId`, `GroupMemberId`, `ChildGroupId`)
- **`IGroupStore`** / **`GroupStore`**: CRUD operations for groups plus association-based relationship management (role assignments, member users, member external users, child groups)
- **`IGroupRoleResolver`** / **`GroupRoleResolver`**: Resolves effective roles for a user by traversing group memberships recursively (max depth 10, cycle-safe)
- **`OctoUserStore`**: `GetRolesAsync` and `IsInRoleAsync` merge direct roles (via `AssignedRole` associations) with group-inherited roles — this is the critical path for JWT token role claims
- **`GroupsController`**: REST API at `{tenantId}/v1/groups` with full CRUD, role assignment, member management, and circular group prevention
- **`TenantOwners`** group: Default group provisioned in every tenant with the roles the Bootstrap seed assigns it plus `SecretManagement` (its own one-time grant), never `AiBudgetAdmin` or `ClientProvisioning` (see "TenantOwners never carries AiBudgetAdmin or ClientProvisioning" below). Created by `DefaultConfigurationCreatorService` and `IdentityAssociationMigration` (migration 9→10)

Current identity schema (migration) version: `23` (migration 21→22 added the `RtOAuthAuthorization`/`RtOAuthToken` OpenIddict store types; 22→23 re-runs the full index update so abstract collection roots get their indexes). Current CK model version: `System.Identity-2.30.0` (2.30.0 = `User.DisableTwoFactor-1`, see below; 2.29.0 = the identity method declarations, see below; 2.28.0 = first ckLanguage 2 release with access modifiers, see below; 2.19.0–2.23.0 were ownership/runtime-state classifications, 2.24.0 added `DataPolicy.ProtectBlueprintLocked`, 2.25.0 the `Secret` identity-provider `ClientSecret`, 2.27.0 the `Secret` credential material of a user, see the sections below) — the 2.12.0→2.17.0 changes (verified-identifier directory) are additive schema needing no numeric migration; 2.17.0→2.18.0 REPLACED `RtUser.PreferredChannel` with `RtUser.PreferredChannelBindingId` (revision, binding-specific preference). The feature shipped the day before the replacement with no external consumers, so the old attribute was dropped without a migration — any stored kind-level values are simply ignored (users re-select).

## Role change guard: no escalation, last administrator stays

`IRoleChangeGuard` (`src/IdentityServices/Authorization/RoleChange/RoleChangeGuard.cs`, scoped) is the one rule set for changes of the **direct** roles of a
user. Callers: `UsersController` (`DELETE users/{u}`; the role endpoints and `POST users/{u}/merge` run the methods, section
"REST facades of the role and merge endpoints" in `docs/identity-rest-facades.md`), the three role method handlers (`UserRoleMethodHandlerBase.GuardAsync`) and `IUserMergeService` (source user). It is **never** called from `OctoUserStore`/`UserManager`: first admin of a new tenant
(`UserManagementService`), the Bootstrap blueprint seed, the one-time grants (`SecretManagementAdminGrant`, `AiBudgetAdminGrant`, file role grants), the scratch-tenant creator grant, cross-tenant
provisioning and the login group rules assign roles through the store and stay unrestricted (`TheGuard_IsNotCalledFromTheUserStoreOrTheUserManager…` pins the constructors).
The role change guards on groups, mappings and role definitions (next section) and on client roles (section below) reuse it: `EvaluateGrantAsync(caller, addedRoleNames)` is the "grant only what you hold" part alone.

| Rule (checked in this order, on the **difference** before/after, never on the full list) | REST | Method (`METHOD_FORBIDDEN`, parameter `reason`) |
|---|---|---|
| `self-grant`: caller `sub` == target rtId and a direct role is **added** (removing own roles and an unchanged list are fine); exception for the sole administrator, section "Sole user administrator may self-grant" below | 403 problem+json, `code`, `detail` when the exception was checked | `self-grant` (+ `detail`) |
| `role-not-held`: an added **built-in** role (stored `RtWellKnownName`) is not in the caller's role claims; custom roles are free; removing is never judged. A caller holding `UserManagement` is refused only for **platform** roles; **app** roles are free for it (section "App roles and platform roles" below) | 403, `code`, `roleNames` | `role-not-held` + `roleNames` (comma separated) |
| `last-administrator`: the target effectively holds `UserManagement` now, not after the change, and **no other user** holds it (direct, through groups incl. nested; an `xt_` shadow user's mapping roles do not count, they depend on the identity bound to its session; **clients do not count**; a tenant with zero holders is not blocked; a **deleted** target holds nothing afterwards, also not through a group or mapping) | 409, `code` | `last-administrator` |

- **Caller** = `RoleChangeCaller` (`sub`, `client_id`, `role` claims of the validated token; for methods the validated `CkMethodPrincipal`, never the informational `Caller`).
  A client-credentials caller has no `sub`: never self for a **user**, judged with the client's roles; it is self for its **own client**
  (section "Client-credentials callers are self for their own client" below). No exemption for services (none calls these endpoints).
- **No CK change.** Error contract is `METHOD_FORBIDDEN` + `reason` (`CkMethodOutcome.Forbidden`); a new declared code would be a Major of System.Identity.
  REST answers `application/problem+json` (`RoleChangeProblems`, `code` extension, readable `title` that Studio shows). Hard switch, no warn mode.
- **Audit.** Methods: the existing `Identity.Method` event carries `reason` (+ `roleNames`). REST: one warning event `Identity.RoleChangeRefused` through
  `IIdentityAuditService.StoreRefusalAsync` (caller, target rtId, reason, role names, request path; never a token or password) plus a WARN log.
  A refusal is stored at level Warning, never Error, like the `Identity.Method` event of a refused method call; it lands in the request
  tenant's event log, in the system event log when the request has no tenant. Errors (`StoreFailureAsync`) stay for real failures.
- **REST SetRoles** validates every role id first (404 changes nothing; it used to strip the direct roles first) and writes only the difference.
- **Residual race:** two administrators removing each other's `UserManagement` in parallel can both pass the check (no cross-request lock); documented.
- The last-administrator search is only run when the target loses `UserManagement`: direct holders, then members of groups whose subtree carries the role.
- **Group and mapping changes** (`RoleGraph`): `Holders()` are the users holding `UserManagement` directly or through a group (shadow users too, but
  never through a mapping); `AdministratorMappings()` are the mappings granting it, directly or through a group. A change is refused as
  `last-administrator` when it takes the last holder, or the last holder and administrator mapping together; the reduction record compares both.
- **Self-grant of an `xt_` shadow caller:** a change of a mapping (or of a group such a mapping is in) is the caller's own when its current `xt_` name
  selects the mapping **or** the mapping's source identity (tenant id, user id) is one the caller's token binds (`xt_src_*` / `xt_home_*`,
  `RoleChangeCaller.BoundIdentities`, read on REST from the bearer and on the method bus from the facade's principal or the forwarded token); a new mapping
  is compared by its source user id. The union only refuses more: a shadow user renamed in the database keeps being judged as the person its session is
  bound to. Tests: `Authorization/RoleChangeGuardBoundShadowCallerTests`, `Authorization/RoleChangeCallerBoundIdentitiesTests`.
- **Tests:** `Api/TenantApi/RoleChangeGuardTests` (every rule through REST and through the method handlers with the same assertions: self-grant, held/not held/custom, difference,
  client caller, last administrator direct/group/nested group/mapping/client-not-counted/zero holders, delete + merge, audit records), `UserRoleMethod*Tests` (updated parity),
  `RoleChangeCallerTests`. The tests that need "exactly one administrator" first remove every holder of the test database (`ClearAdministratorsAsync`).

## App roles and platform roles

Tenant owners could not hand out the roles their own blueprints seed (e.g. `EnergyCommunityManagement` of EnergyCommunity.Base):
`role-not-held` judged every built-in role alike. Decision by Gerald (2026-11-08): holders of `UserManagement` may grant **app roles**;
**platform roles** keep the role change guard protection.

- **Platform role** = a built-in role (stored `RtWellKnownName`) that `System.Identity.Bootstrap` seeds (today the 20 roles of
  `seed-data/roles.yaml`: `TenantManagement`, `UserManagement`, `StreamDataAdmin`, `SecretManagement`, `DataModelManagement`, …).
  **App role** = every other built-in role, i.e. one a blueprint installed in the tenant seeds. Custom roles (no `RtWellKnownName`) stay free for everybody.
- **How the service knows.** `IPlatformRoleCatalog` / `BootstrapPlatformRoleCatalog` (`Authorization/RoleChange/PlatformRoleCatalog.cs`, singleton) reads the
  seed files of the **embedded** Bootstrap blueprint (`IBlueprintEmbeddedSource` of `System.Identity.Bootstrap`, the same resources the service applies to every
  tenant) once and collects `rtWellKnownName` and `rtId` of every `System.Identity/Role` entity. A role matches by either. No hand-kept name list: a role added to the
  Bootstrap seed is a platform role with the same build. **Fail closed:** when no role can be read, every built-in role counts as a platform role (the old rule) and an
  ERROR is logged. The engine stores no per-entity blueprint ownership (`BlueprintInstallation` has none), so the seed is the reliable source.
- **Rule** (`RoleChangeGuard.EvaluateGrantCoreAsync`, used by direct user roles, client roles, group roles, group membership, group nesting and mappings): an added
  built-in role the caller does not hold is allowed when the caller holds `UserManagement` **and** the role is not a platform role; otherwise `role-not-held`.
  A group (or nested group tree) with app **and** platform roles needs only its platform roles held; the refusal lists only those. `self-grant` and
  `last-administrator` are unchanged and still win (a tenant owner cannot add themselves to an app-role group). Callers without `UserManagement` get no relaxation.
  The data-policy protection (`identity.administration`) is untouched.
- **Platform names.** Tokens carry role **names**, so the guard judges the name the subject will carry, not only the entity:
  a role whose `Name` or `NormalizedName` is a platform role name (`IPlatformRoleCatalog.IsPlatformRoleName`) counts as a platform role,
  whatever its `RtWellKnownName` (a custom role or an app role named `UserManagement` must be held like the real one). A role name that
  more than one role of the tenant carries is refused (`role-not-held`, the name listed), whether the change names it or gives its rtId;
  the group, membership and mapping paths judge the role entities by rtId (`JudgeGrantOfTenantRoles`) instead of looking their names up
  again. `EvaluateGrantOfRolesAsync` (roles of another tenant) applies the name rule and runs the ambiguity check over the role list
  of the roles' own tenant its caller passes (`rolesOfTheirTenant`), never over the call's tenant. With an
  unreadable platform role seed every name counts as a platform name (fail closed), so then even custom roles must be held.
  Tests: `Authorization/RoleChangeGuardPlatformNameTests` (look-alike by name, by rtId, client grant, group membership, app role with a
  platform name, resolved roles, ambiguous name, unreadable seed; custom and held roles stay free).
- **Log.** Refusals are unchanged (WARN + `Identity.RoleChangeRefused`). An allowed grant of app roles the caller does not hold writes one INFO line
  `Role change allowed (app-role-grant): caller …, target …, app roles [...]` (`RoleChangeDecision.AppRolesNotHeld`); it is written only when the whole change is allowed.
- **Tests:** `Api/TenantApi/AppRoleGrantTests` (REST, real MongoDB, production catalog: direct grant to client and user, group membership, group roles, nesting, each with
  app role / platform role / mixed group, caller with and without `UserManagement`, self-grant still refused), `Authorization/RoleChangeGuardAppRoleTests` (rule and INFO log),
  `Authorization/PlatformRoleCatalogTests` (the 17 seed roles, app roles, rtId match, fail closed). The older guard tests create many distinct "built-in" roles; in the test host a
  role whose `rtWellKnownName` starts with `platform-` counts as a platform role (`Infrastructure/TestPlatformRoles.cs`), so those role-change-guard tests keep judging platform roles.

## Client-credentials callers are self for their own client

A client-credentials client holding `UserManagement` (e.g. through `TenantOwners`) could add itself to `EnergyCommunityOperators` with its own token
and gain the app role: `self-grant` only knew user sessions. Decision by Gerald (2026-11-08): the self-grant block holds for app roles too
(four-eyes principle); a user administrator may grant app roles to others, never to themselves. The rule mirrors the user path, no new rule:

- **Who is self.** `RoleChangeCaller.SelfClientId` = the `client_id` of a token **without** `sub` (client credentials; an impersonated token carries the target's
  `client_id` and roles, so the target is self). A user session also carries a `client_id` (the application it signed in with); that client is not the user and is
  never self. The guard maps the id to the client of the tenant (`IOctoClientStore.FindRtClientByIdAsync`) and compares group members by rtId **and** by OAuth client id.
- **Judged like a user on its own user:** direct client roles (`PUT clients/{id}/roles`, `PUT clients/{id}/roles/{role}` through `EvaluateClientGrantAsync`:
  self-grant first, then the grant rule), group membership (`MemberAdded` of its own client, REST and `Group.AddMember`), a role added to a group its client reaches
  (`GroupRoles`, directly or through a parent group, REST and `Group.SetRoles`) and a group nested into such a group (`MemberAdded` of kind group); the walk is
  `RoleGraph.GroupsReachingClient`, the same as for users and as `GroupRoleResolver`. Answer and audit are those of the user path (`403 self-grant`, `METHOD_FORBIDDEN`
  + `reason=self-grant`, WARN `caller client <id>` + `Identity.RoleChangeRefused`). The `title` reads "You cannot grant additional roles to yourself." for both callers.
- **Free:** removing its own roles or memberships, granting to other clients and users (unchanged), and every path that does not call the guard: the bus
  path (`DistClientDto.AssignedRoleNames`, pipeline service accounts of the communication controller), Bootstrap seed, setup, the scratch-tenant creator grant
  (`TenantOwners`). Cross-tenant admin provisioning applies the grant rule only, not the self-grant rule (see "Cross-tenant admin provisioning" below).
- **Consequence:** a scratch-tenant creator client (`Create --scratch`, member of `TenantOwners`) can no longer give itself an app role a blueprint seeds later;
  a user administrator or another client grants it.
- **Tests:** `Authorization/RoleChangeGuardClientSelfTests` (unit: membership by rtId and client id, group roles direct and nested, nesting, other client,
  removal, user session with the same `client_id`, direct client grant), `Api/TenantApi/AppRoleGrantTests` region "Client self-grant" (REST) and the
  client-caller cases (`AddMember_AClient…`, `SetRoles_AClient…`, `RemoveMember_AClient…`) of `Api/Methods/GroupMethodTests`.

## Sole user administrator may self-grant non-platform roles

The only user administrator of a tenant may give themselves **app and custom roles**, never a platform role, because a
tenant with one administrator otherwise needs a second account to use an app blueprint. The conditions of the security
review are the rules T1-T6. Implementation: `RoleChangeGuard.EvaluateSoleAdministratorAsync`,
called at the two self-grant refusals (direct user roles in `EvaluateAsync(RoleChangeRequest)`, graph changes in
`EvaluateAsync(caller, RoleGraphChange)`); when it returns `null` the change goes on
through every other rule (grant rule, ambiguity, last-administrator), otherwise it is the `self-grant` refusal with a `Detail`.

| Rule | Refusal `detail` |
|---|---|
| T2: local interactive user: `sub` of a local, non-`xt_` user of the tenant, no shadow-user mapping, no client caller (`SelfClientId`), not via a mapping change, and the token is **known** to carry no `act` (`RoleChangeCaller.HasNoActor`) | `not-local-user` |
| T1: the effective `UserManagement` holder set (`RoleGraph.Holders()`: direct, groups, nested groups; disabled, locked and never-logged-in users count) is exactly the caller, and no mapping grants `UserManagement` (`RoleGraph.AdministratorMappings()`) | `other-administrator` |
| T4/T5: no role the change reaches (added roles, the joined group with its nested children, a group's new roles, an added child group) is a platform role (`IPlatformRoleCatalog`, fail closed) or carries a platform role's name | `platform-role` |
| T3: the newest entry of the reduction record is older than 24 h (`SoleAdministratorWindow`, time from `TimeProvider`); an unreadable record refuses | `sole-admin-window` |

- **`HasNoActor`** (fail closed): REST from the `act` claim of the principal (`RoleChangeCaller.FromPrincipal`); a REST facade marks the
  principal it hands to the method (`RestFacadePrincipals.Mark(principal, hasNoActor)`); a method call from the bus reads the forwarded
  `CallerAccessToken` the host validated. A method call without a forwarded token is `not-local-user`.
- **Reduction record** `Identity.AdministratorSetReduced`: a `System/TenantConfiguration` row `AdministratorSetReductions`
  (`AdministratorSetReductionStore`, transactional, last 50 entries) plus a mirror in the tenant event log. Every change the guard
  allows that shrinks the holder set (holders before minus after on the role graph, every path: direct RemoveRole/SetRoles, user
  delete, merge source, group member removal, group SetRoles, group delete, child group removal, mapping update/delete) writes it
  **before the guard returns**; a failed write refuses the change. A row that cannot be parsed refuses the exception (unreadable),
  but never blocks a reducing change: the append replaces it with a record of the new reduction and logs a WARN. Order: the graph is loaded before the record is read, so a
  removal and a self-grant in parallel cannot both pass (test `T6_Race_…`).
- **Audit**: a grant through the exception writes `Identity.RoleSelfGrantSoleAdministrator` (tenant, caller rtId, roles, path,
  group or mapping id) and a WARN line. The log lines of the guard (`RoleChangeLogText`) name the caller's client
  (`client <clientId> (user session)` for a user token), never its subject, a target user without its rtId (`a user`), a user
  member of a group without its rtId (`group <id>, a user member [removed]`) and the number of removed holders instead of their
  ids. Role names go through the engine's `RtLoggableCaller.Roles` and target and path texts keep only loggable characters
  (`RtLoggableCaller.IsLoggable`, blank and comma; anything else becomes `_`), so a caller-supplied role, group, client or
  mapping name cannot break or forge a line. The audit records keep caller rtId, target and holders. A refusal carries `detail` in the REST problem (the standard `detail` member), in the
  method failure parameters (next to `reason`) and in `Identity.RoleChangeRefused` / `Identity.Method`. Never a token or claim value.
  The refused role names of a self-grant are in the `Identity.Method` record of the call (`roleNames`, with `targetRtId`, the
  user or group); the REST record of a facade refusal names roles only for `role-not-held` and `built-in-role`, because the method
  answer carries them only there.
- **Last administrator, pre-existing gap fixed**: `WouldLeaveNoAdministratorAsync` counted a user who held `UserManagement` only through a
  group or mapping as still holding it after a **deletion** (`holdsAfter = directAfter || inherited`), so deleting or merging away the
  last such holder was not refused. Now a deleted target (`DirectRolesAfter == null`: `DELETE users/{u}`, merge source of `User.Merge`)
  holds nothing afterwards. Rated low by the Security Office.
- MFA evidence (`amr`) for the exception is out of scope (a follow-up).
- **Tests:** `Authorization/RoleChangeGuardSoleAdministratorTests` (one per abuse case T1-T6, race, audit, the deletion gap),
  `Api/TenantApi/RoleChangeGuardTests` region "Sole administrator" (REST and method path with and without forwarded token, every
  `detail`, the 24 h window with a shifted `TimeProvider`) and `LastAdministrator_DeleteAndMergeSource_OfAHolderOnlyThrough…`.

## Role change guard on groups, mappings and role definitions

`IRoleChangeGuard` (above) also judges the group / mapping graph and role definitions, with the same reasons, status codes and audit
(`Identity.RoleChangeRefused`, written by `IRoleChangeRefusals`, scoped, used by the three controllers):

| Caller | Check |
|---|---|
| `GroupsController`: `PUT groups/{id}/roles`, `PUT members/users/{u}`, `PUT members/clients/{c}`, `PUT members/groups/{g}`, `DELETE members/users/{u}`, `DELETE members/groups/{g}`, `DELETE groups/{id}` | `EvaluateAsync(caller, RoleGraphChange)` (`GroupRoles`, `MemberAdded`, `MemberRemoved`, `GroupDeleted`). `DELETE members/clients/{c}` is not judged (nothing is granted, clients are no administrators); the scratch-tenant revoke marker stays. Since System.Identity 3.3.0 the role and member endpoints are facades: the `Group.*` handlers call the guard and the controller maps the refusal back (`RoleChangeProblems.RefusalOf`, `docs/identity-rest-facades.md`); only `DELETE groups/{id}` calls it in the controller |
| `ExternalTenantUserMappingsController`: create, update, delete | `MappingRoles` (existing id, or the source identity of a new mapping), `MappingDeleted` |
| `RolesController`: `PUT roles/{name}` with another name, `DELETE roles/{name}` | `EvaluateRoleDefinition(role, newName)`: a role with an `rtWellKnownName` answers 409 `built-in-role` (+ `roleNames`); custom roles and a same-name save are untouched |

- **One graph, one rule.** `RoleGraph` (`Authorization/RoleChange/RoleGraph.cs`, internal) loads groups (roles, child groups, user / client / mapping
  members), mappings (mapped role ids and source identity), all users, the mappings each `xt_` shadow user's name selects and the direct holders of `UserManagement`. A change is applied to a
  clone and compared before and after. `Holders()` are the existing **users** that hold the role directly or through their own group membership (nested
  groups included, depth 10, cycle safe; clients excluded); a role a shadow user receives through a mapping is not counted, because it depends on the
  identity bound to the session, not on the stored `xt_` name. `AdministratorMappings()` are the mappings that grant the role through their mapped roles
  or a group they are a member of, and `AdministrationPaths()` are holders and administrator mappings together. Refused (409) when holders existed and
  none is left, or when a change takes an administration path away and no confirmed path is left. The guard asks the source tenant about the source
  user of every mapping (`ICrossTenantAuthenticationService.UserExistsInTenantAsync`): a mapping whose source user exists is a confirmed path; a deleted
  source user or a missing or malformed id is no path at all; a source that cannot be read (unregistered tenant, query error, a lookup that throws)
  makes the mapping a possible path only. A possible path counts before the change, so taking it away is refused unless a confirmed path stays, but it
  never keeps another path's removal alive. The rule can only refuse more: a tenant administered only through a mapping whose source cannot be read
  (for example a source tenant that was removed from the registry) keeps that mapping until a local administrator or a mapping of an existing user is
  added; then the mapping can be removed. A tenant without administration paths is not blocked. The sole-administrator exception stays closed while any mapping grants `UserManagement`, whether its source user exists or not.
  Cost: one read of all groups, mappings and users per change, plus one source-user lookup per distinct mapping source (the 7914 check read the same data).
- **Granted roles** = for `GroupRoles` the added role ids, for `MemberAdded` the effective roles (own + nested) of the group (for a child group: of the child), for
  `MappingRoles` the added mapped role ids (`CreateMapping` and `UpdateMapping` refuse an id that names no role of the tenant before the guard:
  `METHOD_VALIDATION_FAILED` on `roleIds`, positions in `invalidIndexes`); a member that is already there grants nothing. **Self** = the caller is the added user, or the group whose roles
  grow (or the group a child is added to) is reached by the caller (member directly, via a mapping that serves it, or a parent group of it), or the mapping serves the
  caller (for a new mapping its source identity is in the caller's `xt_` chain). A client-credentials caller is self the same way for its own client
  (the added client, or a group its client reaches directly or as a parent group). Self wins over `role-not-held`; roles are resolved to names and judged with
  `EvaluateGrantAsync` (built-in only). Group create with initial roles (`Group.CreateGroup`, REST `POST groups`, System.Identity 3.7.0) judges
  them with the grant rule only (`EvaluateGrantAsync`: a built-in role the caller does not hold is `role-not-held`); a new group has no members, so the
  self and last-administrator rules cannot apply. Before 3.7.0 the REST create wrote the initial roles unjudged.
- **Role definitions:** `Role.UpdateRole` / `Role.DeleteRole` (REST `PUT` / `DELETE roles/{name}`) refuse a built-in role (`EvaluateRoleDefinition`,
  `built-in-role`, 409 on REST).
- **Not guarded on purpose:** `GroupStore`/`ExternalTenantUserMappingStore` and everything that uses them directly: Bootstrap seed, setup, scratch-tenant grant,
  `LoginGroupAssignmentService`. Group methods call `EvaluateAsync(caller, RoleGraphChange)` and answer `METHOD_FORBIDDEN` with the `reason`; direct client
  roles: see the section on client roles.
- **Cross-tenant admin provisioning:** `ExternalTenantUserMapping.ProvisionAdmin-1`, `ProvisionAdminWithGroups-1` and `ProvisionCurrentUser-1`
  (REST `POST adminProvisioning/{targetTenantId}`, `…/withGroups`, `…/provisionCurrentUser`) write into another tenant through the system context and
  apply the **grant rule**: the caller may grant there only the built-in roles it holds (app roles free for a holder of `UserManagement`). Before
  any write, `AdminProvisioningService` resolves every granted role **in the target tenant** - the mapped role ids, every role of `TenantOwners` when they
  contain `TenantManagement`, the effective roles (own and nested groups, depth 10) of every chosen group, every role `ProvisionCurrentUser` gives on create
  or repair (all but `AiBudgetAdmin` and `ClientProvisioning`, which no provisioning grants, see "TenantOwners never carries" below) - and judges the role entities with `IRoleChangeGuard.EvaluateGrantOfRolesAsync`, which reads `rtWellKnownName` and
  the platform role catalog from the entity and looks nothing up again in the call's tenant (a role only the target knows is still judged). It passes
  every role of the target, read in the same session, so a granted role whose name another role of the target carries (a custom role `Reports` beside
  an app role `Reports`) is refused with its name: the token carries only the name. A refusal is
  `METHOD_FORBIDDEN` with `reason=role-not-held` and `roleNames` (REST 403); a role id that names no role of the target is `METHOD_VALIDATION_FAILED` on
  `roleIds` (REST 400, fail closed: seeded role ids are fixed, so an id unknown today could grant later). No mapping, no
  membership and no identity provider is written then (only the TenantOwners repair described below, which runs first in the
  call's transaction, is committed). The self-grant and last-administrator rules do not apply: `ProvisionCurrentUser` provisions the caller by purpose,
  and the grant rule already limits every call to the roles the caller holds. Before this rule these paths were unguarded, so a caller with only
  `UserManagement` could give a mapping `TenantOwners`. The groups the mapped person's first login joins in the target are granted too and judged the same
  way: the default group of every enabled Octo tenant provider of the target for the source tenant and the target group of every e-mail domain rule of the
  target (all rule targets, fail closed); their effective roles are resolved in the target and added to the granted roles on all three methods and every
  target. When the target is the call's own tenant, the handlers also run the mapping check of `CreateMapping` (`CheckMappingFirstLoginGroupsAsync`: write
  data permission and the guard per group); for another target only the grant rule applies, because the call's data policy cannot judge that tenant's
  groups. Tests: `AdminProvisioningRestMethodFacadeTests.B1_…` to `B7b_…` (real MongoDB, real child tenants; B1, B2, B4 and B6 over the method and REST,
  B3, B5, B7 and B7b over the method, whose REST facade is the same handler), `FirstLogin_…` (first-login groups, own tenant and child target) and
  `Ambiguous_…` (a role name two roles of the target carry, on all three methods, own tenant and child; ProvisionAdmin also over REST; a unique custom
  role stays free).
- **Tests:** `Api/TenantApi/GroupRoleChangeGuardTests` (REST on real MongoDB: self-grant direct / via parent / via child / via mapping, role-not-held for roles, members,
  clients, nested groups, mappings, idempotent re-add, last administrator for member removal, role removal, delete, child group, mapping update / delete, mapping-in-group,
  clients not counting, built-in role rename / delete, audit record, unchanged flows) and `Authorization/RoleGraphTests` (holders, clone, cycle, references).

## Role change guard on client roles

A tenant administrator (`TenantManagement` is enough for the client endpoints) could give a client a built-in role they do not
hold (e.g. `UserManagement`) and then act as that client. `ClientsController` therefore runs the "grant only what you hold" part of
`IRoleChangeGuard` (`EvaluateGrantAsync`) before it writes a client role:

| Endpoint | Judged | Refusal |
|---|---|---|
| `PUT clients/{id}/roles` (replace-all, role ids) | every role id is resolved first (unknown or malformed id = 404, nothing written; it used to write the edge blindly); the **added** roles (not in the client's direct roles). Only the difference is written (`IClientRoleStore.ApplyRoleChangesAsync`), never the kept roles | 403 problem+json `code=role-not-held`, `roleNames` |
| `PUT clients/{id}/roles/{roleName}` | the role; a role the client already holds directly is answered 200 without a write | same |
| `DELETE clients/{id}/roles/{roleName}` | never (removing is no escalation) | - |

- **Built-in roles only** (stored `RtWellKnownName`); custom roles are free. No last-administrator rule for clients (clients are no
  administrators, role change guard decision 2). The self-grant rule applies to a client-credentials caller changing its own client
  (`EvaluateClientGrantAsync`, section below). The caller is the token (`RoleChangeCaller.FromPrincipal`): user or client-credentials token, judged with its own
  role claims. Hard switch, no warn mode.
- **Audit:** `IRoleChangeRefusals` writes the WARN line and the `Identity.RoleChangeRefused` event (caller, `client <clientId>`, reason, role names), as for groups. The WARN line names the caller's client only, never a subject or a user's rtId, with sanitized role and target names; the event keeps them.
- 🔴 **Write only what was judged.** `SetRoleIdsAsync` (replace-all) re-reads the assignments in its own transaction and inserts every missing
  wanted role. Used after the check, a role that a concurrent request removed between the check and the write would be restored by a caller who does
  not hold it (review finding on #224). The controller therefore writes only the judged additions and the removals; kept roles are never written.
  `SetRoleIdsAsync` stays for internal callers. Pinned by `ClientsControllerRoleGuardTests` (unit) and
  `ClientRoleAssignmentIntegrationTests.ApplyRoleChanges_WritesOnlyTheGivenDifference_AndNeverRestoresAnUnlistedRole`.
- **Not guarded by the RoleChangeGuard:** the bus path (`CreateIdentityDataCommandRequestConsumer`, `DistClientDto.AssignedRoleNames`: service accounts and
  client mirroring between services, no caller) and `IClientRoleStore` itself; client mirrors get no roles anyway. The bus path has
  its own fail-closed rule, `DeclaredRolePolicy` (section "Declared roles on the bus path" below). Granting a client roles through
  a group (REST `PUT groups/{id}/members/clients/{c}`, method `Group.AddMember` with `memberKind=Client`) was already judged by the group guard and the group methods.
- **No client role method exists** in System.Identity 2.29.0 (`Client` declares only `AddSecret` / `RemoveSecret`); the method transport for
  client roles is `Group.AddMember`. No CK change.
- **Tests:** `Api/TenantApi/ClientRoleChangeGuardTests` (REST on real MongoDB: not held / held / custom for both endpoints, `TenantManagement` without
  `UserManagement` cannot grant `UserManagement`, difference only, client-credentials caller, unknown / malformed id, audit record, guard not on the bus
  or store path), `ServiceAccountClientProvisioningIntegrationTests.BusPath_StillAssignsABuiltInRole_WithoutTheRoleChangeGuard`,
  `GroupMethodTests.AddMember_AClientIntoAGroupWithABuiltInRoleTheCallerLacks_IsRefused_RoleNotHeld` (method transport).

## TenantOwners never carries AiBudgetAdmin or ClientProvisioning

- **Invariant:** the migration 9→10 gives the group `TenantOwners` only the roles of `TenantOwnersSeedRoles`
  (`IdentityServerPersistence/Services/TenantOwners/`): exactly the `AssignedRole` edges of the Bootstrap seed (`seed-data/groups.yaml`).
  `SecretManagement` comes only from its own one-time step `TenantOwnersSecretManagementGrant`, which respects an administrator's later
  removal; a late migration run must not undo that, so it is not in the set. The group never carries
  `AiBudgetAdmin` or `ClientProvisioning` (`TenantOwnersExcludedRoles`), so no member - provisioned parent administrator, local owner or client -
  inherits them, and `ProvisionCurrentUser` stays possible for a parent administrator who does not hold them (the grant rule judges every role of
  the group). `TenantOwnersSeedRolesTests` pins the set to the seed files.
- **Why:** the migration 9→10 used to give the group every role of the tenant. Every identity replica runs the setup of a new tenant
  (migrations without a lock, then the Bootstrap apply), so one replica's migration could run after another replica's apply and add both roles;
  every `ProvisionCurrentUser` of a system administrator into that tenant was then refused (`role-not-held [ClientProvisioning]`). The migration now grants only `TenantOwnersSeedRoles` (rtId, or the name for a tenant from before the seed).
- **Repair:** every setup of a child tenant takes the edges `TenantOwners -> AiBudgetAdmin/ClientProvisioning` off (warning log with the role
  names; nothing else is changed, nothing added; direct role assignments and other groups stay). The system tenant is only reported (warning, no
  write). Every admin provisioning call (`ProvisionAdmin`, `ProvisionAdminWithGroups`, `ProvisionCurrentUser`) runs the same repair on its target
  first, in the call's transaction, after the caller's target-scope check and before the grant is judged; the repair is committed
  also when the call is then refused (the setup runs for every tenant at each identity start; this covers a tenant tainted again after it, e.g. by an
  older replica during a rolling update; the system tenant is never a target). A provisioned administrator never receives `AiBudgetAdmin` or `ClientProvisioning`: when any role the call grants - the direct list,
  TenantOwners, a chosen group, a first-login group, each with its nested groups - is one of them (e.g. a group an administrator nested under
  TenantOwners), the call is refused with `role-not-held` and the role names, also for a caller who holds the role; an administrator of the tenant
  removes the role from that group. Before a release to the next stage, `scripts/identity-tenantowners-excluded-roles-check.sh` lists the affected
  tenants read-only.
- **Who loses what:** members of a repaired group lose an inherited `ClientProvisioning`/`AiBudgetAdmin` in that child tenant, which no seed ever
  granted through a group; whoever needs one gets it by an explicit role assignment of a holder.
- **Tests:** `TenantOwnersExcludedRolesIntegrationTests`, `AdminProvisioningRestMethodFacadeTests.ProvisionCurrentUser_AfterSeedingAndALateMigrationOfAnotherReplica_...`,
  `ProvisionCurrentUser_IntoAnUnrepairedTenantOwners_RepairsTheGroupFirst_AndProvisions`,
  `Provisioning_WithAiBudgetAdminReachedThroughTenantOwners_IsRefused_EvenForAHolder`, `ThreeConsecutiveTenants_...`,
  `scripts/tests/identity-tenantowners-excluded-roles-check.test.mjs`.

## First administrator is a member of TenantOwners

`UserManagementService.CreateAdminUserAsync` (setup endpoints `setup/create-admin` and `v1/setup`) adds the first administrator to the `TenantOwners` group (`AddToTenantOwnersAsync`, via `IGroupStore`). That membership
replaces the direct roles: the direct roles (`AddDirectAdministratorRolesAsync`, incl. `DataModelManagement` and `SecretManagement`) are only the
fallback for a tenant without a usable group. `TenantOwners` carries every built-in platform role (`SecretManagement` too), among them the
`StreamData*` roles the direct grants lack; without the membership the administrator holds fewer roles than the group and the guard above refuses adding anyone to it
(`role-not-held`). The first administrator therefore holds `SecretManagement` through the group once the setup step
`TenantOwnersSecretManagementGrant` has added the edge; if that step fails (logged, setup continues, retried on the next setup) the
administrator lacks the role until then (see "API secret writes need `SecretManagement`" in `docs/architecture.md`); the XML doc of `AddToTenantOwnersAsync` ("every non-secret built-in role") predates that change. The step is idempotent (an existing membership is not added again; a setup
re-run is refused anyway while users exist) and optional like the file roles: a tenant without the group logs a warning and keeps the direct roles. The setup goes
through the stores, not the guarded controllers, on purpose. The scratch-tenant creator (`ScratchTenantGrantService`) and cross-tenant admin provisioning
(`AdminProvisioningController`) already put their subject into `TenantOwners`; nothing changed there (provisioning now judges that grant with
the grant rule, see above).
The direct-role fallback (tenant without `TenantOwners`, `AddDirectAdministratorRolesAsync`) also grants `DataModelManagement`: the asset
repository's `DataModelManagementPolicy` requires that role for `ImportCk`, catalog imports, `FixAll`, blueprint install/update/uninstall and catalog
refresh, so a fallback administrator would otherwise be locked out of every data model change. `TenantOwners` already carries the role (bootstrap seed,
role `66…0B`), so no seed bump is needed.

- **Tests:** `UserManagementServiceTests` (membership added / not twice / missing group) and `Api/Setup/SetupAdminTenantOwnersTests` (real MongoDB: setup via REST, the admin adds
  another user to `TenantOwners`, control case without the membership = 403 `role-not-held`, re-run refused without a second edge, guard not injected into setup/group store).

## WorkloadDeployment: the narrow CD role

`WorkloadDeployment` (660…65, System.Identity.Bootstrap 1.14.0) is the role of the CD clients
(`ci-deploy-<cluster>`). It opens exactly two System.Communication methods, `DeployableWorkload.SetChartVersion-1` and
`Deploy-1` (System.Communication 4.26.0, in addition to `CommunicationManagement`), and the communication controller's two
REST endpoints of the same operations; nothing else accepts it. **Holders:** the group `TenantOwners` (a seed edge, so every
tenant has it after the 1.14.0 re-import and every member holds it); nobody gets it directly. It is narrower than
`CommunicationManagement`, which `TenantOwners` already holds, so the group gains no right. **Who grants it:** it is a platform
role (the catalog reads the seed), so under the guard only a holder grants it - a tenant administrator through
`TenantOwners`. It is **not** on the mirror deny-list: an administrator who holds it puts it on a CD client's mirror list with
`Client.SetMirrorRoles-1` (`docs/client-mirroring.md`), and the mirrors in every child tenant get it. No one-time grant step.
**Side effect on `TenantOwners` grants:** the guard judges every role of a group it hands out, so after the 1.14.0
re-import adding a member to `TenantOwners` and the admin provisioning (`ProvisionAdmin`, `ProvisionAdminWithGroups`,
`ProvisionCurrentUser`) need a caller whose token carries `WorkloadDeployment`. An administrator whose access token was
issued before the re-import gets 403 `role-not-held [WorkloadDeployment]` until a new token (fresh login or token refresh).
**Known limitation:** a tenant that holds a custom role named `WorkloadDeployment` created before 1.14.0 has two roles of
that name after the re-import. The custom role keeps its existing assignments, but the guard refuses every grant of the
name as ambiguous (403 `role-not-held [WorkloadDeployment]`), for every caller, holders included. Because `TenantOwners`
carries the role, this also refuses adding a member to `TenantOwners`, `ProvisionAdmin`, `ProvisionAdminWithGroups`,
`ProvisionCurrentUser` and `Client.SetMirrorRoles-1` with `WorkloadDeployment` in that tenant. The custom role's holders carry
the name in their tokens, so System.Communication 4.26.0 lets them set chart versions and deploy until the role is renamed;
the same holds for a custom role of that name created before the 1.14.0 re-import when the communication controller rolls
out first (roll out identity first). **Remedy:** rename or delete the custom role; the grants work again at once.
Tests: `WorkloadDeploymentRoleSeedTests`, `BootstrapWorkloadDeploymentUpgradeIntegrationTests` (fresh tenant, upgrade from
1.13.0 keeps every assignment and the roles' runtime state), `PlatformRoleCatalogTests`, `ClientSetMirrorRolesMethodTests`
(`WorkloadDeployment_*`).

## AiBudgetAdmin: one-time grant in the system tenant

`AiBudgetAdmin` (660…63, System.Identity.Bootstrap 1.11.0) is a platform role: under the guard only a holder grants it.
The seed gives it to nobody (not `TenantOwners`, not the first administrator), so the setup step `AiBudgetAdminGrant`
(`src/IdentityServerPersistence/Services/RoleGrants/AiBudgetAdminGrant.cs`) gives it once to the human administrators of
the **system tenant**: the same rule and code as `SecretManagementAdminGrant` (`AdministratorRoleOneTimeGrant`: local
users holding `AdminPanelManagement` and `TenantManagement`, direct or through groups; direct edges only; no group,
client or `xt_` shadow user). Never in a child tenant. The marker `AiBudgetAdminGrant` in the system tenant's
configuration makes it run once; a run that finds no administrator (fresh installation) writes no marker, so the first
setup after the first administrator exists grants it (in practice the next start of the identity service, so restart it once after the first setup; until then nobody can set an LLM cap). A run that finds administrators who all hold the role already
(an earlier grant whose marker write failed) writes the marker and grants nobody. The guard is unchanged: the step writes through the repository as
the platform's own bootstrap, like the other one-time grants.

Operator path for a further person: a holder runs `octo-cli -c AddUserToRole -un <user> -r AiBudgetAdmin` in the system
tenant (self-grants stay refused). Removing it: `RemoveUserFromRole`; the step does not re-add it. Do not give it to a
client: the AI service accepts the role only in a person's own token (a `sub` claim and no `act` claim), so a
client-credentials, impersonated or delegated token is refused whatever roles it carries. A service token proves no
provenance by `tenant_id` alone: a mirrored client's credentials are also its parent's and can ask for a system-tenant
token explicitly (`ClientCredentialsTenantProcessor`).

The role exists in every tenant (seeded with the others), but it counts only in the system tenant: every service that
checks it must also check that the token's tenant is the system tenant and that the token is a person's own, as the AI
service does. Recovery when the last
holder is gone: delete the `AiBudgetAdminGrant` configuration row of the system tenant and restart the identity
service; the next setup grants the role once more to the system tenant's human administrators.

## Declared roles on the bus path

The communication controller declares the roles of a pipeline service account in `ServiceAccountConfiguration.AssignedRoleNames` and sends
them as `DistClientDto.AssignedRoleNames` on every reconcile: blueprint apply, tenant load, workload deploy and the user-initiated reconcile
(whose own gate only checks `UserManagement`). Blueprint seed data may set the declaration, so without a rule here a principal with
`DataModelManagement` could make the next reconcile materialise `UserManagement` or `TenantManagement` on a client it can use.

**Invariant.** No reconcile materialises more than the RoleChangeGuard lets a caller grant who holds `UserManagement` and no platform role.
The bus message names no initiating principal, so the rule fails closed: there is no "the declaring principal holds it" exception.
`CreateIdentityDataCommandRequestConsumer` asks `DeclaredRolePolicy` (`Authorization/RoleChange/DeclaredRolePolicy.cs`) for every declared
name of every client, prefixed or not, and for every baseline role it grants a pipeline service account, in this order:

1. **By name:** the declared name and the `Name` and `NormalizedName` of every role it resolves to (up to ten are read) are refused when one
   of them is a platform role's name outside the baseline (`IPlatformRoleCatalog.IsPlatformRoleName`, the roles of `System.Identity.Bootstrap`),
   whatever role entity carries it and whichever of several same-named roles the store returns first. Tokens carry `Name`; nothing keeps
   `NormalizedName` equal to the upper-case `Name`, and System.Identity has no unique index on `NormalizedName`, so a blueprint can seed a
   custom `UserManagement`, or a role named `UserManagement` under another lookup key.
2. **By entity:** the roles the name resolves to are refused when one of them is a platform role (`IsPlatformRole`: the seed's rtId, or its
   `rtWellKnownName`) other than the baseline platform role of its own name, e.g. the TenantManagement entity under another name.
3. **Baseline:** `CommunicationManagement` (the controller's default declaration), `StreamDataReader` and `FileManagement` pass; with several
   roles of that name the baseline platform role itself (name and `rtWellKnownName` equal) is granted.
4. **Everything else** (app roles of blueprints, custom roles) passes when the name resolves to exactly one role. Several roles of a
   non-platform name are `ambiguous-name`: nothing is granted and, as for an unknown name, the declarative sync removes no edge in this pass
   except the edges to refused platform roles (below).

A refused role is not written, is logged as a warning (client id, tenant, role name, reason) and counted in
`identity.service_account.declared_role.refused` (meter `Meshmakers.Octo.Identity`, label `reason` = `platform-role` | `ambiguous-name`; never a
tenant, client id or role name). A refused platform role counts as decided, so the declarative sync of an `octo-pipeline-sa-` account removes an
edge to it that an earlier reconcile wrote; an additive client (custom client id) keeps edges it already has. A refusal over several roles of a
name that is not itself a refused platform name (a look-alike sharing the lookup key of an app or baseline role) grants nothing and removes
nothing in that pass, so the look-alike cannot take a legitimately held edge away. Such a pass (an unknown, ambiguous or look-alike name in
the declaration) still removes the account's edges to refused platform roles: each existing edge outside the declaration is judged on its own
target role (`DeclaredRolePolicy.IsRefusedPlatformRole`: a platform role's name outside the baseline as `Name` or `NormalizedName`, or a
platform entity other than the baseline platform role of its own name), never through a name lookup, so a look-alike sharing the lookup key of
a held role cannot take that edge away, and an escalation from before this rule does not survive a declaration with an unknown name. When the
Bootstrap seed cannot be read (`IPlatformRoleCatalog.IsSeedReadable` is false), every name outside the baseline is refused and the pass removes
nothing.

The declarations shipped by today's blueprints stay allowed (regression tests): an accounting blueprint's
`[AccountingManagement, FileManagement, AccountingPipelineReader]`, the pipeline service account default `[CommunicationManagement]`, and the
empty declaration of System.Ai.Knowledge.

**Extension point (undo of the fail-closed choice):** an initiator field on `DistClientDto` (octo-common-services and the controller) would allow
the guard's exception for a declaring principal that holds the role. **Not covered here:** the RoleChangeGuard's own name resolution
(`EvaluateGrantCoreAsync`, `FindByNameAsync`), a separate change.

**Tests:** `Authorization/DeclaredRolePolicyTests` (unit: baseline, platform name by name in both store orders, a platform `Name` under another
`NormalizedName`, renamed platform entity, app and custom roles, ambiguous name, unreadable catalog), `Persistence/DeclaredRolePolicyConsumerIntegrationTests`
(consumer on real MongoDB: one test per abuse case, renamed entity, mismatched name and lookup key for a declared and for a baseline role,
a held app role next to a platform-named look-alike, an escalated platform edge removed in a pass with an unknown name, ambiguous name, the shipped declarations with a second pass that removes no edge), `Infrastructure/PlatformRoleCatalogSeedTests` (a seed rtId
without its well-known name is still a platform role).
