using System.Security.Claims;
using IdentityServerPersistence;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.Services.TenantOwners;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.Backend.Authentication.DynamicAuth;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.Backend.IdentityServices.CrossTenantAudit;
using Meshmakers.Octo.Communication.Contracts;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace Meshmakers.Octo.Backend.IdentityServices.AdminProvisioning;

/// <summary>What an admin provisioning operation did, or why it did nothing.</summary>
internal enum AdminProvisioningStatus
{
    /// <summary>A mapping was created.</summary>
    Created,

    /// <summary><c>ProvisionCurrentUser</c>: an existing mapping was repaired.</summary>
    Repaired,

    /// <summary><c>ProvisionCurrentUser</c>: an existing mapping already granted access; nothing changed.</summary>
    AlreadyProvisioned,

    /// <summary>The mapping was deleted.</summary>
    Removed,

    /// <summary>The target tenant does not exist.</summary>
    TenantNotFound,

    /// <summary>The source tenant is not a registry ancestor of the target.</summary>
    SourceTenantNotAncestor,

    /// <summary>A mapping for the source user exists in the target tenant.</summary>
    AlreadyExists,

    /// <summary>The caller is a cross-tenant shadow user whose home identity could not be resolved.</summary>
    HomeIdentityUnresolved,

    /// <summary>The target tenant is still initializing.</summary>
    TenantInitializing,

    /// <summary>The target tenant has no mapping with the id.</summary>
    MappingNotFound,

    /// <summary>The source tenant has no user with the source user id; nothing was written.</summary>
    SourceUserNotFound,

    /// <summary>
    ///     The call would grant in the target tenant a built-in role the caller does not hold (the grant rule of the
    ///     role change guard, <see cref="AdminProvisioningOutcome.Decision" />); nothing was written.
    /// </summary>
    GrantRefused,

    /// <summary>A role id names no role of the target tenant (fail closed); nothing was written.</summary>
    RoleIdUnknown
}

/// <summary>Result of an admin provisioning operation.</summary>
/// <param name="Status">What happened.</param>
/// <param name="Mapping">The mapping as stored (created, repaired, confirmed or removed), or the existing one for <see cref="AdminProvisioningStatus.AlreadyExists" />.</param>
/// <param name="GroupNames">Target-tenant groups the mapping is a member of.</param>
/// <param name="Decision">The refusal of the role change guard for <see cref="AdminProvisioningStatus.GrantRefused" />.</param>
internal sealed record AdminProvisioningOutcome(
    AdminProvisioningStatus Status,
    RtExternalTenantUserMapping? Mapping = null,
    IReadOnlyList<string>? GroupNames = null,
    RoleChangeDecision? Decision = null)
{
    /// <summary>The value of <c>X-Provisioning-Outcome</c> / the method result outcome for <c>ProvisionCurrentUser</c>.</summary>
    public string? ProvisioningOutcome => Status switch
    {
        AdminProvisioningStatus.Created => AdminProvisioningService.OutcomeCreated,
        AdminProvisioningStatus.Repaired => AdminProvisioningService.OutcomeRepaired,
        AdminProvisioningStatus.AlreadyProvisioned => AdminProvisioningService.OutcomeAlreadyProvisioned,
        _ => null
    };

    public static AdminProvisioningOutcome Of(AdminProvisioningStatus status) => new(status);
}

/// <summary>
///     Cross-tenant admin provisioning: writes mappings of source-tenant users into a target tenant through the system
///     context. The <c>ExternalTenantUserMapping.ProvisionAdmin*</c>, <c>ProvisionCurrentUser</c> and
///     <c>RemoveAdminProvisioning</c> method handlers call it; <c>AdminProvisioningController</c> is their REST facade. The
///     callers check the caller's role and the target-tenant scope (<c>AdminProvisioningTargetScope</c>) before.
/// </summary>
/// <remarks>
///     <para>
///     The grant rule: before any write, every role a call grants in the target tenant is resolved <b>in the
///     target tenant</b> and judged with <see cref="IRoleChangeGuard.EvaluateGrantOfRolesAsync" />, so the caller may grant
///     only the built-in roles it holds (app roles follow the app role rule of the guard). Granted are the mapped role ids (<c>ProvisionAdmin</c>), every
///     role of <c>TenantOwners</c> when they contain <c>TenantManagement</c>, the effective roles (own and nested groups)
///     of every chosen group (<c>ProvisionAdminWithGroups</c>) and every role <c>ProvisionCurrentUser</c> gives on create
///     or repair. A role id the target does not know is refused (<see cref="AdminProvisioningStatus.RoleIdUnknown" />,
///     fail closed). The self-grant rule does not apply: <c>ProvisionCurrentUser</c> provisions the caller by purpose, and
///     the grant rule already limits every call to the roles the caller holds.
///     </para>
///     <para>
///     The groups the mapped person's first login joins are granted too: the default group of every enabled Octo tenant
///     provider of the target for the source tenant and the target group of every e-mail domain rule of the target
///     (<see cref="FirstLoginGroupIdsAsync" />). Their effective roles, resolved in the target like the chosen groups, are
///     judged with the same grant rule on all three methods and every target. When the target is the call's own tenant
///     the method handlers additionally run the mapping check of <c>CreateMapping</c> (write data permission and the role
///     change guard per group); for another target the call's data policy cannot judge the target's groups, so only the
///     grant rule applies there.
///     </para>
/// </remarks>
internal sealed class AdminProvisioningService(
    ISystemContext systemContext,
    IDynamicAuthSchemeService dynamicAuthSchemeService,
    ICrossTenantShadowUserChainResolver shadowUserChainResolver,
    ICrossTenantAncestryGuard ancestryGuard,
    ICrossTenantGrantAuditRecorder grantAudit,
    IRoleChangeGuard roleChangeGuard,
    ICrossTenantBindingVerifier bindingVerifier,
    ILogger<AdminProvisioningService> logger)
{
    /// <summary>Depth limit of the nested group walk, as <c>GroupRoleResolver</c> and the role graph.</summary>
    private const int MaxGroupDepth = 10;

    /// <summary>No mapping existed; one with all target roles and TenantOwners membership was created.</summary>
    public const string OutcomeCreated = "created";

    /// <summary>A mapping existed but granted no effective role (or carried a wrong user name); it was fixed.</summary>
    public const string OutcomeRepaired = "repaired";

    /// <summary>A mapping with an effective role and the right user name existed; nothing was changed.</summary>
    public const string OutcomeAlreadyProvisioned = "already-provisioned";

    /// <summary>Attempts and back-off of <see cref="ProvisionCurrentUserAsync" /> while the target tenant initializes.</summary>
    internal static int MaxRetries { get; set; } = 10;

    internal static int RetryDelayMs { get; set; } = 1000;

    /// <summary>
    /// Records a grant event in the target tenant T and the source tenant S. Called after the commit; never fails the
    /// operation.
    /// </summary>
    private async Task AuditGrantAsync(string eventName, string targetTenantId, string callerName,
        RtExternalTenantUserMapping mapping, IReadOnlyList<string> groupNames)
    {
        try
        {
            await grantAudit.RecordGrantAsync(eventName, targetTenantId, callerName, mapping, groupNames.ToList());
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Audit event {EventName} of mapping {MappingId} could not be recorded",
                eventName, mapping.RtId);
        }
    }

    /// <summary>
    /// Whether the source tenant has a user with <paramref name="sourceUserId" />: a mapping for a user the
    /// source tenant does not have grants nobody access and only leaves a dead row. A source tenant without a repository
    /// or an id that is no object id has no such user.
    /// </summary>
    private async Task<bool> SourceUserExistsAsync(string sourceTenantId, string sourceUserId)
    {
        if (!OctoObjectId.TryParse(sourceUserId, out var userRtId))
        {
            return false;
        }

        var sourceRepository = await systemContext.TryFindTenantRepositoryAsync(sourceTenantId);
        if (sourceRepository == null)
        {
            return false;
        }

        using var session = await sourceRepository.GetSessionAsync();
        session.StartTransaction();
        var user = await sourceRepository.GetRtEntityByRtIdAsync<RtUser>(session, userRtId);
        await session.CommitTransactionAsync();
        return user != null;
    }

    /// <summary>
    /// Creates a mapping in the target tenant with the given roles; a mapping that carries TenantManagement also joins
    /// TenantOwners. Only a registry ancestor of the target is a source; the source becomes the target's login parent.
    /// </summary>
    public async Task<AdminProvisioningOutcome> CreateAsync(string targetTenantId, string sourceTenantId,
        string sourceUserId, string sourceUserName, IReadOnlyList<string>? roleIds, string callerName,
        RoleChangeCaller caller, CancellationToken cancellationToken = default)
    {
        var tenantRepository = await systemContext.TryFindTenantRepositoryAsync(targetTenantId);
        if (tenantRepository == null)
        {
            return AdminProvisioningOutcome.Of(AdminProvisioningStatus.TenantNotFound);
        }

        if (!await ancestryGuard.IsTrustedAncestorAsync(targetTenantId, sourceTenantId, "admin provisioning mapping"))
        {
            return AdminProvisioningOutcome.Of(AdminProvisioningStatus.SourceTenantNotAncestor);
        }

        if (!await SourceUserExistsAsync(sourceTenantId, sourceUserId))
        {
            return AdminProvisioningOutcome.Of(AdminProvisioningStatus.SourceUserNotFound);
        }

        // A mapping is unique per (source tenant, source user): a second one would lock the user out.
        var duplicate = await ExternalTenantUserMappingLookup.FindOldestAsync(
            tenantRepository, sourceTenantId, sourceUserId, logger);
        if (duplicate != null)
        {
            return new AdminProvisioningOutcome(AdminProvisioningStatus.AlreadyExists, duplicate);
        }

        var mapping = new RtExternalTenantUserMapping
        {
            RtId = OctoObjectId.GenerateNewId(),
            SourceTenantId = sourceTenantId,
            SourceUserId = sourceUserId,
            SourceUserName = sourceUserName,
            MappedRoleIds = roleIds != null ? new AttributeStringValueList(roleIds.ToList()) : null
        };

        using var session = await tenantRepository.GetSessionAsync();
        session.StartTransaction();
        await RepairOwnersAsync(tenantRepository, session);

        // Resolve every granted role in the target and judge the grant before the first write.
        var mappedRoles = await ResolveRoleIdsAsync(tenantRepository, session, roleIds ?? []);
        if (mappedRoles == null)
        {
            await session.CommitTransactionAsync();
            logger.LogWarning(
                "Admin provisioning into tenant '{TargetTenantId}' refused: a role id names no role of the target",
                targetTenantId);
            return AdminProvisioningOutcome.Of(AdminProvisioningStatus.RoleIdUnknown);
        }

        // A mapping that carries TenantManagement is an administrator mapping: it joins TenantOwners (which holds every
        // role including SecretManagement) in addition to the roles it was created with.
        var tenantOwnersGroup = mappedRoles.Any(IsTenantManagementRole)
            ? await FindTenantOwnersGroupAsync(tenantRepository, session)
            : null;
        var granted = new List<RtRole>(mappedRoles);
        if (tenantOwnersGroup != null)
        {
            granted.AddRange(await EffectiveGroupRolesAsync(tenantRepository, session, [tenantOwnersGroup.RtId]));
        }

        granted.AddRange(await FirstLoginGroupRolesAsync(tenantRepository, session, sourceTenantId));

        if (await JudgeGrantAsync(tenantRepository, session, caller, granted, targetTenantId, cancellationToken) is
            { } refusal)
        {
            await session.CommitTransactionAsync();
            return refusal;
        }

        await tenantRepository.InsertOneRtEntityAsync(session, mapping);

        var groupNames = new List<string>();
        if (tenantOwnersGroup != null)
        {
            await AddToTenantOwnersGroupAsync(tenantRepository, session, tenantOwnersGroup, mapping);
            groupNames.Add(tenantOwnersGroup.GroupName);
        }

        await session.CommitTransactionAsync();

        // Ensure OctoTenantIdentityProvider exists so cross-tenant login works
        await EnsureOctoTenantIdentityProviderAsync(tenantRepository, targetTenantId, sourceTenantId);

        await AuditGrantAsync(CrossTenantGrantAuditEvents.GrantCreated, targetTenantId, callerName, mapping, groupNames);
        return new AdminProvisioningOutcome(AdminProvisioningStatus.Created, mapping, groupNames);
    }

    /// <summary>
    /// Creates a mapping in the target tenant as a member of the given target-tenant groups (ids that are no group of the
    /// target are skipped). Same source rule as <see cref="CreateAsync" />.
    /// </summary>
    public async Task<AdminProvisioningOutcome> CreateWithGroupsAsync(string targetTenantId, string sourceTenantId,
        string sourceUserId, string sourceUserName, IReadOnlyList<string>? groupIds, string callerName,
        RoleChangeCaller caller, CancellationToken cancellationToken = default)
    {
        var tenantRepository = await systemContext.TryFindTenantRepositoryAsync(targetTenantId);
        if (tenantRepository == null)
        {
            return AdminProvisioningOutcome.Of(AdminProvisioningStatus.TenantNotFound);
        }

        if (!await ancestryGuard.IsTrustedAncestorAsync(targetTenantId, sourceTenantId, "admin provisioning mapping"))
        {
            return AdminProvisioningOutcome.Of(AdminProvisioningStatus.SourceTenantNotAncestor);
        }

        if (!await SourceUserExistsAsync(sourceTenantId, sourceUserId))
        {
            return AdminProvisioningOutcome.Of(AdminProvisioningStatus.SourceUserNotFound);
        }

        var duplicate = await ExternalTenantUserMappingLookup.FindOldestAsync(
            tenantRepository, sourceTenantId, sourceUserId, logger);
        if (duplicate != null)
        {
            return new AdminProvisioningOutcome(AdminProvisioningStatus.AlreadyExists, duplicate);
        }

        var mapping = new RtExternalTenantUserMapping
        {
            RtId = OctoObjectId.GenerateNewId(),
            SourceTenantId = sourceTenantId,
            SourceUserId = sourceUserId,
            SourceUserName = sourceUserName,
            MappedRoleIds = null
        };

        using var session = await tenantRepository.GetSessionAsync();
        session.StartTransaction();
        await RepairOwnersAsync(tenantRepository, session);

        var groups = new List<RtGroup>();
        foreach (var groupId in groupIds ?? [])
        {
            // An id that is no object id cannot name a group; it is skipped like an unknown group.
            if (!OctoObjectId.TryParse(groupId, out var groupRtId))
            {
                continue;
            }

            var group = await tenantRepository.GetRtEntityByRtIdAsync<RtGroup>(session, groupRtId);
            if (group != null && groups.All(g => g.RtId != group.RtId))
            {
                groups.Add(group);
            }
        }

        // The effective roles of every chosen group, own and nested, resolved in the target, are judged before
        // the first write.
        var granted = await EffectiveGroupRolesAsync(tenantRepository, session, groups.Select(g => g.RtId));
        granted.AddRange(await FirstLoginGroupRolesAsync(tenantRepository, session, sourceTenantId));
        if (await JudgeGrantAsync(tenantRepository, session, caller, granted, targetTenantId, cancellationToken) is
            { } refusal)
        {
            await session.CommitTransactionAsync();
            return refusal;
        }

        await tenantRepository.InsertOneRtEntityAsync(session, mapping);

        var groupNames = groups.Select(g => g.GroupName).ToList();
        if (groups.Count > 0)
        {
            var updates = groups.Select(group => AssociationUpdateInfo.CreateInsert(
                group.ToRtEntityId(),
                mapping.ToRtEntityId(),
                IdentityAssociationConstants.GroupMemberId)).ToList();
            await tenantRepository.ApplyChangesAsync(session, updates, new OperationResult());
        }

        await session.CommitTransactionAsync();

        // Ensure OctoTenantIdentityProvider exists so cross-tenant login works
        await EnsureOctoTenantIdentityProviderAsync(tenantRepository, targetTenantId, sourceTenantId);

        await AuditGrantAsync(CrossTenantGrantAuditEvents.GrantCreated, targetTenantId, callerName, mapping, groupNames);
        return new AdminProvisioningOutcome(AdminProvisioningStatus.Created, mapping, groupNames);
    }

    /// <summary>
    /// Provisions the caller (<paramref name="userId" /> of <paramref name="callerTenantId" />) in the target tenant with all
    /// roles. Idempotent and self-healing: <see cref="AdminProvisioningStatus.Created" /> for a new mapping,
    /// <see cref="AdminProvisioningStatus.Repaired" /> when a mapping existed but granted no effective role or carried a
    /// wrong user name, <see cref="AdminProvisioningStatus.AlreadyProvisioned" /> when nothing needed to change.
    /// <para>
    /// When the caller is a cross-tenant shadow user (<c>xt_…</c>), the mapping is written for its <b>home identity</b> -
    /// the root of its <c>xt_</c> chain - because the token exchange accepts a home mapping for every path of the same
    /// person. A shadow user whose home identity cannot be resolved is refused
    /// (<see cref="AdminProvisioningStatus.HomeIdentityUnresolved" />) and nothing is written (fail closed).
    /// </para>
    /// </summary>
    /// <param name="claimUserName">The user name the caller's token carries, if any; the stored name wins.</param>
    /// <param name="callerClaims">
    ///     The claims of the caller's token. A shadow user is provisioned as its home identity only when they carry a
    ///     verified cross-tenant binding its name still matches.
    /// </param>
    public async Task<(AdminProvisioningOutcome Outcome, string? CallerUserName)> ProvisionCurrentUserAsync(
        string targetTenantId, string userId, string callerTenantId, string? claimUserName, string callerName,
        RoleChangeCaller caller, IEnumerable<Claim>? callerClaims, CancellationToken cancellationToken = default)
    {
        var tenantRepository = await systemContext.TryFindTenantRepositoryAsync(targetTenantId);
        if (tenantRepository == null)
        {
            return (AdminProvisioningOutcome.Of(AdminProvisioningStatus.TenantNotFound), null);
        }

        // Access tokens typically don't include profile claims (name, preferred_username); the user stored in the
        // source tenant is the fallback.
        var storedUserName = await FindUserNameByIdAsync(callerTenantId, userId);
        var userName = !string.IsNullOrEmpty(claimUserName) ? claimUserName : storedUserName ?? userId;
        var tenantId = callerTenantId;

        // A shadow user (session scoped to an intermediate tenant) is provisioned as its home identity. The stored name is
        // authoritative; the claim only counts when the user cannot be read.
        var callerUserName = storedUserName ?? claimUserName;
        if (CrossTenantShadowUserName.IsShadowUserName(callerUserName))
        {
            var callerBinding = await bindingVerifier.VerifyAsync(callerTenantId, userId, callerUserName, callerClaims);
            var home = callerBinding == null ? null : await ResolveHomeIdentityAsync(callerUserName!);
            var homeIsBound = home != null &&
                              string.Equals(home.Value.TenantId, callerBinding!.HomeTenantId,
                                  StringComparison.OrdinalIgnoreCase) &&
                              string.Equals(home.Value.UserId, callerBinding.HomeUserId, StringComparison.Ordinal);
            if (!homeIsBound || string.Equals(home!.Value.TenantId, targetTenantId, StringComparison.OrdinalIgnoreCase))
            {
                logger.LogWarning(
                    "ProvisionCurrentUser refused: caller '{CallerUserName}' of tenant '{CallerTenantId}' is a cross-tenant shadow user whose home identity could not be resolved (target tenant '{TargetTenantId}')",
                    callerUserName, tenantId, targetTenantId);
                return (AdminProvisioningOutcome.Of(AdminProvisioningStatus.HomeIdentityUnresolved), callerUserName);
            }

            logger.LogInformation(
                "ProvisionCurrentUser: caller '{CallerUserName}' of tenant '{CallerTenantId}' is a cross-tenant shadow user; provisioning its home identity '{HomeUserName}' of tenant '{HomeTenantId}' into tenant '{TargetTenantId}'",
                callerUserName, tenantId, home.Value.UserName, home.Value.TenantId, targetTenantId);

            tenantId = home.Value.TenantId;
            userId = home.Value.UserId;
            userName = home.Value.UserName;
        }

        // The target tenant may still be initializing (CK model import + default-configuration seeding run
        // asynchronously after tenant creation). Retry with backoff while the tenant is not ready, and once the budget is
        // exhausted answer TenantInitializing - not a generic failure.
        for (var attempt = 1; attempt <= MaxRetries; attempt++)
        {
            try
            {
                return (await ProvisionCurrentUserInternal(tenantRepository, userId, userName, tenantId, callerName,
                    caller, cancellationToken), callerUserName);
            }
            catch (Exception ex) when (IsTenantInitializing(ex))
            {
                logger.LogInformation(ex,
                    "Target tenant '{TargetTenantId}' is not ready yet (attempt {Attempt}/{MaxRetries}).",
                    targetTenantId, attempt, MaxRetries);
                if (attempt >= MaxRetries)
                {
                    break;
                }

                await Task.Delay(RetryDelayMs * attempt, cancellationToken);
            }
        }

        return (AdminProvisioningOutcome.Of(AdminProvisioningStatus.TenantInitializing), callerUserName);
    }

    /// <summary>Deletes a mapping in the target tenant.</summary>
    public async Task<AdminProvisioningOutcome> DeleteAsync(string targetTenantId, OctoObjectId mappingRtId,
        string callerName)
    {
        var tenantRepository = await systemContext.TryFindTenantRepositoryAsync(targetTenantId);
        if (tenantRepository == null)
        {
            return AdminProvisioningOutcome.Of(AdminProvisioningStatus.TenantNotFound);
        }

        using var session = await tenantRepository.GetSessionAsync();
        session.StartTransaction();

        var existing = await tenantRepository
            .GetRtEntityByRtIdAsync<RtExternalTenantUserMapping>(session, mappingRtId);
        if (existing == null)
        {
            await session.CommitTransactionAsync();
            return AdminProvisioningOutcome.Of(AdminProvisioningStatus.MappingNotFound);
        }

        // Group names before the removal: the mapping's GroupMember edges go with it. Read in a session of their own and
        // guarded: a failing read never breaks or aborts the deletion.
        var groupNames = await GroupNamesForAuditAsync(tenantRepository, existing);
        await tenantRepository
            .DeleteOneRtEntityByRtIdAsync<RtExternalTenantUserMapping>(session, mappingRtId, DeleteOptions.Erase);
        await session.CommitTransactionAsync();

        await AuditGrantAsync(CrossTenantGrantAuditEvents.GrantRemoved, targetTenantId, callerName, existing, groupNames);
        return new AdminProvisioningOutcome(AdminProvisioningStatus.Removed, existing, groupNames);
    }

    /// <summary>The user name stored for <paramref name="userId" /> in <paramref name="tenantId" />, or <c>null</c>.</summary>
    private async Task<string?> FindUserNameByIdAsync(string tenantId, string userId)
    {
        if (!OctoObjectId.TryParse(userId, out var userRtId))
        {
            return null;
        }

        var repository = await systemContext.TryFindTenantRepositoryAsync(tenantId);
        if (repository == null)
        {
            return null;
        }

        using var session = await repository.GetSessionAsync();
        session.StartTransaction();
        var user = await repository.GetRtEntityByRtIdAsync<RtUser>(session, userRtId);
        await session.CommitTransactionAsync();
        return user?.UserName;
    }

    /// <summary>
    /// Unwinds a shadow user name (<c>xt_{tenant}_{user}</c>, possibly nested) against the tenant
    /// registry to the root identity and looks that user up in its tenant. Returns <c>null</c> — fail closed —
    /// when the chain is ambiguous or broken (the last tier is still a shadow name), the home tenant is not
    /// registered or the home user does not exist.
    /// </summary>
    private async Task<(string TenantId, string UserId, string UserName)?> ResolveHomeIdentityAsync(
        string shadowUserName)
    {
        var chain = await shadowUserChainResolver.GetSourceChainAsync(shadowUserName);
        if (chain.Count == 0)
        {
            return null;
        }

        var (homeTenantId, homeUserName) = chain[^1];
        if (CrossTenantShadowUserName.IsShadowUserName(homeUserName))
        {
            return null;
        }

        var repository = await systemContext.TryFindTenantRepositoryAsync(homeTenantId);
        if (repository == null)
        {
            return null;
        }

        using var session = await repository.GetSessionAsync();
        session.StartTransaction();
        var result = await repository.GetRtEntitiesByTypeAsync<RtUser>(session,
            RtEntityQueryOptions.Create()
                .FieldEquals(nameof(RtUser.NormalizedUserName), homeUserName.ToUpperInvariant()));
        await session.CommitTransactionAsync();

        var homeUser = result.Items.FirstOrDefault();
        return homeUser == null
            ? null
            : (homeTenantId, homeUser.RtId.ToString(), homeUser.UserName ?? homeUserName);
    }

    /// <summary>
    /// Returns true when an exception indicates the target tenant is still being provisioned and the
    /// provisioning should be retried: an unpopulated CK cache (<see cref="CkCacheException"/>), missing
    /// default configuration / roles (<see cref="TenantNotReadyException"/>), or a freshly-provisioned
    /// identity database whose first read fails with MongoDB errorCode 13 ("requires authentication")
    /// because the tenant database user is not yet in place. Walks the inner-exception chain so
    /// wrapped failures are matched too.
    /// </summary>
    private static bool IsTenantInitializing(Exception exception)
    {
        for (Exception? ex = exception; ex is not null; ex = ex.InnerException)
        {
            if (ex is CkCacheException or TenantNotReadyException)
            {
                return true;
            }

            if (ex is MongoDB.Driver.MongoCommandException { Code: 13 })
            {
                return true;
            }
        }

        return false;
    }

    private async Task<AdminProvisioningOutcome> ProvisionCurrentUserInternal(
        ITenantRepository tenantRepository, string userId, string userName, string tenantId, string callerName,
        RoleChangeCaller caller, CancellationToken cancellationToken)
    {
        using var session = await tenantRepository.GetSessionAsync();
        session.StartTransaction();
        await RepairOwnersAsync(tenantRepository, session);

        // Check if mapping already exists
        var existingQuery = RtEntityQueryOptions.Create()
            .FieldEquals(nameof(RtExternalTenantUserMapping.SourceTenantId), tenantId)
            .FieldEquals(nameof(RtExternalTenantUserMapping.SourceUserId), userId);
        var existingResult = await tenantRepository
            .GetRtEntitiesByTypeAsync<RtExternalTenantUserMapping>(session, existingQuery);

        var existingMapping = ExternalTenantUserMappingLookup.PickOldest(
            existingResult.Items.ToList(), tenantId, userId, logger);

        // Get all roles from target tenant. Needed to fill a new mapping and to judge whether an existing
        // one grants anything. If no roles exist yet, the default configuration has not been initialized —
        // throw to trigger a retry in the caller.
        var roleResult = await tenantRepository
            .GetRtEntitiesByTypeAsync<RtRole>(session, RtEntityQueryOptions.Create());
        if (!roleResult.Items.Any())
        {
            await session.CommitTransactionAsync();
            throw new TenantNotReadyException("No roles found in target tenant — default configuration not yet initialized.");
        }

        // AiBudgetAdmin is left out: TenantOwners never carries it (granted once to the system tenant's administrators,
        // then only by a holder), so counting it would make the group look incomplete and put it into every mapping's
        // direct role list.
        var provisionedRoles = roleResult.Items.Where(r => !IsNeverProvisionedRole(r)).ToList();
        var roleIds = provisionedRoles.Select(r => r.RtId.ToString()).ToList();

        // What a create or a repair grants - every provisioned role and every role of TenantOwners - is judged
        // before the first write. A confirmed mapping grants nothing and is not judged.
        var grant = new Func<Task<AdminProvisioningOutcome?>>(async () =>
        {
            var granted = new List<RtRole>(provisionedRoles);
            if (await FindTenantOwnersGroupAsync(tenantRepository, session) is { } owners)
            {
                granted.AddRange(await EffectiveGroupRolesAsync(tenantRepository, session, [owners.RtId]));
            }

            granted.AddRange(await FirstLoginGroupRolesAsync(tenantRepository, session, tenantId));
            return await JudgeGrantAsync(tenantRepository, session, caller, granted, tenantRepository.TenantId,
                cancellationToken);
        });

        if (existingMapping != null)
        {
            return await RepairOrConfirmExistingMappingAsync(
                tenantRepository, session, existingMapping, roleIds, userId, userName, tenantId, callerName, grant);
        }

        if (await grant() is { } refusal)
        {
            await session.CommitTransactionAsync();
            return refusal;
        }

        // An administrator is a TenantOwners member, not the holder of direct roles; the group carries
        // every role. A tenant without the group, or with a group that carries no role, keeps the role list.
        var tenantOwnersGroup = await FindTenantOwnersGroupAsync(tenantRepository, session);
        var groupCarriesRoles = tenantOwnersGroup != null
                                && await GroupHasAllRolesAsync(tenantRepository, session, tenantOwnersGroup, roleIds);
        var mapping = new RtExternalTenantUserMapping
        {
            RtId = OctoObjectId.GenerateNewId(),
            SourceTenantId = tenantId,
            SourceUserId = userId,
            SourceUserName = userName,
            MappedRoleIds = groupCarriesRoles ? null : new AttributeStringValueList(roleIds)
        };

        await tenantRepository.InsertOneRtEntityAsync(session, mapping);

        // Ensure OctoTenantIdentityProvider exists so cross-tenant login works
        await EnsureOctoTenantIdentityProviderAsync(tenantRepository, tenantRepository.TenantId, tenantId);

        // Add mapping as member of TenantOwners group
        var groupNames = new List<string>();
        if (tenantOwnersGroup != null)
        {
            await AddToTenantOwnersGroupAsync(tenantRepository, session, tenantOwnersGroup, mapping);
            groupNames.Add(tenantOwnersGroup.GroupName);
        }

        await session.CommitTransactionAsync();

        await AuditGrantAsync(CrossTenantGrantAuditEvents.GrantCreated, tenantRepository.TenantId, callerName, mapping,
            groupNames);
        return new AdminProvisioningOutcome(AdminProvisioningStatus.Created, mapping, groupNames);
    }

    /// <summary>
    /// A mapping for (source tenant, source user) already exists. It only counts as provisioned when
    /// it grants an effective role and carries the user name the role lookup keys on: the token exchange
    /// resolves roles by source tenant + source user NAME, this lookup finds the mapping by user ID. A bare
    /// mapping (stored by the cross-tenant login before anybody provisioned the user), one that lists no
    /// existing role and is in no group with roles, or one with a wrong name leaves the user denied — it is
    /// repaired here instead of being reported as provisioned. A mapping that already grants a role is never
    /// widened: only a wrong name is corrected.
    /// </summary>
    private async Task<AdminProvisioningOutcome> RepairOrConfirmExistingMappingAsync(
        ITenantRepository tenantRepository, IOctoSession session, RtExternalTenantUserMapping mapping,
        IReadOnlyList<string> targetRoleIds, string userId, string userName, string tenantId, string callerName,
        Func<Task<AdminProvisioningOutcome?>> judgeGrant)
    {
        var targetRoleIdSet = targetRoleIds.ToHashSet(StringComparer.OrdinalIgnoreCase);

        // Groups the mapping is a member of (names for the response, roles to judge the grant).
        var associations = await tenantRepository.GetRtAssociationsAsync(
            session,
            mapping.ToRtEntityId(),
            RtAssociationExtendedQueryOptions.Create(
                GraphDirections.Inbound,
                roleId: IdentityAssociationConstants.GroupMemberId));

        var groupNames = new List<string>();
        var groupRoleIds = new List<string>();
        var groupCkTypeId = RtEntityExtensions.GetRtCkTypeId<RtGroup>();
        foreach (var assoc in associations.Items.Where(a => a.OriginCkTypeId == groupCkTypeId))
        {
            var group = await tenantRepository.GetRtEntityByRtIdAsync<RtGroup>(session, assoc.OriginRtId);
            if (group == null)
            {
                continue;
            }

            groupNames.Add(group.GroupName);

            var groupRoleAssociations = await tenantRepository.GetRtAssociationsAsync(
                session,
                group.ToRtEntityId(),
                RtAssociationExtendedQueryOptions.Create(
                    GraphDirections.Outbound,
                    roleId: IdentityAssociationConstants.AssignedRoleId));
            groupRoleIds.AddRange(groupRoleAssociations.Items.Select(a => a.TargetRtId.ToString()));
        }

        var grantsRole = (mapping.MappedRoleIds?.Any(targetRoleIdSet.Contains) ?? false)
                         || groupRoleIds.Any(targetRoleIdSet.Contains);

        // The user name only replaces a stored one when it is a real name; the user id is the fallback
        // used when the name could not be determined and must not overwrite a good name.
        var nameNeedsCorrection = !string.IsNullOrEmpty(userName)
                                  && !string.Equals(userName, userId, StringComparison.Ordinal)
                                  && !string.Equals(mapping.SourceUserName, userName, StringComparison.OrdinalIgnoreCase);

        if (grantsRole && !nameNeedsCorrection)
        {
            await session.CommitTransactionAsync();
            return new AdminProvisioningOutcome(AdminProvisioningStatus.AlreadyProvisioned, mapping, groupNames);
        }

        // A repair that fills roles grants them; a name correction alone grants nothing.
        if (!grantsRole && await judgeGrant() is { } refusal)
        {
            await session.CommitTransactionAsync();
            return refusal;
        }

        // Repair through the TenantOwners group when it carries roles; the role list is the
        // fallback for a tenant without a usable group.
        var repairGroup = !grantsRole ? await FindTenantOwnersGroupAsync(tenantRepository, session) : null;
        var repairViaGroup = repairGroup != null && await GroupHasAllRolesAsync(tenantRepository, session, repairGroup, targetRoleIds);
        if (!grantsRole && !repairViaGroup)
        {
            mapping.MappedRoleIds = new AttributeStringValueList(targetRoleIds.ToList());
        }

        if (nameNeedsCorrection)
        {
            mapping.SourceUserName = userName;
        }

        await tenantRepository.ReplaceOneRtEntityByIdAsync(session, mapping.RtId, mapping);

        if (repairGroup != null && !grantsRole
            && !groupNames.Contains(CommonConstants.TenantOwnersGroup, StringComparer.OrdinalIgnoreCase))
        {
            await AddToTenantOwnersGroupAsync(tenantRepository, session, repairGroup, mapping);
            groupNames.Add(repairGroup.GroupName);
        }

        // Ensure OctoTenantIdentityProvider exists so cross-tenant login works
        await EnsureOctoTenantIdentityProviderAsync(tenantRepository, tenantRepository.TenantId, tenantId);

        await session.CommitTransactionAsync();

        logger.LogInformation(
            "Repaired external tenant user mapping '{MappingRtId}' of a user from tenant '{SourceTenantId}' in tenant '{TargetTenantId}' (rolesFilled={RolesFilled}, nameCorrected={NameCorrected})",
            mapping.RtId, tenantId, tenantRepository.TenantId, !grantsRole, nameNeedsCorrection);

        await AuditGrantAsync(CrossTenantGrantAuditEvents.GrantChanged, tenantRepository.TenantId, callerName, mapping,
            groupNames);
        return new AdminProvisioningOutcome(AdminProvisioningStatus.Repaired, mapping, groupNames);
    }

    /// <summary>True when <paramref name="role" /> is the TenantManagement role (by name, as the token carries it).</summary>
    private static bool IsTenantManagementRole(RtRole role) =>
        string.Equals(role.Name, CommonConstants.TenantManagementRole, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    ///     The roles of the target tenant the ids name, or <c>null</c> when one id is no object id or names no role
    ///     there (fail closed: seeded role ids are fixed, so an id unknown today could grant a role tomorrow).
    /// </summary>
    private static async Task<List<RtRole>?> ResolveRoleIdsAsync(ITenantRepository tenantRepository,
        IOctoSession session, IEnumerable<string> roleIds)
    {
        var roles = new List<RtRole>();
        foreach (var roleId in roleIds)
        {
            if (!OctoObjectId.TryParse(roleId, out var roleRtId))
            {
                return null;
            }

            var role = await tenantRepository.GetRtEntityByRtIdAsync<RtRole>(session, roleRtId);
            if (role == null)
            {
                return null;
            }

            roles.Add(role);
        }

        return roles;
    }

    /// <summary>
    ///     The roles a member of the groups receives in the target tenant - the roles of each group and of every
    ///     nested (child) group, depth 10, cycle-safe, the walk of <c>GroupRoleResolver</c>. Role edges that name no role
    ///     are left out.
    /// </summary>
    private static async Task<List<RtRole>> EffectiveGroupRolesAsync(ITenantRepository tenantRepository,
        IOctoSession session, IEnumerable<OctoObjectId> groupIds)
    {
        var roleIds = new HashSet<OctoObjectId>();
        var visited = new HashSet<OctoObjectId>();
        var level = groupIds.ToList();
        for (var depth = 0; depth < MaxGroupDepth && level.Count > 0; depth++)
        {
            var next = new List<OctoObjectId>();
            foreach (var groupId in level.Where(visited.Add))
            {
                var groupEntityId = new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), groupId);
                var roleEdges = await tenantRepository.GetRtAssociationsAsync(session, groupEntityId,
                    RtAssociationExtendedQueryOptions.Create(GraphDirections.Outbound,
                        roleId: IdentityAssociationConstants.AssignedRoleId));
                roleIds.UnionWith(roleEdges.Items.Select(a => a.TargetRtId));

                var childEdges = await tenantRepository.GetRtAssociationsAsync(session, groupEntityId,
                    RtAssociationExtendedQueryOptions.Create(GraphDirections.Outbound,
                        roleId: IdentityAssociationConstants.ChildGroupId));
                next.AddRange(childEdges.Items.Select(a => a.TargetRtId));
            }

            level = next;
        }

        var roles = new List<RtRole>();
        foreach (var roleId in roleIds)
        {
            if (await tenantRepository.GetRtEntityByRtIdAsync<RtRole>(session, roleId) is { } role)
            {
                roles.Add(role);
            }
        }

        return roles;
    }

    /// <summary>
    ///     The groups the first login of a person of <paramref name="sourceTenantId" /> joins in the target: the default group
    ///     of every enabled Octo tenant provider for that source tenant and the target group of every e-mail domain rule, as
    ///     in <c>AutoGroupAssignmentRules.CheckMappingFirstLoginGroupsAsync</c>. Fail closed: every rule target counts, not
    ///     only those matching the person's e-mail today, because the login reads the e-mail the source tenant sends then.
    /// </summary>
    private static async Task<List<OctoObjectId>> FirstLoginGroupIdsAsync(ITenantRepository tenantRepository,
        IOctoSession session, string sourceTenantId)
    {
        var source = sourceTenantId.Trim();
        var ids = new List<OctoObjectId>();
        var providers = await tenantRepository
            .GetRtEntitiesByTypeAsync<RtOctoTenantIdentityProvider>(session, RtEntityQueryOptions.Create());
        foreach (var provider in providers.Items.Where(p =>
                     p.IsEnabled && string.Equals(p.ParentTenantId?.Trim(), source, StringComparison.OrdinalIgnoreCase)))
        {
            if (OctoObjectId.TryParse(provider.DefaultGroupRtId?.Trim() ?? string.Empty, out var groupId))
            {
                ids.Add(groupId);
            }
        }

        var rules = await tenantRepository
            .GetRtEntitiesByTypeAsync<RtEmailDomainGroupRule>(session, RtEntityQueryOptions.Create());
        foreach (var rule in rules.Items)
        {
            if (OctoObjectId.TryParse(rule.TargetGroupRtId?.Trim() ?? string.Empty, out var groupId))
            {
                ids.Add(groupId);
            }
        }

        return ids.Distinct().ToList();
    }

    /// <summary>The effective roles (own and nested groups) of the first-login groups, resolved in the target.</summary>
    private static async Task<List<RtRole>> FirstLoginGroupRolesAsync(ITenantRepository tenantRepository,
        IOctoSession session, string sourceTenantId) =>
        await EffectiveGroupRolesAsync(tenantRepository, session,
            await FirstLoginGroupIdsAsync(tenantRepository, session, sourceTenantId));

    /// <summary>
    ///     Judges the roles a call grants in the target tenant with the grant rule of the role change guard, including its
    ///     ambiguity check over every role of the target (a granted role whose name another role of the target carries is
    ///     refused, because the token carries only the name); <c>null</c> when allowed, else the
    ///     <see cref="AdminProvisioningStatus.GrantRefused" /> outcome.
    /// </summary>
    private async Task<AdminProvisioningOutcome?> JudgeGrantAsync(ITenantRepository tenantRepository, IOctoSession session,
        RoleChangeCaller caller, IEnumerable<RtRole> granted, string targetTenantId, CancellationToken cancellationToken)
    {
        var grantedRoles = granted.DistinctBy(r => r.RtId).ToList();
        if (RefuseExcludedRoles(grantedRoles, targetTenantId) is { } excluded)
        {
            return excluded;
        }

        IReadOnlyCollection<RtRole> targetRoles = grantedRoles.Count == 0
            ? []
            : (await tenantRepository.GetRtEntitiesByTypeAsync<RtRole>(session, RtEntityQueryOptions.Create())).Items
            .ToList();
        var decision = await roleChangeGuard.EvaluateGrantOfRolesAsync(caller, grantedRoles, cancellationToken,
            $"admin provisioning into tenant {targetTenantId}", targetRoles);
        if (decision.IsAllowed)
        {
            return null;
        }

        logger.LogWarning(
            "Admin provisioning into tenant '{TargetTenantId}' refused ({Reason}): roles [{Roles}]",
            targetTenantId, decision.Reason, string.Join(",", decision.RoleNames));
        return new AdminProvisioningOutcome(AdminProvisioningStatus.GrantRefused, Decision: decision);
    }

    /// <summary>
    ///     A provisioned administrator never receives AiBudgetAdmin or ClientProvisioning, not even from a caller who holds
    ///     them: when any role the call grants - the direct list, TenantOwners, a chosen group, a first-login group, each
    ///     with its nested groups - is one of them, the call is refused with <c>role-not-held</c> and the role names, before
    ///     any write. The provisioning first removes the direct TenantOwners edges to them (<see cref="RepairOwnersAsync" />),
    ///     so only a role an administrator gave another group (or nested under TenantOwners) is left to refuse.
    ///     <c>null</c> when none is granted.
    /// </summary>
    private AdminProvisioningOutcome? RefuseExcludedRoles(IEnumerable<RtRole> grantedRoles, string targetTenantId)
    {
        var excluded = grantedRoles.Where(TenantOwnersExcludedRoles.IsExcluded)
            .Select(r => r.Name ?? r.NormalizedName ?? r.RtId.ToString())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Order(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (excluded.Count == 0)
        {
            return null;
        }

        logger.LogWarning(
            "Admin provisioning into tenant '{TargetTenantId}' refused: the mapping would receive [{Roles}], which a " +
            "provisioned administrator never receives; an administrator of the tenant removes them from the groups the " +
            "mapping would join", targetTenantId, string.Join(",", excluded));
        return new AdminProvisioningOutcome(AdminProvisioningStatus.GrantRefused,
            Decision: new RoleChangeDecision(RoleChangeReasons.RoleNotHeld, excluded));
    }

    /// <summary>
    ///     Removes the direct edges TenantOwners -> AiBudgetAdmin/ClientProvisioning of the target in the call's session,
    ///     the same repair as the tenant setup (which every identity start runs for every tenant), so a tenant tainted again
    ///     after its setup - a late migration of an older replica during a rolling update - is provisioned at once. Never for
    ///     the system tenant (report-only there; it is never a provisioning target, because it has no ancestor). Only
    ///     removes; logged.
    /// </summary>
    private async Task RepairOwnersAsync(ITenantRepository tenantRepository, IOctoSession session)
    {
        if (string.Equals(tenantRepository.TenantId, systemContext.TenantId, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var removed = await TenantOwnersExcludedRoles.RemoveExcludedEdgesAsync(tenantRepository, session);
        if (removed.Count > 0)
        {
            logger.LogWarning(
                "Removed roles [{Roles}] from the {Group} group of tenant '{TenantId}' before admin provisioning: the group " +
                "never carries them", string.Join(",", removed), CommonConstants.TenantOwnersGroup, tenantRepository.TenantId);
        }
    }

    /// <summary>
    /// Roles a provisioned administrator never receives, neither through TenantOwners nor in a mapping's role list: the
    /// roles TenantOwners never carries (<see cref="TenantOwnersExcludedRoles" />): <c>AiBudgetAdmin</c> goes once to the
    /// system tenant's human administrators and afterwards only from a holder, <c>ClientProvisioning</c> is assigned
    /// explicitly to the one provisioning service client. A TenantOwners group that still carries one of them is not
    /// silently narrowed: the provisioning repairs its direct edges first and refuses what is left
    ///     (<see cref="RefuseExcludedRoles" />).
    /// </summary>
    private static bool IsNeverProvisionedRole(RtRole role) => TenantOwnersExcludedRoles.IsExcluded(role);

    /// <summary>
    /// True when the group has an <c>AssignedRole</c> edge to every one of <paramref name="roleIds"/>: only then the
    /// group alone replaces the direct role list of a mapping.
    /// </summary>
    private static async Task<bool> GroupHasAllRolesAsync(
        ITenantRepository tenantRepository, IOctoSession session, RtGroup group, IEnumerable<string> roleIds)
    {
        var edges = await tenantRepository.GetRtAssociationsAsync(
            session,
            group.ToRtEntityId(),
            RtAssociationExtendedQueryOptions.Create(
                GraphDirections.Outbound,
                roleId: IdentityAssociationConstants.AssignedRoleId));
        var held = edges.Items.Select(e => e.TargetRtId.ToString()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return roleIds.All(held.Contains);
    }

    /// <summary>
    /// The mapping's target-tenant group names for an audit event, read in a session of their own (outside the caller's
    /// transaction). A read error yields none and never fails the request (like
    /// <c>ExternalTenantUserMappingsController.GroupNamesForAuditAsync</c>).
    /// </summary>
    private async Task<IReadOnlyList<string>> GroupNamesForAuditAsync(ITenantRepository tenantRepository,
        RtExternalTenantUserMapping mapping)
    {
        try
        {
            using var auditSession = await tenantRepository.GetSessionAsync();
            return await GroupNamesOfMappingAsync(tenantRepository, auditSession, mapping);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Group names of mapping {MappingId} could not be read for the audit event",
                mapping.RtId);
            return [];
        }
    }

    /// <summary>Names of the target-tenant groups the mapping is a member of (for audit events).</summary>
    private static async Task<IReadOnlyList<string>> GroupNamesOfMappingAsync(
        ITenantRepository tenantRepository, IOctoSession session, RtExternalTenantUserMapping mapping)
    {
        var associations = await tenantRepository.GetRtAssociationsAsync(
            session,
            mapping.ToRtEntityId(),
            RtAssociationExtendedQueryOptions.Create(
                GraphDirections.Inbound,
                roleId: IdentityAssociationConstants.GroupMemberId));
        var groupCkTypeId = RtEntityExtensions.GetRtCkTypeId<RtGroup>();
        var names = new List<string>();
        foreach (var assoc in associations.Items.Where(a => a.OriginCkTypeId == groupCkTypeId))
        {
            var group = await tenantRepository.GetRtEntityByRtIdAsync<RtGroup>(session, assoc.OriginRtId);
            if (group != null)
            {
                names.Add(group.GroupName);
            }
        }

        return names;
    }

    /// <summary>The TenantOwners group of the target tenant, or <c>null</c> when the tenant has none.</summary>
    private static async Task<RtGroup?> FindTenantOwnersGroupAsync(
        ITenantRepository tenantRepository, IOctoSession session)
    {
        var groupQuery = RtEntityQueryOptions.Create()
            .FieldEquals(nameof(RtGroup.NormalizedGroupName),
                CommonConstants.TenantOwnersGroup.ToUpperInvariant());
        var groupResult = await tenantRepository
            .GetRtEntitiesByTypeAsync<RtGroup>(session, groupQuery);
        return groupResult.Items.FirstOrDefault();
    }

    /// <summary>Adds the mapping to the given TenantOwners group as a member.</summary>
    private static async Task AddToTenantOwnersGroupAsync(
        ITenantRepository tenantRepository, IOctoSession session, RtGroup tenantOwnersGroup,
        RtExternalTenantUserMapping mapping)
    {
        var updates = new List<AssociationUpdateInfo>
        {
            AssociationUpdateInfo.CreateInsert(
                tenantOwnersGroup.ToRtEntityId(),
                mapping.ToRtEntityId(),
                IdentityAssociationConstants.GroupMemberId)
        };
        var opResult = new OperationResult();
        await tenantRepository.ApplyChangesAsync(session, updates, opResult);
    }

    /// <summary>
    /// Ensures the OctoTenantIdentityProvider exists in the target tenant, pointing to the source tenant.
    /// This enables "LOGIN VIA {sourceTenant}" on the target tenant's login page.
    /// </summary>
    private async Task EnsureOctoTenantIdentityProviderAsync(
        ITenantRepository tenantRepository, string targetTenantId, string sourceTenantId)
    {
        using var session = await tenantRepository.GetSessionAsync();
        session.StartTransaction();

        var existingResult = await tenantRepository
            .GetRtEntitiesByTypeAsync<RtOctoTenantIdentityProvider>(session, RtEntityQueryOptions.Create());

        if (existingResult.Items.Any(p =>
                string.Equals(p.ParentTenantId, sourceTenantId, StringComparison.OrdinalIgnoreCase)))
        {
            await session.CommitTransactionAsync();
            return;
        }

        var provider = new RtOctoTenantIdentityProvider
        {
            Name = $"ParentTenant_{sourceTenantId}",
            IsEnabled = true,
            DisplayName = $"Login via {sourceTenantId}",
            ParentTenantId = sourceTenantId
        };

        await tenantRepository.InsertOneRtEntityAsync(session, provider);
        await session.CommitTransactionAsync();

        // Refresh auth schemes so the new provider is immediately available
        await dynamicAuthSchemeService.ConfigureAsync(targetTenantId);

        logger.LogInformation(
            "Created OctoTenantIdentityProvider in tenant '{TargetTenantId}' pointing to '{SourceTenantId}'",
            targetTenantId, sourceTenantId);
    }
}

/// <summary>
/// Thrown when the target tenant's default configuration (roles, groups) is not yet initialized.
/// </summary>
internal class TenantNotReadyException(string message) : Exception(message);
