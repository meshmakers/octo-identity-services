using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace IdentityServerPersistence.Services;

/// <inheritdoc />
public class CrossTenantUserProvisioningService(
    UserManager<RtUser> userManager,
    IExternalTenantUserMappingStore externalTenantUserMappingStore,
    IMultiTenancyResolverService multiTenancyResolverService,
    ICrossTenantShadowUserChainResolver shadowUserChainResolver,
    ILogger<CrossTenantUserProvisioningService> logger)
    : ICrossTenantUserProvisioningService
{
    // The same resolution OctoUserStore.GetRolesAsync applies at token time (mapping roles and the roles of
    // the mappings' groups), bound to this service's tenant. Built here rather than injected so the service
    // keeps its constructor; the resolver itself only reads.
    private readonly GroupRoleResolver _groupRoleResolver = new(
        new GroupStore(multiTenancyResolverService), externalTenantUserMappingStore);

    /// <inheritdoc />
    public async Task<RtUser?> FindCrossTenantUserAsync(CrossTenantAuthResult crossTenantResult)
    {
        var crossTenantUserName = CrossTenantShadowUserName.Build(
            crossTenantResult.SourceTenantId, crossTenantResult.SourceUserName);

        // The exact name wins, so every shadow user that exists today keeps being used by the login
        // path that created it — including both halves of a legacy duplicate.
        var exactUser = await userManager.FindByNameAsync(crossTenantUserName);
        if (exactUser != null)
        {
            return exactUser;
        }

        // AB#5708: the same person reaches this tenant under different source identities depending on
        // the login path (password login unwinds to the home tenant, a tenant switch or auto-login
        // starts at the parent's shadow user). Reuse the shadow user any of those paths created
        // instead of minting a second, role-less one.
        var rootIdentity = await shadowUserChainResolver.GetRootIdentityAsync(
            crossTenantResult.SourceTenantId, crossTenantResult.SourceUserName);
        var rootShadowUserName = CrossTenantShadowUserName.Build(rootIdentity.TenantId, rootIdentity.UserName);

        var tenantRepository = multiTenancyResolverService.GetTenantRepository();
        using var session = await tenantRepository.GetSessionAsync();
        session.StartTransaction();

        // Every shadow user of this person ends with the root shadow name (xt_{root}_{name}); the suffix
        // match is only a pre-filter, the unwound root identity decides.
        var candidateQuery = RtEntityQueryOptions.Create();
        candidateQuery.FieldEndsWith(nameof(RtUser.NormalizedUserName), rootShadowUserName.ToUpperInvariant());
        var candidatesResult = await tenantRepository.GetRtEntitiesByTypeAsync<RtUser>(session, candidateQuery);
        await session.CommitTransactionAsync();

        // A shadow user never has a password; one that does is a local account wearing the name.
        var candidates = new List<(RtUser User, int ChainLength)>();
        foreach (var candidate in candidatesResult.Items.Where(u => string.IsNullOrEmpty(u.PasswordHash)))
        {
            var chain = await shadowUserChainResolver.GetSourceChainAsync(candidate.UserName);
            if (chain.Count > 0 && CrossTenantShadowUserName.IsSameIdentity(chain[^1], rootIdentity))
            {
                candidates.Add((candidate, chain.Count));
            }
        }

        var equivalentUser = candidates
            // Deterministic pick among legacy duplicates: the shortest chain (closest to the home
            // identity), then the name.
            .OrderBy(c => c.ChainLength)
            .ThenBy(c => c.User.UserName, StringComparer.OrdinalIgnoreCase)
            .Select(c => c.User)
            .FirstOrDefault();

        if (equivalentUser != null)
        {
            logger.LogInformation(
                "Cross-tenant login as '{RequestedUserName}' reuses existing shadow user '{UserName}' of the same identity '{RootTenant}/{RootUser}'",
                crossTenantUserName, equivalentUser.UserName, rootIdentity.TenantId, rootIdentity.UserName);
        }

        return equivalentUser;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<string>> ResolveRolesOfNewCrossTenantUserAsync(CrossTenantAuthResult crossTenantResult,
        CrossTenantBinding sessionBinding)
    {
        ArgumentNullException.ThrowIfNull(sessionBinding);
        var crossTenantUserName = CrossTenantShadowUserName.Build(
            crossTenantResult.SourceTenantId, crossTenantResult.SourceUserName);

        // A user that does not exist yet has no direct role and is no group member, so only the mappings of the
        // bound identities (their MappedRoleIds and the roles of the groups they belong to) can grant anything. The
        // fresh id matches no group member; nothing is written.
        var roleIds = await _groupRoleResolver.ResolveEffectiveUserRoleIdsAsync(
            OctoObjectId.GenerateNewId().ToString(), crossTenantUserName, sessionBinding);
        return await ResolveRoleNamesAsync(roleIds);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<string>> GetRolesOfSessionUserAsync(RtUser user, CrossTenantBinding? verifiedBinding)
    {
        ArgumentNullException.ThrowIfNull(user);
        var roleNames = new HashSet<string>(await userManager.GetRolesAsync(user), StringComparer.Ordinal);
        if (verifiedBinding == null || !CrossTenantShadowUserName.IsShadowUserName(user.UserName))
        {
            return roleNames.ToList();
        }

        var boundRoleIds = await _groupRoleResolver.ResolveEffectiveUserRoleIdsAsync(
            user.RtId.ToString(), user.UserName, verifiedBinding);
        roleNames.UnionWith(await ResolveRoleNamesAsync(boundRoleIds));
        return roleNames.ToList();
    }

    private async Task<IReadOnlyList<string>> ResolveRoleNamesAsync(IReadOnlySet<string> roleIds)
    {
        if (roleIds.Count == 0)
        {
            return [];
        }

        // Like GetRolesAsync: an id of a deleted role (MappedRoleIds is a free string list) grants nothing.
        var tenantRepository = multiTenancyResolverService.GetTenantRepository();
        using var session = await tenantRepository.GetSessionAsync();
        session.StartTransaction();
        var roleNames = new List<string>();
        foreach (var roleId in roleIds)
        {
            if (!OctoObjectId.TryParse(roleId, out var roleRtId))
            {
                continue;
            }

            var role = await tenantRepository.GetRtEntityByRtIdAsync<RtRole>(session, roleRtId);
            if (!string.IsNullOrWhiteSpace(role?.Name))
            {
                roleNames.Add(role.Name);
            }
        }

        await session.CommitTransactionAsync();
        return roleNames;
    }

    /// <inheritdoc />
    public async Task<bool> IsExplicitlyProvisionedAsync(CrossTenantAuthResult crossTenantResult,
        CrossTenantBinding sessionBinding)
    {
        ArgumentNullException.ThrowIfNull(sessionBinding);
        var boundIdentities = new[]
        {
            (crossTenantResult.SourceTenantId, crossTenantResult.SourceUserId),
            (sessionBinding.SourceTenantId, sessionBinding.SourceUserId),
            (sessionBinding.HomeTenantId, sessionBinding.HomeUserId)
        };
        var mappings = await externalTenantUserMappingStore.FindBySourceUserIdsAsync(boundIdentities);
        return mappings.Count > 0;
    }

    /// <inheritdoc />
    public async Task<RtUser?> FindOrCreateCrossTenantUserAsync(
        CrossTenantAuthResult crossTenantResult, string childTenantId, bool storeMappingIfMissing = true)
    {
        // Check if a mapping already exists
        var mapping = await externalTenantUserMappingStore.FindBySourceUserAsync(
            crossTenantResult.SourceTenantId, crossTenantResult.SourceUserId);

        // Generate a unique username for the cross-tenant user
        var crossTenantUserName = CrossTenantShadowUserName.Build(
            crossTenantResult.SourceTenantId, crossTenantResult.SourceUserName);

        var existingUser = await FindCrossTenantUserAsync(crossTenantResult);
        if (existingUser != null)
        {
            // Sync profile fields from the source tenant on each login
            var needsUpdate = false;

            if (!string.Equals(existingUser.FirstName, crossTenantResult.FirstName ?? string.Empty,
                    StringComparison.Ordinal))
            {
                existingUser.FirstName = crossTenantResult.FirstName ?? string.Empty;
                needsUpdate = true;
            }

            if (!string.Equals(existingUser.LastName, crossTenantResult.LastName ?? string.Empty,
                    StringComparison.Ordinal))
            {
                existingUser.LastName = crossTenantResult.LastName ?? string.Empty;
                needsUpdate = true;
            }

            if (!string.Equals(existingUser.Email, crossTenantResult.Email, StringComparison.OrdinalIgnoreCase))
            {
                existingUser.Email = crossTenantResult.Email;
                existingUser.NormalizedEmail = crossTenantResult.Email?.ToUpperInvariant();
                needsUpdate = true;
            }

            // The confirmation follows the home user's, like the address — also downwards, so a shadow user
            // created with EmailConfirmed = true by an older version loses it on its next login.
            if (existingUser.EmailConfirmed != crossTenantResult.EmailConfirmed)
            {
                existingUser.EmailConfirmed = crossTenantResult.EmailConfirmed;
                needsUpdate = true;
            }

            if (needsUpdate)
            {
                var updateResult = await userManager.UpdateAsync(existingUser);
                if (!updateResult.Succeeded)
                {
                    logger.LogWarning(
                        "Failed to update cross-tenant user profile for '{UserName}': {Errors}",
                        existingUser.UserName,
                        string.Join(", ", updateResult.Errors.Select(e => e.Description)));
                }
            }

            // Roles are NOT synced onto the user: mapping and group roles are resolved at token time
            // (GetRolesOfSessionUserAsync).
            return existingUser;
        }

        // Create a local user for this cross-tenant login
        var user = new RtUser
        {
            RtId = OctoObjectId.GenerateNewId(),
            UserName = crossTenantUserName,
            NormalizedUserName = crossTenantUserName.ToUpperInvariant(),
            Email = crossTenantResult.Email,
            NormalizedEmail = crossTenantResult.Email?.ToUpperInvariant(),
            // Confirmed only when the home user's e-mail is; e-mail domain group rules of the first login
            // (LoginGroupAssignmentService) apply only then.
            EmailConfirmed = crossTenantResult.EmailConfirmed,
            FirstName = crossTenantResult.FirstName ?? string.Empty,
            LastName = crossTenantResult.LastName ?? string.Empty,
            SecurityStamp = Guid.NewGuid().ToString()
        };

        var createResult = await userManager.CreateAsync(user);
        if (!createResult.Succeeded)
        {
            logger.LogError(
                "Failed to create cross-tenant user '{UserName}': {Errors}",
                crossTenantUserName,
                string.Join(", ", createResult.Errors.Select(e => e.Description)));
            return null;
        }

        // Create the mapping if it doesn't exist
        if (mapping == null && storeMappingIfMissing)
        {
            await externalTenantUserMappingStore.StoreAsync(new RtExternalTenantUserMapping
            {
                RtId = OctoObjectId.GenerateNewId(),
                SourceTenantId = crossTenantResult.SourceTenantId,
                SourceUserId = crossTenantResult.SourceUserId,
                SourceUserName = crossTenantResult.SourceUserName
            });
        }

        logger.LogInformation(
            "Created cross-tenant user '{UserName}' in tenant '{TenantId}' for source user '{SourceUser}' from tenant '{SourceTenant}'",
            crossTenantUserName, childTenantId, crossTenantResult.SourceUserName,
            crossTenantResult.SourceTenantId);

        return user;
    }
}
