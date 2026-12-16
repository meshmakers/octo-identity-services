using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace IdentityServerPersistence.Services;

/// <summary>
/// Service responsible for provisioning (finding or creating) local shadow users
/// in a child tenant for cross-tenant authenticated users.
/// </summary>
public interface ICrossTenantUserProvisioningService
{
    /// <summary>
    /// Finds or creates a local shadow user in the current tenant for a cross-tenant authenticated user.
    /// Creates the user with username pattern "xt_{sourceTenant}_{sourceUserName}" and syncs
    /// profile fields and the ExternalTenantUserMapping. An existing shadow user of the same person
    /// (see <see cref="FindCrossTenantUserAsync"/>) is reused instead of creating a second one.
    /// Roles are not copied onto the user: mapping and group roles are resolved at token time
    /// (<see cref="IGroupRoleResolver.ResolveEffectiveUserRoleIdsAsync"/>, AB#5708).
    /// </summary>
    /// <param name="crossTenantResult">The cross-tenant authentication result containing source user info.</param>
    /// <param name="childTenantId">The tenant ID where the shadow user should be created.</param>
    /// <param name="storeMappingIfMissing">
    /// When <c>true</c> a user without an <c>ExternalTenantUserMapping</c> gets a bare one (no roles, no group).
    /// No production path passes <c>true</c> any more: the token exchange passes <c>false</c> since AB#7088, the
    /// interactive cross-tenant login and the tenant switch since AB#8439. A bare mapping counts as explicit
    /// provisioning (<see cref="IsExplicitlyProvisionedAsync"/>) and would bypass <c>AllowSelfRegistration=false</c>;
    /// only an admin action creates a mapping.
    /// </param>
    /// <returns>The local shadow user, or null if creation failed.</returns>
    Task<RtUser?> FindOrCreateCrossTenantUserAsync(
        CrossTenantAuthResult crossTenantResult, string childTenantId, bool storeMappingIfMissing = true);

    /// <summary>
    /// Finds the local shadow user of the person behind <paramref name="crossTenantResult"/> without
    /// creating one: the user named "xt_{sourceTenant}_{sourceUserName}" if it exists, otherwise a
    /// shadow user of the same identity created by another login path (same home identity after
    /// unwinding the xt_ chain, no password). Returns null when the person has no shadow user yet.
    /// </summary>
    Task<RtUser?> FindCrossTenantUserAsync(CrossTenantAuthResult crossTenantResult);

    /// <summary>
    /// Resolves, without writing anything, the role names a NEW shadow user of <paramref name="crossTenantResult"/>
    /// would hold in the current tenant: the roles its <c>ExternalTenantUserMapping</c>s grant directly and through
    /// their groups — the resolution <see cref="IGroupRoleResolver.ResolveEffectiveUserRoleIdsAsync"/> applies at
    /// token time for <paramref name="sessionBinding"/>. Ids of deleted roles are skipped. The token exchange creates a
    /// shadow user only when this is not empty (AB#8304), so a refused exchange leaves no <c>xt_</c> user behind.
    /// Callers check <see cref="FindCrossTenantUserAsync"/> first: an existing shadow user may hold direct roles and
    /// group memberships this method does not see.
    /// </summary>
    /// <param name="crossTenantResult">The verified source of the crossing.</param>
    /// <param name="sessionBinding">The binding the new shadow user's session would carry.</param>
    Task<IReadOnlyList<string>> ResolveRolesOfNewCrossTenantUserAsync(CrossTenantAuthResult crossTenantResult,
        CrossTenantBinding sessionBinding);

    /// <summary>
    /// The role names <paramref name="user"/> holds in the current tenant in a session verified for
    /// <paramref name="verifiedBinding"/>: its direct and group roles, and for a shadow user the roles of the
    /// <c>ExternalTenantUserMapping</c>s of the bound source and home identity. Without a binding a shadow user gets no
    /// mapping role. Ids of deleted roles are skipped.
    /// </summary>
    Task<IReadOnlyList<string>> GetRolesOfSessionUserAsync(RtUser user, CrossTenantBinding? verifiedBinding);

    /// <summary>
    /// True when an admin created an ExternalTenantUserMapping in the current tenant for the source user or for the
    /// bound source or home identity of <paramref name="sessionBinding"/>, matched by (tenant id, user id). A source
    /// user's <c>xt_</c> name never selects a mapping.
    /// </summary>
    /// <param name="crossTenantResult">The verified source of the crossing.</param>
    /// <param name="sessionBinding">The binding the session of the crossing would carry.</param>
    Task<bool> IsExplicitlyProvisionedAsync(CrossTenantAuthResult crossTenantResult, CrossTenantBinding sessionBinding);
}
