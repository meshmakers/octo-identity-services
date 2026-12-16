namespace IdentityServerPersistence.Services;

/// <summary>
/// Service that authenticates users by walking up the tenant hierarchy.
/// When a user logs in to a child tenant, and the child tenant has an
/// OctoTenantIdentityProvider configured, the service will try to validate
/// credentials against the parent tenant's user database.
/// </summary>
public interface ICrossTenantAuthenticationService
{
    /// <summary>
    /// Attempts to authenticate a user by walking up the tenant hierarchy.
    /// Returns the authenticated user info and the tenant where they were found,
    /// or null if authentication fails.
    /// </summary>
    /// <param name="childTenantId">The tenant the user is logging in to.</param>
    /// <param name="username">The username to authenticate.</param>
    /// <param name="password">The password to validate.</param>
    /// <returns>The authentication result, or null if no match found.</returns>
    Task<CrossTenantAuthResult?> AuthenticateAsync(
        string childTenantId, string username, string password);

    /// <summary>
    /// Validates whether an already-authenticated user from a source tenant
    /// can access the target tenant (for tenant-switch flow).
    /// Walks up the hierarchy from the target tenant to verify the source tenant
    /// is an ancestor.
    /// </summary>
    /// <param name="targetTenantId">The tenant the user wants to switch to.</param>
    /// <param name="sourceTenantId">The tenant where the user is currently authenticated.</param>
    /// <param name="sourceUserId">The RtId of the user in the source tenant.</param>
    /// <returns>The authentication result, or null if access is denied.</returns>
    Task<CrossTenantAuthResult?> ValidateCrossTenantAccessAsync(
        string targetTenantId, string sourceTenantId, string sourceUserId);

    /// <summary>
    /// AB#8343, AB#8344: why a source tenant that is no registry ancestor of <paramref name="targetTenantId"/> holds no
    /// usable grant there for the user — the source does not permit the target (any more), the grant has no effective
    /// role left, or the grant was removed after the user switched in (see <see cref="SiblingGrantRefusal"/>). The token
    /// exchange answers these cases with <c>access_denied</c> instead of the generic refusal of an unrelated tenant.
    /// Never throws; an unreadable state answers <see cref="SiblingGrantRefusal.None"/>.
    /// </summary>
    Task<SiblingGrantRefusal> GetSiblingGrantRefusalAsync(string targetTenantId, string sourceTenantId,
        string sourceUserId);

    /// <summary>
    /// Resolves the RtId of a user identified by user name within a specific tenant. Used by the
    /// token-exchange flow to recover a cross-tenant user's HOME identity (the common ancestor of all
    /// their reachable tenants) from the home tenant + original user name.
    /// </summary>
    /// <param name="tenantId">The tenant to look the user up in.</param>
    /// <param name="userName">The user name (not the xt_-prefixed shadow name).</param>
    /// <returns>The user's RtId, or null if no such user exists in that tenant.</returns>
    Task<string?> FindUserIdByNameInTenantAsync(string tenantId, string userName);

    /// <summary>
    /// Resolves the user name of a user identified by RtId within a specific tenant. Used by the
    /// token-exchange flow to detect a cross-tenant shadow user (name <c>xt_{home}_{orig}</c>)
    /// authoritatively from the database instead of relying on optional token claims.
    /// </summary>
    /// <param name="tenantId">The tenant to look the user up in.</param>
    /// <param name="userId">The user's RtId.</param>
    /// <returns>The user name, or null if no such user exists in that tenant.</returns>
    Task<string?> FindUserNameByIdInTenantAsync(string tenantId, string userId);

    /// <summary>
    ///     Whether <paramref name="tenantId" /> has a user with <paramref name="userId" />: <c>null</c> when the tenant
    ///     cannot be read (not registered, query error, malformed id), so a caller can tell "no such user" from "unknown".
    /// </summary>
    Task<bool?> UserExistsInTenantAsync(string tenantId, string userId);
}
