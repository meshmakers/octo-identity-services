using Meshmakers.Octo.ConstructionKit.Contracts;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace IdentityServerPersistence.SystemStores;

/// <summary>
/// Store for managing cross-tenant user role mappings.
/// Each mapping links a user from a parent (source) tenant to roles in the current (child) tenant.
/// </summary>
public interface IExternalTenantUserMappingStore
{
    /// <summary>
    /// Finds a mapping by the source tenant ID and source user ID. Mappings are meant to be unique per pair; if
    /// duplicates exist, the oldest one (smallest RtId) is returned and a warning is logged (AB#6975).
    /// </summary>
    Task<RtExternalTenantUserMapping?> FindBySourceUserAsync(string sourceTenantId, string sourceUserId);

    /// <summary>
    /// Gets all mappings for the current tenant with optional pagination.
    /// </summary>
    Task<IEnumerable<RtExternalTenantUserMapping>> GetAllAsync(int? skip = null, int? take = null);

    /// <summary>
    /// Gets all mappings from a specific source tenant.
    /// </summary>
    Task<IEnumerable<RtExternalTenantUserMapping>> GetBySourceTenantAsync(string sourceTenantId);

    /// <summary>
    /// Finds the mappings whose (SourceTenantId, SourceUserName) matches one of
    /// <paramref name="sourceIdentities"/>. Both parts compare case-insensitively, like user names do.
    /// Used to resolve the mappings that apply to a cross-tenant shadow user, whose name unwinds into
    /// one source identity per tier (AB#5708).
    /// </summary>
    Task<IReadOnlyList<RtExternalTenantUserMapping>> FindBySourceUserNamesAsync(
        IReadOnlyCollection<(string SourceTenantId, string SourceUserName)> sourceIdentities);

    /// <summary>
    /// Finds every mapping whose (SourceTenantId, SourceUserId) is one of <paramref name="sourceIdentities"/>; the
    /// tenant compares case-insensitively, the user id exactly. All duplicates of a pair are returned, so the effective
    /// roles of a cross-tenant shadow user are the union over them.
    /// </summary>
    Task<IReadOnlyList<RtExternalTenantUserMapping>> FindBySourceUserIdsAsync(
        IReadOnlyCollection<(string SourceTenantId, string SourceUserId)> sourceIdentities);

    /// <summary>
    /// Stores (creates or updates) a mapping.
    /// </summary>
    Task StoreAsync(RtExternalTenantUserMapping mapping);

    /// <summary>
    /// Inserts a new mapping and makes it a member of <paramref name="groups"/> in one transaction (AB#8343): either
    /// the mapping with all its group memberships is stored, or nothing.
    /// </summary>
    Task InsertWithGroupsAsync(RtExternalTenantUserMapping mapping, IReadOnlyCollection<RtGroup> groups);

    /// <summary>
    /// Removes a mapping by its RtId.
    /// </summary>
    Task RemoveAsync(OctoObjectId rtId);

    /// <summary>
    /// Gets a mapping by its RtId.
    /// </summary>
    Task<RtExternalTenantUserMapping?> GetByIdAsync(OctoObjectId rtId);
}
