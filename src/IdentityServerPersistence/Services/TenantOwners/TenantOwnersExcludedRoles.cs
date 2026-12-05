using Meshmakers.Octo.Communication.Contracts;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Microsoft.Extensions.Logging;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace IdentityServerPersistence.Services.TenantOwners;

/// <summary>
///     The roles the group <c>TenantOwners</c> never carries (AB#10572): <c>AiBudgetAdmin</c> (granted once to the system
///     tenant's human administrators, then only by a holder) and <c>ClientProvisioning</c> (assigned explicitly to the one
///     provisioning service client). Every member of TenantOwners - provisioned parent-tenant administrators and clients
///     included - would inherit them, and a parent administrator who does not hold them could no longer be provisioned,
///     because the grant rule of the role change guard refuses a role the caller does not hold.
/// </summary>
/// <remarks>
///     The System.Identity.Bootstrap seed never assigns these roles to the group. The infrastructure migration 9→10
///     (<c>IdentityAssociationMigration</c>) used to give the group every role of the tenant; on a cluster with several
///     identity replicas every replica runs the setup of a new tenant without a lock, so one replica's migration could run
///     after another replica had applied Bootstrap and add these roles to the seeded group. <see cref="RepairAsync" />
///     removes such edges in every tenant setup; it only removes roles, never adds one.
/// </remarks>
public static class TenantOwnersExcludedRoles
{
    private static readonly HashSet<string> ExcludedRoleNames = new(
        [IdentityServiceConstants.AiBudgetAdminRole, IdentityServiceConstants.ClientProvisioningRole],
        StringComparer.OrdinalIgnoreCase);

    /// <summary>The names of the excluded roles (for logs and documentation).</summary>
    public static IReadOnlyCollection<string> Names => ExcludedRoleNames;

    /// <summary><c>true</c> when the role carries the name of a role TenantOwners never carries (name or normalized name).</summary>
    public static bool IsExcluded(RtRole role)
    {
        ArgumentNullException.ThrowIfNull(role);
        return IsExcludedName(role.Name) || IsExcludedName(role.NormalizedName);
    }

    /// <summary><c>true</c> when the name (case-insensitive, trimmed) is the name of a role TenantOwners never carries.</summary>
    public static bool IsExcludedName(string? roleName) =>
        !string.IsNullOrWhiteSpace(roleName) && ExcludedRoleNames.Contains(roleName.Trim());

    /// <summary>
    ///     Removes every <c>AssignedRole</c> edge from the TenantOwners group of the tenant to an excluded role. Returns the
    ///     names of the removed roles (empty when the group does not exist or is clean). Idempotent; never adds an edge.
    ///     With <paramref name="reportOnly" /> (the system tenant, where AiBudgetAdmin is in use) nothing is written: the
    ///     edges found are only logged and returned, for an administrator to decide.
    /// </summary>
    public static async Task<IReadOnlyList<string>> RepairAsync(ITenantContext tenantContext, ILogger logger,
        bool reportOnly = false)
    {
        ArgumentNullException.ThrowIfNull(tenantContext);
        ArgumentNullException.ThrowIfNull(logger);

        var tenantRepository = tenantContext.GetTenantRepositoryAsAdmin();
        using var session = await tenantRepository.GetSessionAsync();
        session.StartTransaction();

        var removed = await RemoveExcludedEdgesAsync(tenantRepository, session, reportOnly);
        await session.CommitTransactionAsync();

        if (removed.Count > 0)
        {
            if (reportOnly)
            {
                logger.LogWarning(
                    "The {Group} group of tenant '{TenantId}' carries roles [{Roles}] it never carries; left unchanged " +
                    "in this tenant - an administrator removes them (AB#10572)", CommonConstants.TenantOwnersGroup,
                    tenantContext.TenantId, string.Join(",", removed));
            }
            else
            {
                logger.LogWarning(
                    "Removed roles [{Roles}] from the {Group} group of tenant '{TenantId}': the group never carries " +
                    "them (AB#10572)", string.Join(",", removed), CommonConstants.TenantOwnersGroup,
                    tenantContext.TenantId);
            }
        }

        return removed;
    }

    /// <summary>
    ///     Removes the edges in the given session (the caller commits); with <paramref name="reportOnly" /> only finds them.
    ///     Returns the names of the roles found.
    /// </summary>
    internal static async Task<IReadOnlyList<string>> RemoveExcludedEdgesAsync(ITenantRepository tenantRepository,
        IOctoSession session, bool reportOnly = false)
    {
        var groupQuery = RtEntityQueryOptions.Create()
            .FieldEquals(nameof(RtGroup.NormalizedGroupName), CommonConstants.TenantOwnersGroup.ToUpperInvariant());
        var groups = (await tenantRepository.GetRtEntitiesByTypeAsync<RtGroup>(session, groupQuery)).Items.ToList();
        if (groups.Count == 0)
        {
            return [];
        }

        var roleCkTypeId = RtEntityExtensions.GetRtCkTypeId<RtRole>();
        var updates = new List<AssociationUpdateInfo>();
        var removed = new List<string>();
        foreach (var group in groups)
        {
            var roleEdges = await tenantRepository.GetRtAssociationsAsync(session, group.ToRtEntityId(),
                RtAssociationExtendedQueryOptions.Create(GraphDirections.Outbound,
                    roleId: IdentityAssociationConstants.AssignedRoleId));
            foreach (var edge in roleEdges.Items)
            {
                var role = await tenantRepository.GetRtEntityByRtIdAsync<RtRole>(session, edge.TargetRtId);
                if (role == null || !IsExcluded(role))
                {
                    continue;
                }

                updates.Add(AssociationUpdateInfo.CreateDelete(group.ToRtEntityId(),
                    new RtEntityId(roleCkTypeId, edge.TargetRtId), IdentityAssociationConstants.AssignedRoleId));
                removed.Add(role.Name ?? role.NormalizedName ?? edge.TargetRtId.ToString());
            }
        }

        if (updates.Count > 0 && !reportOnly)
        {
            var opResult = new OperationResult();
            await tenantRepository.ApplyChangesAsync(session, updates, opResult);
            if (opResult.HasErrors || opResult.HasFatalErrors)
            {
                throw new InvalidOperationException(
                    $"Failed to remove roles [{string.Join(",", removed)}] from {CommonConstants.TenantOwnersGroup}: " +
                    string.Join("; ", opResult.GetMessages()));
            }
        }

        return removed.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }
}

/// <summary>
///     The roles the migration 9→10 may give the group <c>TenantOwners</c> (AB#10572, Tyr criterion 4): exactly the
///     <c>AssignedRole</c> edges the System.Identity.Bootstrap seed gives the group (seed-data/groups.yaml), never "every
///     role of the tenant", so a role added later (AiBudgetAdmin, ClientProvisioning, any future role) never lands in
///     TenantOwners through it. <c>SecretManagement</c> is deliberately not in the set: only its own one-time step
///     <c>TenantOwnersSecretManagementGrant</c> (AB#8161) adds it, and that step respects an administrator's later removal
///     (run-once marker), which a late migration run would undo. A unit test keeps this set equal to the seed.
/// </summary>
public static class TenantOwnersSeedRoles
{
    /// <summary>Blueprint rtId and well-known name of every role TenantOwners carries by definition.</summary>
    public static readonly IReadOnlyDictionary<string, string> Roles = new Dictionary<string, string>(
        StringComparer.OrdinalIgnoreCase)
    {
        ["660000000000000000000001"] = "TenantManagement",
        ["660000000000000000000002"] = "UserManagement",
        ["660000000000000000000003"] = "CommunicationManagement",
        ["660000000000000000000004"] = "Development",
        ["660000000000000000000005"] = "AdminPanelManagement",
        ["660000000000000000000006"] = "BotManagement",
        ["660000000000000000000007"] = "DashboardManagement",
        ["660000000000000000000008"] = "DashboardViewer",
        ["660000000000000000000009"] = "ReportingManagement",
        ["66000000000000000000000A"] = "ReportingViewer",
        ["66000000000000000000000B"] = "DataModelManagement",
        ["66000000000000000000000C"] = "StreamDataAdmin",
        ["66000000000000000000000D"] = "StreamDataWriter",
        ["66000000000000000000000E"] = "StreamDataReader",
        ["660000000000000000000061"] = "FileManagement",
        ["660000000000000000000062"] = "FileViewer",
        ["660000000000000000000065"] = "WorkloadDeployment"
    };

    private static readonly HashSet<string> Names = new(Roles.Values, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    ///     <c>true</c> when the role is one TenantOwners carries by definition: its rtId is a seed rtId, or (a tenant from
    ///     before the blueprint seed, whose roles carry other rtIds) its name is one of their names. An excluded role
    ///     (<see cref="TenantOwnersExcludedRoles" />) never is.
    /// </summary>
    public static bool IsSeedRole(RtRole role)
    {
        ArgumentNullException.ThrowIfNull(role);
        if (TenantOwnersExcludedRoles.IsExcluded(role))
        {
            return false;
        }

        return Roles.ContainsKey(role.RtId.ToString()) ||
               (!string.IsNullOrWhiteSpace(role.Name) && Names.Contains(role.Name.Trim()));
    }
}
