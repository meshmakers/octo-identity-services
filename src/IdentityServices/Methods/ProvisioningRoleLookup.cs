using Microsoft.AspNetCore.Identity;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace Meshmakers.Octo.Backend.IdentityServices.Methods;

/// <summary>
///     The role lookup of the client provisioning path (AB#10818, decision F5a): reads the roles that carry one name
///     <b>without the caller's data permission</b>, because a holder of <c>ClientProvisioning</c> cannot read roles under
///     Enforce. Called only with a name that <see cref="ClientProvisioningRules.CheckRoleAssignment" /> found on the
///     configured allow list; it reads nothing else and writes nothing.
/// </summary>
internal interface IProvisioningRoleLookup
{
    /// <summary>Every role whose <c>Name</c> or <c>NormalizedName</c> is <paramref name="allowedRoleName" /> (case-insensitive).</summary>
    Task<IReadOnlyList<RtRole>> FindRolesAsync(string allowedRoleName, CancellationToken cancellationToken);
}

/// <inheritdoc />
internal sealed class ProvisioningRoleLookup(RoleManager<RtRole> roleManager) : IProvisioningRoleLookup
{
    public async Task<IReadOnlyList<RtRole>> FindRolesAsync(string allowedRoleName, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var normalized = roleManager.NormalizeKey(allowedRoleName);
        if (roleManager.SupportsQueryableRoles)
        {
            // Every role of the name, so an ambiguous name is refused instead of assigning whichever role comes first. The
            // role store's queryable does not translate attribute filters, so the roles are filtered in memory, as the
            // role change guard does (RoleChangeGuard.TenantRoles).
            return roleManager.Roles.AsEnumerable()
                .Where(r => string.Equals(r.NormalizedName, normalized, StringComparison.Ordinal) ||
                            string.Equals(r.Name, allowedRoleName, StringComparison.OrdinalIgnoreCase))
                .ToList();
        }

        return await roleManager.FindByNameAsync(allowedRoleName).ConfigureAwait(false) is { } role ? [role] : [];
    }
}
