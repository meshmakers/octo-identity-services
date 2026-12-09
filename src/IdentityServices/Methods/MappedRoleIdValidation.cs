using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Methods;
using Meshmakers.Octo.Services.Methods;
using Microsoft.AspNetCore.Identity;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace Meshmakers.Octo.Backend.IdentityServices.Methods;

/// <summary>
///     The mapped role ids of an external tenant user mapping name roles of the tenant, or the write fails closed with
///     <c>METHOD_VALIDATION_FAILED</c> on <c>roleIds</c> and nothing is stored, as admin provisioning does: a role name, a
///     malformed id or an unknown id is no grant the role change guard can judge, and an id unknown today could name a role
///     tomorrow.
/// </summary>
internal static class MappedRoleIdValidation
{
    public const string RoleIdsField = "roleIds";

    public static async Task<CkMethodFailure?> RefuseRoleIdsThatNameNoRoleAsync(IServiceProvider services,
        IEnumerable<string>? roleIds)
    {
        var roleManager = services.GetRequiredService<RoleManager<RtRole>>();
        foreach (var roleId in roleIds ?? [])
        {
            var namedRole = await roleManager.FindByIdAsync(roleId ?? string.Empty).ConfigureAwait(false);
            if (namedRole == null)
            {
                return CrossTenantMethodSupport.ValidationFailed(RoleIdsField);
            }
        }

        return null;
    }
}
