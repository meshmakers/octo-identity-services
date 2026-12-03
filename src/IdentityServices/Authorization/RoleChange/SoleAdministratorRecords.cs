using IdentityServerPersistence.Services.AdministratorSetReductions;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Meshmakers.Octo.Services.Infrastructure.Services;

namespace Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;

/// <summary>
///     The records of the sole-administrator self-grant exception (AB#10505) for the tenant of the current call: the
///     persisted reduction record <c>Identity.AdministratorSetReduced</c> (mirrored to the tenant event log) and the audit
///     event <c>Identity.RoleSelfGrantSoleAdministrator</c>. Ids and role names only, never a token or a claim value.
/// </summary>
public interface ISoleAdministratorRecords
{
    /// <summary>The current time (UTC); a test clock in the tests.</summary>
    DateTime UtcNow { get; }

    /// <summary>
    ///     The time of the newest reduction of the tenant's user administrator set, <c>null</c> when there was none. Throws
    ///     when the record cannot be read; the caller refuses the exception then.
    /// </summary>
    Task<DateTime?> GetNewestReductionAsync();

    /// <summary>
    ///     Persists a reduction before the reducing change is written. Throws when it cannot be written; the reducing change
    ///     is refused then.
    /// </summary>
    Task RecordReductionAsync(RoleChangeCaller caller, IReadOnlyCollection<string> removedHolderRtIds, string path);

    /// <summary>Writes the audit event of a grant through the exception.</summary>
    Task RecordSelfGrantAsync(RoleChangeCaller caller, IReadOnlyCollection<string> roleNames, string path,
        string? groupOrMappingId);
}

internal sealed class SoleAdministratorRecords(
    IAdministratorSetReductionStore store,
    IMultiTenancyResolverService tenantResolver,
    IIdentityAuditService auditService,
    TimeProvider timeProvider) : ISoleAdministratorRecords
{
    /// <summary>Event name of the persisted reduction record and its mirror in the tenant event log.</summary>
    public const string ReductionEventName = "Identity.AdministratorSetReduced";

    /// <summary>Event name of a grant through the sole-administrator exception.</summary>
    public const string SelfGrantEventName = "Identity.RoleSelfGrantSoleAdministrator";

    public DateTime UtcNow => timeProvider.GetUtcNow().UtcDateTime;

    public Task<DateTime?> GetNewestReductionAsync() => store.GetNewestAsync(tenantResolver.GetTenantRepository());

    public async Task RecordReductionAsync(RoleChangeCaller caller, IReadOnlyCollection<string> removedHolderRtIds,
        string path)
    {
        var reduction = new AdministratorSetReduction
        {
            AtUtc = UtcNow,
            CallerSubject = caller.Subject,
            CallerClientId = caller.Subject == null ? caller.ClientId : null,
            RemovedHolderRtIds = removedHolderRtIds.Order(StringComparer.Ordinal).ToList(),
            Path = path
        };
        // The record decides; it is written first and a failure refuses the change.
        await store.AppendAsync(tenantResolver.GetTenantRepository(), reduction).ConfigureAwait(false);

        var tenantId = tenantResolver.GetTenantId();
        var details = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["tenantId"] = tenantId,
            ["caller"] = CallerText(caller),
            ["removedHolders"] = string.Join(",", reduction.RemovedHolderRtIds),
            ["path"] = path
        };
        await auditService.StoreWarningAsync(tenantId, ReductionEventName,
            $"User administrator set reduced: caller {CallerText(caller)}, removed holders [{details["removedHolders"]}], {path}",
            details).ConfigureAwait(false);
    }

    public Task RecordSelfGrantAsync(RoleChangeCaller caller, IReadOnlyCollection<string> roleNames, string path,
        string? groupOrMappingId)
    {
        var tenantId = tenantResolver.GetTenantId();
        var roles = string.Join(",", roleNames.Order(StringComparer.OrdinalIgnoreCase));
        var details = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["tenantId"] = tenantId,
            ["callerRtId"] = caller.Subject ?? string.Empty,
            ["roles"] = roles,
            ["path"] = path
        };
        if (groupOrMappingId != null)
        {
            details["targetId"] = groupOrMappingId;
        }

        return auditService.StoreWarningAsync(tenantId, SelfGrantEventName,
            $"Self-grant by the sole user administrator: caller {CallerText(caller)}, roles [{roles}], {path}", details);
    }

    private static string CallerText(RoleChangeCaller caller) =>
        caller.Subject != null ? $"subject {caller.Subject}" : $"client {caller.ClientId}";
}
