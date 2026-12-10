using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Services.Infrastructure.Migrations;
using Microsoft.Extensions.Logging;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace IdentityServerPersistence.Services.Migrations;

/// <summary>
///     Migration 23→24: lower-cases (and trims) <c>ChildTenantId</c> and <c>ParentTenantId</c> of every
///     <c>System.Identity/ClientMirror</c> tracking row of the tenant, the form the mirror service writes and looks up since
///     then (<see cref="ClientMirrorProvisioningService.NormalizeTenantId" />). The MongoDB <c>Equals</c> filter is
///     case-sensitive, so a row stored as <c>MVSA-D</c> could not be removed, rotated or cleaned up on tenant delete with
///     <c>mvsa-d</c> before.
/// </summary>
/// <remarks>
///     <para>
///         Rows that collide after the change (same parent client and child) are merged into one: the row with the highest
///         <c>SecretHashVersion</c>, then the newest <c>ProvisionedAt</c>, then the lowest rtId stays; the others are erased
///         before it is rewritten, so the unique index never sees two rows of the pair. The mirror role tracking of the kept
///         row stays as it is; the next role reconciliation converges it.
///     </para>
///     <para>
///         Idempotent: a second run finds every row normalized and changes nothing. It logs the number of changed and
///         merged rows. The migration runs per tenant (tenant setup); a row that cannot be written is logged and counted
///         and does not stop the other rows; a tenant whose rows cannot be read fails like every other migration, which
///         does not touch the other tenants.
///     </para>
/// </remarks>
[Migration(23, 24, IdentityServiceConstants.IdentityMigrationVersionKey,
    "Normalize the tenant ids of client mirror tracking rows (trim, lower-case) and merge duplicates")]
// ReSharper disable once UnusedType.Global
internal class ClientMirrorTenantIdMigration(ILogger<ClientMirrorTenantIdMigration> logger) : IMigration
{
    public async Task<MigrationResult> MigrateAsync(IOctoAdminSession adminSession, ITenantContext tenantContext)
    {
        List<RtClientMirror> rows;
        ITenantRepository repository;
        try
        {
            repository = tenantContext.GetTenantRepositoryAsAdmin();
            using var readSession = await repository.GetSessionAsync();
            rows = (await repository.GetRtEntitiesByTypeAsync<RtClientMirror>(readSession,
                RtEntityQueryOptions.Create())).Items.ToList();
        }
        catch (Exception e)
        {
            logger.LogError(e, "Failed to read the client mirror tracking rows of tenant {TenantId}",
                tenantContext.TenantId);
            return MigrationResult.Failure($"Failed to read the client mirror tracking rows: {e.Message}");
        }

        var result = await NormalizeAsync(repository, rows, tenantContext.TenantId);
        logger.LogInformation(
            "Client mirror tenant id normalization for tenant {TenantId}: {Changed} row(s) changed, {Merged} row(s) merged, {Failed} row(s) failed",
            tenantContext.TenantId, result.Changed, result.Merged, result.Failed);
        return MigrationResult.Success();
    }

    /// <summary>Counts of one run (for the log and the tests).</summary>
    internal sealed record NormalizeResult(int Changed, int Merged, int Failed);

    /// <summary>Normalizes and merges the given tracking rows of one tenant.</summary>
    internal async Task<NormalizeResult> NormalizeAsync(ITenantRepository repository,
        IReadOnlyList<RtClientMirror> rows, string tenantId)
    {
        int changed = 0, merged = 0, failed = 0;
        var groups = rows
            .Where(r => !string.IsNullOrWhiteSpace(r.ParentClientId) && !string.IsNullOrWhiteSpace(r.ChildTenantId))
            .GroupBy(r => (r.ParentClientId, Child: ClientMirrorProvisioningService.NormalizeTenantId(r.ChildTenantId)));
        foreach (var group in groups)
        {
            var ordered = group
                .OrderByDescending(r => r.SecretHashVersion)
                .ThenByDescending(r => r.ProvisionedAt)
                .ThenBy(r => r.RtId)
                .ToList();
            var keep = ordered[0];
            try
            {
                using var session = await repository.GetSessionAsync();
                foreach (var duplicate in ordered.Skip(1))
                {
                    try
                    {
                        await repository.DeleteOneRtEntityByRtIdAsync<RtClientMirror>(session, duplicate.RtId,
                            DeleteOptions.Erase);
                    }
                    catch (EntityNotFoundException)
                    {
                        // Erased by another replica's run of this migration: merged as intended.
                    }

                    merged++;
                }

                var child = group.Key.Child;
                var parent = string.IsNullOrWhiteSpace(keep.ParentTenantId)
                    ? keep.ParentTenantId
                    : ClientMirrorProvisioningService.NormalizeTenantId(keep.ParentTenantId);
                if (string.Equals(keep.ChildTenantId, child, StringComparison.Ordinal) &&
                    string.Equals(keep.ParentTenantId, parent, StringComparison.Ordinal))
                {
                    continue;
                }

                keep.ChildTenantId = child;
                keep.ParentTenantId = parent;
                await repository.ReplaceOneRtEntityByIdAsync(session, keep.RtId, keep, keep.RtVersion);
                changed++;
            }
            catch (Exception e)
            {
                failed++;
                logger.LogError(e,
                    "Failed to normalize the client mirror tracking row of clientId='{ClientId}' child='{ChildTenantId}' in tenant {TenantId}",
                    keep.ParentClientId, keep.ChildTenantId, tenantId);
            }
        }

        return new NormalizeResult(changed, merged, failed);
    }
}
