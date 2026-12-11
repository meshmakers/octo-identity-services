using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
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
///     case-sensitive, so a row stored as <c>TENANT-A</c> could not be removed, rotated or cleaned up on tenant delete with
///     <c>tenant-a</c> before.
/// </summary>
/// <remarks>
///     <para>
///         Rows that collide after the change (same parent client and child) are merged into one: the row with the highest
///         <c>SecretHashVersion</c>, then the newest <c>ProvisionedAt</c>, then the lowest rtId stays; the others are erased
///         only after the merged kept row was written, so a failed write erases nothing; the new spelling is written after
///         the duplicates are gone when one of them holds it (the unique index never sees two rows of the pair). The role tracking of the erased rows is
///         merged into the kept row: <c>DeclinedRoleNames</c> is the union of all rows (a role the child admin removed stays
///         removed), <c>ManagedRoleNames</c> the union minus the declined roles (a managed role of an erased row is still
///         removed when the provider drops it).
///     </para>
///     <para>
///         Idempotent: a second run finds every row normalized and changes nothing. It logs the number of changed and
///         merged rows. The migration runs per tenant (tenant setup); a row that cannot be written is logged and counted
///         (a Warning when any failed), does not stop the other rows and is not retried; a tenant whose rows cannot be read fails like every other migration, which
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
        // A failed row is not retried (the version is still advanced): a failing migration would stop the tenant's setup on
        // every start. The row stays fail-closed, the subtree check compares the normalized form of its child.
        logger.Log(result.Failed > 0 ? LogLevel.Warning : LogLevel.Information,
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
            var duplicates = ordered.Skip(1).ToList();
            try
            {
                using var session = await repository.GetSessionAsync();
                var rolesMerged = duplicates.Count > 0 && MergeRoleTracking(keep, duplicates);
                var child = group.Key.Child;
                var parent = string.IsNullOrWhiteSpace(keep.ParentTenantId)
                    ? keep.ParentTenantId
                    : ClientMirrorProvisioningService.NormalizeTenantId(keep.ParentTenantId);
                var respelled = !string.Equals(keep.ChildTenantId, child, StringComparison.Ordinal) ||
                                !string.Equals(keep.ParentTenantId, parent, StringComparison.Ordinal);
                if (!rolesMerged && !respelled && duplicates.Count == 0)
                {
                    continue;
                }

                // The merged kept row is written before any duplicate is erased, so a failed write loses nothing: the
                // duplicates and their role tracking stay and the next run merges again. The unique index on (client,
                // child) only allows the new spelling once no duplicate holds it any more; in that case the merged role
                // tracking is written first in the old spelling and the spelling after the duplicates are gone.
                var spellingTaken = duplicates.Any(d => string.Equals(d.ChildTenantId, child, StringComparison.Ordinal));
                if (!spellingTaken)
                {
                    keep.ChildTenantId = child;
                    keep.ParentTenantId = parent;
                }

                if (rolesMerged || !spellingTaken && respelled)
                {
                    await repository.ReplaceOneRtEntityByIdAsync(session, keep.RtId, keep, keep.RtVersion);
                }

                foreach (var duplicate in duplicates)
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

                if (spellingTaken && respelled)
                {
                    var stored = await repository.GetRtEntityByRtIdAsync<RtClientMirror>(session, keep.RtId)
                                 ?? throw new InvalidOperationException("The kept tracking row disappeared.");
                    stored.ChildTenantId = child;
                    stored.ParentTenantId = parent;
                    await repository.ReplaceOneRtEntityByIdAsync(session, stored.RtId, stored, stored.RtVersion);
                }

                if (rolesMerged || respelled)
                {
                    changed++;
                }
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

    /// <summary>
    ///     Merges the role tracking of the erased rows into <paramref name="keep" />: declined roles are the union of all rows,
    ///     managed roles the union minus the declined ones. Returns <c>true</c> when <paramref name="keep" /> changed.
    /// </summary>
    internal static bool MergeRoleTracking(RtClientMirror keep, IEnumerable<RtClientMirror> erased)
    {
        var erasedRows = erased.ToList();
        var declined = (keep.DeclinedRoleNames ?? Enumerable.Empty<string>())
            .Concat(erasedRows.SelectMany(r => r.DeclinedRoleNames ?? Enumerable.Empty<string>()))
            .Where(n => !string.IsNullOrEmpty(n))
            .Distinct(StringComparer.Ordinal)
            .ToList();
        var managed = (keep.ManagedRoleNames ?? Enumerable.Empty<string>())
            .Concat(erasedRows.SelectMany(r => r.ManagedRoleNames ?? Enumerable.Empty<string>()))
            .Where(n => !string.IsNullOrEmpty(n) && !declined.Contains(n, StringComparer.Ordinal))
            .Distinct(StringComparer.Ordinal)
            .ToList();
        if (SameSet(declined, keep.DeclinedRoleNames) && SameSet(managed, keep.ManagedRoleNames))
        {
            return false;
        }

        keep.DeclinedRoleNames = new AttributeStringValueList(declined);
        keep.ManagedRoleNames = new AttributeStringValueList(managed);
        return true;
    }

    private static bool SameSet(IReadOnlyCollection<string> left, IEnumerable<string>? right)
    {
        var rightSet = (right ?? Enumerable.Empty<string>()).ToHashSet(StringComparer.Ordinal);
        return left.Count == rightSet.Count && left.All(rightSet.Contains);
    }
}
