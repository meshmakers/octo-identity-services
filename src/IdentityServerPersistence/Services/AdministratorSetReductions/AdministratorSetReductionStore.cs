using IdentityServerPersistence.SystemStores;
using Meshmakers.Common.Shared;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.ConstructionKit.Models.System.Generated.System.v2;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Microsoft.Extensions.Logging;

namespace IdentityServerPersistence.Services.AdministratorSetReductions;

/// <summary>
///     One reduction of the set of users that effectively hold <c>UserManagement</c> in a tenant: who changed
///     what, which holders lost the role and when. Never a token or a claim value.
/// </summary>
public sealed class AdministratorSetReduction
{
    /// <summary>When the role change guard allowed the reducing change (UTC).</summary>
    public DateTime AtUtc { get; set; }

    /// <summary>The <c>sub</c> of the caller, <c>null</c> for a client-credentials caller.</summary>
    public string? CallerSubject { get; set; }

    /// <summary>The client id of a client-credentials caller, <c>null</c> for a user session.</summary>
    public string? CallerClientId { get; set; }

    /// <summary>The rtIds of the users that held <c>UserManagement</c> before the change and do not afterwards.</summary>
    public List<string> RemovedHolderRtIds { get; set; } = [];

    /// <summary>What was changed, in the words of the guard's log (e.g. <c>group 1234, user member 5678 removed</c>).</summary>
    public string Path { get; set; } = string.Empty;
}

/// <summary>The stored value of the reduction record: the newest reductions, newest last.</summary>
public sealed class AdministratorSetReductions
{
    /// <summary>The newest reductions, oldest first; at most <see cref="AdministratorSetReductionStore.MaxEntries" />.</summary>
    public List<AdministratorSetReduction> Entries { get; set; } = [];
}

/// <summary>
///     The persisted record <c>Identity.AdministratorSetReduced</c> of a tenant: every change the role change
///     guard allowed that shrank the set of user administrators. The sole-administrator self-grant exception reads the
///     newest entry; both sides fail closed (a failed write refuses the reducing change, an unreadable record refuses the
///     exception).
/// </summary>
public interface IAdministratorSetReductionStore
{
    /// <summary>
    ///     The time of the newest reduction stored in <paramref name="repository" />, <c>null</c> when the tenant never had
    ///     one. Throws when the record cannot be read (also when its value cannot be parsed).
    /// </summary>
    Task<DateTime?> GetNewestAsync(ITenantRepository repository);

    /// <summary>Appends <paramref name="reduction" /> in one transaction; throws when it cannot be written.</summary>
    Task AppendAsync(ITenantRepository repository, AdministratorSetReduction reduction);
}

/// <inheritdoc />
/// <remarks>
///     A <c>System/TenantConfiguration</c> row (<see cref="ConfigurationKey" />) like <c>CrossTenantGrantPermissionStore</c>:
///     no CK model change, read and written in one MongoDB transaction, a fixed row id so two first writes collide instead
///     of creating two rows. A row whose value cannot be parsed (e.g. written through the generic runtime API) refuses the
///     exception (<see cref="GetNewestAsync" /> throws), but never blocks a reducing change: the append replaces it with a
///     record that holds only the new reduction and logs a warning, so the exception stays closed for the next 24 h.
/// </remarks>
public sealed class AdministratorSetReductionStore(ILogger<AdministratorSetReductionStore> logger)
    : IAdministratorSetReductionStore
{
    /// <summary>Well-known name of the tenant configuration row.</summary>
    public const string ConfigurationKey = "AdministratorSetReductions";

    /// <summary>How many reductions the row keeps (the newest decides; the rest is history next to the event log).</summary>
    public const int MaxEntries = 50;

    private const int MaxAttempts = 5;

    /// <summary>Runtime id of the row, the same in every tenant database (timestamp part zero).</summary>
    internal static readonly OctoObjectId RowRtId = new("00000000" + Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(ConfigurationKey)), 0, 8)
        .ToLowerInvariant());

    /// <inheritdoc />
    public async Task<DateTime?> GetNewestAsync(ITenantRepository repository)
    {
        using var session = await repository.GetSessionAsync();
        session.StartTransaction();
        var row = await FindRowAsync(repository, session);
        await session.CommitTransactionAsync();

        var stored = Parse(row);
        return stored.Entries.Count == 0 ? null : stored.Entries.Max(e => e.AtUtc);
    }

    /// <inheritdoc />
    public async Task AppendAsync(ITenantRepository repository, AdministratorSetReduction reduction)
    {
        for (var attempt = 1;; attempt++)
        {
            try
            {
                await AppendOnceAsync(repository, reduction);
                return;
            }
            catch (Exception ex) when (attempt < MaxAttempts && IsCollision(ex))
            {
                await Task.Delay(Random.Shared.Next(5, 10 + 15 * attempt));
            }
        }
    }

    private async Task AppendOnceAsync(ITenantRepository repository, AdministratorSetReduction reduction)
    {
        using var session = await repository.GetSessionAsync();
        session.StartTransaction();
        var row = await FindRowAsync(repository, session);
        var stored = ParseForAppend(row, out var replaced);
        if (replaced)
        {
            logger.LogWarning(
                "The tenant configuration {ConfigurationKey} cannot be parsed; it is replaced by a record of the new reduction",
                ConfigurationKey);
        }

        stored.Entries.Add(reduction);
        if (stored.Entries.Count > MaxEntries)
        {
            stored.Entries = stored.Entries.OrderBy(e => e.AtUtc).Skip(stored.Entries.Count - MaxEntries).ToList();
        }

        var value = stored.Serialize();
        if (row == null)
        {
            await repository.InsertOneRtEntityAsync(session,
                new RtTenantConfiguration
                {
                    RtId = RowRtId, RtWellKnownName = ConfigurationKey, ConfigurationValue = value
                });
        }
        else
        {
            row.ConfigurationValue = value;
            await repository.ReplaceOneRtEntityByIdAsync(session, row.RtId, row);
        }

        await session.CommitTransactionAsync();
    }

    /// <summary>The stored reductions; an empty row is none, a row that cannot be parsed throws.</summary>
    internal static AdministratorSetReductions Parse(RtTenantConfiguration? row)
    {
        if (string.IsNullOrEmpty(row?.ConfigurationValue))
        {
            return new AdministratorSetReductions();
        }

        var stored = row.ConfigurationValue.Deserialize<AdministratorSetReductions?>() ??
                     throw new InvalidOperationException($"The tenant configuration '{ConfigurationKey}' is empty JSON.");
        stored.Entries ??= [];
        return stored;
    }

    /// <summary>
    ///     The stored reductions for an append: a row that cannot be parsed is replaced (<paramref name="replaced" />
    ///     <c>true</c>), so a broken row never blocks a change that reduces the administrator set.
    /// </summary>
    internal static AdministratorSetReductions ParseForAppend(RtTenantConfiguration? row, out bool replaced)
    {
        try
        {
            replaced = false;
            return Parse(row);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            replaced = true;
            return new AdministratorSetReductions();
        }
    }

    private static bool IsCollision(Exception exception)
    {
        if (MongoWriteRetry.IsWriteConflict(exception))
        {
            return true;
        }

        for (var ex = exception; ex != null; ex = ex.InnerException)
        {
            switch (ex)
            {
                case DuplicateKeyException:
                case MongoDB.Driver.MongoWriteException
                {
                    WriteError.Category: MongoDB.Driver.ServerErrorCategory.DuplicateKey
                }:
                case MongoDB.Driver.MongoCommandException { Code: 11000 }:
                    return true;
            }
        }

        return false;
    }

    private static async Task<RtTenantConfiguration?> FindRowAsync(ITenantRepository repository,
        Meshmakers.Octo.Runtime.Contracts.IOctoSession session)
    {
        var result = await repository.GetRtEntitiesByTypeAsync<RtTenantConfiguration>(session,
            RtEntityQueryOptions.Create().FieldEquals(nameof(RtTenantConfiguration.RtWellKnownName), ConfigurationKey));
        return result.Items.OrderBy(r => r.RtId).FirstOrDefault();
    }
}
