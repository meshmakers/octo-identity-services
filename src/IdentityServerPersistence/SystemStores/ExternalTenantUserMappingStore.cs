using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Microsoft.Extensions.Logging;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace IdentityServerPersistence.SystemStores;

public class ExternalTenantUserMappingStore(
    IMultiTenancyResolverService multiTenancyResolverService,
    ILogger<ExternalTenantUserMappingStore>? logger = null) : IExternalTenantUserMappingStore
{
    // The store is scoped (one per request): the WARN for a duplicate set is logged once per request (AB#6975).
    private readonly ExternalTenantUserMappingLookup.DuplicateWarningGate _warningGate = new();

    // Resolve lazily to ensure correct tenant context (see GroupStore for explanation)
    private ITenantRepository GetRepository() => multiTenancyResolverService.GetTenantRepository();

    public Task<RtExternalTenantUserMapping?> FindBySourceUserAsync(
        string sourceTenantId, string sourceUserId) =>
        // Tolerates duplicates (oldest mapping wins, WARN) instead of throwing (AB#6975).
        ExternalTenantUserMappingLookup.FindOldestAsync(GetRepository(), sourceTenantId, sourceUserId, logger, _warningGate);

    public async Task<IEnumerable<RtExternalTenantUserMapping>> GetAllAsync(
        int? skip = null, int? take = null)
    {
        var session = await GetRepository().GetSessionAsync();
        session.StartTransaction();

        var queryOptions = RtEntityQueryOptions.Create();
        var result = await GetRepository()
            .GetRtEntitiesByTypeAsync<RtExternalTenantUserMapping>(session, queryOptions, skip, take);
        await session.CommitTransactionAsync();

        return result.Items;
    }

    public async Task<IEnumerable<RtExternalTenantUserMapping>> GetBySourceTenantAsync(
        string sourceTenantId)
    {
        var session = await GetRepository().GetSessionAsync();
        session.StartTransaction();

        var queryOptions = RtEntityQueryOptions.Create()
            .FieldEquals(nameof(RtExternalTenantUserMapping.SourceTenantId), sourceTenantId);

        var result = await GetRepository()
            .GetRtEntitiesByTypeAsync<RtExternalTenantUserMapping>(session, queryOptions);
        await session.CommitTransactionAsync();

        return result.Items;
    }

    public async Task<IReadOnlyList<RtExternalTenantUserMapping>> FindBySourceUserNamesAsync(
        IReadOnlyCollection<(string SourceTenantId, string SourceUserName)> sourceIdentities)
    {
        if (sourceIdentities.Count == 0)
        {
            return [];
        }

        var session = await GetRepository().GetSessionAsync();
        session.StartTransaction();

        // One query per distinct source tenant (an indexed field); the name filter runs in memory
        // because user names compare case-insensitively and a tenant holds few mappings per source.
        var matches = new List<RtExternalTenantUserMapping>();
        foreach (var tenantGroup in sourceIdentities.GroupBy(
                     s => s.SourceTenantId, StringComparer.OrdinalIgnoreCase))
        {
            var userNames = tenantGroup
                .Select(s => s.SourceUserName)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            var queryOptions = RtEntityQueryOptions.Create()
                .FieldEquals(nameof(RtExternalTenantUserMapping.SourceTenantId), tenantGroup.Key);
            var result = await GetRepository()
                .GetRtEntitiesByTypeAsync<RtExternalTenantUserMapping>(session, queryOptions);

            matches.AddRange(result.Items.Where(m =>
                m.SourceUserName != null && userNames.Contains(m.SourceUserName)));
        }

        await session.CommitTransactionAsync();
        return matches;
    }

    public async Task<IReadOnlyList<RtExternalTenantUserMapping>> FindBySourceUserIdsAsync(
        IReadOnlyCollection<(string SourceTenantId, string SourceUserId)> sourceIdentities)
    {
        if (sourceIdentities.Count == 0)
        {
            return [];
        }

        var session = await GetRepository().GetSessionAsync();
        session.StartTransaction();

        var matches = new List<RtExternalTenantUserMapping>();
        foreach (var tenantGroup in sourceIdentities.GroupBy(
                     identity => identity.SourceTenantId, StringComparer.OrdinalIgnoreCase))
        {
            var userIds = tenantGroup.Select(identity => identity.SourceUserId).ToHashSet(StringComparer.Ordinal);

            var queryOptions = RtEntityQueryOptions.Create()
                .FieldEquals(nameof(RtExternalTenantUserMapping.SourceTenantId), tenantGroup.Key);
            var result = await GetRepository()
                .GetRtEntitiesByTypeAsync<RtExternalTenantUserMapping>(session, queryOptions);

            matches.AddRange(result.Items.Where(mapping =>
                mapping.SourceUserId != null && userIds.Contains(mapping.SourceUserId)));
        }

        await session.CommitTransactionAsync();
        return matches;
    }

    public async Task StoreAsync(RtExternalTenantUserMapping mapping)
    {
        var session = await GetRepository().GetSessionAsync();
        session.StartTransaction();

        var existing = await GetRepository()
            .GetRtEntityByRtIdAsync<RtExternalTenantUserMapping>(session, mapping.RtId);
        if (existing == null)
        {
            await GetRepository().InsertOneRtEntityAsync(session, mapping);
        }
        else
        {
            await GetRepository().ReplaceOneRtEntityByIdAsync(session, mapping.RtId, mapping);
        }

        await session.CommitTransactionAsync();
    }

    public async Task InsertWithGroupsAsync(RtExternalTenantUserMapping mapping, IReadOnlyCollection<RtGroup> groups)
    {
        var repository = GetRepository();
        var session = await repository.GetSessionAsync();
        session.StartTransaction();

        await repository.InsertOneRtEntityAsync(session, mapping);
        if (groups.Count > 0)
        {
            var updates = groups
                .Select(group => AssociationUpdateInfo.CreateInsert(group.ToRtEntityId(), mapping.ToRtEntityId(),
                    IdentityAssociationConstants.GroupMemberId))
                .ToList();
            await repository.ApplyChangesAsync(session, updates, new OperationResult());
        }

        await session.CommitTransactionAsync();
    }

    public async Task RemoveAsync(OctoObjectId rtId)
    {
        var session = await GetRepository().GetSessionAsync();
        session.StartTransaction();

        await GetRepository()
            .DeleteOneRtEntityByRtIdAsync<RtExternalTenantUserMapping>(session, rtId, DeleteOptions.Erase);

        await session.CommitTransactionAsync();
    }

    public async Task<RtExternalTenantUserMapping?> GetByIdAsync(OctoObjectId rtId)
    {
        var session = await GetRepository().GetSessionAsync();
        session.StartTransaction();

        var result = await GetRepository()
            .GetRtEntityByRtIdAsync<RtExternalTenantUserMapping>(session, rtId);
        await session.CommitTransactionAsync();

        return result;
    }
}
