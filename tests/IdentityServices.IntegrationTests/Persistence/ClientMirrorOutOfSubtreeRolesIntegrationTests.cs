using FluentAssertions;
using IdentityServerPersistence;
using IdentityServerPersistence.Services;
using IdentityServices.IntegrationTests.Fixtures;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Persistence;

/// <summary>
///     Roles of a client mirror whose child left the provider's subtree (or whose subtree cannot be read). Invariant: no
///     role is ever added to or adopted by such a mirror; a managed role the provider's <c>MirrorRoleNames</c> no longer
///     names is removed, by <c>Client.SetMirrorRoles-1</c>, by the sync after a client change and by the reconciliation;
///     a hand-set role stays. Real MongoDB (Testcontainers): the provider is a child tenant of the system tenant, the
///     mirror lives in its child, and the subtree read is controlled through the discovery service.
/// </summary>
public class ClientMirrorOutOfSubtreeRolesIntegrationTests : IClassFixture<IdentityServicesFixture>
{
    private const string Deploy = "CommunicationManagement";
    private const string Viewer = "DashboardViewer";
    private const string Bot = "BotManagement";
    private static readonly string[] SeedRoles = [Deploy, Viewer, Bot];

    private readonly IdentityServicesFixture _fixture;
    private readonly ITenantDiscoveryService _discovery = Substitute.For<ITenantDiscoveryService>();

    public ClientMirrorOutOfSubtreeRolesIntegrationTests(IdentityServicesFixture fixture, ITestOutputHelper outputHelper)
    {
        _fixture = fixture;
        _fixture.OutputHelper = outputHelper;
    }

    public static TheoryData<string, string> PathsAndSubtrees()
    {
        var data = new TheoryData<string, string>();
        foreach (var path in new[] { "set-roles", "sync", "reconcile" })
        {
            foreach (var subtree in new[] { "outside", "unknown-null", "unknown-throws" })
            {
                data.Add(path, subtree);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(PathsAndSubtrees))]
    public async Task AManagedRoleTheListNoLongerNames_IsRemoved_ANewlyListedRoleIsNotAdded_AHandSetRoleStays(
        string path, string subtree)
    {
        var (system, service, provider, child, clientId) = await ArrangeMirrorWithManagedRoleAsync();
        await AddEdgeAsync(system, child, clientId, Bot); // set by hand in the child
        LeaveTheSubtree(provider, subtree);

        // The provider replaces Deploy by Viewer.
        switch (path)
        {
            case "set-roles":
                var result = await service.SetMirrorRolesAsync(provider, clientId, [Viewer], dryRun: false, Ct);
                var tenant = result!.Tenants.Single(t => t.ChildTenantId == child);
                tenant.Outcome.Should().Be(MirrorRoleOutcome.Applied);
                tenant.Removed.Should().Equal(Deploy);
                tenant.Added.Should().BeEmpty();
                tenant.Adopted.Should().BeEmpty();
                break;
            case "sync":
                var stored = await StoreListAsync(system, provider, clientId, Viewer);
                (await service.SyncMirrorsForClientAsync(provider, stored)).MirrorsSkipped.Should().Be(1);
                break;
            default:
                await StoreListAsync(system, provider, clientId, Viewer);
                await service.ReconcileMirrorsAsync(provider, Ct);
                break;
        }

        (await MirrorRolesAsync(system, child, clientId)).Should().BeEquivalentTo([Bot],
            "the managed role is revoked, the newly listed one is not granted outside the subtree, the hand grant stays");
        (await TrackingRowAsync(system, provider, clientId, child))!.ManagedRoleNames.Should().BeNullOrEmpty();
    }

    [Theory]
    [InlineData("outside")]
    [InlineData("unknown-null")]
    [InlineData("unknown-throws")]
    public async Task AListedRoleTheMirrorLacksOrHoldsByHand_IsNeitherAddedNorAdopted_OnAnyPath(string subtree)
    {
        var (system, service, provider, child, clientId) = await ArrangeMirrorWithManagedRoleAsync();
        await AddEdgeAsync(system, child, clientId, Bot); // a hand grant the provider now lists
        LeaveTheSubtree(provider, subtree);
        var rowBefore = (await TrackingRowAsync(system, provider, clientId, child))!;

        var result = await service.SetMirrorRolesAsync(provider, clientId, [Deploy, Viewer, Bot], dryRun: false, Ct);
        var stored = await StoreListAsync(system, provider, clientId, Deploy, Viewer, Bot);
        await service.SyncMirrorsForClientAsync(provider, stored);
        await service.ReconcileMirrorsAsync(provider, Ct);

        result!.Tenants.Single(t => t.ChildTenantId == child).Outcome.Should().Be(MirrorRoleOutcome.Skipped);
        (await MirrorRolesAsync(system, child, clientId)).Should().BeEquivalentTo([Deploy, Bot]);
        var rowAfter = (await TrackingRowAsync(system, provider, clientId, child))!;
        rowAfter.ManagedRoleNames.Should().BeEquivalentTo([Deploy], "the hand grant of Bot is not adopted");
        rowAfter.RtVersion.Should().Be(rowBefore.RtVersion, "nothing had to be written");
    }

    // ---------- helpers ----------

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    ///     Provider P (child of the system tenant) with a confidential client listing <see cref="Deploy" />, mirrored into
    ///     P's child C while C is inside P's subtree, so the mirror holds Deploy as a managed role. P and C are built once
    ///     per class (AB#9629); the assertions read only the test's own client, its mirror and its tracking row.
    /// </summary>
    private async Task<(ISystemContext System, ClientMirrorProvisioningService Service, string Provider, string Child,
        string ClientId)> ArrangeMirrorWithManagedRoleAsync()
    {
        await _fixture.InitializeAsync();
        var system = _fixture.GetSystemContext();
        await _fixture.EnsureSystemTenantSetUpAsync();
        var service = new ClientMirrorProvisioningService(NullLogger<ClientMirrorProvisioningService>.Instance, system,
            _discovery);

        // AB#9629: P and C are shared by the tests of this class; each test mirrors a client of its own, and the
        // subtree answer lives in the test's own discovery substitute.
        var (provider, child) = await _fixture.GetOrCreateSharedAsync("out-of-subtree-provider-and-child", async () =>
        {
            var p = await CreateTenantAsync(system, system.TenantId, "mop");
            return (p, await CreateTenantAsync(system, p, "moc"));
        });
        _discovery.GetScopeDescendantsAsync(provider)
            .Returns(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { child });
        var clientId = $"mo-{Guid.NewGuid():N}"[..20];
        await CreateConfidentialClientAsync(system, provider, clientId);
        (await service.SetMirrorRolesAsync(provider, clientId, [Deploy], dryRun: false, Ct)).Should().NotBeNull();
        (await service.ProvisionForChildTenantAsync(provider, child)).Should().NotBeNull();
        (await MirrorRolesAsync(system, child, clientId)).Should().BeEquivalentTo([Deploy],
            "precondition: the mirror got the listed role while inside the subtree");
        (await TrackingRowAsync(system, provider, clientId, child))!.ManagedRoleNames.Should().BeEquivalentTo([Deploy]);
        return (system, service, provider, child, clientId);
    }

    private void LeaveTheSubtree(string provider, string subtree)
    {
        switch (subtree)
        {
            case "outside":
                _discovery.GetScopeDescendantsAsync(provider)
                    .Returns(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "another-child" });
                break;
            case "unknown-null":
                _discovery.GetScopeDescendantsAsync(provider).Returns((IReadOnlySet<string>?)null);
                break;
            default:
                _discovery.GetScopeDescendantsAsync(provider).ThrowsAsync(new TimeoutException("registry unreachable"));
                break;
        }
    }

    private async Task<string> CreateTenantAsync(ISystemContext system, string parentId, string prefix)
    {
        var tenantId = $"{prefix}-{Guid.NewGuid():N}"[..22];
        var parentContext = string.Equals(parentId, system.TenantId, StringComparison.OrdinalIgnoreCase)
            ? system
            : await system.GetChildTenantContextAsync(parentId);
        using (var session = await parentContext.GetAdminSessionAsync())
        {
            session.StartTransaction();
            await parentContext.CreateChildTenantAsync(session, tenantId, tenantId);
            await session.CommitTransactionAsync();
        }

        // First setup imports the identity CK model; then the roles are created and the setup runs again.
        var setup = _fixture.GetService<IDefaultConfigurationCreatorService>();
        await setup.SetupAsync(tenantId);
        await InsertRolesAsync(system, tenantId, SeedRoles);
        await setup.SetupAsync(tenantId);
        return tenantId;
    }

    private static async Task InsertRolesAsync(ISystemContext system, string tenantId, params string[] names)
    {
        var repo = (await system.TryFindTenantRepositoryAsync(tenantId))!;
        using var session = await repo.GetSessionAsync();
        var existing = (await repo.GetRtEntitiesByTypeAsync<RtRole>(session, RtEntityQueryOptions.Create())).Items
            .Select(r => r.NormalizedName).ToHashSet(StringComparer.Ordinal);
        foreach (var name in names.Where(n => !existing.Contains(n.ToUpperInvariant())))
        {
            await repo.InsertOneRtEntityAsync(session, new RtRole
            {
                RtId = OctoObjectId.GenerateNewId(),
                Name = name,
                NormalizedName = name.ToUpperInvariant()
            });
        }
    }

    private static async Task CreateConfidentialClientAsync(ISystemContext system, string tenantId, string clientId)
    {
        var repo = (await system.TryFindTenantRepositoryAsync(tenantId))!;
        using var session = await repo.GetSessionAsync();
        await repo.InsertOneRtEntityAsync(session, new RtClient
        {
            RtId = OctoObjectId.GenerateNewId(),
            Enabled = true,
            ClientId = clientId,
            ProtocolType = "oidc",
            RequireClientSecret = true,
            AllowedGrantTypes = new AttributeStringValueList { "client_credentials" },
            AllowedScopes = new AttributeStringValueList { "octo_api" },
            ClientSecrets = new AttributeRecordValueList<RtSecretRecord>
                { new() { Value = "out-of-subtree-roles-hash", Type = "SharedSecret" } },
            AutoProvisionInChildTenants = true
        });
    }

    /// <summary>Changes the stored list of the original directly, as a client update does, and returns the client.</summary>
    private static async Task<RtClient> StoreListAsync(ISystemContext system, string tenantId, string clientId,
        params string[] roleNames)
    {
        var repo = (await system.TryFindTenantRepositoryAsync(tenantId))!;
        using var session = await repo.GetSessionAsync();
        var client = await ClientAsync(repo, session, clientId);
        client.MirrorRoleNames = new AttributeStringValueList(roleNames.ToList());
        await repo.ReplaceOneRtEntityByIdAsync(session, client.RtId, client, client.RtVersion);
        return await ClientAsync(repo, session, clientId);
    }

    private static async Task<RtClient> ClientAsync(ITenantRepository repo, IOctoSession session, string clientId) =>
        (await repo.GetRtEntitiesByTypeAsync<RtClient>(session, RtEntityQueryOptions.Create()
            .FieldFilter(nameof(RtClient.ClientId), FieldFilterOperator.Equals, clientId))).Items.Single();

    private static async Task<List<string>> MirrorRolesAsync(ISystemContext system, string tenantId, string clientId)
    {
        var repo = (await system.TryFindTenantRepositoryAsync(tenantId))!;
        using var session = await repo.GetSessionAsync();
        var mirror = await ClientAsync(repo, session, clientId);
        var edges = (await repo.GetRtAssociationsAsync(session, mirror.ToRtEntityId(),
            RtAssociationExtendedQueryOptions.Create(GraphDirections.Outbound,
                roleId: IdentityAssociationConstants.AssignedRoleId))).Items.ToList();
        var names = new List<string>();
        foreach (var edge in edges)
        {
            var role = await repo.GetRtEntityByRtIdAsync<RtRole>(session, edge.TargetRtId);
            names.Add(role?.Name ?? edge.TargetRtId.ToString());
        }

        return names;
    }

    private static async Task AddEdgeAsync(ISystemContext system, string tenantId, string clientId, string roleName)
    {
        var repo = (await system.TryFindTenantRepositoryAsync(tenantId))!;
        using var session = await repo.GetSessionAsync();
        var mirror = (await ClientAsync(repo, session, clientId)).ToRtEntityId();
        var role = (await repo.GetRtEntitiesByTypeAsync<RtRole>(session, RtEntityQueryOptions.Create()
                .FieldFilter(nameof(RtRole.NormalizedName), FieldFilterOperator.Equals, roleName.ToUpperInvariant())))
            .Items.Single().ToRtEntityId();
        session.StartTransaction();
        var result = new OperationResult();
        await repo.ApplyChangesAsync(session,
            [AssociationUpdateInfo.CreateInsert(mirror, role, IdentityAssociationConstants.AssignedRoleId)], result);
        result.HasErrors.Should().BeFalse();
        await session.CommitTransactionAsync();
    }

    private static async Task<RtClientMirror?> TrackingRowAsync(ISystemContext system, string providerTenantId,
        string clientId, string childId)
    {
        var repo = (await system.TryFindTenantRepositoryAsync(providerTenantId))!;
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtClientMirror>(session, RtEntityQueryOptions.Create()
                .FieldFilter(nameof(RtClientMirror.ParentClientId), FieldFilterOperator.Equals, clientId)
                .FieldFilter(nameof(RtClientMirror.ChildTenantId), FieldFilterOperator.Equals, childId)))
            .Items.SingleOrDefault();
    }
}
