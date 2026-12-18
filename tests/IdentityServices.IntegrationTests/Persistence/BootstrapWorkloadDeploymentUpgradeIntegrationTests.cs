using FluentAssertions;
using IdentityServerPersistence;
using IdentityServices.IntegrationTests.Fixtures;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.Exchange;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Persistence;

/// <summary>
///     <c>System.Identity.Bootstrap</c> 1.14.0 seeds the narrow CD role <c>WorkloadDeployment</c>
///     (660…65) and assigns it to the group TenantOwners, against a real MongoDB (Testcontainers).
///     <para>
///         A fresh tenant gets the seed directly. An upgraded tenant is built from the FROZEN seed files of 1.13.0
///         (<c>BootstrapSnapshots/1.13.0/</c>, taken from git), filled with tenant data - role assignments of users, groups
///         and clients, and the runtime state of a role (<c>SubjectIds</c>, <c>RoleClaims</c>) - and upgraded the way the
///         blueprint apply does it: the shipped seed files imported with the Upsert strategy, then the identity setup.
///     </para>
///     Invariant: the upgrade adds exactly the role and its TenantOwners edge and loses nothing.
/// </summary>
public class BootstrapWorkloadDeploymentUpgradeIntegrationTests : IClassFixture<IdentityServicesFixture>
{
    private static readonly OctoObjectId WorkloadDeploymentRtId = new("660000000000000000000065");
    private static readonly OctoObjectId TenantReaderRtId = new("660000000000000000000066");
    private static readonly OctoObjectId CommunicationManagementRtId = new("660000000000000000000003");
    private static readonly OctoObjectId TenantOwnersRtId = new("660000000000000000000040");

    private static readonly string[] SeedFiles = ["roles.yaml", "groups.yaml", "data-permissions.yaml"];

    private readonly IdentityServicesFixture _fixture;

    public BootstrapWorkloadDeploymentUpgradeIntegrationTests(IdentityServicesFixture fixture,
        ITestOutputHelper outputHelper)
    {
        _fixture = fixture;
        _fixture.OutputHelper = outputHelper;
    }

    [Fact]
    public async Task AFreshTenant_HoldsTheRole_AndTenantOwnersHoldsIt()
    {
        // AB#9629: own tenant - a fresh tenant: the seed import into a new tenant is the subject.
        var (_, repo) = await CreateTenantAsync();

        await ImportSeedsAsync(repo, SeedPath());

        var role = await GetRoleAsync(repo, WorkloadDeploymentRtId);
        role.Should().NotBeNull();
        role!.Name.Should().Be("WorkloadDeployment");
        role.NormalizedName.Should().Be("WORKLOADDEPLOYMENT");
        role.RtWellKnownName.Should().Be("WorkloadDeployment");
        (await HasRoleAsync(repo, Group(TenantOwnersRtId), WorkloadDeploymentRtId)).Should().BeTrue();
    }

    [Fact]
    public async Task UpgradeFrom1_13_0_AddsExactlyTheRoleAndItsTenantOwnersEdge_AndLosesNothing()
    {
        // AB#9629: own tenant - built from the frozen 1.13.0 seed and upgraded; asserts that nothing in the whole
        // tenant is lost.
        var (tenantContext, repo) = await CreateTenantAsync();

        // --- the tenant as it is on 1.13.0 ---------------------------------------------------------------
        await ImportSeedsAsync(repo, SnapshotPath("1.13.0"));
        (await GetRoleAsync(repo, WorkloadDeploymentRtId)).Should().BeNull("1.13.0 has no WorkloadDeployment");

        var commUser = await InsertUserAsync(repo, "comm");
        var owner = await InsertUserAsync(repo, "owner");
        var cdClient = await InsertClientAsync(repo, "ci-deploy-");
        await LinkAsync(repo, User(commUser), Role(CommunicationManagementRtId), IdentityAssociationConstants.AssignedRoleId);
        await LinkAsync(repo, Client(cdClient), Role(CommunicationManagementRtId), IdentityAssociationConstants.AssignedRoleId);
        await LinkAsync(repo, Group(TenantOwnersRtId), User(owner), IdentityAssociationConstants.GroupMemberId);

        // Runtime state the role manager wrote on a seeded role (SeedOwned / isRuntimeState): it must survive the re-import.
        await SetRuntimeStateAsync(repo, CommunicationManagementRtId);
        await _fixture.GetService<IDefaultConfigurationCreatorService>().SetupAsync(tenantContext.TenantId);
        var before = await CaptureAsync(repo);

        // --- the upgrade: blueprint 1.14.0 seed import + identity setup --------------------------------------
        await ImportSeedsAsync(repo, SeedPath());
        await _fixture.GetService<IDefaultConfigurationCreatorService>().SetupAsync(tenantContext.TenantId);
        var after = await CaptureAsync(repo);

        using (new FluentAssertions.Execution.AssertionScope())
        {
            before.Entities.Except(after.Entities).Should().BeEmpty("no entity may disappear in the upgrade");
            before.Edges.Except(after.Edges).Should().BeEmpty("no role, group or permission edge may disappear");
            // The current seed also carries the later read-only role TenantReader (1.16.0) and its TenantOwners edge.
            after.Entities.Except(before.Entities).Should().BeEquivalentTo(
                $"{nameof(RtRole)}:{WorkloadDeploymentRtId}", $"{nameof(RtRole)}:{TenantReaderRtId}");
            after.Edges.Except(before.Edges).Should().BeEquivalentTo(
                Edge(Group(TenantOwnersRtId), WorkloadDeploymentRtId), Edge(Group(TenantOwnersRtId), TenantReaderRtId));

            var communicationManagement = await GetRoleAsync(repo, CommunicationManagementRtId);
            communicationManagement!.SubjectIds.Should().Contain("subject-kept-on-reimport");
            communicationManagement.Claims.Should().ContainSingle(c => c.ClaimType == "kept" && c.ClaimValue == "yes");
            (await HasRoleAsync(repo, Client(cdClient), WorkloadDeploymentRtId)).Should().BeFalse(
                "nobody gets the role directly; it reaches a CD client only through its mirror list");
        }

        // A second identity start / tenant update changes nothing.
        await ImportSeedsAsync(repo, SeedPath());
        await _fixture.GetService<IDefaultConfigurationCreatorService>().SetupAsync(tenantContext.TenantId);
        var again = await CaptureAsync(repo);
        again.Entities.Should().BeEquivalentTo(after.Entities);
        again.Edges.Should().BeEquivalentTo(after.Edges);
    }

    // ---------- seeds ----------

    private async Task ImportSeedsAsync(ITenantRepository repo, string directory)
    {
        // The blueprint applies all seed files as ONE import; file by file needs two passes for the same result
        // (an association may point at an entity of a later file).
        var import = _fixture.GetService<IImportRtModelCommand>();
        for (var pass = 0; pass < 2; pass++)
        {
            foreach (var file in SeedFiles)
            {
                var yaml = await File.ReadAllTextAsync(Path.Combine(directory, file),
                    TestContext.Current.CancellationToken);
                await import.ImportTextAsync(repo, yaml, ImportStrategy.Upsert);
            }
        }
    }

    private static string SnapshotPath(string version) =>
        FindRepoFile($"tests/IdentityServices.IntegrationTests/BootstrapSnapshots/{version}");

    private static string SeedPath() =>
        FindRepoFile("src/Persistence.IdentityCkModel/Blueprints/System.Identity.Bootstrap/seed-data");

    private static string FindRepoFile(string relativePath)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "Octo.Identity.sln")))
        {
            dir = dir.Parent;
        }

        return dir == null
            ? throw new FileNotFoundException("Octo.Identity.sln not found above the test binaries.")
            : Path.Combine(dir.FullName, relativePath);
    }

    // ---------- state ----------

    private sealed record TenantState(HashSet<string> Entities, HashSet<string> Edges);

    private static async Task<TenantState> CaptureAsync(ITenantRepository repo)
    {
        var entities = new HashSet<string>();
        var edges = new HashSet<string>();

        async Task CollectAsync<T>(Func<T, OctoObjectId> rtId) where T : RtEntity, new()
        {
            using var session = await repo.GetSessionAsync();
            session.StartTransaction();
            var all = await repo.GetRtEntitiesByTypeAsync<T>(session, RtEntityQueryOptions.Create());
            foreach (var entity in all.Items)
            {
                var id = new RtEntityId(RtEntityExtensions.GetRtCkTypeId<T>(), rtId(entity));
                entities.Add($"{typeof(T).Name}:{rtId(entity)}");
                var outbound = await repo.GetRtAssociationsAsync(session, id,
                    RtAssociationExtendedQueryOptions.Create(GraphDirections.Outbound, 0, 5000));
                foreach (var edge in outbound.Items)
                {
                    edges.Add(Edge(id, edge.TargetRtId, edge.AssociationRoleId?.ToString()));
                }
            }

            await session.CommitTransactionAsync();
        }

        await CollectAsync<RtRole>(e => e.RtId);
        await CollectAsync<RtGroup>(e => e.RtId);
        await CollectAsync<RtUser>(e => e.RtId);
        await CollectAsync<RtClient>(e => e.RtId);
        await CollectAsync<RtDataPermission>(e => e.RtId);
        await CollectAsync<RtDataPolicy>(e => e.RtId);
        return new TenantState(entities, edges);
    }

    /// <summary>Edge key: <c>origin|role|target</c>; the role defaults to AssignedRole.</summary>
    private static string Edge(RtEntityId origin, OctoObjectId target, string? role = null) =>
        $"{(origin.CkTypeId.ToString() ?? string.Empty).Split('/').Last()}:{origin.RtId}|{role ?? IdentityAssociationConstants.AssignedRoleId.ToString()}|{target}";

    private static async Task<RtRole?> GetRoleAsync(ITenantRepository repo, OctoObjectId rtId)
    {
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        var role = await repo.GetRtEntityByRtIdAsync<RtRole>(session, rtId);
        await session.CommitTransactionAsync();
        return role;
    }

    private static async Task SetRuntimeStateAsync(ITenantRepository repo, OctoObjectId roleRtId)
    {
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        var role = (await repo.GetRtEntityByRtIdAsync<RtRole>(session, roleRtId))!;
        role.SubjectIds ??= new AttributeStringValueList();
        role.SubjectIds.Add("subject-kept-on-reimport");
        role.Claims ??= new AttributeRecordValueList<RtRoleClaimRecord>();
        role.Claims.Add(new RtRoleClaimRecord { ClaimType = "kept", ClaimValue = "yes" });
        await repo.ReplaceOneRtEntityByIdAsync(session, role.RtId, role);
        await session.CommitTransactionAsync();
    }

    // ---------- tenant plumbing (as BootstrapUpgradeToSecretLineIntegrationTests) ----------

    private async Task<(ITenantContext TenantContext, ITenantRepository Repo)> CreateTenantAsync()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        var setup = _fixture.GetService<IDefaultConfigurationCreatorService>();
        await setup.SetupAsync(systemContext.TenantId);

        var tenantId = $"bswd-{Guid.NewGuid():N}"[..24];
        using (var session = await systemContext.GetAdminSessionAsync())
        {
            session.StartTransaction();
            await systemContext.CreateChildTenantAsync(session, tenantId, tenantId);
            await session.CommitTransactionAsync();
        }

        await setup.SetupAsync(tenantId);
        var tenantContext = await systemContext.GetChildTenantContextAsync(tenantId);
        return (tenantContext, tenantContext.GetTenantRepositoryAsAdmin());
    }

    private static RtEntityId User(OctoObjectId id) => new(RtEntityExtensions.GetRtCkTypeId<RtUser>(), id);
    private static RtEntityId Group(OctoObjectId id) => new(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), id);
    private static RtEntityId Role(OctoObjectId id) => new(RtEntityExtensions.GetRtCkTypeId<RtRole>(), id);
    private static RtEntityId Client(OctoObjectId id) => new(RtEntityExtensions.GetRtCkTypeId<RtClient>(), id);

    private static async Task<OctoObjectId> InsertUserAsync(ITenantRepository repo, string prefix)
    {
        var rtId = OctoObjectId.GenerateNewId();
        var userName = $"{prefix}-{Guid.NewGuid():N}";
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.InsertOneRtEntityAsync(session, new RtUser
        {
            RtId = rtId,
            UserName = userName,
            NormalizedUserName = userName.ToUpperInvariant(),
            Email = $"{userName}@example.com",
            NormalizedEmail = $"{userName}@example.com".ToUpperInvariant(),
            SecurityStamp = Guid.NewGuid().ToString()
        });
        await session.CommitTransactionAsync();
        return rtId;
    }

    private static async Task<OctoObjectId> InsertClientAsync(ITenantRepository repo, string prefix)
    {
        var rtId = OctoObjectId.GenerateNewId();
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.InsertOneRtEntityAsync(session, new RtClient
        {
            RtId = rtId,
            Enabled = true,
            ClientId = $"{prefix}{Guid.NewGuid():N}",
            ProtocolType = "oidc",
            RequireClientSecret = true,
            AllowedGrantTypes = new AttributeStringValueList { "client_credentials" },
            AllowedScopes = new AttributeStringValueList { "octo_api" }
        });
        await session.CommitTransactionAsync();
        return rtId;
    }

    private static async Task LinkAsync(
        ITenantRepository repo, RtEntityId origin, RtEntityId target, RtCkId<CkAssociationRoleId> roleId)
    {
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.ApplyChangesAsync(session,
            new[] { AssociationUpdateInfo.CreateInsert(origin, target, roleId) }, new OperationResult());
        await session.CommitTransactionAsync();
    }

    private static async Task<bool> HasRoleAsync(ITenantRepository repo, RtEntityId origin, OctoObjectId roleRtId)
    {
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        var edges = await repo.GetRtAssociationsAsync(session, origin,
            RtAssociationExtendedQueryOptions.Create(GraphDirections.Outbound,
                roleId: IdentityAssociationConstants.AssignedRoleId));
        await session.CommitTransactionAsync();
        return edges.Items.Any(e => e.TargetRtId == roleRtId);
    }
}
