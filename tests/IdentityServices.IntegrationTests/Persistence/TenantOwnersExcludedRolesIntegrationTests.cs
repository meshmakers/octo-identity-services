using FluentAssertions;
using IdentityServerPersistence;
using IdentityServerPersistence.Services.Migrations;
using IdentityServerPersistence.Services.TenantOwners;
using IdentityServices.IntegrationTests.Fixtures;
using Meshmakers.Octo.Communication.Contracts;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Persistence;

/// <summary>
///     The group TenantOwners never carries AiBudgetAdmin or ClientProvisioning - neither through the
///     infrastructure migration 9→10 (which runs on every identity replica for a new tenant, possibly after another
///     replica applied the Bootstrap blueprint) nor as left-over data, which every child-tenant setup removes (in the
///     system tenant it is only reported). Real MongoDB (Testcontainers); the fixture registers no blueprint catalog,
///     so roles and the group are materialised in-test at their blueprint rtIds.
/// </summary>
public class TenantOwnersExcludedRolesIntegrationTests : IClassFixture<IdentityServicesFixture>
{
    private static readonly OctoObjectId TenantManagementRtId = new("660000000000000000000001");
    private static readonly OctoObjectId TenantOwnersRtId = new("660000000000000000000040");
    private static readonly OctoObjectId AiBudgetAdminRtId = new("660000000000000000000063");
    private static readonly OctoObjectId ClientProvisioningRtId = new("660000000000000000000064");

    private readonly IdentityServicesFixture _fixture;

    public TenantOwnersExcludedRolesIntegrationTests(IdentityServicesFixture fixture, ITestOutputHelper outputHelper)
    {
        _fixture = fixture;
        _fixture.OutputHelper = outputHelper;
    }

    [Fact]
    public async Task Migration_AfterTheRolesExist_GivesTenantOwnersOnlyTheSeedDefinedRoles()
    {
        // AB#9629: own tenant - the association migration runs over the whole tenant; TenantOwners sits at its fixed
        // blueprint rtId.
        var (tenantContext, repo) = await CreateTenantWithRolesAsync();
        await InsertGroupAsync(repo, TenantOwnersRtId, CommonConstants.TenantOwnersGroup);
        var futureRole = OctoObjectId.GenerateNewId();
        await InsertRoleAsync(repo, futureRole, "SomeFutureRole");

        using (var adminSession = await tenantContext.GetAdminSessionAsync())
        {
            var result = await new IdentityAssociationMigration(NullLogger<IdentityAssociationMigration>.Instance)
                .MigrateAsync(adminSession, tenantContext);
            result.HasError.Should().BeFalse(result.ErrorText);
        }

        var roles = await GroupRoleIdsAsync(repo, TenantOwnersRtId);
        roles.Should().Contain(TenantManagementRtId);
        roles.Should().NotContain([AiBudgetAdminRtId, ClientProvisioningRtId, futureRole],
            "the migration grants only the roles the Bootstrap seed defines for the group ");
    }

    [Fact]
    public async Task Repair_RemovesOnlyTheExcludedRoles_AndASecondRunChangesNothing()
    {
        // AB#9629: own tenant - changes TenantOwners, which a shared tenant's later setup would repair; asserts the
        // whole repair result.
        var (tenantContext, repo) = await CreateTenantWithRolesAsync();
        await InsertGroupAsync(repo, TenantOwnersRtId, CommonConstants.TenantOwnersGroup);
        var other = OctoObjectId.GenerateNewId();
        await InsertGroupAsync(repo, other, "Operators");
        foreach (var role in new[] { TenantManagementRtId, AiBudgetAdminRtId, ClientProvisioningRtId })
        {
            await LinkAsync(repo, TenantOwnersRtId, role);
        }

        await LinkAsync(repo, other, ClientProvisioningRtId);

        var removed = await TenantOwnersExcludedRoles.RepairAsync(tenantContext, NullLogger.Instance);

        removed.Should().BeEquivalentTo(IdentityServiceConstants.AiBudgetAdminRole,
            IdentityServiceConstants.ClientProvisioningRole);
        (await GroupRoleIdsAsync(repo, TenantOwnersRtId)).Should().Equal(TenantManagementRtId);
        (await GroupRoleIdsAsync(repo, other)).Should().Equal([ClientProvisioningRtId],
            "only TenantOwners is repaired; another group keeps what an administrator gave it");
        (await TenantOwnersExcludedRoles.RepairAsync(tenantContext, NullLogger.Instance)).Should().BeEmpty();
    }

    [Fact]
    public async Task TenantSetup_RepairsTenantOwners()
    {
        // AB#9629: own tenant - verifies the tenant setup itself (SetupAsync path), which repairs TenantOwners of the
        // whole tenant.
        var (tenantContext, repo) = await CreateTenantWithRolesAsync();
        await InsertGroupAsync(repo, TenantOwnersRtId, CommonConstants.TenantOwnersGroup);
        await LinkAsync(repo, TenantOwnersRtId, ClientProvisioningRtId);

        await _fixture.GetService<IDefaultConfigurationCreatorService>().SetupAsync(tenantContext.TenantId);

        (await GroupRoleIdsAsync(repo, TenantOwnersRtId)).Should().NotContain(ClientProvisioningRtId);
    }

    [Fact]
    public async Task Repair_ReportOnly_FindsTheEdges_AndWritesNothing()
    {
        // AB#9629: own tenant - changes TenantOwners, which a shared tenant's later setup would repair; asserts the
        // exact report.
        var (tenantContext, repo) = await CreateTenantWithRolesAsync();
        await InsertGroupAsync(repo, TenantOwnersRtId, CommonConstants.TenantOwnersGroup);
        await LinkAsync(repo, TenantOwnersRtId, AiBudgetAdminRtId);

        var found = await TenantOwnersExcludedRoles.RepairAsync(tenantContext, NullLogger.Instance, reportOnly: true);

        found.Should().Equal(IdentityServiceConstants.AiBudgetAdminRole);
        (await GroupRoleIdsAsync(repo, TenantOwnersRtId)).Should().Equal([AiBudgetAdminRtId],
            "the system tenant is only reported, an administrator decides");
    }

    /// <summary>
    ///     The setup of the system tenant only reports a TenantOwners edge to an excluded role and keeps it: removing it
    ///     there is an administrator's decision. The edge is taken off again at the end (shared fixture).
    /// </summary>
    [Fact]
    public async Task SystemTenantSetup_ReportsTenantOwnersEdges_AndKeepsThem()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        var setup = _fixture.GetService<IDefaultConfigurationCreatorService>();
        await setup.SetupAsync(systemContext.TenantId);
        var repo = systemContext.GetTenantRepositoryAsAdmin();
        var owners = await EnsureGroupAsync(repo, TenantOwnersRtId, CommonConstants.TenantOwnersGroup);
        var clientProvisioning = await EnsureRoleAsync(repo, ClientProvisioningRtId,
            IdentityServiceConstants.ClientProvisioningRole);
        var alreadyLinked = (await GroupRoleIdsAsync(repo, owners)).Contains(clientProvisioning);
        if (!alreadyLinked)
        {
            await LinkAsync(repo, owners, clientProvisioning);
        }

        try
        {
            await setup.SetupAsync(systemContext.TenantId);

            (await GroupRoleIdsAsync(repo, owners)).Should().Contain(clientProvisioning,
                "the system tenant is report-only; the setup never removes the edge there");
        }
        finally
        {
            if (!alreadyLinked)
            {
                await UnlinkAsync(repo, owners, clientProvisioning);
            }
        }
    }

    [Fact]
    public async Task Repair_WithoutTheGroup_RemovesNothing()
    {
        // AB#9629: own tenant - asserts the repair of a tenant without a TenantOwners group.
        var (tenantContext, _) = await CreateTenantWithRolesAsync();

        (await TenantOwnersExcludedRoles.RepairAsync(tenantContext, NullLogger.Instance)).Should().BeEmpty();
    }

    [Theory]
    [InlineData("ClientProvisioning", true)]
    [InlineData(" clientprovisioning ", true)]
    [InlineData("AIBUDGETADMIN", true)]
    [InlineData("TenantManagement", false)]
    [InlineData("SecretManagement", false)]
    [InlineData(null, false)]
    public void IsExcludedName_MatchesTheTwoRolesCaseInsensitively(string? name, bool excluded) =>
        TenantOwnersExcludedRoles.IsExcludedName(name).Should().Be(excluded);

    // ---------- helpers ----------

    private async Task<(ITenantContext TenantContext, ITenantRepository Repo)> CreateTenantWithRolesAsync()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        var setup = _fixture.GetService<IDefaultConfigurationCreatorService>();
        await setup.SetupAsync(systemContext.TenantId);

        var tenantId = $"toexcl-{Guid.NewGuid():N}"[..24];
        using (var session = await systemContext.GetAdminSessionAsync())
        {
            session.StartTransaction();
            await systemContext.CreateChildTenantAsync(session, tenantId, tenantId);
            await session.CommitTransactionAsync();
        }

        await setup.SetupAsync(tenantId);
        var tenantContext = await systemContext.GetChildTenantContextAsync(tenantId);
        var repo = tenantContext.GetTenantRepositoryAsAdmin();
        await InsertRoleAsync(repo, TenantManagementRtId, CommonConstants.TenantManagementRole);
        await InsertRoleAsync(repo, AiBudgetAdminRtId, IdentityServiceConstants.AiBudgetAdminRole);
        await InsertRoleAsync(repo, ClientProvisioningRtId, IdentityServiceConstants.ClientProvisioningRole);
        return (tenantContext, repo);
    }

    private static async Task InsertRoleAsync(ITenantRepository repo, OctoObjectId rtId, string name)
    {
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.InsertOneRtEntityAsync(session, new RtRole
        {
            RtId = rtId, Name = name, NormalizedName = name.ToUpperInvariant(), RtWellKnownName = name
        });
        await session.CommitTransactionAsync();
    }

    private static async Task InsertGroupAsync(ITenantRepository repo, OctoObjectId rtId, string name)
    {
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.InsertOneRtEntityAsync(session, new RtGroup
        {
            RtId = rtId, GroupName = name, NormalizedGroupName = name.ToUpperInvariant()
        });
        await session.CommitTransactionAsync();
    }

    private static async Task LinkAsync(ITenantRepository repo, OctoObjectId groupId, OctoObjectId roleId)
    {
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.ApplyChangesAsync(session,
            [
                AssociationUpdateInfo.CreateInsert(new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), groupId),
                    new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtRole>(), roleId),
                    IdentityAssociationConstants.AssignedRoleId)
            ],
            new OperationResult());
        await session.CommitTransactionAsync();
    }

    private static async Task UnlinkAsync(ITenantRepository repo, OctoObjectId groupId, OctoObjectId roleId)
    {
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.ApplyChangesAsync(session,
            [
                AssociationUpdateInfo.CreateDelete(new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), groupId),
                    new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtRole>(), roleId),
                    IdentityAssociationConstants.AssignedRoleId)
            ],
            new OperationResult());
        await session.CommitTransactionAsync();
    }

    /// <summary>The group named <paramref name="name" /> of the tenant, inserted at <paramref name="rtId" /> when missing.</summary>
    private static async Task<OctoObjectId> EnsureGroupAsync(ITenantRepository repo, OctoObjectId rtId, string name)
    {
        using (var session = await repo.GetSessionAsync())
        {
            var existing = (await repo.GetRtEntitiesByTypeAsync<RtGroup>(session, RtEntityQueryOptions.Create()
                .FieldEquals(nameof(RtGroup.NormalizedGroupName), name.ToUpperInvariant()))).Items.FirstOrDefault();
            if (existing != null)
            {
                return existing.RtId;
            }
        }

        await InsertGroupAsync(repo, rtId, name);
        return rtId;
    }

    /// <summary>The role named <paramref name="name" /> of the tenant, inserted at <paramref name="rtId" /> when missing.</summary>
    private static async Task<OctoObjectId> EnsureRoleAsync(ITenantRepository repo, OctoObjectId rtId, string name)
    {
        using (var session = await repo.GetSessionAsync())
        {
            var existing = (await repo.GetRtEntitiesByTypeAsync<RtRole>(session, RtEntityQueryOptions.Create()
                .FieldEquals(nameof(RtRole.NormalizedName), name.ToUpperInvariant()))).Items.FirstOrDefault();
            if (existing != null)
            {
                return existing.RtId;
            }
        }

        await InsertRoleAsync(repo, rtId, name);
        return rtId;
    }

    private static async Task<List<OctoObjectId>> GroupRoleIdsAsync(ITenantRepository repo, OctoObjectId groupId)
    {
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        var edges = await repo.GetRtAssociationsAsync(session,
            new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), groupId),
            RtAssociationExtendedQueryOptions.Create(GraphDirections.Outbound,
                roleId: IdentityAssociationConstants.AssignedRoleId));
        await session.CommitTransactionAsync();
        return edges.Items.Select(e => e.TargetRtId).ToList();
    }
}
