using FluentAssertions;
using IdentityServerPersistence;
using IdentityServices.IntegrationTests.Fixtures;
using IdentityServices.IntegrationTests.Infrastructure;
using Meshmakers.Octo.Backend.IdentityServices.Consumers;
using Meshmakers.Octo.Common.DistributionEventHub.Consumers;
using Meshmakers.Octo.Communication.Contracts;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Commands;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Commands.Payloads;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Persistence;

/// <summary>
///     The declared roles of a client on the identity bus path (<c>DistClientDto.AssignedRoleNames</c>, sent by the
///     Communication Controller for a blueprint apply, a tenant load, a workload deploy or a user-initiated reconcile), and
///     the baseline roles it grants, pass <c>DeclaredRolePolicy</c> with the real platform role set: no platform role
///     outside the pipeline baseline (CommunicationManagement, StreamDataReader, FileManagement), judged by name and by
///     entity, and no ambiguous name. One test per abuse case, plus the declarations shipped by today's blueprints
///     (accounting, pipeline service accounts, System.Ai.Knowledge), which must keep every edge they create. Every role and
///     client a test writes is removed afterwards.
/// </summary>
[Collection("Sequential")]
public class DeclaredRolePolicyConsumerIntegrationTests : IClassFixture<IdentityServicesFixture>, IAsyncDisposable
{
    private const string UserManagement = CommonConstants.UserManagementRole;
    private const string TenantManagement = "TenantManagement";
    private const string DataModelManagement = "DataModelManagement";
    private const string SecretManagement = "SecretManagement";
    private const string FileManagement = IdentityServiceConstants.FileManagementRole;
    private const string StreamDataReader = IdentityServiceConstants.StreamDataReaderRole;
    private const string CommunicationManagement = CommonConstants.CommunicationManagementRole;

    private readonly IdentityServicesFixture _fixture;
    private readonly List<OctoObjectId> _createdRoleIds = [];
    private readonly List<string> _createdClientIds = [];

    public DeclaredRolePolicyConsumerIntegrationTests(IdentityServicesFixture fixture, ITestOutputHelper outputHelper)
    {
        _fixture = fixture;
        _fixture.OutputHelper = outputHelper;
    }

    // ---------- abuse cases ----------

    [Fact]
    public async Task A_SystemReconcile_DeclaringAPlatformRole_DoesNotMaterialiseIt()
    {
        await ArrangeAsync();
        var clientId = NewClientId();

        await ConsumeAsync(Request(clientId, [CommunicationManagement, UserManagement]));

        (await GetAssignedRoleNamesAsync(clientId)).Should().BeEquivalentTo(
            [CommunicationManagement, FileManagement, StreamDataReader],
            "UserManagement is a platform role outside the baseline; the rest of the declaration still applies");
    }

    [Fact]
    public async Task B_PlatformRoleMaterialisedBefore_IsRefused_AndTheDeclarativeSyncRemovesTheEdge()
    {
        await ArrangeAsync();
        var clientId = NewClientId();
        await ConsumeAsync(Request(clientId, [CommunicationManagement]));
        await AddRoleEdgeAsync(clientId, await RoleIdAsync(TenantManagement));
        (await GetAssignedRoleNamesAsync(clientId)).Should().Contain(TenantManagement,
            "precondition: the escalated state the code before this rule produced");

        await ConsumeAsync(Request(clientId, [CommunicationManagement, TenantManagement]));

        (await GetAssignedRoleNamesAsync(clientId)).Should().BeEquivalentTo(
            [CommunicationManagement, FileManagement, StreamDataReader],
            "a refused role counts as resolved but not declared, so the sync removes its edge");
    }

    [Fact]
    public async Task B_EscalatedPlatformEdge_IsRemoved_EvenWhenTheDeclarationHasAnUnknownName()
    {
        // An unknown name blocks the removal of every other undeclared edge (seed pending), but not of an escalated
        // platform role edge: it is judged on its own target role, which no declaration can grant on this path.
        await ArrangeAsync();
        var appRole = $"PolicyKept{Guid.NewGuid():N}";
        var appId = await InsertRoleAsync(appRole, wellKnownName: appRole);
        var clientId = NewClientId();
        await ConsumeAsync(Request(clientId, [CommunicationManagement, appRole]));
        var tenantManagementId = await RoleIdAsync(TenantManagement);
        await AddRoleEdgeAsync(clientId, tenantManagementId);
        (await GetAssignedRoleIdsAsync(clientId)).Should().Contain([appId, tenantManagementId],
            "precondition: the held app role and the escalated state the code before this rule produced");
        var unknown = $"PolicyUnknown{Guid.NewGuid():N}";

        await ConsumeAsync(Request(clientId, [CommunicationManagement, TenantManagement, unknown]));

        var held = await GetAssignedRoleIdsAsync(clientId);
        held.Should().NotContain(tenantManagementId, "an escalated platform edge must not survive a pass with an unknown name");
        held.Should().Contain(appId, "an unknown name still keeps every undeclared edge that is not a refused platform role");
        (await GetAssignedRoleNamesAsync(clientId)).Should().Contain(
            [CommunicationManagement, FileManagement, StreamDataReader], "the baseline is never removed");
    }

    [Fact]
    public async Task B_EscalatedPlatformEdge_NotDeclaredAnyMore_IsRemoved_InAPassWithAnUnknownName()
    {
        await ArrangeAsync();
        var clientId = NewClientId();
        await ConsumeAsync(Request(clientId, [CommunicationManagement]));
        var userManagementId = await RoleIdAsync(UserManagement, wellKnownOnly: true);
        await AddRoleEdgeAsync(clientId, userManagementId);

        await ConsumeAsync(Request(clientId, [CommunicationManagement, $"PolicyUnknown{Guid.NewGuid():N}"]));

        (await GetAssignedRoleIdsAsync(clientId)).Should().NotContain(userManagementId);
        (await GetAssignedRoleNamesAsync(clientId)).Should().BeEquivalentTo(
            [CommunicationManagement, FileManagement, StreamDataReader]);
    }

    [Fact]
    public async Task C_CustomRoleWithAPlatformName_NextToTheRealOne_IsRefusedWhicheverTheStoreReturnsFirst()
    {
        await ArrangeAsync();
        var duplicateId = await InsertRoleAsync(UserManagement, wellKnownName: null);
        var clientId = NewClientId();

        await ConsumeAsync(Request(clientId, [CommunicationManagement, UserManagement]));

        var held = await GetAssignedRoleIdsAsync(clientId);
        held.Should().NotContain(duplicateId, "the custom duplicate carries the platform name into the token");
        held.Should().NotContain(await RoleIdAsync(UserManagement, wellKnownOnly: true));
        (await GetAssignedRoleNamesAsync(clientId)).Should().NotContain(UserManagement);
    }

    [Fact]
    public async Task D_CustomRoleNamedLikeAPlatformRole_WithoutTheRealOne_IsRefusedByName()
    {
        await ArrangeAsync();
        // SecretManagement is a Bootstrap platform role; this fixture does not seed it, so the custom role stands alone.
        (await FindRolesAsync(SecretManagement)).Should().BeEmpty("precondition: no real SecretManagement role");
        var customId = await InsertRoleAsync(SecretManagement, wellKnownName: null);
        var clientId = NewClientId();

        await ConsumeAsync(Request(clientId, [CommunicationManagement, SecretManagement]));

        (await GetAssignedRoleIdsAsync(clientId)).Should().NotContain(customId);
    }

    [Fact]
    public async Task E_UserReconcileByAUserManagementCaller_DeclaringAPlatformRoleItCouldNotGrant_IsRefused()
    {
        // The controller's user-initiated reconcile (caller holds UserManagement, not DataModelManagement) sends the same
        // bus message as a system reconcile; identity judges it by the same rule as the RoleChangeGuard would.
        await ArrangeAsync();
        var clientId = NewClientId();

        await ConsumeAsync(Request(clientId, [CommunicationManagement, DataModelManagement]));

        (await GetAssignedRoleNamesAsync(clientId)).Should().NotContain(DataModelManagement);
    }

    [Fact]
    public async Task F_AdditiveClient_WithACustomClientId_DeclaringAPlatformRole_GetsNothingAdded()
    {
        await ArrangeAsync();
        var clientId = $"custom-sa-{Guid.NewGuid():N}";

        await ConsumeAsync(Request(clientId, [CommunicationManagement, UserManagement]));

        (await GetAssignedRoleNamesAsync(clientId)).Should().BeEquivalentTo([CommunicationManagement]);
    }

    [Fact]
    public async Task PlatformRoleEntityUnderAnotherName_IsRefusedByEntity()
    {
        await ArrangeAsync();
        var renamed = $"PolicyRenamed{Guid.NewGuid():N}";
        var renamedId = await InsertRoleAsync(renamed, wellKnownName: TenantManagement);
        var clientId = NewClientId();

        await ConsumeAsync(Request(clientId, [CommunicationManagement, renamed]));

        (await GetAssignedRoleIdsAsync(clientId)).Should().NotContain(renamedId,
            "the entity is the platform role TenantManagement whatever it is called");
    }

    [Fact]
    public async Task AmbiguousAppRoleName_GrantsNeither_AndRemovesNoEdgeInThisPass()
    {
        await ArrangeAsync();
        var appRole = $"PolicyApp{Guid.NewGuid():N}";
        var firstId = await InsertRoleAsync(appRole, wellKnownName: appRole);
        var clientId = NewClientId();
        await ConsumeAsync(Request(clientId, [CommunicationManagement, appRole]));
        (await GetAssignedRoleIdsAsync(clientId)).Should().Contain(firstId, "precondition: the app role is held");
        var secondId = await InsertRoleAsync(appRole, wellKnownName: null);

        await ConsumeAsync(Request(clientId, [CommunicationManagement, appRole]));

        var held = await GetAssignedRoleIdsAsync(clientId);
        held.Should().Contain(firstId, "an undecidable declaration removes nothing, as an unknown name");
        held.Should().NotContain(secondId);
    }

    [Fact]
    public async Task PlatformNameUnderAnotherLookupKey_IsRefused()
    {
        // NormalizedName is only the lookup key; the token carries Name. Nothing keeps the two in step on a seed write.
        await ArrangeAsync();
        var key = $"PolicyHelper{Guid.NewGuid():N}";
        var disguisedId = await InsertRoleAsync(UserManagement, wellKnownName: null, normalizedName: key.ToUpperInvariant());
        var clientId = NewClientId();

        await ConsumeAsync(Request(clientId, [CommunicationManagement, key]));

        (await GetAssignedRoleIdsAsync(clientId)).Should().NotContain(disguisedId);
        (await GetAssignedRoleNamesAsync(clientId)).Should().NotContain(UserManagement);
    }

    [Fact]
    public async Task HeldAppRole_IsNotRemoved_WhenAPlatformNamedRoleSharesItsLookupKey()
    {
        await ArrangeAsync();
        var appRole = $"PolicyHeld{Guid.NewGuid():N}";
        var appId = await InsertRoleAsync(appRole, wellKnownName: appRole);
        var clientId = NewClientId();
        await ConsumeAsync(Request(clientId, [CommunicationManagement, appRole]));
        (await GetAssignedRoleIdsAsync(clientId)).Should().Contain(appId, "precondition: the app role is held");
        var disguisedId = await InsertRoleAsync(UserManagement, wellKnownName: null,
            normalizedName: appRole.ToUpperInvariant());

        await ConsumeAsync(Request(clientId, [CommunicationManagement, appRole]));

        var held = await GetAssignedRoleIdsAsync(clientId);
        held.Should().Contain(appId, "a look-alike that shares the lookup key must not take the held edge away");
        held.Should().NotContain(disguisedId);
    }

    [Fact]
    public async Task BaselineRole_IsNotGrantedThroughARoleThatOnlySharesItsLookupKey()
    {
        // The baseline roles are granted on every command for a pipeline service account, declaration or not.
        await ArrangeAsync();
        var disguisedId = await InsertRoleAsync(UserManagement, wellKnownName: null,
            normalizedName: StreamDataReader.ToUpperInvariant());
        var clientId = NewClientId();

        await ConsumeAsync(Request(clientId, null));
        await ConsumeAsync(Request(clientId, [CommunicationManagement]));

        var held = await GetAssignedRoleIdsAsync(clientId);
        held.Should().NotContain(disguisedId);
        held.Should().NotContain(await RoleIdAsync(StreamDataReader, wellKnownOnly: true),
            "the baseline grant of a name that also leads to a platform-named role is refused (fail-closed); the code " +
            "before this rule took the first role of the lookup key and granted it");
        (await GetAssignedRoleNamesAsync(clientId)).Should().NotContain(UserManagement);
    }

    // ---------- declarations found on the clusters (must stay allowed) ----------

    [Fact]
    public async Task MeshmakersAccounting_Declaration_IsMaterialised_AndASecondPassRemovesNothing()
    {
        // The accounting blueprint's declaration: two app roles of its own plus FileManagement.
        await ArrangeAsync();
        await EnsureRoleAsync("AccountingManagement", "AccountingManagement");
        await EnsureRoleAsync("AccountingPipelineReader", "AccountingPipelineReader");
        var clientId = NewClientId();
        var request = Request(clientId, ["AccountingManagement", FileManagement, "AccountingPipelineReader"]);

        await ConsumeAsync(request);
        var first = await GetAssignedRoleIdsAsync(clientId);
        await ConsumeAsync(request);

        (await GetAssignedRoleNamesAsync(clientId)).Should().BeEquivalentTo(
            ["AccountingManagement", FileManagement, "AccountingPipelineReader", StreamDataReader]);
        (await GetAssignedRoleIdsAsync(clientId)).Should().BeEquivalentTo(first, "the sync removes no edge");
    }

    [Fact]
    public async Task PipelineServiceAccount_DefaultDeclaration_IsMaterialised()
    {
        await ArrangeAsync();
        var clientId = NewClientId();

        await ConsumeAsync(Request(clientId, [CommunicationManagement]));
        await ConsumeAsync(Request(clientId, [CommunicationManagement]));

        (await GetAssignedRoleNamesAsync(clientId)).Should().BeEquivalentTo(
            [CommunicationManagement, FileManagement, StreamDataReader]);
    }

    [Fact]
    public async Task AiKnowledge_EmptyDeclaration_KeepsTheBaseline()
    {
        await ArrangeAsync();
        var clientId = NewClientId();

        await ConsumeAsync(Request(clientId, []));
        await ConsumeAsync(Request(clientId, []));

        (await GetAssignedRoleNamesAsync(clientId)).Should().BeEquivalentTo([FileManagement, StreamDataReader]);
    }

    [Fact]
    public async Task CustomRole_IsMaterialised()
    {
        await ArrangeAsync();
        var custom = $"PolicyCustom{Guid.NewGuid():N}";
        await EnsureRoleAsync(custom, null);
        var clientId = NewClientId();

        await ConsumeAsync(Request(clientId, [CommunicationManagement, custom]));

        (await GetAssignedRoleNamesAsync(clientId)).Should().Contain(custom);
    }

    // ---------- helpers ----------

    private string SystemTenantId => _fixture.GetSystemContext().TenantId;

    private static string NewClientId() => $"octo-pipeline-sa-{Guid.NewGuid():N}";

    private async Task ArrangeAsync()
    {
        await _fixture.InitializeAsync();
        await _fixture.GetService<IDefaultConfigurationCreatorService>().SetupAsync(SystemTenantId);
        foreach (var name in new[]
                 {
                     CommunicationManagement, FileManagement, StreamDataReader, UserManagement, TenantManagement,
                     DataModelManagement
                 })
        {
            await EnsureRoleAsync(name, name);
        }
    }

    private ITenantRepository Repository => _fixture.GetSystemContext().GetSystemTenantRepositoryAsAdmin();

    private async Task<IReadOnlyList<RtRole>> FindRolesAsync(string roleName)
    {
        using var session = await Repository.GetSessionAsync();
        var result = await Repository.GetRtEntitiesByTypeAsync<RtRole>(session, RtEntityQueryOptions.Create()
            .FieldFilter(nameof(RtRole.NormalizedName), FieldFilterOperator.Equals, roleName.ToUpperInvariant()));
        return result.Items.ToList();
    }

    /// <summary>Inserts the role when no role of that name exists (another test class may have seeded it already).</summary>
    private async Task EnsureRoleAsync(string roleName, string? wellKnownName)
    {
        if ((await FindRolesAsync(roleName)).Count == 0)
        {
            await InsertRoleAsync(roleName, wellKnownName);
        }
    }

    private async Task<OctoObjectId> InsertRoleAsync(string roleName, string? wellKnownName,
        string? normalizedName = null)
    {
        using var session = await Repository.GetSessionAsync();
        session.StartTransaction();
        var role = new RtRole
        {
            RtId = OctoObjectId.GenerateNewId(),
            Name = roleName,
            NormalizedName = normalizedName ?? roleName.ToUpperInvariant(),
            RtWellKnownName = wellKnownName
        };
        await Repository.InsertOneRtEntityAsync(session, role);
        await session.CommitTransactionAsync();
        _createdRoleIds.Add(role.RtId);
        return role.RtId;
    }

    /// <summary>Removes the clients and roles this test wrote, so the shared system tenant looks as before.</summary>
    public async ValueTask DisposeAsync()
    {
        foreach (var clientId in _createdClientIds.Distinct())
        {
            using var session = await Repository.GetSessionAsync();
            var clients = await Repository.GetRtEntitiesByTypeAsync<RtClient>(session, RtEntityQueryOptions.Create()
                .FieldFilter(nameof(RtClient.ClientId), FieldFilterOperator.Equals, clientId));
            foreach (var client in clients.Items)
            {
                session.StartTransaction();
                await Repository.DeleteOneRtEntityByRtIdAsync<RtClient>(session, client.RtId, DeleteOptions.Erase);
                await session.CommitTransactionAsync();
            }
        }

        foreach (var roleId in _createdRoleIds)
        {
            await DeleteRoleAsync(roleId);
        }

        GC.SuppressFinalize(this);
    }

    private async Task DeleteRoleAsync(OctoObjectId roleId)
    {
        using var session = await Repository.GetSessionAsync();
        session.StartTransaction();
        await Repository.DeleteOneRtEntityByRtIdAsync<RtRole>(session, roleId, DeleteOptions.Erase);
        await session.CommitTransactionAsync();
    }

    private async Task<OctoObjectId> RoleIdAsync(string roleName, bool wellKnownOnly = false)
    {
        var roles = await FindRolesAsync(roleName);
        return roles.First(r => !wellKnownOnly || !string.IsNullOrEmpty(r.RtWellKnownName)).RtId;
    }

    private CreateIdentityDataCommandRequest Request(string clientId, string[]? assignedRoleNames)
    {
        _createdClientIds.Add(clientId);
        return new CreateIdentityDataCommandRequest(SystemTenantId)
        {
            Clients =
            [
                new DistClientDto(clientId, "Pipeline service account", "https://communication.example.com")
                {
                    AllowedGrantTypes = ["client_credentials"],
                    RedirectUris = [],
                    PostLogoutRedirectUris = [],
                    AllowedCorsOrigins = [],
                    AllowedScopes = [CommonConstants.OctoApiFullAccess],
                    AllowOfflineAccess = false,
                    ClientSecret = "plaintext-secret-declared-role-policy",
                    RequireClientSecret = true,
                    AssignedRoleNames = assignedRoleNames
                }
            ]
        };
    }

    private async Task ConsumeAsync(CreateIdentityDataCommandRequest request)
    {
        var consumer = new CreateIdentityDataCommandRequestConsumer(
            NullLogger<CreateIdentityDataCommandRequestConsumer>.Instance, _fixture.GetSystemContext(),
            Microsoft.Extensions.Options.Options.Create(new IdentityServerPersistence.Configuration.Options.OctoIdentityServicesOptions()),
            TestDeclaredRolePolicy.Real);
        var context = new RecordingContext(request);
        await consumer.ConsumeAsync(context);
        context.Response.Should().NotBeNull();
    }

    private async Task<RtClient> LoadClientAsync(string clientId)
    {
        using var session = await Repository.GetSessionAsync();
        var result = await Repository.GetRtEntitiesByTypeAsync<RtClient>(session,
            RtEntityQueryOptions.Create().FieldFilter(nameof(RtClient.ClientId), FieldFilterOperator.Equals, clientId));
        return result.Items.Single();
    }

    private async Task AddRoleEdgeAsync(string clientId, OctoObjectId roleId)
    {
        var client = await LoadClientAsync(clientId);
        using var session = await Repository.GetSessionAsync();
        session.StartTransaction();
        await Repository.ApplyChangesAsync(session,
            new[]
            {
                AssociationUpdateInfo.CreateInsert(
                    new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtClient>(), client.RtId),
                    new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtRole>(), roleId),
                    IdentityAssociationConstants.AssignedRoleId)
            }, new OperationResult());
        await session.CommitTransactionAsync();
    }

    private async Task<IReadOnlyList<OctoObjectId>> GetAssignedRoleIdsAsync(string clientId)
    {
        var client = await LoadClientAsync(clientId);
        using var session = await Repository.GetSessionAsync();
        var associations = await Repository.GetRtAssociationsAsync(session,
            new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtClient>(), client.RtId),
            RtAssociationExtendedQueryOptions.Create(GraphDirections.Outbound,
                roleId: IdentityAssociationConstants.AssignedRoleId));
        return associations.Items.Select(a => a.TargetRtId).ToList();
    }

    private async Task<IReadOnlyList<string>> GetAssignedRoleNamesAsync(string clientId)
    {
        var names = new List<string>();
        using var session = await Repository.GetSessionAsync();
        foreach (var roleId in await GetAssignedRoleIdsAsync(clientId))
        {
            var role = await Repository.GetRtEntityByRtIdAsync<RtRole>(session, roleId);
            if (role?.Name != null)
            {
                names.Add(role.Name);
            }
        }

        return names;
    }

    private sealed class RecordingContext(CreateIdentityDataCommandRequest message)
        : IDistributedContext<CreateIdentityDataCommandRequest>
    {
        public CreateIdentityDataCommandRequest Message { get; } = message;

        public object? Response { get; private set; }

        public Task RespondAsync<T>(T responseMessage) where T : class
        {
            Response = responseMessage;
            return Task.CompletedTask;
        }

        public Task PublishAsync<T>(T publishedMessage) where T : class => Task.CompletedTask;
    }
}
