using FluentAssertions;
using IdentityServerPersistence;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using IdentityServices.IntegrationTests.Fixtures;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Microsoft.Extensions.Logging.Abstractions;
using MongoDB.Bson;
using MongoDB.Driver;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Persistence;

/// <summary>
///     Invariant: a revoked role has no remaining copy. A role assignment (group or client -> role) that is stored
///     twice - written before the store enforced uniqueness, as found on a production tenant - must be revoked
///     completely by the identity stores, so the role is no longer effective. The second copy is planted with a raw
///     MongoDB write after dropping the unique association index, because no repository write path can store it.
/// </summary>
[Collection("Sequential")]
public class AssociationDuplicateRevokeIntegrationTests : IClassFixture<IdentityServicesFixture>
{
    private readonly IdentityServicesFixture _fixture;

    public AssociationDuplicateRevokeIntegrationTests(IdentityServicesFixture fixture, ITestOutputHelper outputHelper)
    {
        _fixture = fixture;
        _fixture.OutputHelper = outputHelper;
    }

    [Fact]
    public async Task GroupRoleRemoval_OfADuplicatedAssignment_RevokesTheRoleFromTheGroupAndItsMembers()
    {
        await _fixture.InitializeAsync();
        await EnsureSystemSetupAsync();
        var (clientRoleStore, groupStore, repo) = CreateStores();

        var roleName = NewId("rDupG");
        var roleRtId = await CreateRoleAsync(repo, roleName);
        var groupRtId = await CreateGroupAsync(repo, NewId("gDup"));
        var clientRtId = await CreateClientAsync(repo, NewId("cDup"));
        await groupStore.SetRoleIdsAsync(groupRtId, [roleRtId.ToString()]);
        await groupStore.AddMemberClientAsync(groupRtId, clientRtId.ToString());
        await PlantSecondCopyAsync(groupRtId, roleRtId);
        (await CountAsync(groupRtId, roleRtId)).Should().Be(2);
        (await clientRoleStore.GetEffectiveRoleNamesAsync(clientRtId)).Should().Contain(roleName,
            "the member client holds the role through the group before the revoke");

        await groupStore.SetRoleIdsAsync(groupRtId, []);

        (await CountAsync(groupRtId, roleRtId)).Should().Be(0);
        (await groupStore.GetRoleIdsAsync(groupRtId)).Should().BeEmpty();
        (await clientRoleStore.GetEffectiveRoleNamesAsync(clientRtId)).Should().NotContain(roleName);
    }

    [Fact]
    public async Task ClientRoleRemoval_OfADuplicatedAssignment_RevokesTheRole()
    {
        await _fixture.InitializeAsync();
        await EnsureSystemSetupAsync();
        var (clientRoleStore, _, repo) = CreateStores();

        var roleName = NewId("rDupC");
        var roleRtId = await CreateRoleAsync(repo, roleName);
        var clientRtId = await CreateClientAsync(repo, NewId("cDupR"));
        await clientRoleStore.AddRoleAsync(clientRtId, roleName);
        await PlantSecondCopyAsync(clientRtId, roleRtId);
        (await CountAsync(clientRtId, roleRtId)).Should().Be(2);
        (await clientRoleStore.GetEffectiveRoleNamesAsync(clientRtId)).Should().Contain(roleName);

        await clientRoleStore.RemoveRoleAsync(clientRtId, roleName);

        (await CountAsync(clientRtId, roleRtId)).Should().Be(0);
        (await clientRoleStore.GetEffectiveRoleNamesAsync(clientRtId)).Should().NotContain(roleName);
        (await clientRoleStore.GetDirectRoleIdsAsync(clientRtId)).Should().BeEmpty();
    }

    // ---------- raw MongoDB ----------

    private IMongoCollection<BsonDocument> Associations()
    {
        var database = new MongoClient(_fixture.GetConnectionString())
            .GetDatabase(_fixture.GetSystemContext().DatabaseName);
        return database.GetCollection<BsonDocument>("RtAssociation");
    }

    private static FilterDefinition<BsonDocument> EdgeFilter(OctoObjectId origin, OctoObjectId target) =>
        Builders<BsonDocument>.Filter.And(
            Builders<BsonDocument>.Filter.In("originRtId",
                new BsonValue[] { new ObjectId(origin.ToString()), origin.ToString() }),
            Builders<BsonDocument>.Filter.In("targetRtId",
                new BsonValue[] { new ObjectId(target.ToString()), target.ToString() }));

    private async Task<long> CountAsync(OctoObjectId origin, OctoObjectId target) =>
        await Associations().CountDocumentsAsync(EdgeFilter(origin, target),
            cancellationToken: TestContext.Current.CancellationToken);

    private async Task PlantSecondCopyAsync(OctoObjectId origin, OctoObjectId target)
    {
        var collection = Associations();
        using (var cursor = await collection.Indexes.ListAsync(TestContext.Current.CancellationToken))
        {
            foreach (var index in await cursor.ToListAsync(TestContext.Current.CancellationToken))
            {
                if (index["name"].AsString != "_id_" && index.TryGetValue("unique", out var unique) &&
                    unique.ToBoolean())
                {
                    await collection.Indexes.DropOneAsync(index["name"].AsString,
                        TestContext.Current.CancellationToken);
                }
            }
        }

        var source = await collection.Find(EdgeFilter(origin, target))
            .FirstAsync(TestContext.Current.CancellationToken);
        var copy = source.DeepClone().AsBsonDocument;
        copy["_id"] = ObjectId.GenerateNewId();
        await collection.InsertOneAsync(copy, cancellationToken: TestContext.Current.CancellationToken);
    }

    // ---------- helpers ----------

    private static string NewId(string prefix) => $"{prefix}-{Guid.NewGuid():N}"[..24];

    private async Task EnsureSystemSetupAsync()
    {
        var setup = _fixture.GetService<IDefaultConfigurationCreatorService>();
        await setup.SetupAsync(_fixture.GetSystemContext().TenantId);
    }

    private (ClientRoleStore clientRoleStore, GroupStore groupStore, ITenantRepository repo) CreateStores()
    {
        var repo = _fixture.GetSystemContext().GetSystemTenantRepositoryAsAdmin();
        var resolver = new FixedTenantResolver(repo);
        var groupStore = new GroupStore(resolver);
        var groupRoleResolver = new GroupRoleResolver(groupStore, new ExternalTenantUserMappingStore(resolver),
            new CrossTenantShadowUserChainResolver(_fixture.GetSystemContext()));
        var clientRoleStore = new ClientRoleStore(resolver, groupRoleResolver, NullLogger<ClientRoleStore>.Instance);
        return (clientRoleStore, groupStore, repo);
    }

    private static async Task<OctoObjectId> CreateRoleAsync(ITenantRepository repo, string name)
    {
        var rtId = OctoObjectId.GenerateNewId();
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.InsertOneRtEntityAsync(session, new RtRole
        {
            RtId = rtId,
            Name = name,
            NormalizedName = name.ToUpperInvariant()
        });
        await session.CommitTransactionAsync();
        return rtId;
    }

    private static async Task<OctoObjectId> CreateClientAsync(ITenantRepository repo, string clientId)
    {
        var rtId = OctoObjectId.GenerateNewId();
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.InsertOneRtEntityAsync(session, new RtClient
        {
            RtId = rtId,
            Enabled = true,
            ClientId = clientId,
            ProtocolType = "oidc",
            RequireClientSecret = true,
            AllowedGrantTypes = new AttributeStringValueList { "client_credentials" },
            AllowedScopes = new AttributeStringValueList { "octo_api" }
        });
        await session.CommitTransactionAsync();
        return rtId;
    }

    private static async Task<OctoObjectId> CreateGroupAsync(ITenantRepository repo, string name)
    {
        var rtId = OctoObjectId.GenerateNewId();
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.InsertOneRtEntityAsync(session, new RtGroup
        {
            RtId = rtId,
            GroupName = name,
            NormalizedGroupName = name.ToUpperInvariant()
        });
        await session.CommitTransactionAsync();
        return rtId;
    }
}
