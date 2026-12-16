using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Services.CrossTenant;

/// <summary>
///     A cross-tenant shadow user's effective roles include the roles of the groups its external tenant user mappings are
///     members of and the mappings' MappedRoleIds — resolved on every call, never snapshotted onto the user. A mapping
///     applies when its source identity is the bound source or the bound home identity of the session, by id; the
///     shadow user's name never selects one.
/// </summary>
public class GroupRoleResolverUserTests
{
    private const string ShadowUserName = "xt_karlplus_xt_meshmakers_gerald";

    private readonly IGroupStore _groupStore = Substitute.For<IGroupStore>();
    private readonly IExternalTenantUserMappingStore _mappingStore = Substitute.For<IExternalTenantUserMappingStore>();
    private readonly GroupRoleResolver _sut;

    private readonly Dictionary<OctoObjectId, List<string>> _members = new();
    private readonly Dictionary<OctoObjectId, List<string>> _groupRoles = new();
    private readonly List<RtGroup> _groups = [];
    private readonly List<RtExternalTenantUserMapping> _storedMappings = [];

    private readonly string _sourceUserId = NewId();
    private readonly string _homeUserId = NewId();

    public GroupRoleResolverUserTests()
    {
        _groupStore.GetAllAsync().Returns(_ => _groups.AsEnumerable());
        _groupStore.GetAllMemberSubjectIdsAsync(Arg.Any<OctoObjectId>())
            .Returns(call => (IReadOnlyList<string>)(_members.GetValueOrDefault(call.Arg<OctoObjectId>()) ?? []));
        _groupStore.GetRoleIdsAsync(Arg.Any<OctoObjectId>())
            .Returns(call => (IReadOnlyList<string>)(_groupRoles.GetValueOrDefault(call.Arg<OctoObjectId>()) ?? []));
        _groupStore.GetMemberGroupIdsAsync(Arg.Any<OctoObjectId>()).Returns((IReadOnlyList<string>)[]);
        _mappingStore.FindBySourceUserIdsAsync(Arg.Any<IReadOnlyCollection<(string, string)>>())
            .Returns(call => (IReadOnlyList<RtExternalTenantUserMapping>)_storedMappings
                .Where(mapping => call.Arg<IReadOnlyCollection<(string TenantId, string UserId)>>().Any(identity =>
                    string.Equals(identity.TenantId, mapping.SourceTenantId, StringComparison.OrdinalIgnoreCase) &&
                    identity.UserId == mapping.SourceUserId))
                .ToList());
        _mappingStore.FindBySourceUserNamesAsync(Arg.Any<IReadOnlyCollection<(string, string)>>())
            .Returns(call => (IReadOnlyList<RtExternalTenantUserMapping>)_storedMappings
                .Where(mapping => call.Arg<IReadOnlyCollection<(string TenantId, string UserName)>>().Any(identity =>
                    string.Equals(identity.TenantId, mapping.SourceTenantId, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(identity.UserName, mapping.SourceUserName, StringComparison.OrdinalIgnoreCase)))
                .ToList());

        _sut = new GroupRoleResolver(_groupStore, _mappingStore);
    }

    private CrossTenantBinding Binding => new("karlplus", _sourceUserId, "meshmakers", _homeUserId);

    [Fact]
    public async Task MappingOfTheBoundHomeIdentity_InAGroup_GrantsTheGroupRoles()
    {
        var mapping = StoreMapping("meshmakers", _homeUserId, "gerald");
        var role = NewId();
        AddGroup(role, mapping.RtId.ToString());

        var roles = await _sut.ResolveEffectiveUserRoleIdsAsync(NewId(), ShadowUserName, Binding);

        roles.Should().BeEquivalentTo([role]);
    }

    [Fact]
    public async Task MappingOfTheBoundSourceIdentity_GrantsItsMappedRoles_InvalidIdsSkipped()
    {
        var mappedRole = NewId();
        StoreMapping("karlplus", _sourceUserId, "xt_meshmakers_gerald", mappedRole, "not-a-role-id");

        var roles = await _sut.ResolveEffectiveUserRoleIdsAsync(NewId(), ShadowUserName, Binding);

        roles.Should().BeEquivalentTo([mappedRole]);
    }

    [Fact]
    public async Task MappingOfAnotherUserWithTheNameOfTheChain_GrantsNothing()
    {
        StoreMapping("meshmakers", NewId(), "gerald", NewId());
        StoreMapping("karlplus", NewId(), "xt_meshmakers_gerald", NewId());

        var roles = await _sut.ResolveEffectiveUserRoleIdsAsync(NewId(), ShadowUserName, Binding);

        roles.Should().BeEmpty("a user renamed to a tier of the chain is another person; only the bound ids select a mapping");
    }

    [Fact]
    public async Task MappingOfAnIntermediateTier_GrantsNothing()
    {
        StoreMapping("intermediate", NewId(), "xt_meshmakers_gerald", NewId());

        var roles = await _sut.ResolveEffectiveUserRoleIdsAsync(NewId(),
            "xt_karlplus_xt_intermediate_xt_meshmakers_gerald", Binding);

        roles.Should().BeEmpty("only the bound source and the bound home identity are verified by id");
    }

    [Fact]
    public async Task ShadowUserWithoutABinding_GetsNoMappingRole_ButKeepsItsOwnGroups()
    {
        var userId = NewId();
        var userRole = NewId();
        AddGroup(userRole, userId);
        var mapping = StoreMapping("meshmakers", _homeUserId, "gerald", NewId());
        AddGroup(NewId(), mapping.RtId.ToString());

        var roles = await _sut.ResolveEffectiveUserRoleIdsAsync(userId, ShadowUserName, verifiedBinding: null);

        roles.Should().BeEquivalentTo([userRole], "without a verified session no mapping applies (fail closed)");
        await _mappingStore.DidNotReceive()
            .FindBySourceUserNamesAsync(Arg.Any<IReadOnlyCollection<(string, string)>>());
    }

    [Fact]
    public async Task RoleAddedToTheMappingsGroupLater_IsEffectiveOnTheNextResolution()
    {
        var mapping = StoreMapping("meshmakers", _homeUserId, "gerald");
        var initialRole = NewId();
        var group = AddGroup(initialRole, mapping.RtId.ToString());

        (await _sut.ResolveEffectiveUserRoleIdsAsync(NewId(), ShadowUserName, Binding))
            .Should().BeEquivalentTo([initialRole]);

        var blueprintRole = NewId();
        _groupRoles[group.RtId].Add(blueprintRole);

        (await _sut.ResolveEffectiveUserRoleIdsAsync(NewId(), ShadowUserName, Binding))
            .Should().BeEquivalentTo([initialRole, blueprintRole]);
    }

    [Fact]
    public async Task UserAndMappingGroups_AreUnited()
    {
        var userId = NewId();
        var mapping = StoreMapping("meshmakers", _homeUserId, "gerald");
        var userRole = NewId();
        var mappingRole = NewId();
        AddGroup(userRole, userId);
        AddGroup(mappingRole, mapping.RtId.ToString());

        var roles = await _sut.ResolveEffectiveUserRoleIdsAsync(userId, ShadowUserName, Binding);

        roles.Should().BeEquivalentTo([userRole, mappingRole]);
    }

    [Fact]
    public async Task TwoMappingsOfOneBoundIdentity_RolesOfBothMappingsAndTheirGroupsAreUnited()
    {
        var oldRole = NewId();
        var newRole = NewId();
        var oldGroupRole = NewId();
        var newGroupRole = NewId();
        var oldest = StoreMapping("meshmakers", _homeUserId, "gerald", oldRole);
        var newer = StoreMapping("meshmakers", _homeUserId, "gerald", newRole);
        AddGroup(oldGroupRole, oldest.RtId.ToString());
        AddGroup(newGroupRole, newer.RtId.ToString());

        var roles = await _sut.ResolveEffectiveUserRoleIdsAsync(NewId(), ShadowUserName, Binding);

        roles.Should().BeEquivalentTo([oldRole, newRole, oldGroupRole, newGroupRole],
            "no access of either mapping may be lost while duplicates exist");
    }

    [Fact]
    public async Task LocalUser_IgnoresTheBinding_AndNeverQueriesMappings()
    {
        var userId = NewId();
        var role = NewId();
        AddGroup(role, userId);
        StoreMapping("meshmakers", _homeUserId, "gerald", NewId());

        var roles = await _sut.ResolveEffectiveUserRoleIdsAsync(userId, "gerald", Binding);

        roles.Should().BeEquivalentTo([role]);
        await _mappingStore.DidNotReceive()
            .FindBySourceUserIdsAsync(Arg.Any<IReadOnlyCollection<(string, string)>>());
    }

    private static string NewId() => OctoObjectId.GenerateNewId().ToString();

    private RtExternalTenantUserMapping StoreMapping(string tenant, string userId, string userName,
        params string[] mappedRoleIds)
    {
        var mapping = new RtExternalTenantUserMapping
        {
            RtId = OctoObjectId.GenerateNewId(),
            SourceTenantId = tenant,
            SourceUserId = userId,
            SourceUserName = userName,
            MappedRoleIds = mappedRoleIds.Length == 0 ? null : new AttributeStringValueList(mappedRoleIds.ToList())
        };
        _storedMappings.Add(mapping);
        return mapping;
    }

    private RtGroup AddGroup(string roleId, params string[] memberIds)
    {
        var group = new RtGroup { RtId = OctoObjectId.GenerateNewId(), GroupName = $"g-{Guid.NewGuid():N}" };
        _groups.Add(group);
        _members[group.RtId] = memberIds.ToList();
        _groupRoles[group.RtId] = [roleId];
        return group;
    }
}
