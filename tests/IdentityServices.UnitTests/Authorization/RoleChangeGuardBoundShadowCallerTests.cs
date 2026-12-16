using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Microsoft.AspNetCore.Identity;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Shared.TestUtilities.Fakes;
using Xunit;

namespace IdentityServices.UnitTests.Authorization;

/// <summary>
///     A shadow caller whose <c>xt_</c> name was renamed in the database (xt_parent_mallory to xt_parent_alice) still
///     carries the binding of its crossing (mallory's ids). A change that serves the bound identity is a self-grant,
///     whatever the current name selects; the name chain keeps refusing what it refused before.
/// </summary>
public class RoleChangeGuardBoundShadowCallerTests
{
    private const string ParentTenant = "parent";
    private const string UserManagement = "UserManagement";
    private const string Custom = "InvoiceReviewer";

    private readonly string _malloryHomeId = OctoObjectId.GenerateNewId().ToString();
    private readonly string _aliceHomeId = OctoObjectId.GenerateNewId().ToString();
    private readonly string _bobHomeId = OctoObjectId.GenerateNewId().ToString();

    private readonly RoleManager<RtRole> _roleManager =
        Substitute.For<RoleManager<RtRole>>(Substitute.For<IRoleStore<RtRole>>(), null, null, null, null);
    private readonly IGroupStore _groupStore = Substitute.For<IGroupStore>();
    private readonly IUserStore<RtUser> _userStore = Substitute.For<IUserStore<RtUser>, IUserRoleStore<RtUser>>();
    private readonly IExternalTenantUserMappingStore _mappingStore = Substitute.For<IExternalTenantUserMappingStore>();
    private readonly ICrossTenantShadowUserChainResolver _chainResolver =
        Substitute.For<ICrossTenantShadowUserChainResolver>();
    private readonly IPlatformRoleCatalog _platformRoles = Substitute.For<IPlatformRoleCatalog>();
    private readonly List<RtRole> _roles = [];
    private readonly List<RtGroup> _groups = [];
    private readonly List<RtUser> _users = [];
    private readonly List<RtExternalTenantUserMapping> _mappings = [];
    private readonly UserManager<RtUser> _userManager;
    private readonly RoleChangeGuard _sut;

    private readonly RtRole _customRole;
    private readonly RtUser _renamedShadow;
    private readonly RtExternalTenantUserMapping _malloryMapping;
    private readonly RtExternalTenantUserMapping _aliceMapping;
    private readonly RtExternalTenantUserMapping _bobMapping;

    public RoleChangeGuardBoundShadowCallerTests()
    {
        var userManagementRole = AddRole(UserManagement, platform: true);
        _customRole = AddRole(Custom, platform: false);
        _platformRoles.IsPlatformRoleName(Arg.Any<string>())
            .Returns(call => string.Equals(call.Arg<string>(), UserManagement, StringComparison.OrdinalIgnoreCase));
        _platformRoles.IsSeedReadable.Returns(true);
        _roleManager.SupportsQueryableRoles.Returns(true);
        _roleManager.Roles.Returns(_ => _roles.AsQueryable());

        _userManager = Substitute.For<UserManager<RtUser>>(_userStore, null, null, null, null, null, null, null, null);
        _userManager.Users.Returns(_ => _users.AsQueryable());
        ((IUserRoleStore<RtUser>)_userStore).GetUsersInRoleAsync(default!, default).ReturnsForAnyArgs([]);
        _groupStore.GetAllAsync().ReturnsForAnyArgs(_ => _groups.AsEnumerable());
        _mappingStore.GetAllAsync().ReturnsForAnyArgs(_ => _mappings.ToList());
        _chainResolver.GetSourceChainAsync(Arg.Any<string?>()).Returns([]);

        var localAdministrator = AddUser("admin");
        AddGroup([userManagementRole], users: [localAdministrator]);

        _malloryMapping = AddMapping(_malloryHomeId, "mallory");
        _aliceMapping = AddMapping(_aliceHomeId, "alice");
        _bobMapping = AddMapping(_bobHomeId, "bob");

        _renamedShadow = AddUser("xt_parent_alice");
        _chainResolver.GetSourceChainAsync(_renamedShadow.UserName).Returns([(ParentTenant, "alice")]);
        _mappingStore.FindBySourceUserNamesAsync(default!).ReturnsForAnyArgs([_aliceMapping]);

        _sut = new RoleChangeGuard(_userManager, _roleManager, _groupStore, Substitute.For<IGroupRoleResolver>(),
            _userStore, _mappingStore, _chainResolver, Substitute.For<ICrossTenantAuthenticationService>(), _platformRoles, Substitute.For<IOctoClientStore>(),
            Substitute.For<ISoleAdministratorRecords>(), new CapturingLogger<RoleChangeGuard>());
    }

    private RtRole AddRole(string name, bool platform)
    {
        var role = new RtRoleBuilder().WithName(name).Build();
        role.RtId = OctoObjectId.GenerateNewId();
        role.NormalizedName = name.ToUpperInvariant();
        _roleManager.FindByIdAsync(role.RtId.ToString()).Returns(role);
        _roleManager.FindByNameAsync(name).Returns(role);
        _platformRoles.IsPlatformRole(role).Returns(platform);
        _roles.Add(role);
        return role;
    }

    private RtUser AddUser(string userName)
    {
        var user = new RtUser { RtId = OctoObjectId.GenerateNewId(), UserName = userName };
        _users.Add(user);
        _userManager.FindByIdAsync(user.RtId.ToString()).Returns(user);
        return user;
    }

    private RtGroup AddGroup(RtRole[] roles, RtUser[]? users = null, RtExternalTenantUserMapping[]? mappings = null)
    {
        var group = new RtGroup { RtId = OctoObjectId.GenerateNewId() };
        _groupStore.GetRoleIdsAsync(group.RtId).Returns(roles.Select(role => role.RtId.ToString()).ToList());
        _groupStore.GetMemberClientIdsAsync(group.RtId).Returns([]);
        _groupStore.GetMemberGroupIdsAsync(group.RtId).Returns([]);
        _groupStore.GetMemberUserIdsAsync(group.RtId).Returns((users ?? []).Select(user => user.RtId.ToString()).ToList());
        _groupStore.GetMemberExternalUserIdsAsync(group.RtId)
            .Returns((mappings ?? []).Select(mapping => mapping.RtId.ToString()).ToList());
        _groups.Add(group);
        return group;
    }

    private RtExternalTenantUserMapping AddMapping(string sourceUserId, string sourceUserName)
    {
        var mapping = new RtExternalTenantUserMapping
        {
            RtId = OctoObjectId.GenerateNewId(),
            SourceTenantId = ParentTenant,
            SourceUserId = sourceUserId,
            SourceUserName = sourceUserName,
            MappedRoleIds = new AttributeStringValueList([])
        };
        _mappings.Add(mapping);
        return mapping;
    }

    private RoleChangeCaller RenamedShadowBoundToMallory() =>
        new(_renamedShadow.RtId.ToString(), "studio", [UserManagement])
        {
            HasNoActor = true,
            BoundIdentities = [(ParentTenant, _malloryHomeId)]
        };

    private Task<RoleChangeDecision> GrantCustomRoleTo(RtExternalTenantUserMapping mapping) =>
        _sut.EvaluateAsync(RenamedShadowBoundToMallory(),
            new RoleGraphChange.MappingRoles(mapping.RtId.ToString(), null, null, [_customRole.RtId.ToString()]),
            TestContext.Current.CancellationToken);

    private static void ShouldBeSelfGrant(RoleChangeDecision decision)
    {
        decision.IsAllowed.Should().BeFalse();
        decision.Reason.Should().Be(RoleChangeReasons.SelfGrant);
    }

    [Fact]
    public async Task RenamedShadowCaller_GrantingTheMappingOfItsBoundIdentity_IsASelfGrant() =>
        ShouldBeSelfGrant(await GrantCustomRoleTo(_malloryMapping));

    [Fact]
    public async Task RenamedShadowCaller_GrantingTheMappingItsCurrentNameSelects_StaysASelfGrant() =>
        ShouldBeSelfGrant(await GrantCustomRoleTo(_aliceMapping));

    [Fact]
    public async Task RenamedShadowCaller_GrantingAnUnrelatedMapping_IsAllowed() =>
        (await GrantCustomRoleTo(_bobMapping)).IsAllowed.Should().BeTrue();

    [Fact]
    public async Task RenamedShadowCaller_CreatingAMappingForItsBoundIdentity_IsASelfGrant()
    {
        var decision = await _sut.EvaluateAsync(RenamedShadowBoundToMallory(),
            new RoleGraphChange.MappingRoles(null, ParentTenant, "mallory", [_customRole.RtId.ToString()],
                SourceUserId: _malloryHomeId),
            TestContext.Current.CancellationToken);

        ShouldBeSelfGrant(decision);
    }

    [Fact]
    public async Task RenamedShadowCaller_GivingRolesToAGroupItsBoundMappingIsIn_IsASelfGrant()
    {
        var group = AddGroup([], mappings: [_malloryMapping]);

        var decision = await _sut.EvaluateAsync(RenamedShadowBoundToMallory(),
            new RoleGraphChange.GroupRoles(group.RtId.ToString(), [_customRole.RtId.ToString()]),
            TestContext.Current.CancellationToken);

        ShouldBeSelfGrant(decision);
    }
}
