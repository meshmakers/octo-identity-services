using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServices.UnitTests.Authorization;

/// <summary>
///     The guard's answer for an automatic group assignment (provider default group, e-mail domain rule target): the users
///     who join at their first login get the group's effective roles, so a built-in role the caller does not hold is
///     refused. Abuse case: a group the guard cannot find in the role graph (deleted between the caller's existence check
///     and the graph load, or never existing) fails closed, because a group that later gets that rtId would receive users
///     nobody judged.
/// </summary>
public class RoleChangeGuardAutoAssignmentTests
{
    private const string UserManagement = "UserManagement";

    private readonly RoleManager<RtRole> _roleManager =
        Substitute.For<RoleManager<RtRole>>(Substitute.For<IRoleStore<RtRole>>(), null, null, null, null);
    private readonly IPlatformRoleCatalog _platformRoles = Substitute.For<IPlatformRoleCatalog>();
    private readonly IGroupStore _groupStore = Substitute.For<IGroupStore>();
    private readonly List<RtGroup> _groups = [];
    private readonly RoleChangeGuard _sut;

    /// <summary>A group without roles.</summary>
    private readonly RtGroup _plain;

    /// <summary>A group carrying the platform role <c>UserManagement</c>.</summary>
    private readonly RtGroup _admins;

    public RoleChangeGuardAutoAssignmentTests()
    {
        var userManagement = new RtRoleBuilder().WithName(UserManagement).Build();
        userManagement.RtId = OctoObjectId.GenerateNewId();
        userManagement.RtWellKnownName = UserManagement;
        _roleManager.FindByNameAsync(UserManagement).Returns(userManagement);
        _roleManager.FindByIdAsync(userManagement.RtId.ToString()).Returns(userManagement);
        _platformRoles.IsPlatformRole(userManagement).Returns(true);

        _plain = AddGroup();
        _admins = AddGroup(userManagement);
        _groupStore.GetAllAsync().ReturnsForAnyArgs(_ => _groups.AsEnumerable());

        var userStore = Substitute.For<IUserStore<RtUser>, IUserRoleStore<RtUser>>();
        ((IUserRoleStore<RtUser>)userStore).GetUsersInRoleAsync(default!, default).ReturnsForAnyArgs([]);
        var userManager = Substitute.For<UserManager<RtUser>>(userStore, null, null, null, null, null, null, null, null);
        userManager.Users.Returns(Array.Empty<RtUser>().AsQueryable());
        var mappingStore = Substitute.For<IExternalTenantUserMappingStore>();
        mappingStore.GetAllAsync().ReturnsForAnyArgs([]);

        _sut = new RoleChangeGuard(userManager, _roleManager, _groupStore, Substitute.For<IGroupRoleResolver>(),
            userStore, mappingStore, Substitute.For<ICrossTenantShadowUserChainResolver>(), Substitute.For<ICrossTenantAuthenticationService>(), _platformRoles,
            Substitute.For<IOctoClientStore>(), Substitute.For<ISoleAdministratorRecords>(), NullLogger<RoleChangeGuard>.Instance);
    }

    private RtGroup AddGroup(params RtRole[] roles)
    {
        var group = new RtGroup { RtId = OctoObjectId.GenerateNewId() };
        _groupStore.GetRoleIdsAsync(group.RtId).Returns(roles.Select(r => r.RtId.ToString()).ToList());
        _groupStore.GetMemberClientIdsAsync(group.RtId).Returns([]);
        _groupStore.GetMemberGroupIdsAsync(group.RtId).Returns([]);
        _groupStore.GetMemberUserIdsAsync(group.RtId).Returns([]);
        _groupStore.GetMemberExternalUserIdsAsync(group.RtId).Returns([]);
        _groups.Add(group);
        return group;
    }

    /// <summary>A user session that holds no built-in role of the groups above.</summary>
    private static RoleChangeCaller Caller(params string[] roles) => new("user-1", "studio", roles);

    [Fact]
    public async Task AGroupThatIsNotInTheRoleGraph_IsRefused_RoleNotHeld()
    {
        var missing = OctoObjectId.GenerateNewId().ToString();

        var decision = await _sut.EvaluateAsync(Caller(UserManagement),
            new RoleGraphChange.GroupAutoAssignment(missing), TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeFalse("a group the guard cannot judge must not become an assignment target");
        decision.Reason.Should().Be(RoleChangeReasons.RoleNotHeld);
    }

    [Fact]
    public async Task AGroupWithoutRoles_IsAllowed()
    {
        var decision = await _sut.EvaluateAsync(Caller(),
            new RoleGraphChange.GroupAutoAssignment(_plain.RtId.ToString()), TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue(decision.Reason);
    }

    [Fact]
    public async Task AGroupWithAPlatformRoleTheCallerLacks_IsRefused_RoleNotHeld()
    {
        var decision = await _sut.EvaluateAsync(Caller(),
            new RoleGraphChange.GroupAutoAssignment(_admins.RtId.ToString()), TestContext.Current.CancellationToken);

        decision.Reason.Should().Be(RoleChangeReasons.RoleNotHeld);
        decision.RoleNames.Should().Contain(UserManagement);
    }
}
