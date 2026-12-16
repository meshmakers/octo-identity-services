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
///     Tokens carry role <b>names</b>, so the role change guard judges a grant by the name the subject will carry.
///     Abuse case: a blueprint seed adds a second role named like a platform role (here <c>SecretManagement</c>) without an
///     <c>rtWellKnownName</c>, or an app role with a platform role's name; a caller holding <c>UserManagement</c> but not
///     <c>SecretManagement</c> grants it by name, by rtId, to a client or through a group. Every path is refused, and a name
///     more than one role carries is refused. Ordinary custom roles and held roles stay free.
/// </summary>
public class RoleChangeGuardPlatformNameTests
{
    private const string UserManagement = "UserManagement";
    private const string SecretManagement = "SecretManagement";
    private const string Custom = "MyCustomRole";

    private static readonly HashSet<string> PlatformNames =
        new([UserManagement, SecretManagement], StringComparer.OrdinalIgnoreCase);

    private readonly RoleManager<RtRole> _roleManager =
        Substitute.For<RoleManager<RtRole>>(Substitute.For<IRoleStore<RtRole>>(), null, null, null, null);
    private readonly IPlatformRoleCatalog _platformRoles = Substitute.For<IPlatformRoleCatalog>();
    private readonly IGroupStore _groupStore = Substitute.For<IGroupStore>();
    private readonly List<RtRole> _roles = [];
    private readonly List<RtGroup> _groups = [];
    private readonly RoleChangeGuard _sut;

    /// <summary>The real platform role <c>SecretManagement</c> of the Bootstrap seed.</summary>
    private readonly RtRole _secretManagement;

    /// <summary>The look-alike: a custom role (no <c>rtWellKnownName</c>) named <c>SecretManagement</c>.</summary>
    private readonly RtRole _lookAlike;

    /// <summary>An ordinary custom role.</summary>
    private readonly RtRole _custom;

    public RoleChangeGuardPlatformNameTests()
    {
        AddRole(UserManagement, UserManagement, platform: true);
        _secretManagement = AddRole(SecretManagement, SecretManagement, platform: true);
        _lookAlike = AddRole(SecretManagement, null, platform: false);
        _custom = AddRole(Custom, null, platform: false);
        _platformRoles.IsPlatformRoleName(Arg.Any<string>()).Returns(ci => PlatformNames.Contains(ci.Arg<string>()));
        _platformRoles.IsSeedReadable.Returns(true);
        _roleManager.Roles.Returns(_ => _roles.AsQueryable());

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

    private RtRole AddRole(string name, string? wellKnownName, bool platform)
    {
        var role = new RtRoleBuilder().WithName(name).Build();
        role.RtId = OctoObjectId.GenerateNewId();
        role.NormalizedName = name.ToUpperInvariant();
        role.RtWellKnownName = wellKnownName;
        _roleManager.FindByIdAsync(role.RtId.ToString()).Returns(role);
        _platformRoles.IsPlatformRole(role).Returns(platform);
        _roles.Add(role);
        return role;
    }

    /// <summary>
    ///     The role store returns <paramref name="role" /> for its name and cannot list roles: the name lookup sees only that
    ///     role, as when the store returned the look-alike first. Isolates the name rule from the ambiguity check.
    /// </summary>
    private void NameLookupReturns(RtRole role)
    {
        _roleManager.SupportsQueryableRoles.Returns(false);
        _roleManager.FindByNameAsync(role.Name!).Returns(role);
    }

    /// <summary>The role store lists every role of the tenant (the production store).</summary>
    private void TenantRolesListed() => _roleManager.SupportsQueryableRoles.Returns(true);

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

    /// <summary>A user administrator that does not hold <c>SecretManagement</c>.</summary>
    private static RoleChangeCaller Admin(params string[] more) => new("user-1", "studio", [UserManagement, .. more]);

    private static void ShouldBeRefused(RoleChangeDecision decision)
    {
        decision.IsAllowed.Should().BeFalse("a role named like a platform role grants what the platform role grants");
        decision.Reason.Should().Be(RoleChangeReasons.RoleNotHeld);
        decision.RoleNames.Should().Equal(SecretManagement);
    }

    // ---- abuse cases ----

    [Fact]
    public async Task GrantByName_LookAlikeResolvedFirst_IsRefused()
    {
        NameLookupReturns(_lookAlike);

        ShouldBeRefused(await _sut.EvaluateGrantAsync(Admin(), [SecretManagement], TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task GrantByNameToAUser_LookAlikeResolvedFirst_IsRefused()
    {
        NameLookupReturns(_lookAlike);
        var target = new RtUser { RtId = OctoObjectId.GenerateNewId(), UserName = "bob" };

        ShouldBeRefused(await _sut.EvaluateAsync(new RoleChangeRequest(Admin(), target, [], [SecretManagement]),
            TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task GrantByName_NameOfTwoRoles_IsRefused_EvenForAHolderOfTheName()
    {
        TenantRolesListed();

        ShouldBeRefused(await _sut.EvaluateGrantAsync(Admin(SecretManagement), [SecretManagement],
            TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task GrantByRtIdToAGroup_LookAlike_IsRefused()
    {
        NameLookupReturns(_secretManagement);
        var group = AddGroup();

        ShouldBeRefused(await _sut.EvaluateAsync(Admin(),
            new RoleGraphChange.GroupRoles(group.RtId.ToString(), [_lookAlike.RtId.ToString()]),
            TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task GrantByRtIdToAGroup_RoleWhoseNameAnotherRoleCarries_IsRefused_EvenForAHolderOfTheName()
    {
        TenantRolesListed();
        var group = AddGroup();

        ShouldBeRefused(await _sut.EvaluateAsync(Admin(SecretManagement),
            new RoleGraphChange.GroupRoles(group.RtId.ToString(), [_lookAlike.RtId.ToString()]),
            TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task ClientGrant_LookAlike_IsRefused()
    {
        NameLookupReturns(_lookAlike);
        var client = new RtClient { RtId = OctoObjectId.GenerateNewId(), ClientId = "other-client" };

        ShouldBeRefused(await _sut.EvaluateClientGrantAsync(Admin(), client, [SecretManagement],
            TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task GroupRole_AddingAMemberToAGroupWithTheLookAlike_IsRefused()
    {
        NameLookupReturns(_secretManagement);
        var group = AddGroup(_lookAlike);

        ShouldBeRefused(await _sut.EvaluateAsync(Admin(),
            new RoleGraphChange.MemberAdded(group.RtId.ToString(), GroupMemberKind.User, "user-2"),
            TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AppRoleNamedLikeAPlatformRole_IsRefused_ForAUserAdministrator()
    {
        var appLookAlike = AddRole(SecretManagement, "SomeApp.SecretManagement", platform: false);
        NameLookupReturns(appLookAlike);

        ShouldBeRefused(await _sut.EvaluateGrantAsync(Admin(), [SecretManagement], TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task GrantOfResolvedRoles_LookAlike_IsRefused()
    {
        ShouldBeRefused(await _sut.EvaluateGrantOfRolesAsync(Admin(), [_lookAlike],
            TestContext.Current.CancellationToken, "admin provisioning into tenant t2"));
    }

    /// <summary>
    ///     Resolved roles of another tenant, ambiguous name: the target holds a custom role <c>Reports</c> and an app role
    ///     <c>Reports</c>. A caller with <c>TenantManagement</c> but neither <c>UserManagement</c> nor <c>Reports</c> grants the
    ///     custom one; the token would carry <c>Reports</c> and the app role's rights, so it is refused with the name. The
    ///     ambiguity is judged over the target's roles, not the call tenant's (which has no <c>Reports</c> at all).
    /// </summary>
    [Fact]
    public async Task GrantOfResolvedRoles_ANameAnotherRoleOfTheirTenantCarries_IsRefused()
    {
        var custom = TargetRole("Reports", null);
        var app = TargetRole("Reports", "SomeApp.Reports");

        var decision = await _sut.EvaluateGrantOfRolesAsync(new RoleChangeCaller("user-1", "studio", ["TenantManagement"]),
            [custom], TestContext.Current.CancellationToken, "admin provisioning into tenant t2",
            [custom, app, TargetRole(SecretManagement, SecretManagement)]);

        decision.IsAllowed.Should().BeFalse("the token carries the name, which grants what the app role grants");
        decision.Reason.Should().Be(RoleChangeReasons.RoleNotHeld);
        decision.RoleNames.Should().Equal("Reports");
    }

    /// <summary>
    ///     Regression: custom roles of the target are free for the same caller when no other role of the target carries their
    ///     names; an app role of another name beside them changes nothing.
    /// </summary>
    [Fact]
    public async Task GrantOfResolvedRoles_UniqueCustomRolesOfTheirTenant_StayFree()
    {
        var custom = TargetRole("Reports", null);
        var other = TargetRole(Custom, null);

        var decision = await _sut.EvaluateGrantOfRolesAsync(new RoleChangeCaller("user-1", "studio", ["TenantManagement"]),
            [custom, other], TestContext.Current.CancellationToken, "admin provisioning into tenant t2",
            [custom, other, TargetRole("Dashboards", "SomeApp.Dashboards")]);

        decision.IsAllowed.Should().BeTrue(decision.Reason);
    }

    /// <summary>A role of another tenant than the call's: never added to the call tenant's role list.</summary>
    private static RtRole TargetRole(string name, string? wellKnownName)
    {
        var role = new RtRoleBuilder().WithName(name).Build();
        role.RtId = OctoObjectId.GenerateNewId();
        role.NormalizedName = name.ToUpperInvariant();
        role.RtWellKnownName = wellKnownName;
        return role;
    }

    [Fact]
    public async Task UnreadableSeed_EveryNameIsAPlatformName_ACustomRoleNotHeldIsRefused()
    {
        NameLookupReturns(_custom);
        _platformRoles.IsPlatformRoleName(Arg.Any<string>()).Returns(true);

        var decision = await _sut.EvaluateGrantAsync(Admin(), [Custom], TestContext.Current.CancellationToken);

        decision.Reason.Should().Be(RoleChangeReasons.RoleNotHeld);
        decision.RoleNames.Should().Equal(Custom);
    }

    // ---- regression: ordinary roles ----

    [Fact]
    public async Task CustomRole_ByName_IsFree_AlsoWithTheTenantRolesListed()
    {
        TenantRolesListed();

        var decision = await _sut.EvaluateGrantAsync(new RoleChangeCaller("user-1", "studio", []), [Custom],
            TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue(decision.Reason);
    }

    [Fact]
    public async Task CustomRole_ByRtIdToAGroup_IsFree()
    {
        TenantRolesListed();
        var group = AddGroup();

        var decision = await _sut.EvaluateAsync(new RoleChangeCaller("user-1", "studio", []),
            new RoleGraphChange.GroupRoles(group.RtId.ToString(), [_custom.RtId.ToString()]),
            TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue(decision.Reason);
    }

    [Fact]
    public async Task HeldPlatformRole_ByRtIdToAGroup_IsAllowed()
    {
        TenantRolesListed();
        _roles.Remove(_lookAlike);
        var group = AddGroup();

        var decision = await _sut.EvaluateAsync(Admin(SecretManagement),
            new RoleGraphChange.GroupRoles(group.RtId.ToString(), [_secretManagement.RtId.ToString()]),
            TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue(decision.Reason);
    }

    [Fact]
    public async Task PlatformRoleNotHeld_ByRtIdToAGroup_IsStillRefused()
    {
        TenantRolesListed();
        _roles.Remove(_lookAlike);
        var group = AddGroup();

        ShouldBeRefused(await _sut.EvaluateAsync(Admin(),
            new RoleGraphChange.GroupRoles(group.RtId.ToString(), [_secretManagement.RtId.ToString()]),
            TestContext.Current.CancellationToken));
    }
}
