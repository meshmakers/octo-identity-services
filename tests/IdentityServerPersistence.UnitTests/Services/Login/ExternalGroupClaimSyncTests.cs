using System.Security.Claims;
using Duende.IdentityModel;
using FluentAssertions;
using IdentityServerPersistence.Services.Login;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Services.Login;

/// <summary>
///     The group sync of an external login adds the user only to a group whose effective roles (own and nested member
///     groups) contain no role the classifier refuses; anything it cannot read refuses the group (fail closed).
/// </summary>
public class ExternalGroupClaimSyncTests
{
    private readonly IGroupStore _groups = Substitute.For<IGroupStore>();
    private readonly IRoleStore<RtRole> _roles = Substitute.For<IRoleStore<RtRole>>();
    private readonly Dictionary<string, RtGroup> _byName = new(StringComparer.Ordinal);
    private readonly Dictionary<OctoObjectId, List<string>> _groupRoles = new();
    private readonly Dictionary<OctoObjectId, List<string>> _children = new();
    private readonly Dictionary<string, RtRole> _roleById = new(StringComparer.Ordinal);
    private readonly RtUser _user = new() { RtId = OctoObjectId.GenerateNewId(), UserName = "external-user" };
    private readonly LoginGroupAssignmentService _sut;

    public ExternalGroupClaimSyncTests()
    {
        _groups.FindByNameAsync(Arg.Any<string>()).Returns(ci => _byName.GetValueOrDefault(ci.Arg<string>()));
        _groups.FindByIdAsync(Arg.Any<OctoObjectId>())
            .Returns(ci => _byName.Values.FirstOrDefault(g => g.RtId == ci.Arg<OctoObjectId>()));
        _groups.GetAllAsync().Returns(_ => _byName.Values.AsEnumerable());
        _groups.GetMemberUserIdsAsync(Arg.Any<OctoObjectId>()).Returns((IReadOnlyList<string>)[]);
        _groups.GetRoleIdsAsync(Arg.Any<OctoObjectId>())
            .Returns(ci => (IReadOnlyList<string>)(_groupRoles.GetValueOrDefault(ci.Arg<OctoObjectId>()) ?? []));
        _groups.GetMemberGroupIdsAsync(Arg.Any<OctoObjectId>())
            .Returns(ci => (IReadOnlyList<string>)(_children.GetValueOrDefault(ci.Arg<OctoObjectId>()) ?? []));
        _roles.FindByIdAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(ci => _roleById.GetValueOrDefault(ci.Arg<string>()));

        _sut = new LoginGroupAssignmentService(_groups, Substitute.For<IEmailDomainGroupRuleStore>(), _roles,
            new BuiltInRoleExternalClaimClassifier(), NullLogger<LoginGroupAssignmentService>.Instance);
    }

    [Fact]
    public async Task AGroupWithABuiltInRole_IsNotJoined_ACustomRoleGroupIs()
    {
        var privileged = Group("Owners", Role("TenantManagement", builtIn: true));
        var custom = Group("Operators", Role("Plant operators", builtIn: false));

        await SyncAsync("Owners", "Operators");

        await ShouldNotJoinAsync(privileged);
        await ShouldJoinAsync(custom);
    }

    [Fact]
    public async Task ALowerCaseClaim_FindsItsGroup_AndAPrivilegedOneIsStillRefused()
    {
        // the lookup is by normalized name: a claim in any case reaches the group, so the role check must decide
        var privileged = Group("TenantOwners", Role("TenantManagement", builtIn: true));
        var custom = Group("Operators", Role("Plant operators", builtIn: false));

        await SyncAsync("tenantowners", "operators");

        await ShouldNotJoinAsync(privileged);
        await ShouldJoinAsync(custom);
    }

    [Fact]
    public async Task AGroupThatGetsABuiltInRoleOnlyThroughANestedGroup_IsNotJoined()
    {
        var inner = Group("Inner", Role("UserManagement", builtIn: true));
        var outer = Group("Outer");
        _children[outer.RtId] = [inner.RtId.ToString()];

        await SyncAsync("Outer");

        await ShouldNotJoinAsync(outer);
    }

    [Fact]
    public async Task NestedGroupsInACycle_AreFollowedOnce_AndACleanCycleIsJoined()
    {
        var a = Group("A", Role("Viewers", builtIn: false));
        var b = Group("B");
        _children[a.RtId] = [b.RtId.ToString()];
        _children[b.RtId] = [a.RtId.ToString()];

        await SyncAsync("A");

        await ShouldJoinAsync(a);
    }

    [Fact]
    public async Task ARoleThatCannotBeRead_OrALookupThatFails_RefusesTheGroup()
    {
        var unreadable = Group("Unreadable");
        _groupRoles[unreadable.RtId] = [OctoObjectId.GenerateNewId().ToString()];
        var failing = Group("Failing");
        _groups.GetRoleIdsAsync(failing.RtId).ThrowsAsync(new InvalidOperationException("store down"));

        await SyncAsync("Unreadable", "Failing");

        await ShouldNotJoinAsync(unreadable);
        await ShouldNotJoinAsync(failing);
    }

    [Fact]
    public async Task AMemberGroupIdThatCannotBeParsed_RefusesTheGroup()
    {
        var outer = Group("Outer", Role("Plant operators", builtIn: false));
        _children[outer.RtId] = ["not-an-object-id"];

        await SyncAsync("Outer");

        await ShouldNotJoinAsync(outer);
    }

    [Fact]
    public async Task NestingDeeperThanTheLimit_RefusesTheGroup()
    {
        var top = Group("Top");
        var current = top;
        for (var i = 0; i < 12; i++)
        {
            var next = Group($"Level{i}");
            _children[current.RtId] = [next.RtId.ToString()];
            current = next;
        }

        await SyncAsync("Top");

        await ShouldNotJoinAsync(top);
    }

    private RtRole Role(string name, bool builtIn)
    {
        var role = new RtRole
        {
            RtId = OctoObjectId.GenerateNewId(), Name = name, NormalizedName = name.ToUpperInvariant(),
            RtWellKnownName = builtIn ? name : null
        };
        _roleById[role.RtId.ToString()] = role;
        return role;
    }

    private RtGroup Group(string name, params RtRole[] roles)
    {
        var group = new RtGroup
        {
            RtId = OctoObjectId.GenerateNewId(), GroupName = name, NormalizedGroupName = name.ToUpperInvariant()
        };
        _byName[group.NormalizedGroupName] = group;
        _groupRoles[group.RtId] = roles.Select(r => r.RtId.ToString()).ToList();
        return group;
    }

    private Task SyncAsync(params string[] claimedGroups) =>
        _sut.SyncExternalGroupClaimsAsync(_user,
            claimedGroups.Select(g => new Claim(JwtClaimTypes.Role, g)).ToList());

    private Task ShouldJoinAsync(RtGroup group) =>
        _groups.Received(1).AddMemberUserAsync(group.RtId, _user.RtId.ToString());

    private Task ShouldNotJoinAsync(RtGroup group) =>
        _groups.DidNotReceive().AddMemberUserAsync(group.RtId, Arg.Any<string>());
}
