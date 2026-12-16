using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Shared.TestUtilities.Fakes;
using Xunit;

namespace IdentityServices.UnitTests.Authorization;

/// <summary>
///     The sole user administrator of a tenant may grant themselves app and custom roles (never a platform role)
///     when nobody else holds <c>UserManagement</c> and the holder set was not reduced in the last 24 h (T1-T6 of the work
///     item). One test per abuse case of the invariant comment; the REST and method transports are covered end to end by
///     the integration tests in region "Sole administrator" of <c>RoleChangeGuardTests</c>.
/// </summary>
public class RoleChangeGuardSoleAdministratorTests
{
    private const string UserManagement = "UserManagement";
    private const string SecretManagement = "SecretManagement";
    private const string TenantManagement = "TenantManagement";
    private const string Accounting = "AccountingManagement";
    private const string Custom = "InvoiceReviewer";

    private static readonly HashSet<string> PlatformNames =
        new([UserManagement, SecretManagement, TenantManagement], StringComparer.OrdinalIgnoreCase);

    private static readonly DateTime Now = new(2026, 12, 3, 20, 0, 0, DateTimeKind.Utc);

    private readonly RoleManager<RtRole> _roleManager =
        Substitute.For<RoleManager<RtRole>>(Substitute.For<IRoleStore<RtRole>>(), null, null, null, null);
    private readonly IPlatformRoleCatalog _platformRoles = Substitute.For<IPlatformRoleCatalog>();
    private readonly IGroupStore _groupStore = Substitute.For<IGroupStore>();
    private readonly IUserStore<RtUser> _userStore = Substitute.For<IUserStore<RtUser>, IUserRoleStore<RtUser>>();
    private readonly UserManager<RtUser> _userManager;
    private readonly IExternalTenantUserMappingStore _mappingStore = Substitute.For<IExternalTenantUserMappingStore>();
    private readonly ICrossTenantShadowUserChainResolver _chainResolver =
        Substitute.For<ICrossTenantShadowUserChainResolver>();
    private readonly IGroupRoleResolver _groupRoleResolver = Substitute.For<IGroupRoleResolver>();
    private readonly ISoleAdministratorRecords _records = Substitute.For<ISoleAdministratorRecords>();
    private readonly List<RtRole> _roles = [];
    private readonly List<RtGroup> _groups = [];
    private readonly List<RtUser> _users = [];
    private readonly List<RtUser> _directHolders = [];
    private readonly List<RtExternalTenantUserMapping> _mappings = [];
    private readonly List<string> _calls = [];
    private readonly CapturingLogger<RoleChangeGuard> _log = new();
    private readonly RoleChangeGuard _sut;

    private readonly RtRole _userManagement;
    private readonly RtRole _secretManagement;
    private readonly RtRole _accounting;
    private readonly RtRole _custom;

    /// <summary>The caller: a local user, the only holder of UserManagement through <see cref="_owners" />.</summary>
    private readonly RtUser _alice;

    /// <summary>A second local user without roles.</summary>
    private readonly RtUser _bob;

    /// <summary>TenantOwners: UserManagement, Alice is a member.</summary>
    private readonly RtGroup _owners;

    /// <summary>The blueprint-seeded app group (MeshmakersAccounting: Accounting).</summary>
    private readonly RtGroup _accountingGroup;

    private DateTime? _newestReduction;

    public RoleChangeGuardSoleAdministratorTests()
    {
        _userManagement = AddRole(UserManagement, UserManagement, platform: true);
        _secretManagement = AddRole(SecretManagement, SecretManagement, platform: true);
        _accounting = AddRole(Accounting, Accounting, platform: false);
        _custom = AddRole(Custom, null, platform: false);
        _platformRoles.IsPlatformRoleName(Arg.Any<string>()).Returns(ci => PlatformNames.Contains(ci.Arg<string>()));
        _platformRoles.IsSeedReadable.Returns(true);
        _roleManager.SupportsQueryableRoles.Returns(true);
        _roleManager.Roles.Returns(_ => _roles.AsQueryable());

        _userManager = Substitute.For<UserManager<RtUser>>(_userStore, null, null, null, null, null, null, null, null);
        _userManager.Users.Returns(_ => _users.AsQueryable());
        ((IUserRoleStore<RtUser>)_userStore).GetUsersInRoleAsync(default!, default)
            .ReturnsForAnyArgs(_ => _directHolders.ToList());
        _groupStore.GetAllAsync().ReturnsForAnyArgs(_ => _groups.AsEnumerable());
        // The mappings are read inside RoleGraph.LoadAsync (users and direct holders follow), so their read marks a
        // graph load; the reduction record is read outside LoadAsync, so "read-record" before it means the order broke.
        _mappingStore.GetAllAsync().ReturnsForAnyArgs(_ =>
        {
            _calls.Add("load-graph");
            return _mappings.ToList();
        });
        _chainResolver.GetSourceChainAsync(Arg.Any<string?>()).Returns([]);

        _alice = AddUser("alice");
        _bob = AddUser("bob");
        _owners = AddGroup([_userManagement], users: [_alice]);
        _accountingGroup = AddGroup([_accounting]);

        _records.UtcNow.Returns(_ => Now);
        _records.GetNewestReductionAsync().Returns(_ =>
        {
            _calls.Add("read-record");
            return _newestReduction;
        });
        _records.RecordReductionAsync(default!, default!, default!).ReturnsForAnyArgs(_ =>
        {
            _calls.Add("write-record");
            return Task.CompletedTask;
        });

        _sut = new RoleChangeGuard(_userManager, _roleManager, _groupStore, _groupRoleResolver, _userStore, _mappingStore,
            _chainResolver, Substitute.For<ICrossTenantAuthenticationService>(), _platformRoles, Substitute.For<IOctoClientStore>(), _records, _log);
    }

    // ---------------------------------------------------------------- fixture

    private RtRole AddRole(string name, string? wellKnownName, bool platform)
    {
        var role = new RtRoleBuilder().WithName(name).Build();
        role.RtId = OctoObjectId.GenerateNewId();
        role.NormalizedName = name.ToUpperInvariant();
        role.RtWellKnownName = wellKnownName;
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

    private RtGroup AddGroup(RtRole[] roles, RtUser[]? users = null, RtGroup[]? children = null,
        RtExternalTenantUserMapping[]? mappings = null)
    {
        var group = new RtGroup { RtId = OctoObjectId.GenerateNewId() };
        _groupStore.GetRoleIdsAsync(group.RtId).Returns(roles.Select(r => r.RtId.ToString()).ToList());
        _groupStore.GetMemberClientIdsAsync(group.RtId).Returns([]);
        _groupStore.GetMemberGroupIdsAsync(group.RtId)
            .Returns((children ?? []).Select(c => c.RtId.ToString()).ToList());
        _groupStore.GetMemberUserIdsAsync(group.RtId).Returns((users ?? []).Select(u => u.RtId.ToString()).ToList());
        _groupStore.GetMemberExternalUserIdsAsync(group.RtId)
            .Returns((mappings ?? []).Select(m => m.RtId.ToString()).ToList());
        _groups.Add(group);
        return group;
    }

    /// <summary>A cross-tenant shadow user served by a mapping that carries <paramref name="roles" />.</summary>
    private RtUser AddShadowUser(params RtRole[] roles)
    {
        var shadow = AddUser("xt_other_carol");
        var mapping = new RtExternalTenantUserMapping
        {
            RtId = OctoObjectId.GenerateNewId(), SourceTenantId = "other",
            SourceUserId = OctoObjectId.GenerateNewId().ToString(),
            MappedRoleIds = new Meshmakers.Octo.Runtime.Contracts.RepositoryEntities.AttributeStringValueList(
                roles.Select(r => r.RtId.ToString()).ToList())
        };
        _mappings.Add(mapping);
        _chainResolver.GetSourceChainAsync(shadow.UserName).Returns([("other", "carol")]);
        _mappingStore.FindBySourceUserNamesAsync(default!).ReturnsForAnyArgs([mapping]);
        return shadow;
    }

    private static string Id(RtGroup group) => group.RtId.ToString();

    private static string Id(RtUser user) => user.RtId.ToString();

    /// <summary>Alice's interactive session: her own <c>sub</c>, no <c>act</c>, UserManagement.</summary>
    private RoleChangeCaller Alice(params string[] more) =>
        new(Id(_alice), "studio", [UserManagement, .. more]) { HasNoActor = true };

    private Task<RoleChangeDecision> JoinAccounting(RoleChangeCaller? caller = null) =>
        _sut.EvaluateAsync(caller ?? Alice(),
            new RoleGraphChange.MemberAdded(Id(_accountingGroup), GroupMemberKind.User, Id(_alice)),
            TestContext.Current.CancellationToken);

    private Task<RoleChangeDecision> DirectSelfGrant(params string[] roles) =>
        _sut.EvaluateAsync(new RoleChangeRequest(Alice(), _alice, [], roles), TestContext.Current.CancellationToken);

    private static void ShouldBeRefused(RoleChangeDecision decision, string detail)
    {
        decision.IsAllowed.Should().BeFalse();
        decision.Reason.Should().Be(RoleChangeReasons.SelfGrant);
        decision.Detail.Should().Be(detail);
    }

    // ---------------------------------------------------------------- happy path

    [Fact]
    public async Task SoleAdministrator_JoiningABlueprintAppGroup_IsAllowedAndAudited()
    {
        var decision = await JoinAccounting();

        decision.IsAllowed.Should().BeTrue();
        await _records.Received(1).RecordSelfGrantAsync(Arg.Any<RoleChangeCaller>(),
            Arg.Is<IReadOnlyCollection<string>>(r => r.SequenceEqual(new[] { Accounting })), "group-member",
            Id(_accountingGroup));
    }

    [Theory]
    [InlineData(Accounting)]
    [InlineData(Custom)]
    public async Task SoleAdministrator_GrantingThemselvesAnAppOrCustomRoleDirectly_IsAllowedAndAudited(string role)
    {
        var decision = await DirectSelfGrant(role);

        decision.IsAllowed.Should().BeTrue();
        await _records.Received(1).RecordSelfGrantAsync(Arg.Any<RoleChangeCaller>(),
            Arg.Is<IReadOnlyCollection<string>>(r => r.SequenceEqual(new[] { role })), "direct", null);
    }

    [Fact]
    public async Task SoleAdministrator_AddingAnAppRoleToTenantOwners_IsRefused_BecauseTheGroupCarriesAPlatformRole()
    {
        var decision = await _sut.EvaluateAsync(Alice(),
            new RoleGraphChange.GroupRoles(Id(_owners), [_userManagement.RtId.ToString(), _accounting.RtId.ToString()]),
            TestContext.Current.CancellationToken);

        // UserManagement is already in the group; the new set still reaches it, so this is a platform role change.
        ShouldBeRefused(decision, SoleAdministratorDetails.PlatformRole);
    }

    [Fact]
    public async Task SoleAdministrator_AddingAnAppRoleToAnotherGroupTheyAreIn_IsAllowed()
    {
        var team = AddGroup([], users: [_alice]);

        var decision = await _sut.EvaluateAsync(Alice(),
            new RoleGraphChange.GroupRoles(Id(team), [_accounting.RtId.ToString()]),
            TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue();
    }

    // ---------------------------------------------------------------- T1: other administrator

    [Fact]
    public async Task T1_SecondDirectHolder_IsRefused()
    {
        _directHolders.Add(_bob);

        ShouldBeRefused(await JoinAccounting(), SoleAdministratorDetails.OtherAdministrator);
        ShouldBeRefused(await DirectSelfGrant(Accounting), SoleAdministratorDetails.OtherAdministrator);
    }

    [Fact]
    public async Task T1_SecondHolderThroughAGroup_IsRefused()
    {
        AddGroup([_userManagement], users: [_bob]);

        ShouldBeRefused(await JoinAccounting(), SoleAdministratorDetails.OtherAdministrator);
    }

    [Fact]
    public async Task T1_SecondHolderThroughANestedGroup_IsRefused()
    {
        var admins = AddGroup([_userManagement]);
        AddGroup([], users: [_bob], children: [admins]);

        ShouldBeRefused(await JoinAccounting(), SoleAdministratorDetails.OtherAdministrator);
    }

    [Fact]
    public async Task T1_ShadowUserHoldingUserManagementThroughAMapping_IsRefused()
    {
        AddShadowUser(_userManagement);

        ShouldBeRefused(await JoinAccounting(), SoleAdministratorDetails.OtherAdministrator);
    }

    [Fact]
    public async Task T1_AMappingGrantingUserManagement_ThatNoShadowUserNameSelects_IsAnotherAdministrator()
    {
        AddUser("xt_meshmakers_mallory");
        _mappings.Add(new RtExternalTenantUserMapping
        {
            RtId = OctoObjectId.GenerateNewId(),
            SourceTenantId = "meshmakers",
            SourceUserId = OctoObjectId.GenerateNewId().ToString(),
            MappedRoleIds = new Meshmakers.Octo.Runtime.Contracts.RepositoryEntities.AttributeStringValueList(
                [_userManagement.RtId.ToString()])
        });

        ShouldBeRefused(await JoinAccounting(), SoleAdministratorDetails.OtherAdministrator);
    }

    [Fact]
    public async Task LastLocalAdministrator_RemovedWhileOnlyAShadowUserHoldsItThroughAMapping_IsRefused()
    {
        AddShadowUser(_userManagement);
        var client = new RoleChangeCaller(null, "svc", [UserManagement]);

        var decision = await _sut.EvaluateAsync(client,
            new RoleGraphChange.MemberRemoved(Id(_owners), GroupMemberKind.User, Id(_alice)),
            TestContext.Current.CancellationToken);

        decision.Reason.Should().Be(RoleChangeReasons.LastAdministrator,
            "a shadow user's mapping roles depend on the identity bound to its session, which the guard cannot see");
        await _records.DidNotReceiveWithAnyArgs().RecordReductionAsync(default!, default!, default!);
    }

    [Theory]
    [InlineData("disabled")]
    [InlineData("locked")]
    [InlineData("never-logged-in")]
    public async Task T1_DisabledLockedOrNeverLoggedInSecondHolder_StillCounts(string state)
    {
        // The holder count includes every user id: the account state is not read, so it cannot open the exception.
        // A user has no separate "disabled" flag: an administrator disables an account with a lockout without end, a
        // sign-in lock is a temporary lockout after failed attempts, and a user who never signed in has an unconfirmed
        // e-mail address, no password and no failed attempts.
        switch (state)
        {
            case "locked":
                _bob.LockoutEnabled = true;
                _bob.AccessFailedCount = 5;
                _bob.LockoutEnd = DateTimeOffset.UtcNow.AddMinutes(15);
                break;
            case "disabled":
                _bob.LockoutEnabled = true;
                _bob.LockoutEnd = DateTimeOffset.MaxValue;
                break;
            case "never-logged-in":
                _bob.EmailConfirmed = false;
                _bob.PasswordHash = null;
                _bob.AccessFailedCount = 0;
                _bob.LockoutEnd = null;
                break;
        }

        _directHolders.Add(_bob);

        ShouldBeRefused(await JoinAccounting(), SoleAdministratorDetails.OtherAdministrator);
    }

    [Fact]
    public async Task T1_CallerWhoIsNoHolderAtAll_IsRefused()
    {
        _groupStore.GetMemberUserIdsAsync(_owners.RtId).Returns([Id(_bob)]);

        ShouldBeRefused(await JoinAccounting(), SoleAdministratorDetails.OtherAdministrator);
    }

    // ---------------------------------------------------------------- T2: local interactive user only

    [Fact]
    public async Task T2_TokenWithActClaim_IsRefused()
    {
        var impersonated = new RoleChangeCaller(Id(_alice), "studio", [UserManagement]) { HasNoActor = false };

        ShouldBeRefused(await JoinAccounting(impersonated), SoleAdministratorDetails.NotLocalUser);
    }

    [Fact]
    public async Task T2_ShadowUserCaller_IsRefused()
    {
        var shadow = AddUser("xt_other_alice");
        _groupStore.GetMemberUserIdsAsync(_owners.RtId).Returns([Id(shadow)]);
        var caller = new RoleChangeCaller(Id(shadow), "studio", [UserManagement]) { HasNoActor = true };

        var decision = await _sut.EvaluateAsync(caller,
            new RoleGraphChange.MemberAdded(Id(_accountingGroup), GroupMemberKind.User, Id(shadow)),
            TestContext.Current.CancellationToken);

        ShouldBeRefused(decision, SoleAdministratorDetails.NotLocalUser);
    }

    [Fact]
    public async Task T2_SubjectThatIsNoUserOfTheTenant_IsRefused()
    {
        // A service-account subject or any subject the tenant does not know as a user.
        const string serviceAccount = "svc-agent";
        var caller = new RoleChangeCaller(serviceAccount, "svc-agent", [UserManagement]) { HasNoActor = true };

        var decision = await _sut.EvaluateAsync(caller,
            new RoleGraphChange.MemberAdded(Id(_accountingGroup), GroupMemberKind.User, serviceAccount),
            TestContext.Current.CancellationToken);

        ShouldBeRefused(decision, SoleAdministratorDetails.NotLocalUser);
    }

    [Fact]
    public async Task T2_ClientCredentialsCaller_IsRefused()
    {
        var client = new RtClientBuilder().WithClientId("ops").WithClientName("ops").Build();
        client.RtId = OctoObjectId.GenerateNewId();
        var clientStore = Substitute.For<IOctoClientStore>();
        clientStore.FindRtClientByIdAsync("ops").Returns(client);
        var sut = new RoleChangeGuard(_userManager, _roleManager, _groupStore, _groupRoleResolver, _userStore,
            _mappingStore, _chainResolver, Substitute.For<ICrossTenantAuthenticationService>(), _platformRoles, clientStore, _records, NullLogger<RoleChangeGuard>.Instance);
        var caller = new RoleChangeCaller(null, "ops", [UserManagement]) { HasNoActor = true };

        var decision = await sut.EvaluateAsync(caller,
            new RoleGraphChange.MemberAdded(Id(_accountingGroup), GroupMemberKind.Client, client.RtId.ToString()),
            TestContext.Current.CancellationToken);

        ShouldBeRefused(decision, SoleAdministratorDetails.NotLocalUser);
    }

    [Fact]
    public async Task T2_CallerWithoutActorMarker_IsRefused()
    {
        // A method call without a forwarded token: the marker defaults to "unknown" and the exception stays closed.
        var unknown = new RoleChangeCaller(Id(_alice), "studio", [UserManagement]);

        ShouldBeRefused(await JoinAccounting(unknown), SoleAdministratorDetails.NotLocalUser);
    }

    [Fact]
    public async Task T2_SelfGrantThroughAMapping_StaysRefused()
    {
        var shadow = AddShadowUser();
        var mappingId = _mappings[0].RtId.ToString();
        _groupStore.GetMemberUserIdsAsync(_owners.RtId).Returns([Id(shadow)]);
        var caller = new RoleChangeCaller(Id(shadow), "studio", [UserManagement]) { HasNoActor = true };

        var decision = await _sut.EvaluateAsync(caller,
            new RoleGraphChange.MappingRoles(mappingId, null, null, [_accounting.RtId.ToString()]),
            TestContext.Current.CancellationToken);

        ShouldBeRefused(decision, SoleAdministratorDetails.NotLocalUser);
    }

    // ---------------------------------------------------------------- T3: 24 h window

    [Fact]
    public async Task T3_ReductionYoungerThan24Hours_IsRefused_AndAfter24HoursAllowed()
    {
        _newestReduction = Now.AddHours(-23).AddMinutes(-59);
        ShouldBeRefused(await JoinAccounting(), SoleAdministratorDetails.SoleAdminWindow);

        _newestReduction = Now.AddHours(-24);
        (await JoinAccounting()).IsAllowed.Should().BeTrue();
    }

    [Fact]
    public async Task T3_UnreadableRecord_IsRefused()
    {
        _records.GetNewestReductionAsync().ThrowsAsync(new InvalidOperationException("broken row"));

        ShouldBeRefused(await JoinAccounting(), SoleAdministratorDetails.SoleAdminWindow);
    }

    [Fact]
    public async Task T3_DirectRemovalOfAnotherAdministrator_RecordsTheReduction()
    {
        _directHolders.Add(_bob);
        _groupRoleResolver.ResolveEffectiveUserRoleIdsAsync(default!, default, default).ReturnsForAnyArgs(new HashSet<string>());

        var decision = await _sut.EvaluateAsync(new RoleChangeRequest(Alice(), _bob, [UserManagement], []),
            TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue();
        await ShouldHaveRecorded(_bob);
    }

    [Fact]
    public async Task T3_DeletingOrMergingAwayAnotherAdministrator_RecordsTheReduction()
    {
        _directHolders.Add(_bob);
        _groupRoleResolver.ResolveEffectiveUserRoleIdsAsync(default!, default, default).ReturnsForAnyArgs(new HashSet<string>());

        // A user delete and the merge source both reach the guard as a deletion (DirectRolesAfter null).
        var decision = await _sut.EvaluateAsync(new RoleChangeRequest(Alice(), _bob, [UserManagement], null),
            TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue();
        await ShouldHaveRecorded(_bob);
    }

    [Fact]
    public async Task T3_DeletingAnAdministratorWhoHoldsItOnlyThroughAGroup_RecordsTheReduction()
    {
        AddGroup([_userManagement], users: [_bob]);

        var decision = await _sut.EvaluateAsync(new RoleChangeRequest(Alice(), _bob, [], null),
            TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue();
        await ShouldHaveRecorded(_bob);
    }

    [Fact]
    public async Task T3_MemberRemoval_RecordsTheReduction()
    {
        var admins = AddGroup([_userManagement], users: [_bob]);

        await ShouldRecordGraphReduction(
            new RoleGraphChange.MemberRemoved(Id(admins), GroupMemberKind.User, Id(_bob)));
    }

    [Fact]
    public async Task T3_GroupSetRoles_RecordsTheReduction()
    {
        var admins = AddGroup([_userManagement], users: [_bob]);

        await ShouldRecordGraphReduction(new RoleGraphChange.GroupRoles(Id(admins), []));
    }

    [Fact]
    public async Task T3_GroupDelete_RecordsTheReduction()
    {
        var admins = AddGroup([_userManagement], users: [_bob]);

        await ShouldRecordGraphReduction(new RoleGraphChange.GroupDeleted(Id(admins)));
    }

    [Fact]
    public async Task T3_ChildGroupRemoval_RecordsTheReduction()
    {
        var adminRole = AddGroup([_userManagement]);
        var team = AddGroup([], users: [_bob], children: [adminRole]);

        await ShouldRecordGraphReduction(
            new RoleGraphChange.MemberRemoved(Id(team), GroupMemberKind.Group, Id(adminRole)));
    }

    [Fact]
    public async Task T3_MappingUpdate_RecordsTheReductionOfTheMapping()
    {
        AddShadowUser(_userManagement);
        var mappingId = _mappings[0].RtId.ToString();

        var decision = await _sut.EvaluateAsync(Alice(),
            new RoleGraphChange.MappingRoles(mappingId, null, null, []), TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue();
        await ShouldHaveRecordedPath(mappingId);
    }

    [Fact]
    public async Task T3_MappingDelete_RecordsTheReductionOfTheMapping()
    {
        AddShadowUser(_userManagement);
        var mappingId = _mappings[0].RtId.ToString();

        var decision = await _sut.EvaluateAsync(Alice(), new RoleGraphChange.MappingDeleted(mappingId),
            TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue();
        await ShouldHaveRecordedPath(mappingId);
    }

    [Fact]
    public async Task MappingOnlyAdministration_DeletingTheLastAdministratorMapping_IsRefused()
    {
        _groupStore.GetMemberUserIdsAsync(_owners.RtId).Returns([]);
        AddShadowUser(_userManagement);
        var client = new RoleChangeCaller(null, "svc", [UserManagement]);

        var decision = await _sut.EvaluateAsync(client,
            new RoleGraphChange.MappingDeleted(_mappings[0].RtId.ToString()), TestContext.Current.CancellationToken);

        decision.Reason.Should().Be(RoleChangeReasons.LastAdministrator);
        await _records.DidNotReceiveWithAnyArgs().RecordReductionAsync(default!, default!, default!);
    }

    [Fact]
    public async Task MappingOnlyAdministration_AChangeThatKeepsTheMapping_IsAllowed()
    {
        _groupStore.GetMemberUserIdsAsync(_owners.RtId).Returns([]);
        AddShadowUser(_userManagement);
        var client = new RoleChangeCaller(null, "svc", [UserManagement]);

        var decision = await _sut.EvaluateAsync(client,
            new RoleGraphChange.MemberAdded(Id(_accountingGroup), GroupMemberKind.User, Id(_bob)),
            TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue();
    }

    [Theory]
    [InlineData("client")]
    [InlineData("second-account")]
    public async Task T3_ReductionByAClientOrASecondIdentity_IsRecordedToo(string who)
    {
        var admins = AddGroup([_userManagement], users: [_bob]);
        var caller = who == "client"
            ? new RoleChangeCaller(null, "ops", [UserManagement])
            : new RoleChangeCaller(Id(AddUser("alice-second")), "studio", [UserManagement]) { HasNoActor = true };

        var decision = await _sut.EvaluateAsync(caller,
            new RoleGraphChange.MemberRemoved(Id(admins), GroupMemberKind.User, Id(_bob)),
            TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue();
        await _records.Received(1).RecordReductionAsync(caller,
            Arg.Is<IReadOnlyCollection<string>>(h => h.SequenceEqual(new[] { Id(_bob) })), Arg.Any<string>());
    }

    [Fact]
    public async Task T3_FailedRecordWrite_RefusesTheReducingChange()
    {
        var admins = AddGroup([_userManagement], users: [_bob]);
        _records.RecordReductionAsync(default!, default!, default!)
            .ReturnsForAnyArgs(Task.FromException(new InvalidOperationException("store down")));

        var act = () => _sut.EvaluateAsync(Alice(),
            new RoleGraphChange.MemberRemoved(Id(admins), GroupMemberKind.User, Id(_bob)),
            TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<InvalidOperationException>();
    }

    [Fact]
    public async Task T3_ChangesThatDoNotShrinkTheHolderSet_RecordNothing()
    {
        var team = AddGroup([_accounting], users: [_bob]);

        (await _sut.EvaluateAsync(Alice(),
            new RoleGraphChange.MemberRemoved(Id(team), GroupMemberKind.User, Id(_bob)),
            TestContext.Current.CancellationToken)).IsAllowed.Should().BeTrue();

        await _records.DidNotReceiveWithAnyArgs().RecordReductionAsync(default!, default!, default!);
    }

    private async Task ShouldRecordGraphReduction(RoleGraphChange change, RtUser? removed = null)
    {
        var decision = await _sut.EvaluateAsync(Alice(), change, TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue();
        await ShouldHaveRecorded(removed ?? _bob);
    }

    private Task ShouldHaveRecordedPath(string removedPathId) =>
        _records.Received(1).RecordReductionAsync(Arg.Any<RoleChangeCaller>(),
            Arg.Is<IReadOnlyCollection<string>>(h => h.SequenceEqual(new[] { removedPathId })), Arg.Any<string>());

    private Task ShouldHaveRecorded(RtUser removed) =>
        _records.Received(1).RecordReductionAsync(Arg.Any<RoleChangeCaller>(),
            Arg.Is<IReadOnlyCollection<string>>(h => h.SequenceEqual(new[] { Id(removed) })), Arg.Any<string>());

    // ---------------------------------------------------------------- log lines: no user member rtId

    /// <summary>
    ///     The WARN line of a reduction through the removal of a user member names the group and "a user member", never
    ///     the removed user's rtId; the persisted record keeps the full text with the rtId.
    /// </summary>
    [Fact]
    public async Task UserMemberRemoval_ReductionLine_CarriesNoUserRtId_TheRecordKeepsIt()
    {
        var admins = AddGroup([_userManagement], users: [_bob]);

        var decision = await _sut.EvaluateAsync(Alice(),
            new RoleGraphChange.MemberRemoved(Id(admins), GroupMemberKind.User, Id(_bob)),
            TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue();
        _log.AllText.Should().Contain("User administrator set reduced").And.Contain($"group {Id(admins)}")
            .And.Contain("a user member removed").And.NotContain(Id(_bob)).And.NotContain(Id(_alice));
        await _records.Received(1).RecordReductionAsync(Arg.Any<RoleChangeCaller>(),
            Arg.Any<IReadOnlyCollection<string>>(), Arg.Is<string>(p => p.Contains(Id(_bob))));
    }

    /// <summary>
    ///     A sole administrator joining an app group: the sole-administrator WARN line and the app-role-grant INFO line name
    ///     the group and "a user member", never the joining user's rtId (here also the caller's subject).
    /// </summary>
    [Fact]
    public async Task UserMemberAdded_SelfGrantAndAppRoleLines_CarryNoUserRtId()
    {
        var decision = await JoinAccounting();

        decision.IsAllowed.Should().BeTrue();
        _log.Messages.Should().Contain(m => m.Contains("sole-administrator self-grant") &&
                                            m.Contains($"group {Id(_accountingGroup)}, a user member"));
        _log.Messages.Should().Contain(m => m.Contains("app-role-grant") && m.Contains("a user member"));
        _log.AllText.Should().NotContain(Id(_alice));
    }

    /// <summary>An administrator adding another user to an app group: the app-role-grant line has no rtId of that user.</summary>
    [Fact]
    public async Task UserMemberAdded_ForAnotherUser_AppRoleLine_CarriesNoUserRtId()
    {
        var decision = await _sut.EvaluateAsync(Alice(),
            new RoleGraphChange.MemberAdded(Id(_accountingGroup), GroupMemberKind.User, Id(_bob)),
            TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue();
        _log.Messages.Should().Contain(m => m.Contains("app-role-grant") && m.Contains("a user member"));
        _log.AllText.Should().NotContain(Id(_bob)).And.NotContain(Id(_alice));
    }

    // ---------------------------------------------------------------- T4: platform roles anywhere in the change

    [Fact]
    public async Task T4_AppGroupWithAPlatformRoleInANestedChildGroup_IsRefused()
    {
        var secrets = AddGroup([_secretManagement]);
        var mixed = AddGroup([_accounting], children: [secrets]);

        var decision = await _sut.EvaluateAsync(Alice(),
            new RoleGraphChange.MemberAdded(Id(mixed), GroupMemberKind.User, Id(_alice)),
            TestContext.Current.CancellationToken);

        ShouldBeRefused(decision, SoleAdministratorDetails.PlatformRole);
    }

    [Fact]
    public async Task T4_PlatformRoleAddedToAGroupServingTheCallerThroughAParent_IsRefused()
    {
        var inner = AddGroup([]);
        AddGroup([], users: [_alice], children: [inner]);

        var decision = await _sut.EvaluateAsync(Alice(),
            new RoleGraphChange.GroupRoles(Id(inner), [_accounting.RtId.ToString(), _secretManagement.RtId.ToString()]),
            TestContext.Current.CancellationToken);

        ShouldBeRefused(decision, SoleAdministratorDetails.PlatformRole);
    }

    [Fact]
    public async Task T4_ChildGroupWithAPlatformRoleAddedUnderTheCallersGroup_IsRefused()
    {
        var team = AddGroup([], users: [_alice]);
        var secrets = AddGroup([_secretManagement, _accounting]);

        var decision = await _sut.EvaluateAsync(Alice(),
            new RoleGraphChange.MemberAdded(Id(team), GroupMemberKind.Group, Id(secrets)),
            TestContext.Current.CancellationToken);

        ShouldBeRefused(decision, SoleAdministratorDetails.PlatformRole);
    }

    [Fact]
    public async Task T4_PlatformRoleTheCallerAlreadyHolds_IsStillRefused()
    {
        var secrets = AddGroup([_secretManagement]);
        var mixed = AddGroup([_accounting], children: [secrets]);

        var decision = await _sut.EvaluateAsync(Alice(SecretManagement),
            new RoleGraphChange.MemberAdded(Id(mixed), GroupMemberKind.User, Id(_alice)),
            TestContext.Current.CancellationToken);

        ShouldBeRefused(decision, SoleAdministratorDetails.PlatformRole);
    }

    [Fact]
    public async Task T4_DirectSelfGrantOfAPlatformRole_IsRefused()
    {
        ShouldBeRefused(await DirectSelfGrant(Accounting, SecretManagement), SoleAdministratorDetails.PlatformRole);
    }

    // ---------------------------------------------------------------- T5: classification

    [Fact]
    public async Task T5_CustomRoleNamedLikeAPlatformRole_IsRefused()
    {
        AddRole(TenantManagement, null, platform: false);

        ShouldBeRefused(await DirectSelfGrant(TenantManagement), SoleAdministratorDetails.PlatformRole);
    }

    [Fact]
    public async Task T5_RoleWithTheBootstrapSeedIsPlatform_ButABlueprintSeededRoleIsAnApp()
    {
        // The catalog decides by the seed (rtWellKnownName of the Bootstrap seed); Accounting has a well-known name of
        // another blueprint and is an app role.
        ShouldBeRefused(await DirectSelfGrant(SecretManagement), SoleAdministratorDetails.PlatformRole);
        (await DirectSelfGrant(Accounting)).IsAllowed.Should().BeTrue();
    }

    [Theory]
    [InlineData(typeof(RoleCreateRoleParameters))]
    [InlineData(typeof(RoleUpdateRoleParameters))]
    public void T5_RoleCrudCannotSetTheWellKnownName(Type parameters)
    {
        // The classification "app role" comes only from blueprint seed metadata: the role methods (and the REST
        // endpoints that call them) take no rtWellKnownName.
        parameters.GetProperties().Select(p => p.Name).Should()
            .NotContain(n => n.Contains("WellKnown", StringComparison.OrdinalIgnoreCase));
    }

    // ---------------------------------------------------------------- T6: last administrator and the race

    [Fact]
    public async Task T6_SoleAdministratorRemovingTheirOwnUserManagement_IsStillRefused_BeforeAndAfterTheException()
    {
        _groupRoleResolver.ResolveEffectiveUserRoleIdsAsync(default!, default, default).ReturnsForAnyArgs(new HashSet<string>());
        _directHolders.Add(_alice);
        _groupStore.GetMemberUserIdsAsync(_owners.RtId).Returns([]);

        var before = await _sut.EvaluateAsync(new RoleChangeRequest(Alice(), _alice, [UserManagement], []),
            TestContext.Current.CancellationToken);
        (await DirectSelfGrant(Accounting)).IsAllowed.Should().BeTrue();
        var after = await _sut.EvaluateAsync(new RoleChangeRequest(Alice(), _alice, [UserManagement, Accounting], []),
            TestContext.Current.CancellationToken);

        before.Reason.Should().Be(RoleChangeReasons.LastAdministrator);
        after.Reason.Should().Be(RoleChangeReasons.LastAdministrator);
    }

    [Theory]
    [InlineData("leave-owners")]
    [InlineData("owners-set-roles")]
    [InlineData("delete-owners")]
    public async Task T6_SoleAdministratorLosingUserManagementThroughTheGraph_IsRefused(string path)
    {
        RoleGraphChange change = path switch
        {
            "leave-owners" => new RoleGraphChange.MemberRemoved(Id(_owners), GroupMemberKind.User, Id(_alice)),
            "owners-set-roles" => new RoleGraphChange.GroupRoles(Id(_owners), []),
            _ => new RoleGraphChange.GroupDeleted(Id(_owners))
        };

        var decision = await _sut.EvaluateAsync(Alice(), change, TestContext.Current.CancellationToken);

        decision.Reason.Should().Be(RoleChangeReasons.LastAdministrator);
        await _records.DidNotReceiveWithAnyArgs().RecordReductionAsync(default!, default!, default!);
    }

    [Fact]
    public async Task T6_DeletingTheirOwnUser_IsRefused()
    {
        _groupRoleResolver.ResolveEffectiveUserRoleIdsAsync(Arg.Is(Id(_alice)), Arg.Any<string>(), Arg.Any<CrossTenantBinding?>())
            .Returns(new HashSet<string> { _userManagement.RtId.ToString() });

        var decision = await _sut.EvaluateAsync(new RoleChangeRequest(Alice(), _alice, [], null),
            TestContext.Current.CancellationToken);

        decision.Reason.Should().Be(RoleChangeReasons.LastAdministrator);
    }

    /// <summary>
    ///     Pre-existing gap fixed in <c>WouldLeaveNoAdministratorAsync</c> (rated low by the Security Office): a deleted user (DELETE
    ///     user, merge source of <c>User.Merge</c>, both a request with <c>DirectRolesAfter</c> null) holds nothing
    ///     afterwards, also not through a group, a nested group or a mapping. Before, such a holder counted as still holding
    ///     <c>UserManagement</c> and the deletion of the last one was not refused.
    /// </summary>
    [Theory]
    [InlineData("group")]
    [InlineData("nested-group")]
    [InlineData("mapping")]
    public async Task T6_DeletingOrMergingAwayTheLastHolderThroughAGroupNestedGroupOrMapping_IsRefused(string path)
    {
        _groupStore.GetMemberUserIdsAsync(_owners.RtId).Returns([]);
        var target = path switch
        {
            "group" => _bob,
            "nested-group" => _bob,
            _ => AddShadowUser(_userManagement)
        };
        if (path == "group")
        {
            AddGroup([_userManagement], users: [_bob]);
        }
        else if (path == "nested-group")
        {
            AddGroup([], users: [_bob], children: [AddGroup([_userManagement])]);
        }

        _groupRoleResolver.ResolveEffectiveUserRoleIdsAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CrossTenantBinding?>())
            .Returns(ci => ci.ArgAt<string>(0) == Id(target)
                ? new HashSet<string> { _userManagement.RtId.ToString() }
                : new HashSet<string>());
        var client = new RoleChangeCaller(null, "svc", [UserManagement]);

        var decision = await _sut.EvaluateAsync(new RoleChangeRequest(client, target, [], null),
            TestContext.Current.CancellationToken);

        decision.Reason.Should().Be(RoleChangeReasons.LastAdministrator);
        decision.RoleNames.Should().Equal(UserManagement);
        await _records.DidNotReceiveWithAnyArgs().RecordReductionAsync(default!, default!, default!);
    }

    [Fact]
    public async Task T6_DeletingAHolderThroughAGroup_WhileAnotherHolderRemains_IsAllowed()
    {
        AddGroup([_userManagement], users: [_bob]);
        _groupRoleResolver.ResolveEffectiveUserRoleIdsAsync(Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CrossTenantBinding?>())
            .Returns(new HashSet<string> { _userManagement.RtId.ToString() });

        var decision = await _sut.EvaluateAsync(new RoleChangeRequest(Alice(), _bob, [], null),
            TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue();
    }

    [Fact]
    public async Task T6_RemovingTheirOwnAppRole_IsAllowed()
    {
        var decision = await _sut.EvaluateAsync(new RoleChangeRequest(Alice(Accounting), _alice, [Accounting], []),
            TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue();
    }

    [Fact]
    public async Task T6_Race_TheRemovalWritesTheRecordInsideTheGuard_AndTheExceptionReadsItAfterTheGraph()
    {
        var admins = AddGroup([_userManagement], users: [_bob]);

        // A removes B: the guard writes the record before it allows the change (the caller writes only afterwards).
        (await _sut.EvaluateAsync(Alice(),
            new RoleGraphChange.MemberRemoved(Id(admins), GroupMemberKind.User, Id(_bob)),
            TestContext.Current.CancellationToken)).IsAllowed.Should().BeTrue();
        _calls.Should().Contain("write-record").And.NotContain("read-record");
        _calls.Clear();

        // A's parallel self-grant: while the graph still shows B, T1 refuses (record not even read) ...
        ShouldBeRefused(await JoinAccounting(), SoleAdministratorDetails.OtherAdministrator);
        _calls.Should().Contain("load-graph").And.NotContain("read-record");
        _calls.Clear();

        // ... and once B's removal is written, the record written before it refuses - read after the graph was loaded.
        _groupStore.GetMemberUserIdsAsync(admins.RtId).Returns([]);
        _newestReduction = Now;
        ShouldBeRefused(await JoinAccounting(), SoleAdministratorDetails.SoleAdminWindow);
        ShouldReadTheRecordOnlyAfterTheGraph();
    }

    [Fact]
    public async Task T6_Race_DirectSelfGrant_ReadsTheRecordOnlyAfterTheGraph()
    {
        _newestReduction = Now;

        var decision = await _sut.EvaluateAsync(new RoleChangeRequest(Alice(), _alice, [], [Accounting]),
            TestContext.Current.CancellationToken);

        ShouldBeRefused(decision, SoleAdministratorDetails.SoleAdminWindow);
        ShouldReadTheRecordOnlyAfterTheGraph();
    }

    /// <summary>
    ///     The record is read exactly once and only after a completed graph load (moving the read before
    ///     <c>LoadGraphAsync</c> would let a parallel removal and self-grant both pass).
    /// </summary>
    private void ShouldReadTheRecordOnlyAfterTheGraph()
    {
        _calls.Should().ContainSingle(c => c == "read-record");
        var read = _calls.IndexOf("read-record");
        read.Should().BeGreaterThan(0, "the graph is loaded before the record is read");
        _calls[read - 1].Should().Be("load-graph", "the record is read right after the graph load the exception judges");
    }

    // ---------------------------------------------------------------- unchanged rules

    [Fact]
    public async Task NoSelfGrant_IsNotAffected_AndWritesNoExceptionAudit()
    {
        var decision = await _sut.EvaluateAsync(Alice(),
            new RoleGraphChange.MemberAdded(Id(_accountingGroup), GroupMemberKind.User, Id(_bob)),
            TestContext.Current.CancellationToken);

        decision.IsAllowed.Should().BeTrue();
        await _records.DidNotReceiveWithAnyArgs()
            .RecordSelfGrantAsync(default!, default!, default!, default);
        await _records.DidNotReceiveWithAnyArgs().GetNewestReductionAsync();
    }
}
