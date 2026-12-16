using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.Services.AdministratorSetReductions;
using IdentityServerPersistence.SystemStores;
using IdentityServices.IntegrationTests.Infrastructure;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.Backend.IdentityServices.Methods;
using Meshmakers.Octo.Communication.Contracts.DataTransferObjects;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.ConstructionKit.Models.System.Generated.System.v2;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Methods;
using Meshmakers.Octo.Services.Methods;
using Meshmakers.Octo.Services.Methods.Authorization;
using Meshmakers.Octo.Services.Notifications.Generated.System.Notification.v2;
using Meshmakers.Octo.Services.Notifications.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.TenantApi;

/// <summary>
///     AB#7914: the role change guard of the user role endpoints (REST) and the methods <c>User.SetRoles</c> /
///     <c>AddRole</c> / <c>RemoveRole</c>. Real MongoDB, real identity host. Every scenario of the escalation rules runs
///     against both transports (<see cref="Transports" />) and must answer alike: REST 403/409 problem+json with the
///     <c>code</c> extension, methods <c>METHOD_FORBIDDEN</c> with the parameter <c>reason</c>. The last-administrator
///     tests first remove every effective <c>UserManagement</c> holder of the test database, so exactly the holders
///     a test creates exist.
/// </summary>
public class RoleChangeGuardTests : IntegrationTestBase, IDisposable
{
    private const string UserManagement = "UserManagement";

    private readonly WebApplicationFactory<Program> _host;
    private readonly List<string> _restAudit = [];
    private readonly List<Dictionary<string, string>> _methodAudit = [];

    /// <summary>The tenant each record of <see cref="_restAudit" /> and <see cref="_methodAudit" /> was written to.</summary>
    private readonly List<string> _restAuditTenants = [];
    private readonly List<string> _methodAuditTenants = [];

    /// <summary>The events of the sole-administrator exception as written to the tenant event log (audit criterion).</summary>
    private readonly List<(string TenantId, string EventName, string Message, Dictionary<string, string> Details)>
        _soleAdministratorEvents = [];
    private readonly ShiftedClock _clock = new();
    private readonly HashSet<string> _sourceUserIdsWithFailingLookup = [];

    public RoleChangeGuardTests(CustomWebApplicationFactory factory) : base(factory)
    {
        var events = Substitute.For<IEventRepository>();
        events.When(e => e.StoreWarningEvent(Arg.Any<string>(), Arg.Any<RtEventSourcesEnum>(), Arg.Any<string>(),
                Arg.Any<RtEntityId?>()))
            .Do(call =>
            {
                lock (_restAudit)
                {
                    _restAudit.Add(call.ArgAt<string>(2));
                    _restAuditTenants.Add(call.ArgAt<string>(0));
                }
            });
        events.When(e => e.StoreEventAsync(Arg.Any<string>(), Arg.Any<RtEventSourcesEnum>(),
                Arg.Any<RtEventLevelsEnum>(), Arg.Any<string>(), Arg.Any<string?>(),
                Arg.Any<IReadOnlyCollection<KeyValuePair<string, string>>?>(), Arg.Any<RtEntityId?>()))
            .Do(call =>
            {
                var category = call.ArgAt<string?>(4);
                if (category is SoleAdministratorRecords.SelfGrantEventName or SoleAdministratorRecords.ReductionEventName)
                {
                    lock (_soleAdministratorEvents)
                    {
                        _soleAdministratorEvents.Add((call.ArgAt<string>(0), category, call.ArgAt<string>(3),
                            (call.ArgAt<IReadOnlyCollection<KeyValuePair<string, string>>?>(5) ?? [])
                            .ToDictionary(d => d.Key, d => d.Value)));
                    }

                    return;
                }

                if (category != IdentityMethodAuditWriter.Category)
                {
                    return;
                }

                lock (_methodAudit)
                {
                    _methodAudit.Add((call.ArgAt<IReadOnlyCollection<KeyValuePair<string, string>>?>(5) ?? [])
                        .ToDictionary(d => d.Key, d => d.Value));
                    _methodAuditTenants.Add(call.ArgAt<string>(0));
                }
            });
        _host = factory.WithWebHostBuilder(b => b.ConfigureTestServices(services =>
        {
            services.AddSingleton(events);
            // The clock of the reduction record (no shift unless a test sets one)
            services.AddSingleton<TimeProvider>(_clock);
            services.AddScoped<CrossTenantAuthenticationService>();
            services.AddScoped<ICrossTenantAuthenticationService>(provider => new SourceUserLookupFailingFor(
                provider.GetRequiredService<CrossTenantAuthenticationService>(), _sourceUserIdsWithFailingLookup));
        }));
    }

    public static TheoryData<string> Transports => new() { "rest", "method" };

    /// <summary>
    ///     Every test instance builds its own derived host; an undisposed host keeps its configuration file watchers
    ///     (inotify instances), and the CI agents allow only 128 of them.
    /// </summary>
    public void Dispose()
    {
        try
        {
            if (_wroteReductionRecords)
            {
                // The region "Sole administrator" leaves no reduction record behind in the shared system tenant.
                EraseReductionRecordsAsync().GetAwaiter().GetResult();
            }
        }
        finally
        {
            _host.Dispose();
        }
    }

    #region Self-grant

    [Theory]
    [MemberData(nameof(Transports))]
    public async Task SelfGrant_AddingARoleToOneself_IsRefused_AndChangesNothing(string transport)
    {
        var admin = await NewUserAsync();
        var custom = await NewRoleAsync();
        var t = Transport(transport);
        var self = new Caller(admin.RtId.ToString(), null, [UserManagement]);

        var add = await t.AddAsync(self, admin, custom);
        var set = await t.SetAsync(self, admin, custom);

        add.Should().Be(Refused("self-grant"));
        set.Should().Be(Refused("self-grant"));
        (await DirectRolesAsync(admin)).Should().BeEmpty();
    }

    [Theory]
    [MemberData(nameof(Transports))]
    public async Task SelfGrant_SetRolesWithAnExtraRole_IsRefused_ButTheUnchangedListSucceeds_AndOwnRolesCanBeRemoved(
        string transport)
    {
        var a = await NewRoleAsync();
        var b = await NewRoleAsync();
        var admin = await NewUserAsync(a, b);
        var t = Transport(transport);
        var self = new Caller(admin.RtId.ToString(), null, [UserManagement]);
        var extra = await NewRoleAsync();

        (await t.SetAsync(self, admin, a, b, extra)).Should().Be(Refused("self-grant"));
        (await DirectRolesAsync(admin)).Should().BeEquivalentTo(a.ToUpperInvariant(), b.ToUpperInvariant());

        // Studio saves the own profile with the unchanged direct-role list: no difference, nothing refused, nothing written.
        (await t.SetAsync(self, admin, b, a)).Should().Be(Accepted);
        (await DirectRolesAsync(admin)).Should().BeEquivalentTo(a.ToUpperInvariant(), b.ToUpperInvariant());

        // removing one's own role is not an escalation
        (await t.RemoveAsync(self, admin, a)).Should().Be(Accepted);
        (await t.SetAsync(self, admin)).Should().Be(Accepted);
        (await DirectRolesAsync(admin)).Should().BeEmpty();
    }

    #endregion

    #region Grant only what you hold

    [Theory]
    [MemberData(nameof(Transports))]
    public async Task BuiltInRole_TheCallerDoesNotHold_IsRefused_WithTheRoleNames_ButHeldAndCustomRolesAreGranted(
        string transport)
    {
        var secret = await NewRoleAsync(builtIn: true);
        var held = await NewRoleAsync(builtIn: true);
        var custom = await NewRoleAsync();
        var target = await NewUserAsync();
        var t = Transport(transport);
        var admin = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement, held]);

        (await t.AddAsync(admin, target, secret)).Should().Be(Refused("role-not-held", secret));
        (await t.SetAsync(admin, target, secret, custom)).Should().Be(Refused("role-not-held", secret));
        (await DirectRolesAsync(target)).Should().BeEmpty();

        (await t.AddAsync(admin, target, held)).Should().Be(Accepted, "the caller holds the built-in role");
        (await t.AddAsync(admin, target, custom)).Should().Be(Accepted, "custom roles are free");
        (await DirectRolesAsync(target)).Should().BeEquivalentTo(held.ToUpperInvariant(), custom.ToUpperInvariant());
    }

    [Theory]
    [MemberData(nameof(Transports))]
    public async Task SetRoles_IsCheckedOnTheDifference_ARoleThatStaysIsNotJudged_AndItMayBeRemoved(string transport)
    {
        var secret = await NewRoleAsync(builtIn: true);
        var custom = await NewRoleAsync();
        var target = await NewUserAsync(secret);
        var t = Transport(transport);
        var admin = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);

        (await t.SetAsync(admin, target, secret, custom)).Should().Be(Accepted);
        (await DirectRolesAsync(target)).Should().BeEquivalentTo(secret.ToUpperInvariant(), custom.ToUpperInvariant());

        (await t.SetAsync(admin, target, custom)).Should().Be(Accepted, "removing a role is never an escalation");
        (await DirectRolesAsync(target)).Should().BeEquivalentTo(custom.ToUpperInvariant());

        await AddDirectAsync(target, secret);
        (await t.RemoveAsync(admin, target, secret)).Should().Be(Accepted);
    }

    [Theory]
    [MemberData(nameof(Transports))]
    public async Task ClientCaller_IsCheckedWithTheRolesOfTheClient_AndIsNeverSelf(string transport)
    {
        var builtIn = await NewRoleAsync(builtIn: true);
        var target = await NewUserAsync();
        var t = Transport(transport);
        var withoutRole = new Caller(null, "svc-" + Guid.NewGuid().ToString("N"), [UserManagement]);
        var withRole = new Caller(null, "svc-" + Guid.NewGuid().ToString("N"), [UserManagement, builtIn]);

        (await t.AddAsync(withoutRole, target, builtIn)).Should().Be(Refused("role-not-held", builtIn));
        (await DirectRolesAsync(target)).Should().BeEmpty();
        (await t.AddAsync(withRole, target, builtIn)).Should().Be(Accepted);
        (await DirectRolesAsync(target)).Should().BeEquivalentTo(builtIn.ToUpperInvariant());
    }

    [Fact]
    public async Task Rest_SetRoles_WithAnUnknownRoleId_Is404_AndLeavesTheDirectRolesUnchanged()
    {
        var a = await NewRoleAsync();
        var b = await NewRoleAsync();
        var target = await NewUserAsync(a);
        var admin = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);

        using var client = RestClient(admin);
        var ids = new List<string> { (await RoleIdAsync(b)), "507f1f77bcf86cd799439011" };
        var response = await client.PutAsJsonAsync(TenantApiUrl($"users/{target.UserName}/roles"), ids,
            TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await DirectRolesAsync(target)).Should().BeEquivalentTo(a.ToUpperInvariant());
    }

    #endregion

    #region Last user administrator

    [Theory]
    [MemberData(nameof(Transports))]
    public async Task LastAdministrator_RemovingUserManagement_IsRefused_ByRemoveAndSet_AndNothingIsWritten(
        string transport)
    {
        await ClearAdministratorsAsync();
        var other = await NewRoleAsync();
        var admin = await NewUserAsync(UserManagement, other);
        var t = Transport(transport);
        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);

        (await t.RemoveAsync(caller, admin, UserManagement)).Should().Be(Refused("last-administrator"));
        (await t.SetAsync(caller, admin, other)).Should().Be(Refused("last-administrator"));
        (await DirectRolesAsync(admin)).Should().BeEquivalentTo(UserManagement.ToUpperInvariant(),
            other.ToUpperInvariant());

        // keeping UserManagement is fine
        (await t.SetAsync(caller, admin, UserManagement)).Should().Be(Accepted);
        (await DirectRolesAsync(admin)).Should().BeEquivalentTo(UserManagement.ToUpperInvariant());
    }

    [Fact]
    public async Task LastAdministrator_Rest_DeleteAndMergeSource_AreRefused_AndNothingIsWritten()
    {
        await ClearAdministratorsAsync();
        var admin = await NewUserAsync(UserManagement);
        var keeper = await NewUserAsync();
        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);

        using var client = RestClient(caller);
        var delete = await client.DeleteAsync(TenantApiUrl($"users/{admin.UserName}"),
            TestContext.Current.CancellationToken);
        var merge = await client.PostAsJsonAsync(TenantApiUrl($"users/{keeper.UserName}/merge"),
            new { sourceUserName = admin.UserName }, TestContext.Current.CancellationToken);

        await AssertProblemAsync(delete, HttpStatusCode.Conflict, "last-administrator");
        await AssertProblemAsync(merge, HttpStatusCode.Conflict, "last-administrator");
        (await FindUserAsync(admin.UserName!)).Should().NotBeNull();
        (await DirectRolesAsync(admin)).Should().BeEquivalentTo(UserManagement.ToUpperInvariant());
    }

    /// <summary>
    ///     Pre-existing gap: a user who holds UserManagement only through a group, a nested group or a mapping
    ///     counted as still holding it after being deleted, so deleting or merging away the last such holder was not refused.
    ///     The fix is in the shared guard (<c>WouldLeaveNoAdministratorAsync</c>), so the REST delete and the merge source of
    ///     <c>User.Merge</c> (UserMergeService) are both covered.
    /// </summary>
    [Theory]
    [InlineData("group")]
    [InlineData("nested-group")]
    public async Task LastAdministrator_DeleteAndMergeSource_OfAHolderOnlyThroughAGroupOrNestedGroup_AreRefused(
        string path)
    {
        await ClearAdministratorsAsync();
        RtUser admin;
        switch (path)
        {
            case "group":
                admin = await NewUserAsync();
                await AddGroupMemberAsync(await NewGroupAsync(UserManagement), admin);
                break;
            case "nested-group":
                admin = await NewUserAsync();
                var parent = await NewGroupAsync();
                await AddChildGroupAsync(parent, await NewGroupAsync(UserManagement));
                await AddGroupMemberAsync(parent, admin);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(path), path, null);
        }

        var keeper = await NewUserAsync();
        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);
        using var client = RestClient(caller);

        var delete = await client.DeleteAsync(TenantApiUrl($"users/{admin.UserName}"),
            TestContext.Current.CancellationToken);
        var merge = await client.PostAsJsonAsync(TenantApiUrl($"users/{keeper.UserName}/merge"),
            new { sourceUserName = admin.UserName }, TestContext.Current.CancellationToken);

        await AssertProblemAsync(delete, HttpStatusCode.Conflict, "last-administrator");
        await AssertProblemAsync(merge, HttpStatusCode.Conflict, "last-administrator");
        (await FindUserAsync(admin.UserName!)).Should().NotBeNull();
    }

    [Fact]
    public async Task LastAdministrator_DeletingAShadowUserAdministeringThroughItsMapping_Succeeds_TheMappingStays()
    {
        await ClearAdministratorsAsync();
        var shadow = await NewShadowUserWithMappedUserManagementAsync();
        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);
        using var client = RestClient(caller);

        var delete = await client.DeleteAsync(TenantApiUrl($"users/{shadow.UserName}"),
            TestContext.Current.CancellationToken);

        delete.StatusCode.Should().Be(HttpStatusCode.OK,
            "the mapping, not the shadow user, carries the administration; the next session of its identity gets it again");
    }

    [Fact]
    public async Task LastAdministrator_DeletingTheLiveMappingAdministrator_WhileOnlyAMappingOfADeletedSourceUserRemains_IsRefused()
    {
        await ClearAdministratorsAsync();
        var liveMapping = await NewMappingWithUserManagementAsync(await NewUserAsync());
        var deletedSourceUser = await NewUserAsync();
        await NewMappingWithUserManagementAsync(deletedSourceUser);
        await DeleteUserBehindTheGuardAsync(deletedSourceUser);
        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);
        using var client = RestClient(caller);

        var delete = await client.DeleteAsync(TenantApiUrl($"ExternalTenantUserMappings/{liveMapping.RtId}"),
            TestContext.Current.CancellationToken);

        await AssertProblemAsync(delete, HttpStatusCode.Conflict, "last-administrator");
    }

    [Fact]
    public async Task LastAdministrator_DeletingTheLastLocalAdministrator_IsRefused_TheDirectPathCountsNoMappingAtAll()
    {
        await ClearAdministratorsAsync();
        var admin = await NewUserAsync(UserManagement);
        var deletedSourceUser = await NewUserAsync();
        await NewMappingWithUserManagementAsync(deletedSourceUser);
        await DeleteUserBehindTheGuardAsync(deletedSourceUser);
        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);
        using var client = RestClient(caller);

        var delete = await client.DeleteAsync(TenantApiUrl($"users/{admin.UserName}"),
            TestContext.Current.CancellationToken);

        await AssertProblemAsync(delete, HttpStatusCode.Conflict, "last-administrator");
        (await FindUserAsync(admin.UserName!)).Should().NotBeNull();
    }

    [Fact]
    public async Task LastAdministrator_DeletingTheLiveMappingAdministrator_WhileOnlyAMappingOfAnUnreadableSourceTenantRemains_IsRefused()
    {
        await ClearAdministratorsAsync();
        var liveMapping = await NewMappingWithUserManagementAsync(await NewUserAsync());
        await NewMappingWithUserManagementAsync(await NewUserAsync(), sourceTenantId: NewName("unknowntenant"));
        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);
        using var client = RestClient(caller);

        var delete = await client.DeleteAsync(TenantApiUrl($"ExternalTenantUserMappings/{liveMapping.RtId}"),
            TestContext.Current.CancellationToken);

        await AssertProblemAsync(delete, HttpStatusCode.Conflict, "last-administrator");
    }

    [Theory]
    [InlineData("delete")]
    [InlineData("reduce")]
    public async Task LastAdministrator_ChangingTheLiveMappingAdministrator_WhileTheOtherMappingsSourceUserLookupFails_IsRefused(
        string change)
    {
        await ClearAdministratorsAsync();
        var liveMapping = await NewMappingWithUserManagementAsync(await NewUserAsync());
        var sourceUserWithFailingLookup = await NewUserAsync();
        await NewMappingWithUserManagementAsync(sourceUserWithFailingLookup);
        _sourceUserIdsWithFailingLookup.Add(sourceUserWithFailingLookup.RtId.ToString());
        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);
        using var client = RestClient(caller);
        var mappingUrl = TenantApiUrl($"ExternalTenantUserMappings/{liveMapping.RtId}");

        var response = change == "delete"
            ? await client.DeleteAsync(mappingUrl, TestContext.Current.CancellationToken)
            : await client.PutAsJsonAsync(mappingUrl, new UpdateExternalTenantUserMappingDto { RoleIds = [] },
                TestContext.Current.CancellationToken);

        await AssertProblemAsync(response, HttpStatusCode.Conflict, "last-administrator");
    }

    [Theory]
    [InlineData("failing-lookup", "delete")]
    [InlineData("failing-lookup", "reduce")]
    [InlineData("unregistered-source-tenant", "delete")]
    [InlineData("unregistered-source-tenant", "reduce")]
    public async Task LastAdministrator_ChangingTheOnlyMappingAdministrator_WhoseSourceCannotBeRead_IsRefused(
        string unreadableBecause, string change)
    {
        await ClearAdministratorsAsync();
        var sourceUser = await NewUserAsync();
        RtExternalTenantUserMapping onlyMapping;
        if (unreadableBecause == "failing-lookup")
        {
            onlyMapping = await NewMappingWithUserManagementAsync(sourceUser);
            _sourceUserIdsWithFailingLookup.Add(sourceUser.RtId.ToString());
        }
        else
        {
            onlyMapping = await NewMappingWithUserManagementAsync(sourceUser, sourceTenantId: NewName("unknowntenant"));
        }

        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);
        using var client = RestClient(caller);
        var mappingUrl = TenantApiUrl($"ExternalTenantUserMappings/{onlyMapping.RtId}");

        var response = change == "delete"
            ? await client.DeleteAsync(mappingUrl, TestContext.Current.CancellationToken)
            : await client.PutAsJsonAsync(mappingUrl, new UpdateExternalTenantUserMappingDto { RoleIds = [] },
                TestContext.Current.CancellationToken);

        await AssertProblemAsync(response, HttpStatusCode.Conflict, "last-administrator");
    }

    [Fact]
    public async Task LastAdministrator_DeletingAMappingAdministrator_WhileAMappingOfAnExistingSourceUserRemains_Succeeds()
    {
        await ClearAdministratorsAsync();
        var removedMapping = await NewMappingWithUserManagementAsync(await NewUserAsync());
        await NewMappingWithUserManagementAsync(await NewUserAsync());
        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);
        using var client = RestClient(caller);

        var delete = await client.DeleteAsync(TenantApiUrl($"ExternalTenantUserMappings/{removedMapping.RtId}"),
            TestContext.Current.CancellationToken);

        delete.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task LastAdministrator_DeletingAMappingWhoseSourceCannotBeRead_WhileALocalAdministratorExists_Succeeds()
    {
        await ClearAdministratorsAsync();
        await NewUserAsync(UserManagement);
        var sourceUserWithFailingLookup = await NewUserAsync();
        var unreadableMapping = await NewMappingWithUserManagementAsync(sourceUserWithFailingLookup);
        _sourceUserIdsWithFailingLookup.Add(sourceUserWithFailingLookup.RtId.ToString());
        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);
        using var client = RestClient(caller);

        var delete = await client.DeleteAsync(TenantApiUrl($"ExternalTenantUserMappings/{unreadableMapping.RtId}"),
            TestContext.Current.CancellationToken);

        delete.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task LastAdministrator_AChangeThatTakesNoAdministrationPath_IsAllowed_WhileOnlyAnUnreadableMappingAdministers()
    {
        await ClearAdministratorsAsync();
        var sourceUserWithFailingLookup = await NewUserAsync();
        await NewMappingWithUserManagementAsync(sourceUserWithFailingLookup);
        _sourceUserIdsWithFailingLookup.Add(sourceUserWithFailingLookup.RtId.ToString());
        var groupWithoutAdministration = await NewGroupAsync(await NewRoleAsync());
        var plainUser = await NewUserAsync();
        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);
        using var client = RestClient(caller);

        var addMember = await client.PutAsync(
            TenantApiUrl($"groups/{groupWithoutAdministration}/members/users/{plainUser.RtId}"), null,
            TestContext.Current.CancellationToken);

        addMember.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task LastAdministrator_Rest_DeleteAndMerge_OfAUserWhoIsNotTheLastHolder_Succeed()
    {
        await ClearAdministratorsAsync();
        var one = await NewUserAsync(UserManagement);
        var two = await NewUserAsync(UserManagement);
        var plain = await NewUserAsync();
        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);
        using var client = RestClient(caller);

        (await client.DeleteAsync(TenantApiUrl($"users/{one.UserName}"), TestContext.Current.CancellationToken))
            .StatusCode.Should().Be(HttpStatusCode.OK);
        // two is the last holder now, a plain user is no administrator and may be deleted or merged away
        (await client.PostAsJsonAsync(TenantApiUrl($"users/{two.UserName}/merge"), new { sourceUserName = plain.UserName },
            TestContext.Current.CancellationToken)).StatusCode.Should().Be(HttpStatusCode.OK);
        (await FindUserAsync(two.UserName!)).Should().NotBeNull();
    }

    [Theory]
    [MemberData(nameof(Transports))]
    public async Task LastAdministrator_ASecondHolder_ThroughAGroupOrNestedGroup_AllowsTheRemoval_AShadowUsersMappingDoesNot(
        string transport)
    {
        var t = Transport(transport);
        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);

        // through the TenantOwners-like group
        await ClearAdministratorsAsync();
        var admin = await NewUserAsync(UserManagement);
        var member = await NewUserAsync();
        var group = await NewGroupAsync(UserManagement);
        await AddGroupMemberAsync(group, member);
        (await t.RemoveAsync(caller, admin, UserManagement)).Should().Be(Accepted, "a group member holds it too");

        // through a group that contains a group that carries the role
        await ClearAdministratorsAsync();
        admin = await NewUserAsync(UserManagement);
        var parent = await NewGroupAsync();
        var child = await NewGroupAsync(UserManagement);
        await AddChildGroupAsync(parent, child);
        await AddGroupMemberAsync(parent, await NewUserAsync());
        (await t.RemoveAsync(caller, admin, UserManagement)).Should().Be(Accepted, "a nested group grants it");

        // a mapping of a cross-tenant (xt_) shadow user is no other holder: its roles follow the identity bound to a session
        await ClearAdministratorsAsync();
        admin = await NewUserAsync(UserManagement);
        await NewShadowUserWithMappedUserManagementAsync();
        (await t.RemoveAsync(caller, admin, UserManagement)).Should().Be(
            Refused("last-administrator"), "no session is known for the shadow user");
    }

    [Theory]
    [MemberData(nameof(Transports))]
    public async Task LastAdministrator_AClientHoldingUserManagement_DoesNotCount(string transport)
    {
        await ClearAdministratorsAsync();
        var admin = await NewUserAsync(UserManagement);
        await NewClientWithRoleAsync(UserManagement);
        var group = await NewGroupAsync(UserManagement);
        await AddGroupMemberAsync(group, await NewClientAsync());

        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);
        (await Transport(transport).RemoveAsync(caller, admin, UserManagement)).Should()
            .Be(Refused("last-administrator"));
    }

    [Theory]
    [MemberData(nameof(Transports))]
    public async Task LastAdministrator_ADirectHolderAndHolderThroughAGroup_IsNotTheLastWhenTheDirectRoleGoes(
        string transport)
    {
        await ClearAdministratorsAsync();
        var admin = await NewUserAsync(UserManagement);
        var group = await NewGroupAsync(UserManagement);
        await AddGroupMemberAsync(group, admin);
        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);

        // the user still holds UserManagement through the group after the direct edge is gone
        (await Transport(transport).RemoveAsync(caller, admin, UserManagement)).Should().Be(Accepted);
    }

    [Theory]
    [MemberData(nameof(Transports))]
    public async Task LastAdministrator_ATenantWithoutAnyHolder_IsNotBlockedFurther(string transport)
    {
        await ClearAdministratorsAsync();
        var role = await NewRoleAsync();
        var user = await NewUserAsync(role);
        var caller = new Caller(Guid.NewGuid().ToString("N"), null, [UserManagement]);

        (await Transport(transport).RemoveAsync(caller, user, role)).Should().Be(Accepted);
    }

    #endregion

    #region Audit and contract

    [Fact]
    public async Task EveryRestRefusal_WritesOneAuditRecord_WithCallerTargetReasonAndRoleNames_AndNoSecrets()
    {
        var secret = await NewRoleAsync(builtIn: true);
        var target = await NewUserAsync();
        var actor = Guid.NewGuid().ToString("N");
        using var client = RestClient(new Caller(actor, null, [UserManagement]));
        int Count() { lock (_restAudit) { return _restAudit.Count; } }
        var before = Count();

        var response = await client.PutAsync(TenantApiUrl($"users/{target.UserName}/roles/{secret}"), null,
            TestContext.Current.CancellationToken);

        var problem = await AssertProblemAsync(response, HttpStatusCode.Forbidden, "role-not-held");
        problem.GetProperty("roleNames").EnumerateArray().Select(e => e.GetString()).Should().Equal(secret);
        problem.GetProperty("title").GetString().Should().Contain(secret).And.Contain("do not hold");
        Count().Should().Be(before + 1);
        string record;
        lock (_restAudit)
        {
            record = _restAudit[^1];
        }

        record.Should().Contain("Identity.RoleChangeRefused").And.Contain("role-not-held")
            .And.Contain(actor).And.Contain(target.RtId.ToString()).And.Contain(secret);
        record.ToLowerInvariant().Should().NotContain("bearer").And.NotContain("password").And.NotContain("test-token");
    }

    [Fact]
    public async Task EveryMethodRefusal_IsAuditedWithTheOutcomeAndTheReason()
    {
        var secret = await NewRoleAsync(builtIn: true);
        var target = await NewUserAsync();
        var actor = Guid.NewGuid().ToString("N");

        (await Transport("method").AddAsync(new Caller(actor, null, [UserManagement]), target, secret)).Should()
            .Be(Refused("role-not-held", secret));

        Dictionary<string, string> record;
        lock (_methodAudit)
        {
            record = _methodAudit.Last(d => d.GetValueOrDefault("callerSubject") == actor);
        }

        record["outcome"].Should().Be("METHOD_FORBIDDEN");
        record["reason"].Should().Be("role-not-held");
        record["roleNames"].Should().Be(secret);
        record["targetRtId"].Should().Be(target.RtId.ToString());
    }

    [Fact]
    public async Task TheGuard_IsNotCalledFromTheUserStoreOrTheUserManager_SoSetupSeedsAndGrantsStayUnchanged()
    {
        using var scope = CreateScope();
        // role assignments of setup, blueprint seeds, one-time grants, provisioning and login rules go through these types
        foreach (var type in new[] { typeof(OctoUserStore), typeof(OctoUserManager) })
        {
            type.GetConstructors().SelectMany(c => c.GetParameters())
                .Should().NotContain(p => p.ParameterType.Name == "IRoleChangeGuard", type.Name);
        }

        var user = await NewUserAsync();
        var role = await NewRoleAsync(builtIn: true);
        // an assignment through the user manager (what those flows use) is not judged by the guard: self + built-in role
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>();
        (await userManager.AddToRoleAsync(user, role.ToUpperInvariant())).Succeeded.Should().BeTrue();
    }

    #endregion

    #region Sole administrator

    public static TheoryData<string> SoleAdministratorTransports => new() { "rest", "method-forwarded-token" };

    /// <summary>
    ///     The exception on every transport: the only effective UserManagement holder, a local user whose token carries no
    ///     <c>act</c>, grants themselves a custom (non-platform) role. REST knows the token from the request; the method
    ///     path from the token the host forwards (and checked before the handler runs).
    /// </summary>
    [Theory]
    [MemberData(nameof(SoleAdministratorTransports))]
    public async Task SoleAdministrator_SelfGrantOfANonPlatformRole_IsAllowed(string transport)
    {
        var (admin, caller, role) = await SoleAdministratorAsync();

        var result = await SelfGrantAsync(transport, caller, admin, role);

        result.Should().Be(Accepted);
        (await DirectRolesAsync(admin)).Should().Contain(role.ToUpperInvariant());
    }

    /// <summary>The refusals of the exception carry their detail on REST (problem member) and on the method path (parameter).</summary>
    [Theory]
    [InlineData("rest", "other-administrator")]
    [InlineData("method-forwarded-token", "other-administrator")]
    [InlineData("rest", "platform-role")]
    [InlineData("method-forwarded-token", "platform-role")]
    [InlineData("rest", "sole-admin-window")]
    [InlineData("method-forwarded-token", "sole-admin-window")]
    [InlineData("rest-act", "not-local-user")]
    [InlineData("method-forwarded-token-act", "not-local-user")]
    [InlineData("method-no-token", "not-local-user")]
    public async Task SoleAdministrator_Refusals_CarryTheirDetail_OnEveryTransport(string transport, string detail)
    {
        var (admin, caller, role) = await SoleAdministratorAsync();
        switch (detail)
        {
            case "other-administrator":
                await NewUserAsync(UserManagement);
                break;
            case "platform-role":
                role = await NewRoleAsync(builtIn: true);
                break;
            case "sole-admin-window":
                // a second administrator removed through the guard starts the tenant-wide 24 h window
                var other = await NewUserAsync(UserManagement);
                (await Transport("rest").RemoveAsync(caller, other, UserManagement)).Should().Be(Accepted);
                break;
        }

        int RestCount() { lock (_restAudit) { return _restAudit.Count; } }
        int MethodCount() { lock (_methodAudit) { return _methodAudit.Count; } }
        var restBefore = RestCount();
        var methodBefore = MethodCount();

        var (ok, reason, actual) = await SelfGrantWithDetailAsync(transport, caller, admin, role);

        ok.Should().BeFalse();
        reason.Should().Be("self-grant");
        actual.Should().Be(detail);
        (await DirectRolesAsync(admin)).Should().NotContain(role.ToUpperInvariant());

        // Audit criterion: the refusal record names the detail, never a token
        if (transport.StartsWith("rest", StringComparison.Ordinal))
        {
            RestCount().Should().Be(restBefore + 1);
            string record;
            lock (_restAudit)
            {
                record = _restAudit[^1];
            }

            string tenant;
            lock (_restAudit)
            {
                tenant = _restAuditTenants[^1];
            }

            tenant.Should().BeEquivalentTo(NormalizedSystemTenantId);
            // The REST record of a facade refusal names the roles only for role-not-held and built-in-role; the refused
            // roles of a self-grant are in the Identity.Method record of the same call (asserted below)
            record.Should().Contain("Identity.RoleChangeRefused").And.Contain("self-grant")
                .And.Contain($"detail {detail}").And.Contain($"caller subject {admin.RtId}")
                .And.Contain($"target user {admin.RtId}").And.Contain("PUT ").And.Contain($"/roles/{role}");
            record.ToLowerInvariant().Should().NotContain("bearer").And.NotContain("eyj");
        }

        // The method record: every transport writes it (the REST facade calls the same handler)
        MethodCount().Should().BeGreaterThan(methodBefore);
        Dictionary<string, string> methodRecord;
        string methodTenant;
        lock (_methodAudit)
        {
            methodRecord = _methodAudit[^1];
            methodTenant = _methodAuditTenants[^1];
        }

        methodTenant.Should().BeEquivalentTo(NormalizedSystemTenantId);
        methodRecord.Should().Contain("reason", "self-grant").And.Contain("detail", detail)
            .And.Contain("callerSubject", admin.RtId.ToString()).And.Contain("targetRtId", admin.RtId.ToString())
            .And.ContainKey("methodId");
        methodRecord["roleNames"].Should().BeEquivalentTo(role);
        methodRecord.Values.Should().NotContain(v => v.Contains("eyJ", StringComparison.Ordinal));
    }

    /// <summary>
    ///     Audit criterion on a group path: the sole administrator joining a group that carries a platform role is refused,
    ///     the REST refusal record names the group, the caller, the detail and the request, and the method record of the same
    ///     call the group and the refused roles.
    /// </summary>
    [Fact]
    public async Task SoleAdministrator_RefusedGroupJoin_RecordsTheGroup()
    {
        var (admin, caller, _) = await SoleAdministratorAsync();
        var platformRole = await NewRoleAsync(builtIn: true);
        var group = await NewGroupAsync(platformRole);
        int RestCount() { lock (_restAudit) { return _restAudit.Count; } }
        var before = RestCount();

        using var client = RestClient(caller);
        var response = await client.PutAsync(TenantApiUrl($"groups/{group}/members/users/{admin.RtId}"), null,
            TestContext.Current.CancellationToken);

        var problem = await AssertProblemAsync(response, HttpStatusCode.Forbidden, "self-grant");
        problem.GetProperty("detail").GetString().Should().Be("platform-role");
        RestCount().Should().Be(before + 1);
        string record;
        string tenant;
        lock (_restAudit)
        {
            record = _restAudit[^1];
            tenant = _restAuditTenants[^1];
        }

        tenant.Should().BeEquivalentTo(NormalizedSystemTenantId);
        record.Should().Contain("Identity.RoleChangeRefused").And.Contain("self-grant")
            .And.Contain("detail platform-role").And.Contain($"caller subject {admin.RtId}")
            .And.Contain($"group {group}").And.Contain("PUT ").And.Contain($"/groups/{group}/members/users/");
        record.ToLowerInvariant().Should().NotContain("bearer").And.NotContain("eyj");

        // The Identity.Method record of the same call names the group and the refused roles
        Dictionary<string, string> methodRecord;
        string methodTenant;
        lock (_methodAudit)
        {
            methodRecord = _methodAudit[^1];
            methodTenant = _methodAuditTenants[^1];
        }

        methodTenant.Should().BeEquivalentTo(NormalizedSystemTenantId);
        methodRecord.Should().Contain("reason", "self-grant").And.Contain("detail", "platform-role")
            .And.Contain("callerSubject", admin.RtId.ToString()).And.Contain("targetRtId", group.ToString());
        methodRecord["roleNames"].Split(',').Should().ContainEquivalentOf(platformRole);
        methodRecord.Values.Should().NotContain(v => v.Contains("eyJ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task SoleAdministrator_Window_EndsAfter24Hours()
    {
        var (admin, caller, role) = await SoleAdministratorAsync();
        var other = await NewUserAsync(UserManagement);
        (await Transport("rest").RemoveAsync(caller, other, UserManagement)).Should().Be(Accepted);

        _clock.Shift += TimeSpan.FromHours(23);
        (await SelfGrantWithDetailAsync("rest", caller, admin, role)).Detail.Should().Be("sole-admin-window");
        _clock.Shift += TimeSpan.FromHours(2);
        (await SelfGrantAsync("rest", caller, admin, role)).Should().Be(Accepted);
    }

    /// <summary>
    ///     Audit criterion: a real grant through the exception writes <c>Identity.RoleSelfGrantSoleAdministrator</c> and a real
    ///     reduction writes <c>Identity.AdministratorSetReduced</c> into the tenant event log, each with tenant, caller,
    ///     roles or removed holders and path, and without a token.
    /// </summary>
    [Fact]
    public async Task SoleAdministrator_GrantAndReduction_WriteTheirEvents_WithTheFacts_AndNoToken()
    {
        var (admin, caller, role) = await SoleAdministratorAsync();
        lock (_soleAdministratorEvents)
        {
            _soleAdministratorEvents.Clear();
        }

        (await SelfGrantAsync("rest", caller, admin, role)).Should().Be(Accepted);
        var other = await NewUserAsync(UserManagement);
        (await Transport("rest").RemoveAsync(caller, other, UserManagement)).Should().Be(Accepted);

        List<(string TenantId, string EventName, string Message, Dictionary<string, string> Details)> written;
        lock (_soleAdministratorEvents)
        {
            written = [.. _soleAdministratorEvents];
        }

        var grant = written.Should().ContainSingle(e => e.EventName == SoleAdministratorRecords.SelfGrantEventName)
            .Subject;
        grant.TenantId.Should().NotBeNullOrEmpty();
        grant.Details.Should().Contain("tenantId", grant.TenantId)
            .And.Contain("callerRtId", admin.RtId.ToString())
            .And.Contain("path", "direct")
            .And.NotContainKey("targetId");
        grant.Details["roles"].Should().BeEquivalentTo(role);
        grant.Message.Should().Contain(admin.RtId.ToString()).And.ContainEquivalentOf(role);

        var reduction = written.Should().ContainSingle(e => e.EventName == SoleAdministratorRecords.ReductionEventName)
            .Subject;
        reduction.TenantId.Should().Be(grant.TenantId);
        reduction.Details.Should().Contain("tenantId", grant.TenantId)
            .And.Contain("caller", $"subject {admin.RtId}")
            .And.Contain("removedHolders", other.RtId.ToString())
            .And.ContainKey("path");

        foreach (var text in written.SelectMany(e => e.Details.Values.Append(e.Message)))
        {
            text.ToLowerInvariant().Should().NotContain("bearer").And.NotContain("test-token").And.NotContain("eyj");
        }
    }

    /// <summary>
    ///     A reduction record that cannot be parsed (e.g. written through the generic runtime API) refuses the exception
    ///     (fail closed) and never blocks a change that reduces the administrator set: that change replaces the row, and the
    ///     window then runs from the new reduction.
    /// </summary>
    [Fact]
    public async Task SoleAdministrator_BrokenReductionRecord_RefusesTheException_AndNeverBlocksAReduction()
    {
        var (admin, caller, role) = await SoleAdministratorAsync();
        await WriteReductionRecordAsync("{not json");

        (await SelfGrantWithDetailAsync("rest", caller, admin, role)).Detail.Should().Be("sole-admin-window");

        var other = await NewUserAsync(UserManagement);
        (await Transport("rest").RemoveAsync(caller, other, UserManagement)).Should().Be(Accepted);

        _clock.Shift += TimeSpan.FromHours(23);
        (await SelfGrantWithDetailAsync("rest", caller, admin, role)).Detail.Should().Be("sole-admin-window");
        _clock.Shift += TimeSpan.FromHours(2);
        (await SelfGrantAsync("rest", caller, admin, role)).Should().Be(Accepted);
    }

    private bool _wroteReductionRecords;

    /// <summary>
    ///     Erases every reduction record row of the system tenant, so a test of the region starts without one and leaves
    ///     none for later tests (also not a row written with the shifted clock or a broken one).
    /// </summary>
    private async Task EraseReductionRecordsAsync()
    {
        using var scope = CreateScope();
        var repository = scope.ServiceProvider.GetRequiredService<ISystemContext>().GetSystemTenantRepositoryAsAdmin();
        using var session = await repository.GetSessionAsync();
        session.StartTransaction();
        var rows = await repository.GetRtEntitiesByTypeAsync<RtTenantConfiguration>(session,
            RtEntityQueryOptions.Create().FieldEquals(nameof(RtTenantConfiguration.RtWellKnownName),
                AdministratorSetReductionStore.ConfigurationKey));
        foreach (var row in rows.Items)
        {
            await repository.DeleteOneRtEntityByRtIdAsync<RtTenantConfiguration>(session, row.RtId,
                Meshmakers.Octo.Runtime.Contracts.Repositories.DeleteOptions.Erase);
        }

        await session.CommitTransactionAsync();
    }

    /// <summary>Overwrites the value of the tenant's reduction record row, as a generic runtime write could.</summary>
    private async Task WriteReductionRecordAsync(string value)
    {
        using var scope = CreateScope();
        var repository = scope.ServiceProvider.GetRequiredService<ISystemContext>().GetSystemTenantRepositoryAsAdmin();
        using var session = await repository.GetSessionAsync();
        session.StartTransaction();
        var rows = await repository.GetRtEntitiesByTypeAsync<RtTenantConfiguration>(session,
            RtEntityQueryOptions.Create().FieldEquals(nameof(RtTenantConfiguration.RtWellKnownName),
                AdministratorSetReductionStore.ConfigurationKey));
        var row = rows.Items.OrderBy(r => r.RtId).FirstOrDefault();
        if (row == null)
        {
            await repository.InsertOneRtEntityAsync(session, new RtTenantConfiguration
            {
                RtId = AdministratorSetReductionStore.RowRtId,
                RtWellKnownName = AdministratorSetReductionStore.ConfigurationKey,
                ConfigurationValue = value
            });
        }
        else
        {
            row.ConfigurationValue = value;
            await repository.ReplaceOneRtEntityByIdAsync(session, row.RtId, row);
        }

        await session.CommitTransactionAsync();
    }

    /// <summary>
    ///     A tenant whose only UserManagement holder is a fresh local user; the clock moves past every reduction record an
    ///     earlier test wrote (each test of this region moves it two days further).
    /// </summary>
    private async Task<(RtUser Admin, Caller Caller, string Role)> SoleAdministratorAsync()
    {
        _clock.Shift = TimeSpan.FromDays(2 * Interlocked.Increment(ref _soleAdministratorEpoch));
        _wroteReductionRecords = true;
        await EraseReductionRecordsAsync();
        await ClearAdministratorsAsync();
        var admin = await NewUserAsync(UserManagement);
        var role = await NewRoleAsync();
        return (admin, new Caller(admin.RtId.ToString(), null, [UserManagement]), role);
    }

    private static int _soleAdministratorEpoch;

    private async Task<Result> SelfGrantAsync(string transport, Caller caller, RtUser admin, string role)
    {
        var (ok, reason, _) = await SelfGrantWithDetailAsync(transport, caller, admin, role);
        return ok ? Accepted : Refused(reason!);
    }

    private async Task<(bool Ok, string? Reason, string? Detail)> SelfGrantWithDetailAsync(string transport,
        Caller caller, RtUser admin, string role)
    {
        if (transport.StartsWith("rest", StringComparison.Ordinal))
        {
            using var client = RestClient(caller, transport == "rest-act" ? "impersonator" : null);
            var response = await client.PutAsync(TenantApiUrl($"users/{admin.UserName}/roles/{role}"), null,
                TestContext.Current.CancellationToken);
            if (response.IsSuccessStatusCode)
            {
                return (true, null, null);
            }

            var json = await AssertProblemAsync(response, HttpStatusCode.Forbidden, "self-grant");
            return (false, json.GetProperty("code").GetString(),
                json.TryGetProperty("detail", out var d) ? d.GetString() : null);
        }

        var token = transport switch
        {
            "method-forwarded-token" => UnsignedToken(caller.Subject!, actor: null),
            "method-forwarded-token-act" => UnsignedToken(caller.Subject!, actor: "impersonator"),
            _ => null
        };
        var outcome = await InvokeOutcomeAsync<UserAddRoleHandler, UserAddRoleParameters>(caller, admin,
            new UserAddRoleParameters { RoleName = role }, SystemIdentityCkIds.UserAddRoleMethodId, token);
        if (outcome.IsSuccess)
        {
            return (true, null, null);
        }

        outcome.Failure!.Code.Should().Be("METHOD_FORBIDDEN");
        return (false, outcome.Failure.Parameters!["reason"], outcome.Failure.Parameters.GetValueOrDefault("detail"));
    }

    /// <summary>
    ///     The payload of a forwarded access token. The handler reads only whether it carries <c>act</c>; the method host
    ///     checks the token before (see <c>AForgedCaller_WithoutAValidToken_IsRejectedByTheHost</c> in UserRoleMethodTests).
    /// </summary>
    private static string UnsignedToken(string subject, string? actor)
    {
        static string Encode(object value) =>
            Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(value)).TrimEnd('=').Replace('+', '-')
                .Replace('/', '_');

        object payload = actor == null
            ? new { sub = subject }
            : new { sub = subject, act = new { sub = actor } };
        return $"{Encode(new { alg = "none", typ = "JWT" })}.{Encode(payload)}.";
    }

    /// <summary>The system clock moved by <see cref="Shift" />.</summary>
    private sealed class ShiftedClock : TimeProvider
    {
        public TimeSpan Shift { get; set; }

        public override DateTimeOffset GetUtcNow() => base.GetUtcNow() + Shift;
    }

    #endregion

    #region Helpers

    private static readonly Result Accepted = new(true, null, []);

    private static Result Refused(string reason, params string[] roleNames) => new(false, reason, roleNames);

    private sealed record Caller(string? Subject, string? ClientId, string[] Roles);

    /// <summary>The outcome of one call, the same shape for both transports.</summary>
    private sealed record Result(bool Ok, string? Code, string[] RoleNames)
    {
        public bool Equals(Result? other) => other != null && Ok == other.Ok && Code == other.Code &&
                                              RoleNames.SequenceEqual(other.RoleNames);

        public override int GetHashCode() => HashCode.Combine(Ok, Code);
    }

    private abstract class TransportBase
    {
        public abstract Task<Result> AddAsync(Caller caller, RtUser target, string role);
        public abstract Task<Result> RemoveAsync(Caller caller, RtUser target, string role);
        public abstract Task<Result> SetAsync(Caller caller, RtUser target, params string[] roles);
    }

    private TransportBase Transport(string name) =>
        name == "rest" ? new RestTransport(this) : new MethodTransport(this);

    private sealed class RestTransport(RoleChangeGuardTests test) : TransportBase
    {
        public override async Task<Result> AddAsync(Caller caller, RtUser target, string role)
        {
            using var client = test.RestClient(caller);
            return await ToResultAsync(await client.PutAsync(test.TenantApiUrl($"users/{target.UserName}/roles/{role}"),
                null, TestContext.Current.CancellationToken));
        }

        public override async Task<Result> RemoveAsync(Caller caller, RtUser target, string role)
        {
            using var client = test.RestClient(caller);
            return await ToResultAsync(await client.DeleteAsync(
                test.TenantApiUrl($"users/{target.UserName}/roles/{role}"), TestContext.Current.CancellationToken));
        }

        public override async Task<Result> SetAsync(Caller caller, RtUser target, params string[] roles)
        {
            var ids = new List<string>();
            foreach (var role in roles)
            {
                ids.Add(await test.RoleIdAsync(role));
            }

            using var client = test.RestClient(caller);
            return await ToResultAsync(await client.PutAsJsonAsync(test.TenantApiUrl($"users/{target.UserName}/roles"),
                ids, TestContext.Current.CancellationToken));
        }

        private static async Task<Result> ToResultAsync(HttpResponseMessage response)
        {
            if (response.IsSuccessStatusCode)
            {
                return Accepted;
            }

            if (response.Content.Headers.ContentType?.MediaType != "application/problem+json")
            {
                return new Result(false, ((int)response.StatusCode).ToString(), []);
            }

            var json = await response.Content.ReadFromJsonAsync<JsonElement>();
            var names = json.TryGetProperty("roleNames", out var array)
                ? array.EnumerateArray().Select(e => e.GetString()!).ToArray()
                : [];
            return new Result(false, json.GetProperty("code").GetString(), names);
        }
    }

    private sealed class MethodTransport(RoleChangeGuardTests test) : TransportBase
    {
        public override Task<Result> AddAsync(Caller caller, RtUser target, string role) =>
            test.InvokeAsync<UserAddRoleHandler, UserAddRoleParameters>(caller, target,
                new UserAddRoleParameters { RoleName = role }, SystemIdentityCkIds.UserAddRoleMethodId);

        public override Task<Result> RemoveAsync(Caller caller, RtUser target, string role) =>
            test.InvokeAsync<UserRemoveRoleHandler, UserRemoveRoleParameters>(caller, target,
                new UserRemoveRoleParameters { RoleName = role }, SystemIdentityCkIds.UserRemoveRoleMethodId);

        public override Task<Result> SetAsync(Caller caller, RtUser target, params string[] roles) =>
            test.InvokeAsync<UserSetRolesHandler, UserSetRolesParameters>(caller, target,
                new UserSetRolesParameters { RoleNames = roles }, SystemIdentityCkIds.UserSetRolesMethodId);
    }

    private async Task<Result> InvokeAsync<THandler, TParameters>(Caller caller, RtUser target, TParameters parameters,
        string methodId, string? forwardedToken = null) where THandler : ICkMethodHandler<TParameters>
        where TParameters : class
    {
        var outcome = await InvokeOutcomeAsync<THandler, TParameters>(caller, target, parameters, methodId, forwardedToken);
        if (outcome.IsSuccess)
        {
            return Accepted;
        }

        outcome.Failure!.Code.Should().Be(caller.Roles.Length > 0 && outcome.Failure.Parameters?.ContainsKey("reason") == true
            ? "METHOD_FORBIDDEN"
            : outcome.Failure.Code);
        var reason = outcome.Failure.Parameters != null && outcome.Failure.Parameters.TryGetValue("reason", out var r)
            ? r
            : outcome.Failure.Code;
        var names = outcome.Failure.Parameters != null && outcome.Failure.Parameters.TryGetValue("roleNames", out var n)
            ? n.Split(',')
            : [];
        return new Result(false, reason, names);
    }

    /// <summary>
    ///     Runs the handler as the method host does after it validated the forwarded token: the principal of the token and
    ///     the token itself (<paramref name="forwardedToken" />, <c>null</c> = a call that forwards none).
    /// </summary>
    private async Task<CkMethodOutcome> InvokeOutcomeAsync<THandler, TParameters>(Caller caller, RtUser target,
        TParameters parameters, string methodId, string? forwardedToken)
        where THandler : ICkMethodHandler<TParameters> where TParameters : class
    {
        using var scope = _host.Services.CreateScope();
        var handler = ActivatorUtilities.CreateInstance<THandler>(scope.ServiceProvider);
        var request = new CkMethodRequest(NormalizedSystemTenantId)
        {
            InvocationId = Guid.NewGuid(),
            MethodId = methodId,
            CkTypeId = "System.Identity/User",
            TargetRtId = target.RtId.ToString(),
            DeadlineUtc = Infrastructure.TestHostMethodDeadlineFloor.DeadlineFromNow(),
            CallerAccessToken = forwardedToken,
            ParametersJson = "{}"
        };
        return await handler.HandleAsync(new CkMethodContext<TParameters>(request, parameters)
        {
            CallerPrincipal = new CkMethodPrincipal(caller.Subject, caller.Roles, ["octo_api"], caller.ClientId)
        }, TestContext.Current.CancellationToken);
    }

    private HttpClient RestClient(Caller caller, string? actor = null)
    {
        var client = _host.CreateClient();
        if (actor != null)
        {
            client.DefaultRequestHeaders.Add(TestAuthHandler.ActorHeader, actor);
        }

        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "test-token");
        client.DefaultRequestHeaders.Add(TestAuthHandler.UserIdHeader, caller.Subject ?? "service");
        client.DefaultRequestHeaders.Add(TestAuthHandler.UserNameHeader, "caller");
        foreach (var role in caller.Roles)
        {
            client.DefaultRequestHeaders.Add(TestAuthHandler.RoleHeader, role);
        }

        if (caller.ClientId != null)
        {
            client.DefaultRequestHeaders.Add(TestAuthHandler.ClientCredentialsHeader, caller.ClientId);
        }

        return client;
    }

    private static async Task<JsonElement> AssertProblemAsync(HttpResponseMessage response, HttpStatusCode status,
        string code)
    {
        response.StatusCode.Should().Be(status);
        response.Content.Headers.ContentType?.MediaType.Should().Be("application/problem+json");
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        json.GetProperty("code").GetString().Should().Be(code);
        return json;
    }

    private static string NewName(string prefix) => $"{prefix}_{Guid.NewGuid():N}";

    /// <summary>A role; a built-in one carries an rtWellKnownName and counts as a platform role (<see cref="TestPlatformRoles" />).</summary>
    private async Task<string> NewRoleAsync(bool builtIn = false)
    {
        var name = NewName(builtIn ? TestPlatformRoles.Prefix + "b7914" : "c7914");
        using var scope = CreateScope();
        var role = new RtRoleBuilder().WithName(name).Build();
        if (builtIn)
        {
            role.RtWellKnownName = name;
        }

        (await scope.ServiceProvider.GetRequiredService<RoleManager<RtRole>>().CreateAsync(role)).Succeeded.Should()
            .BeTrue();
        return name;
    }

    /// <summary>The built-in UserManagement role of the tenant (seeded by the blueprint; created when missing).</summary>
    private async Task<RtRole> EnsureUserManagementAsync()
    {
        using var scope = CreateScope();
        var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<RtRole>>();
        var role = await roleManager.FindByNameAsync(UserManagement);
        if (role == null)
        {
            role = new RtRoleBuilder().WithName(UserManagement).Build();
            role.RtWellKnownName = UserManagement;
            (await roleManager.CreateAsync(role)).Succeeded.Should().BeTrue();
        }

        role.RtWellKnownName.Should().NotBeNullOrEmpty("UserManagement is a built-in role");
        return role;
    }

    private async Task<string> RoleIdAsync(string name)
    {
        using var scope = CreateScope();
        return (await scope.ServiceProvider.GetRequiredService<RoleManager<RtRole>>().FindByNameAsync(name))!.RtId
            .ToString();
    }

    /// <summary>A user holding the given direct roles (a name that is not a role yet is created as a custom role).</summary>
    private async Task<RtUser> NewUserAsync(params string[] directRoles)
    {
        if (directRoles.Contains(UserManagement))
        {
            await EnsureUserManagementAsync();
        }

        var user = await CreateTestUserAsync(NewName("u7914"));
        foreach (var role in directRoles)
        {
            await AddDirectAsync(user, role);
        }

        return user;
    }

    private async Task AddDirectAsync(RtUser user, string role)
    {
        using var scope = CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>();
        var fresh = (await userManager.FindByIdAsync(user.RtId.ToString()))!; // the instance may be stale (rtVersion)
        var result = await userManager.AddToRoleAsync(fresh, role.ToUpperInvariant());
        result.Succeeded.Should().BeTrue(string.Join(";", result.Errors.Select(e => e.Code)));
    }

    private async Task<string[]> DirectRolesAsync(RtUser user)
    {
        using var scope = CreateScope();
        var store = (OctoUserStore)scope.ServiceProvider.GetRequiredService<IUserStore<RtUser>>();
        return (await store.GetDirectRolesAsync(user)).Select(r => r.ToUpperInvariant()).Order().ToArray();
    }

    private async Task<RtUser?> FindUserAsync(string userName)
    {
        using var scope = CreateScope();
        return await scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>().FindByNameAsync(userName);
    }

    /// <summary>Removes every way to hold UserManagement (direct, groups, mappings), so a test starts from a known state.</summary>
    private async Task ClearAdministratorsAsync()
    {
        var role = await EnsureUserManagementAsync();
        var roleId = role.RtId.ToString();
        using var scope = CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>();
        foreach (var holder in await userManager.GetUsersInRoleAsync(role.NormalizedName!))
        {
            await userManager.RemoveFromRoleAsync(holder, role.NormalizedName!);
        }

        var groups = scope.ServiceProvider.GetRequiredService<IGroupStore>();
        foreach (var group in await groups.GetAllAsync())
        {
            var roles = await groups.GetRoleIdsAsync(group.RtId);
            if (roles.Contains(roleId))
            {
                await groups.SetRoleIdsAsync(group.RtId, roles.Where(r => r != roleId).ToList());
            }
        }

        var mappings = scope.ServiceProvider.GetRequiredService<IExternalTenantUserMappingStore>();
        foreach (var mapping in await mappings.GetAllAsync())
        {
            if (mapping.MappedRoleIds?.Contains(roleId) == true)
            {
                mapping.MappedRoleIds = new AttributeStringValueList(mapping.MappedRoleIds.Where(r => r != roleId).ToList());
                await mappings.StoreAsync(mapping);
            }
        }
    }

    private async Task<OctoObjectId> NewGroupAsync(params string[] roles)
    {
        using var scope = CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IGroupStore>();
        var name = NewName("g7914");
        var group = new RtGroup
        {
            RtId = OctoObjectId.GenerateNewId(), GroupName = name, NormalizedGroupName = name.ToUpperInvariant()
        };
        await store.StoreAsync(group);
        var ids = new List<string>();
        foreach (var role in roles)
        {
            ids.Add(await RoleIdAsync(role));
        }

        await store.SetRoleIdsAsync(group.RtId, ids);
        return group.RtId;
    }

    private async Task AddGroupMemberAsync(OctoObjectId group, RtUser user)
    {
        using var scope = CreateScope();
        await scope.ServiceProvider.GetRequiredService<IGroupStore>().AddMemberUserAsync(group, user.RtId.ToString());
    }

    private async Task AddGroupMemberAsync(OctoObjectId group, OctoObjectId clientRtId)
    {
        using var scope = CreateScope();
        await scope.ServiceProvider.GetRequiredService<IGroupStore>().AddMemberClientAsync(group, clientRtId.ToString());
    }

    private async Task AddChildGroupAsync(OctoObjectId parent, OctoObjectId child)
    {
        using var scope = CreateScope();
        await scope.ServiceProvider.GetRequiredService<IGroupStore>().AddMemberGroupAsync(parent, child.ToString());
    }

    private async Task<OctoObjectId> NewClientAsync()
    {
        var client = await CreateTestClientAsync(NewName("c7914"));
        return client.RtId;
    }

    private async Task NewClientWithRoleAsync(string role)
    {
        var clientRtId = await NewClientAsync();
        using var scope = CreateScope();
        await scope.ServiceProvider.GetRequiredService<IClientRoleStore>().AddRoleAsync(clientRtId, role);
    }

    /// <summary>A mapping in this tenant for <paramref name="sourceUser" /> that carries UserManagement.</summary>
    private async Task<RtExternalTenantUserMapping> NewMappingWithUserManagementAsync(RtUser sourceUser,
        string? sourceTenantId = null)
    {
        var userManagementRoleId = (await EnsureUserManagementAsync()).RtId.ToString();
        var mapping = new RtExternalTenantUserMapping
        {
            RtId = OctoObjectId.GenerateNewId(),
            SourceTenantId = sourceTenantId ?? NormalizedSystemTenantId,
            SourceUserId = sourceUser.RtId.ToString(),
            SourceUserName = sourceUser.UserName!,
            MappedRoleIds = new AttributeStringValueList([userManagementRoleId])
        };
        using var scope = CreateScope();
        await scope.ServiceProvider.GetRequiredService<IExternalTenantUserMappingStore>().StoreAsync(mapping);
        return mapping;
    }

    private async Task DeleteUserBehindTheGuardAsync(RtUser user)
    {
        using var scope = CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>();
        var storedUser = (await userManager.FindByIdAsync(user.RtId.ToString()))!;
        (await userManager.DeleteAsync(storedUser)).Succeeded.Should().BeTrue();
    }

    /// <summary>A cross-tenant shadow user (xt_) of this tenant whose mapping carries the UserManagement role id.</summary>
    private async Task<RtUser> NewShadowUserWithMappedUserManagementAsync()
    {
        var roleId = (await EnsureUserManagementAsync()).RtId.ToString();
        var sourceUser = NewName("home");
        var shadowName = CrossTenantShadowUserName.Build(NormalizedSystemTenantId, sourceUser);
        using var scope = CreateScope();
        var shadow = new RtUserBuilder().WithUserName(shadowName).WithEmail($"{shadowName}@example.com").Build();
        (await scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>().CreateAsync(shadow))
            .Succeeded.Should().BeTrue();
        await scope.ServiceProvider.GetRequiredService<IExternalTenantUserMappingStore>().StoreAsync(
            new RtExternalTenantUserMapping
            {
                RtId = OctoObjectId.GenerateNewId(),
                SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = OctoObjectId.GenerateNewId().ToString(),
                SourceUserName = sourceUser,
                MappedRoleIds = new AttributeStringValueList([roleId])
            });
        return shadow;
    }

    /// <summary>The real source user lookup, except that it fails for the ids a test names, as an unreachable source tenant would.</summary>
    private sealed class SourceUserLookupFailingFor(
        ICrossTenantAuthenticationService inner,
        IReadOnlySet<string> failingSourceUserIds) : ICrossTenantAuthenticationService
    {
        public Task<CrossTenantAuthResult?> AuthenticateAsync(string childTenantId, string username, string password) =>
            inner.AuthenticateAsync(childTenantId, username, password);

        public Task<CrossTenantAuthResult?> ValidateCrossTenantAccessAsync(string targetTenantId, string sourceTenantId,
            string sourceUserId) =>
            inner.ValidateCrossTenantAccessAsync(targetTenantId, sourceTenantId, sourceUserId);

        public Task<SiblingGrantRefusal> GetSiblingGrantRefusalAsync(string targetTenantId, string sourceTenantId,
            string sourceUserId) =>
            inner.GetSiblingGrantRefusalAsync(targetTenantId, sourceTenantId, sourceUserId);

        public Task<string?> FindUserIdByNameInTenantAsync(string tenantId, string userName) =>
            inner.FindUserIdByNameInTenantAsync(tenantId, userName);

        public Task<string?> FindUserNameByIdInTenantAsync(string tenantId, string userId) =>
            inner.FindUserNameByIdInTenantAsync(tenantId, userId);

        public Task<bool?> UserExistsInTenantAsync(string tenantId, string userId) =>
            failingSourceUserIds.Contains(userId)
                ? throw new TimeoutException($"The source tenant {tenantId} did not answer.")
                : inner.UserExistsInTenantAsync(tenantId, userId);
    }

    #endregion
}
