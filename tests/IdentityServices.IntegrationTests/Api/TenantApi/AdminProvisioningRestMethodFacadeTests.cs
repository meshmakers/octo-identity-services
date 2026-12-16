using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServices.IntegrationTests.Infrastructure;
using Meshmakers.Octo.Backend.IdentityServices.Methods;
using Meshmakers.Octo.Common.DistributionEventHub.Services;
using Meshmakers.Octo.Communication.Contracts;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.DataPermissions;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Methods;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Meshmakers.Octo.Services.Methods;
using Meshmakers.Octo.Services.Methods.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.TenantApi;

/// <summary>
///     The admin provisioning writes of <c>AdminProvisioningController</c> and the mapping create of
///     <c>ExternalTenantUserMappingsController</c> are facades of the static <c>ExternalTenantUserMapping</c> methods
///     <c>ProvisionAdmin</c>, <c>ProvisionAdminWithGroups</c>, <c>ProvisionCurrentUser</c>, <c>RemoveAdminProvisioning</c>
///     and <c>CreateMapping</c>. Real MongoDB, real identity host, real child tenants. These tests prove the in-process path
///     outside the request with one <c>Identity.Method</c> event per call, the same end state for REST and the method, the
///     target-tenant rule on the method path (a target outside the caller's subtree is refused, nothing is written there)
///     and the abuse cases.
/// </summary>
public class AdminProvisioningRestMethodFacadeTests : IntegrationTestBase, IDisposable, IAsyncLifetime
{
    private const string TenantManagement = "TenantManagement";
    private const string UserManagement = "UserManagement";

    private readonly FacadeAuditCapture _audit;
    private readonly RequestStateProbe _probe;
    private readonly IDistributionEventHubService _eventHub;
    private readonly SwitchableDataPermissionEvaluator _evaluator;
    private readonly System.Collections.Concurrent.ConcurrentQueue<string> _errors;

    public AdminProvisioningRestMethodFacadeTests(CustomWebApplicationFactory factory) : base(factory)
    {
        // AB#9629 (L3): one host per configuration for the whole class (see Host); what it captures is reset per test.
        _audit = factory.GetOrCreateShared("audit", () => new FacadeAuditCapture());
        _probe = factory.GetOrCreateShared("probe", () => new RequestStateProbe());
        _eventHub = factory.GetOrCreateShared("event-hub", () => Substitute.For<IDistributionEventHubService>());
        _evaluator = factory.GetOrCreateShared("evaluator", () => new SwitchableDataPermissionEvaluator());
        _errors = factory.GetOrCreateShared("errors", () => new System.Collections.Concurrent.ConcurrentQueue<string>());
        _audit.Reset();
        _probe.Reset();
        _eventHub.ClearReceivedCalls();
        _errors.Clear();
    }

    /// <summary>
    ///     Every role a provisioning call grants must be held by the caller, so the administrator of these tests
    ///     holds every role of the system tenant that provisioning gives (all but <c>AiBudgetAdmin</c>), like a
    ///     <c>TenantOwners</c> member.
    /// </summary>
    private string[] _ownerRoles = [];

    public async ValueTask InitializeAsync()
    {
        _ownerRoles = (await RoleNamesAsync(NormalizedSystemTenantId)).ToArray();
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }

    public void Dispose()
    {
        GC.SuppressFinalize(this);
    }

    #region REST runs the method

    [Fact]
    public async Task EveryProvisioningWriteEndpoint_RunsItsMethodInProcess_OutsideTheRequest_OneEvent()
    {
        var host = Host();
        var ct = TestContext.Current.CancellationToken;
        var target = await SharedChildTenantAsync();
        var adminUser = await CreateTestUserAsync(NewName("apa"));
        var groupUser = await CreateTestUserAsync(NewName("apg"));
        var mappedUser = await CreateTestUserAsync(NewName("apm"));
        var tenantManagementRole = await RoleIdAsync(target, TenantManagement);
        var viewers = await GroupIdAsync(target);
        using var http = FacadeCaller.User(_ownerRoles).Client(host);

        var created = await http.PostAsJsonAsync(ProvisioningUrl(target, ""), new
        {
            sourceTenantId = NormalizedSystemTenantId, sourceUserId = adminUser.RtId.ToString(),
            sourceUserName = adminUser.UserName, roleIds = new[] { tenantManagementRole }
        }, ct);
        created.StatusCode.Should().Be(HttpStatusCode.Created, await created.Content.ReadAsStringAsync(ct));
        var createdBody = await created.Content.ReadFromJsonAsync<JsonElement>(ct);
        var mappingId = createdBody.GetProperty("id").GetString()!;
        createdBody.GetProperty("groupNames").EnumerateArray().Select(g => g.GetString()).Should()
            .Contain(CommonConstants.TenantOwnersGroup);

        var withGroups = await http.PostAsJsonAsync(ProvisioningUrl(target, "withGroups"), new
        {
            sourceTenantId = NormalizedSystemTenantId, sourceUserId = groupUser.RtId.ToString(),
            sourceUserName = groupUser.UserName, groupIds = new[] { viewers }
        }, ct);
        withGroups.StatusCode.Should().Be(HttpStatusCode.Created, await withGroups.Content.ReadAsStringAsync(ct));

        using var self = (FacadeCaller.User(_ownerRoles) with { Subject = adminUser.RtId.ToString() }).Client(host);
        var current = await self.PostAsync(ProvisioningUrl(target, "provisionCurrentUser"), null, ct);
        current.StatusCode.Should().Be(HttpStatusCode.OK, await current.Content.ReadAsStringAsync(ct));
        current.Headers.GetValues("X-Provisioning-Outcome").Should().Equal("already-provisioned");

        // The role change guard of the mapping create reads the caller's subject as an object id, as a real token's is.
        using var targetAdmin = (FacadeCaller.User(UserManagement) with { Subject = OctoObjectId.GenerateNewId().ToString() })
            .Client(host);
        var mapping = await targetAdmin.PostAsJsonAsync(TenantApiUrl("ExternalTenantUserMappings", target), new
        {
            sourceTenantId = NormalizedSystemTenantId, sourceUserId = mappedUser.RtId.ToString(),
            sourceUserName = mappedUser.UserName, roleIds = Array.Empty<string>()
        }, ct);
        mapping.StatusCode.Should().Be(HttpStatusCode.Created, await mapping.Content.ReadAsStringAsync(ct));

        (await http.DeleteAsync(ProvisioningUrl(target, mappingId), ct)).StatusCode.Should().Be(HttpStatusCode.OK);

        foreach (var methodId in new[]
                 {
                     SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
                     SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminWithGroupsMethodId,
                     SystemIdentityCkIds.ExternalTenantUserMappingProvisionCurrentUserMethodId,
                     SystemIdentityCkIds.ExternalTenantUserMappingCreateMappingMethodId,
                     SystemIdentityCkIds.ExternalTenantUserMappingRemoveAdminProvisioningMethodId
                 })
        {
            _audit.All.Where(e => e.GetValueOrDefault("methodId") == methodId).Should().ContainSingle(methodId)
                .Which["outcome"].Should().Be("SUCCESS");
        }

        _probe.Calls.Should().Be(5, "every REST call ran its method through the in-process transport");
        _probe.Violations.Should().Be(0, "the facade opens no request state (session, transaction) around the call");
        _eventHub.ReceivedCalls().Where(c => c.GetArguments().Any(a => a is CkMethodRequest)).Should().BeEmpty();
        (await MappingAsync(target, adminUser.RtId.ToString())).Should().BeNull("the mapping was deleted");
        (await MappingAsync(target, groupUser.RtId.ToString())).Should().NotBeNull();
        (await MappingAsync(target, mappedUser.RtId.ToString())).Should().NotBeNull();
    }

    #endregion

    #region Same end state as REST

    [Fact]
    public async Task RestAndMethod_LeaveTheSameMappingInTheTargetTenant()
    {
        var host = Host();
        var ct = TestContext.Current.CancellationToken;
        var target = await SharedChildTenantAsync();
        var restUser = await CreateTestUserAsync(NewName("apr"));
        var methodUser = await CreateTestUserAsync(NewName("apx"));
        var role = await RoleIdAsync(target, TenantManagement);
        using var http = FacadeCaller.User(_ownerRoles).Client(host);

        (await http.PostAsJsonAsync(ProvisioningUrl(target, ""), new
        {
            sourceTenantId = NormalizedSystemTenantId, sourceUserId = restUser.RtId.ToString(),
            sourceUserName = restUser.UserName, roleIds = new[] { role }
        }, ct)).StatusCode.Should().Be(HttpStatusCode.Created);
        var method = await DispatchAsync(host, Admin(), SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
            new ExternalTenantUserMappingProvisionAdminParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = methodUser.RtId.ToString(), SourceUserName = methodUser.UserName!, RoleIds = [role]
            });
        method.Success.Should().BeTrue(method.Error?.Code);
        using var result = JsonDocument.Parse(method.ResultJson!);
        result.RootElement.GetProperty("groupNames").EnumerateArray().Select(g => g.GetString()).Should()
            .Contain(CommonConstants.TenantOwnersGroup);

        var restMapping = (await MappingAsync(target, restUser.RtId.ToString()))!;
        var methodMapping = (await MappingAsync(target, methodUser.RtId.ToString()))!;
        methodMapping.MappedRoleIds.Should().Equal(restMapping.MappedRoleIds);
        (await GroupNamesAsync(target, methodMapping)).Should().Equal(await GroupNamesAsync(target, restMapping));

        // a second create for the same user: REST 409 naming the mapping, the method MAPPING_ALREADY_EXISTS; nothing new
        var again = await DispatchAsync(host, Admin(), SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
            new ExternalTenantUserMappingProvisionAdminParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = methodUser.RtId.ToString(), SourceUserName = methodUser.UserName!
            });
        again.Error!.Code.Should().Be(AdminProvisioningMethodErrors.MappingAlreadyExists);
        again.Error.Parameters.Should().Contain(AdminProvisioningMethodErrors.ExistingMappingIdParameter,
            methodMapping.RtId.ToString());
        var restAgain = await http.PostAsJsonAsync(ProvisioningUrl(target, ""), new
        {
            sourceTenantId = NormalizedSystemTenantId, sourceUserId = restUser.RtId.ToString(),
            sourceUserName = restUser.UserName
        }, ct);
        restAgain.StatusCode.Should().Be(HttpStatusCode.Conflict);
        (await restAgain.Content.ReadFromJsonAsync<JsonElement>(ct)).GetProperty("existingMappingId").GetString()
            .Should().Be(restMapping.RtId.ToString());

        // remove through the method: gone; a second remove is MAPPING_NOT_FOUND / REST 404
        (await DispatchAsync(host, Admin(), SystemIdentityCkIds.ExternalTenantUserMappingRemoveAdminProvisioningMethodId,
            new ExternalTenantUserMappingRemoveAdminProvisioningParameters
                { TargetTenantId = target, MappingRtId = methodMapping.RtId.ToString() })).Success.Should().BeTrue();
        (await MappingAsync(target, methodUser.RtId.ToString())).Should().BeNull();
        (await DispatchAsync(host, Admin(), SystemIdentityCkIds.ExternalTenantUserMappingRemoveAdminProvisioningMethodId,
                new ExternalTenantUserMappingRemoveAdminProvisioningParameters
                    { TargetTenantId = target, MappingRtId = methodMapping.RtId.ToString() })).Error!.Code.Should()
            .Be(AdminProvisioningMethodErrors.MappingNotFound);
        (await http.DeleteAsync(ProvisioningUrl(target, methodMapping.RtId.ToString()), ct)).StatusCode.Should()
            .Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ProvisionCurrentUser_ThroughTheMethod_ProvisionsTheCaller_ThenReportsAlreadyProvisioned()
    {
        var host = Host();
        var target = await SharedChildTenantAsync();
        var user = await CreateTestUserAsync(NewName("apc"));
        var caller = Admin() with { SubjectId = user.RtId.ToString() };
        var parameters = new ExternalTenantUserMappingProvisionCurrentUserParameters { TargetTenantId = target };

        var first = await DispatchAsync(host, caller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionCurrentUserMethodId, parameters);
        var second = await DispatchAsync(host, caller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionCurrentUserMethodId, parameters);

        first.Success.Should().BeTrue(first.Error?.Code);
        JsonDocument.Parse(first.ResultJson!).RootElement.GetProperty("outcome").GetString().Should().Be("created");
        JsonDocument.Parse(second.ResultJson!).RootElement.GetProperty("outcome").GetString().Should()
            .Be("already-provisioned");
        var mapping = (await MappingAsync(target, user.RtId.ToString()))!;
        mapping.SourceUserName.Should().Be(user.UserName, "the stored user name of the caller's tenant");
        (await GroupNamesAsync(target, mapping)).Should().Contain(CommonConstants.TenantOwnersGroup);

        // a service caller (no subject) is not a user
        var service = new CkMethodPrincipal(null, [TenantManagement], ["octo_api"], "svc-apc")
            { TokenTenantId = NormalizedSystemTenantId };
        var refused = await DispatchAsync(host, service,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionCurrentUserMethodId, parameters);
        refused.Error!.Code.Should().Be(AdminProvisioningMethodErrors.CallerNotAUser);
    }

    [Fact]
    public async Task AnUnknownTargetTenant_IsTenantNotFound_ForTheSystemCaller()
    {
        // The system caller reaches every tenant, so the target rule lets it through; the handler looks the tenant up.
        var host = Host();
        var user = await CreateTestUserAsync(NewName("apu"));
        var missing = $"nope{Guid.NewGuid():N}"[..16];

        var result = await DispatchAsync(host, Admin(),
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
            new ExternalTenantUserMappingProvisionAdminParameters
            {
                TargetTenantId = missing, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = user.RtId.ToString(), SourceUserName = user.UserName!
            });

        result.Error!.Code.Should().Be(AdminProvisioningMethodErrors.TenantNotFound);
        (await Factory.Services.GetRequiredService<ISystemContext>().TryFindTenantRepositoryAsync(missing)).Should()
            .BeNull("nothing was created for the unknown tenant");
    }

    #endregion

    #region Cross-tenant rule and abuse cases

    [Fact]
    public async Task ATargetOutsideTheCallersSubtree_IsRefusedOnEveryMethod_AndNothingIsWrittenThere()
    {
        var host = Host();
        var callerTenant = await SharedChildTenantAsync();
        // AB#9629: own tenant - the sibling gets a TenantOwners edge to an excluded role and is counted whole.
        var sibling = await CreateChildTenantAsync();
        var user = await CreateTestUserAsync(NewName("aps"));
        var existing = await SeedMappingAsync(sibling, user);
        // A TenantOwners edge to an excluded role in the foreign tenant: a refused call must not repair it there either.
        // The host is started first: its start runs the setup (with the repair) for every tenant.
        StartHost(host);
        var siblingOwners = new OctoObjectId(await TenantOwnersGroupIdAsync(sibling));
        await LinkGroupRoleAsync(sibling, siblingOwners, new OctoObjectId(await RoleIdAsync(sibling, "ClientProvisioning")));
        var caller = Admin() with { SubjectId = user.RtId.ToString(), TokenTenantId = callerTenant };

        foreach (var (methodId, parameters) in new (string, object)[]
                 {
                     (SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
                         new ExternalTenantUserMappingProvisionAdminParameters
                         {
                             TargetTenantId = sibling, SourceTenantId = NormalizedSystemTenantId,
                             SourceUserId = OctoObjectId.GenerateNewId().ToString(), SourceUserName = "x"
                         }),
                     (SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminWithGroupsMethodId,
                         new ExternalTenantUserMappingProvisionAdminWithGroupsParameters
                         {
                             TargetTenantId = sibling, SourceTenantId = NormalizedSystemTenantId,
                             SourceUserId = OctoObjectId.GenerateNewId().ToString(), SourceUserName = "y"
                         }),
                     (SystemIdentityCkIds.ExternalTenantUserMappingProvisionCurrentUserMethodId,
                         new ExternalTenantUserMappingProvisionCurrentUserParameters { TargetTenantId = sibling }),
                     (SystemIdentityCkIds.ExternalTenantUserMappingRemoveAdminProvisioningMethodId,
                         new ExternalTenantUserMappingRemoveAdminProvisioningParameters
                             { TargetTenantId = sibling, MappingRtId = existing.RtId.ToString() })
                 })
        {
            var refusal = await DispatchAsync(host, caller, methodId, parameters);
            refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden, methodId);
            refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        }

        // On the bus path the host sets TenantId to the tenant of the call; the token's own tenant still decides.
        var busCaller = caller with { TenantId = NormalizedSystemTenantId };
        var busRefusal = await DispatchAsync(host, busCaller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
            new ExternalTenantUserMappingProvisionAdminParameters
            {
                TargetTenantId = sibling, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = OctoObjectId.GenerateNewId().ToString(), SourceUserName = "z"
            });
        busRefusal.Error!.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);

        (await MappingCountAsync(sibling)).Should().Be(1, "only the seeded mapping; nothing written, nothing removed");
        (await MappingAsync(sibling, user.RtId.ToString())).Should().NotBeNull();
        (await TenantOwnersRoleNamesAsync(sibling)).Should().Contain("ClientProvisioning",
            "the TenantOwners repair runs only after the target-scope check; a foreign tenant is not written");
    }

    [Fact]
    public async Task UnderWarn_ATargetOutsideTheSubtree_IsAllowedForRest_ButRefusedForABusCallWithOrWithoutTenant()
    {
        var host = Host(roleEnforcementWarn: true);
        var callerTenant = await SharedChildTenantAsync();
        var sibling = await SharedChildTenantAsync("b");
        var busUser = await CreateTestUserAsync(NewName("apw"));
        var restUser = await CreateTestUserAsync(NewName("apv"));

        // Not through a REST facade (here: the dispatcher with a principal no facade built, as a bus caller gets one) - with
        // and without the tenant a bus host validates. Not token-mapped, so the in-process caller tenant filter (another
        // rule) does not answer first and the target-tenant rule itself is under test.
        foreach (var bus in new[]
                 {
                     Admin() with { TokenTenantId = callerTenant, TenantId = callerTenant },
                     Admin() with { TokenTenantId = callerTenant, TenantId = null }
                 })
        {
            var refusal = await DispatchAsync(host, bus, SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
                new ExternalTenantUserMappingProvisionAdminParameters
                {
                    TargetTenantId = sibling, SourceTenantId = NormalizedSystemTenantId,
                    SourceUserId = busUser.RtId.ToString(), SourceUserName = busUser.UserName!
                });
            refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
            refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        }

        (await MappingAsync(sibling, busUser.RtId.ToString())).Should().BeNull();

        // Over REST the staging of the filter applies, as before: logged and allowed.
        // The caller signs in to its own tenant and addresses the sibling from there (route and token tenant = callerTenant).
        using var http = FacadeCaller.User(_ownerRoles).Client(host);
        var rest = await http.PostAsJsonAsync(TenantApiUrl($"adminProvisioning/{sibling}", callerTenant), new
        {
            sourceTenantId = NormalizedSystemTenantId, sourceUserId = restUser.RtId.ToString(),
            sourceUserName = restUser.UserName
        }, TestContext.Current.CancellationToken);
        rest.StatusCode.Should().Be(HttpStatusCode.Created,
            await rest.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        (await MappingAsync(sibling, restUser.RtId.ToString())).Should().NotBeNull();
    }

    [Fact]
    public async Task ATokenOfAnotherTenant_IsRefused_AndNothingChanges()
    {
        var host = Host(enforceTenantGate: true);
        var target = await SharedChildTenantAsync();
        var user = await CreateTestUserAsync(NewName("apt"));
        var foreign = Admin() with { IsFromAccessToken = true, TokenTenantId = "othertenantap" };

        var method = await DispatchAsync(host, foreign,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
            new ExternalTenantUserMappingProvisionAdminParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = user.RtId.ToString(), SourceUserName = user.UserName!
            });

        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        method.Error.Parameters.Should().Contain("reason", "tenant-not-allowed");
        using var http = (FacadeCaller.User(TenantManagement) with { TokenTenant = "othertenantap" }).Client(host);
        (await http.PostAsJsonAsync(ProvisioningUrl(target, ""), new
        {
            sourceTenantId = NormalizedSystemTenantId, sourceUserId = user.RtId.ToString(), sourceUserName = user.UserName
        }, TestContext.Current.CancellationToken)).StatusCode.Should().Be(HttpStatusCode.Forbidden);
        (await MappingAsync(target, user.RtId.ToString())).Should().BeNull();
    }

    [Fact]
    public async Task ACallerWithoutTheDeclaredRole_IsRefused_AndNothingChanges()
    {
        var host = Host();
        var target = await SharedChildTenantAsync();
        var user = await CreateTestUserAsync(NewName("apo"));
        var outsider = new CkMethodPrincipal(user.RtId.ToString(), ["CommunicationManagement"], ["octo_api"])
            { TokenTenantId = NormalizedSystemTenantId };

        foreach (var (methodId, parameters) in new (string, object)[]
                 {
                     (SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
                         new ExternalTenantUserMappingProvisionAdminParameters
                         {
                             TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                             SourceUserId = user.RtId.ToString(), SourceUserName = user.UserName!
                         }),
                     (SystemIdentityCkIds.ExternalTenantUserMappingProvisionCurrentUserMethodId,
                         new ExternalTenantUserMappingProvisionCurrentUserParameters { TargetTenantId = target })
                 })
        {
            (await DispatchAsync(host, outsider, methodId, parameters)).Error!.Code.Should()
                .Be(CkMethodErrorCodes.MethodForbidden, methodId);
        }

        // REST: the policy refuses the same caller before the facade runs; nothing is provisioned for it either.
        using var http = (FacadeCaller.User("CommunicationManagement") with { Subject = user.RtId.ToString() }).Client(host);
        (await http.PostAsync(ProvisioningUrl(target, "provisionCurrentUser"), null, TestContext.Current.CancellationToken))
            .StatusCode.Should().Be(HttpStatusCode.Forbidden);

        // CreateMapping needs UserManagement (the REST policy of the mapping create): TenantManagement alone is refused
        var tenantManager = new CkMethodPrincipal(user.RtId.ToString(), [TenantManagement], ["octo_api"])
            { TokenTenantId = target };
        (await DispatchAsync(host, tenantManager, SystemIdentityCkIds.ExternalTenantUserMappingCreateMappingMethodId,
            new ExternalTenantUserMappingCreateMappingParameters
            {
                SourceTenantId = NormalizedSystemTenantId, SourceUserId = user.RtId.ToString(),
                SourceUserName = user.UserName!
            }, target)).Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        (await MappingAsync(target, user.RtId.ToString())).Should().BeNull();
    }

    [Fact]
    public async Task ASourceUserIdTheSourceTenantDoesNotHave_IsRefusedOnBothTransports_AndNothingIsWritten()
    {
        // A mapping for a user the source tenant does not have is refused with METHOD_VALIDATION_FAILED on
        // sourceUserId (REST 400) on ProvisionAdmin and ProvisionAdminWithGroups alike; the target keeps no row.
        var host = Host();
        var ct = TestContext.Current.CancellationToken;
        var target = await SharedChildTenantAsync();
        var mappingsBefore = await MappingCountAsync(target);
        var role = await RoleIdAsync(target, TenantManagement);
        var group = await GroupIdAsync(target);
        var unknownUserId = OctoObjectId.GenerateNewId().ToString();
        const string malformedUserId = "no-object-id";
        using var http = FacadeCaller.User(_ownerRoles).Client(host);

        foreach (var sourceUserId in new[] { unknownUserId, malformedUserId })
        {
            var provisionAdmin = await DispatchAsync(host, Admin(),
                SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
                new ExternalTenantUserMappingProvisionAdminParameters
                {
                    TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                    SourceUserId = sourceUserId, SourceUserName = "ghost", RoleIds = [role]
                });
            provisionAdmin.Error!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed);
            provisionAdmin.Error.Parameters.Should().Contain("field", "sourceUserId");

            var withGroups = await DispatchAsync(host, Admin(),
                SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminWithGroupsMethodId,
                new ExternalTenantUserMappingProvisionAdminWithGroupsParameters
                {
                    TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                    SourceUserId = sourceUserId, SourceUserName = "ghost", GroupIds = [group]
                });
            withGroups.Error!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed);
            withGroups.Error.Parameters.Should().Contain("field", "sourceUserId");

            (await http.PostAsJsonAsync(ProvisioningUrl(target, ""), new
            {
                sourceTenantId = NormalizedSystemTenantId, sourceUserId, sourceUserName = "ghost",
                roleIds = new[] { role }
            }, ct)).StatusCode.Should().Be(HttpStatusCode.BadRequest);
            (await http.PostAsJsonAsync(ProvisioningUrl(target, "withGroups"), new
            {
                sourceTenantId = NormalizedSystemTenantId, sourceUserId, sourceUserName = "ghost",
                groupIds = new[] { group }
            }, ct)).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        }

        (await MappingCountAsync(target)).Should().Be(mappingsBefore);

        // the same calls for a user the source tenant has still create the mapping
        var user = await CreateTestUserAsync(NewName("apu"));
        (await http.PostAsJsonAsync(ProvisioningUrl(target, ""), new
        {
            sourceTenantId = NormalizedSystemTenantId, sourceUserId = user.RtId.ToString(),
            sourceUserName = user.UserName, roleIds = new[] { role }
        }, ct)).StatusCode.Should().Be(HttpStatusCode.Created);
        (await MappingAsync(target, user.RtId.ToString())).Should().NotBeNull();
    }

    [Fact]
    public async Task CreateMapping_KeepsTheCrossTenantChecks_OfTheRestCreate()
    {
        var host = Host();
        var target = await SharedChildTenantAsync();
        var unrelated = await SharedChildTenantAsync("b");
        var user = await CreateTestUserAsync(NewName("apk"));
        var admin = new CkMethodPrincipal(OctoObjectId.GenerateNewId().ToString(), [UserManagement], ["octo_api"])
            { TokenTenantId = target };

        // a source that is neither an ancestor of the target nor permits it
        var notPermitted = await DispatchAsync(host, admin,
            SystemIdentityCkIds.ExternalTenantUserMappingCreateMappingMethodId,
            new ExternalTenantUserMappingCreateMappingParameters
            {
                SourceTenantId = unrelated, SourceUserId = user.RtId.ToString(), SourceUserName = user.UserName!
            }, target);
        notPermitted.Error!.Code.Should().Be(AdminProvisioningMethodErrors.SourceTenantNotPermitted);

        // an unknown group: nothing stored
        var unknownGroup = OctoObjectId.GenerateNewId().ToString();
        var badGroup = await DispatchAsync(host, admin,
            SystemIdentityCkIds.ExternalTenantUserMappingCreateMappingMethodId,
            new ExternalTenantUserMappingCreateMappingParameters
            {
                SourceTenantId = NormalizedSystemTenantId, SourceUserId = user.RtId.ToString(),
                SourceUserName = user.UserName!, GroupIds = [unknownGroup]
            }, target);
        badGroup.Error!.Code.Should().Be(AdminProvisioningMethodErrors.UnknownGroup);
        badGroup.Error.Parameters.Should().Contain(AdminProvisioningMethodErrors.UnknownGroupIdsParameter, unknownGroup);
        (await MappingAsync(target, user.RtId.ToString())).Should().BeNull();

        // the ancestor source: created, with the stored user name of the source tenant
        var created = await DispatchAsync(host, admin,
            SystemIdentityCkIds.ExternalTenantUserMappingCreateMappingMethodId,
            new ExternalTenantUserMappingCreateMappingParameters
            {
                SourceTenantId = NormalizedSystemTenantId, SourceUserId = user.RtId.ToString(),
                SourceUserName = "a-name-the-request-made-up"
            }, target);
        created.Success.Should().BeTrue($"{created.Error?.Code}: {string.Join(" | ", _errors)}");
        (await MappingAsync(target, user.RtId.ToString()))!.SourceUserName.Should().Be(user.UserName);

        // the REST create answers the same refusals with its own problem bodies
        using var http = (FacadeCaller.User(UserManagement) with { Subject = OctoObjectId.GenerateNewId().ToString() })
            .Client(host);
        var rest = await http.PostAsJsonAsync(TenantApiUrl("ExternalTenantUserMappings", target), new
        {
            sourceTenantId = unrelated, sourceUserId = user.RtId.ToString(), sourceUserName = user.UserName
        }, TestContext.Current.CancellationToken);
        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden);
        (await rest.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken)).GetProperty("code")
            .GetString().Should().Be("SourceTenantNotPermitted");
    }

    /// <summary>
    ///     A mapped role id that names no role of the target - a role name, a malformed id, an empty id, an unknown object id -
    ///     fails closed, as B6: the create is <c>METHOD_VALIDATION_FAILED</c> on <c>roleIds</c> (REST 400) and nothing is
    ///     stored, before the role change guard judges the grant.
    /// </summary>
    [Fact]
    public async Task CreateMapping_WithARoleIdThatNamesNoRole_IsAValidationError_AndNothingIsStored()
    {
        var host = Host();
        var target = await SharedChildTenantAsync();
        var admin = new CkMethodPrincipal(OctoObjectId.GenerateNewId().ToString(), [UserManagement], ["octo_api"])
            { TokenTenantId = target };
        using var http = (FacadeCaller.User(UserManagement) with { Subject = OctoObjectId.GenerateNewId().ToString() })
            .Client(host);

        foreach (var roleIdThatNamesNoRole in new[] { UserManagement, "no-object-id", string.Empty, OctoObjectId.GenerateNewId().ToString() })
        {
            var methodUser = await CreateTestUserAsync(NewName("crm"));
            var restUser = await CreateTestUserAsync(NewName("crr"));

            var refused = await DispatchAsync(host, admin,
                SystemIdentityCkIds.ExternalTenantUserMappingCreateMappingMethodId,
                new ExternalTenantUserMappingCreateMappingParameters
                {
                    SourceTenantId = NormalizedSystemTenantId, SourceUserId = methodUser.RtId.ToString(),
                    SourceUserName = methodUser.UserName!, RoleIds = [roleIdThatNamesNoRole]
                }, target);
            var rest = await http.PostAsJsonAsync(TenantApiUrl("ExternalTenantUserMappings", target), new
            {
                sourceTenantId = NormalizedSystemTenantId, sourceUserId = restUser.RtId.ToString(),
                sourceUserName = restUser.UserName, roleIds = new[] { roleIdThatNamesNoRole }
            }, TestContext.Current.CancellationToken);

            refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed, roleIdThatNamesNoRole);
            refused.Error.Parameters.Should().Contain("field", "roleIds");
            refused.Error.Parameters.Should().Contain("invalidIndexes", "0");
            rest.StatusCode.Should().Be(HttpStatusCode.BadRequest, roleIdThatNamesNoRole);
            (await MappingAsync(target, methodUser.RtId.ToString())).Should().BeNull(roleIdThatNamesNoRole);
            (await MappingAsync(target, restUser.RtId.ToString())).Should().BeNull(roleIdThatNamesNoRole);
        }
    }

    #endregion

    #region The mapping create judges the groups the mapped person's first login joins

    /// <summary>
    ///     Abuse case 1: an e-mail domain rule of the target tenant sends the mapped person's first login into a
    ///     group with a built-in role (<c>TenantManagement</c>) the caller lacks; the create is refused on both transports
    ///     and nothing is stored. The source user's e-mail matches the rule (<c>@example.com</c>).
    /// </summary>
    [Fact]
    public async Task CreateMapping_WhileARuleSendsTheMappedPersonIntoAGroupWithARoleTheCallerLacks_IsRefused()
    {
        var host = Host();
        var ct = TestContext.Current.CancellationToken;
        // AB#9629: own tenant - its e-mail domain rule applies to every first login into the tenant.
        var target = await CreateChildTenantAsync();
        var group = await GroupWithRoleAsync(target, TenantManagement);
        await RuleAsync(target, "example.com", group);
        var restUser = await CreateTestUserAsync(NewName("fr"));
        var methodUser = await CreateTestUserAsync(NewName("fm"));
        restUser.Email.Should().EndWith("@example.com");

        var method = await DispatchAsync(host, UserManager(target),
            SystemIdentityCkIds.ExternalTenantUserMappingCreateMappingMethodId,
            new ExternalTenantUserMappingCreateMappingParameters
            {
                SourceTenantId = NormalizedSystemTenantId, SourceUserId = methodUser.RtId.ToString(),
                SourceUserName = methodUser.UserName!
            }, target);
        using var http = (FacadeCaller.User(UserManagement) with { Subject = OctoObjectId.GenerateNewId().ToString() })
            .Client(host);
        var rest = await http.PostAsJsonAsync(TenantApiUrl("ExternalTenantUserMappings", target), new
        {
            sourceTenantId = NormalizedSystemTenantId, sourceUserId = restUser.RtId.ToString(),
            sourceUserName = restUser.UserName
        }, ct);

        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        method.Error.Parameters.Should().Contain("reason", "role-not-held");
        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden, await rest.Content.ReadAsStringAsync(ct));
        (await MappingAsync(target, methodUser.RtId.ToString())).Should().BeNull();
        (await MappingAsync(target, restUser.RtId.ToString())).Should().BeNull();
    }

    /// <summary>
    ///     Abuse case 2: the Octo tenant provider of the target for the source tenant has self-registration off (only
    ///     the mapping admits the person) and a default group with a built-in role the caller lacks; the create is refused on
    ///     both transports and nothing is stored.
    /// </summary>
    [Fact]
    public async Task CreateMapping_WhenTheSourceProvidersDefaultGroupHasARoleTheCallerLacks_IsRefused()
    {
        var host = Host();
        var ct = TestContext.Current.CancellationToken;
        // AB#9629: own tenant - its Octo tenant provider and default group apply to every login from the system tenant.
        var target = await CreateChildTenantAsync();
        var group = await GroupWithRoleAsync(target, TenantManagement);
        await OctoTenantProviderAsync(target, NormalizedSystemTenantId, group);
        var restUser = await CreateTestUserAsync(NewName("pr"), $"{Guid.NewGuid():N}@nomatch.test");
        var methodUser = await CreateTestUserAsync(NewName("pm"), $"{Guid.NewGuid():N}@nomatch.test");

        var method = await DispatchAsync(host, UserManager(target),
            SystemIdentityCkIds.ExternalTenantUserMappingCreateMappingMethodId,
            new ExternalTenantUserMappingCreateMappingParameters
            {
                SourceTenantId = NormalizedSystemTenantId, SourceUserId = methodUser.RtId.ToString(),
                SourceUserName = methodUser.UserName!
            }, target);
        using var http = (FacadeCaller.User(UserManagement) with { Subject = OctoObjectId.GenerateNewId().ToString() })
            .Client(host);
        var rest = await http.PostAsJsonAsync(TenantApiUrl("ExternalTenantUserMappings", target), new
        {
            sourceTenantId = NormalizedSystemTenantId, sourceUserId = restUser.RtId.ToString(),
            sourceUserName = restUser.UserName
        }, ct);

        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        method.Error.Parameters.Should().Contain("reason", "role-not-held");
        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden, await rest.Content.ReadAsStringAsync(ct));
        (await MappingAsync(target, methodUser.RtId.ToString())).Should().BeNull();
        (await MappingAsync(target, restUser.RtId.ToString())).Should().BeNull();
    }

    /// <summary>
    ///     Regression: a caller who holds every role of the first-login groups creates the mapping as before.
    /// </summary>
    [Fact]
    public async Task CreateMapping_ByACallerHoldingTheRolesOfTheFirstLoginGroups_IsCreated()
    {
        var host = Host();
        // AB#9629: own tenant - its rule and provider apply to every first login into the tenant.
        var target = await CreateChildTenantAsync();
        var group = await GroupWithRoleAsync(target, TenantManagement);
        await RuleAsync(target, "example.com", group);
        await OctoTenantProviderAsync(target, NormalizedSystemTenantId, group);
        var user = await CreateTestUserAsync(NewName("fh"));
        var holder = new CkMethodPrincipal(OctoObjectId.GenerateNewId().ToString(), [UserManagement, TenantManagement],
            ["octo_api"]) { TokenTenantId = target };

        var created = await DispatchAsync(host, holder,
            SystemIdentityCkIds.ExternalTenantUserMappingCreateMappingMethodId,
            new ExternalTenantUserMappingCreateMappingParameters
            {
                SourceTenantId = NormalizedSystemTenantId, SourceUserId = user.RtId.ToString(),
                SourceUserName = user.UserName!
            }, target);

        created.Success.Should().BeTrue($"{created.Error?.Code}: {string.Join(" | ", _errors)}");
        (await MappingAsync(target, user.RtId.ToString())).Should().NotBeNull();
    }

    /// <summary>
    ///     First-login groups, own tenant: a <c>UserManagement</c>-only administrator of tenant T is refused by
    ///     <c>CreateMapping</c> because the Octo tenant provider's default group carries <c>TenantManagement</c>; provisioning
    ///     the same person into T itself (no role ids) is refused as well, since the first login would join that group.
    ///     Nothing is written.
    /// </summary>
    [Fact]
    public async Task FirstLogin_ProvisionAdmin_IntoTheCallsOwnTenant_WithADefaultGroupRoleTheCallerLacks_IsRefused()
    {
        var host = Host();
        // AB#9629: own tenant - its Octo tenant provider and default group apply to every login from the system tenant.
        var target = await CreateChildTenantAsync();
        var group = await GroupWithRoleAsync(target, TenantManagement);
        await OctoTenantProviderAsync(target, NormalizedSystemTenantId, group);
        var user = await CreateTestUserAsync(NewName("f1"), $"{Guid.NewGuid():N}@nomatch.test");

        var refused = await DispatchAsync(host, UserManager(target),
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
            new ExternalTenantUserMappingProvisionAdminParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = user.RtId.ToString(), SourceUserName = user.UserName!, RoleIds = []
            }, target);

        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("reason", "role-not-held");
        (await MappingCountAsync(target)).Should().Be(0);
    }

    /// <summary>
    ///     First-login groups, own tenant, data permission: the rule target is a group the caller may not write under the
    ///     tenant's data policy. <c>ProvisionAdminWithGroups</c> into the call's own tenant (no groups chosen) is refused with
    ///     <c>data-permission</c>, like <c>CreateMapping</c>; nothing is written.
    /// </summary>
    [Fact]
    public async Task FirstLogin_ProvisionAdminWithGroups_IntoTheCallsOwnTenant_WithARuleTargetTheCallerMayNotWrite_IsForbidden()
    {
        // AB#9629: own tenant - its e-mail domain rule applies to every first login into the tenant.
        var target = await CreateChildTenantAsync();
        var group = new OctoObjectId(await GroupIdAsync(target));
        await RuleAsync(target, "example.com", group);
        var host = Host(evaluator: GroupNotWritable(group.ToString()));
        var user = await CreateTestUserAsync(NewName("f2"));

        var refused = await DispatchAsync(host, UserManager(target),
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminWithGroupsMethodId,
            new ExternalTenantUserMappingProvisionAdminWithGroupsParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = user.RtId.ToString(), SourceUserName = user.UserName!
            }, target);

        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("reason", "data-permission");
        (await MappingCountAsync(target)).Should().Be(0);
    }

    /// <summary>
    ///     First-login groups, child target: an e-mail domain rule of the child sends the provisioned person into a group with
    ///     <c>TenantManagement</c>. A <c>UserManagement</c>-only caller of the parent provisions without roles or groups; the
    ///     rule target's roles, resolved in the child, are granted and refused on the method and on REST (the rule's domain
    ///     need not match: every rule target counts). Nothing is written.
    /// </summary>
    [Fact]
    public async Task FirstLogin_ProvisionAdminWithGroups_IntoAChild_WithARuleTargetRoleTheCallerLacks_IsRefused_OnBothTransports()
    {
        var host = Host();
        // AB#9629: own tenant - its e-mail domain rule applies to every first login into the tenant.
        var target = await CreateChildTenantAsync();
        var group = await GroupWithRoleAsync(target, TenantManagement);
        await RuleAsync(target, "rule-does-not-match.test", group);
        var methodUser = await CreateTestUserAsync(NewName("f3m"));
        var restUser = await CreateTestUserAsync(NewName("f3r"));

        var refused = await DispatchAsync(host, UserManager(NormalizedSystemTenantId),
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminWithGroupsMethodId,
            new ExternalTenantUserMappingProvisionAdminWithGroupsParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = methodUser.RtId.ToString(), SourceUserName = methodUser.UserName!
            });

        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("reason", "role-not-held");
        refused.Error.Parameters["roleNames"].Split(',').Should().Contain(TenantManagement);

        using var http = FacadeCaller.User(UserManagement).Client(host);
        var rest = await http.PostAsJsonAsync(ProvisioningUrl(target, "withGroups"), new
        {
            sourceTenantId = NormalizedSystemTenantId, sourceUserId = restUser.RtId.ToString(),
            sourceUserName = restUser.UserName
        }, TestContext.Current.CancellationToken);
        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden,
            await rest.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

        (await MappingCountAsync(target)).Should().Be(0);
    }

    /// <summary>
    ///     First-login groups, <c>ProvisionCurrentUser</c>: the child's Octo tenant provider for the caller's tenant has a
    ///     default group with <c>AiBudgetAdmin</c>, a built-in role provisioning never gives and the caller does not hold.
    ///     The self-provisioning would make the caller's first login join it, so it is refused; no mapping in the child.
    /// </summary>
    [Fact]
    public async Task FirstLogin_ProvisionCurrentUser_IntoAChild_WithADefaultGroupRoleTheCallerLacks_IsRefused()
    {
        var host = Host();
        // AB#9629: own tenant - its Octo tenant provider and default group apply to every login from the system tenant.
        var target = await CreateChildTenantAsync();
        var group = await GroupWithRoleAsync(target, "AiBudgetAdmin");
        await OctoTenantProviderAsync(target, NormalizedSystemTenantId, group);
        var self = await CreateTestUserAsync(NewName("f4"));

        var refused = await DispatchAsync(host, Admin() with { SubjectId = self.RtId.ToString() },
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionCurrentUserMethodId,
            new ExternalTenantUserMappingProvisionCurrentUserParameters { TargetTenantId = target });

        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("reason", "role-not-held");
        refused.Error.Parameters["roleNames"].Split(',').Should().Equal("AiBudgetAdmin");
        (await MappingAsync(target, self.RtId.ToString())).Should().BeNull();
    }

    /// <summary>
    ///     First-login groups, regression: a caller who holds every role of the first-login groups (here
    ///     <c>SecretManagement</c> of the rule target and the provider's default group) still provisions, on the method into
    ///     a child and into the call's own tenant.
    /// </summary>
    [Fact]
    public async Task FirstLogin_ACallerHoldingTheFirstLoginGroupRoles_StillProvisions()
    {
        var host = Host();
        // AB#9629: own tenant - its rule and provider apply to every first login into the tenant.
        var target = await CreateChildTenantAsync();
        var group = await GroupWithRoleAsync(target, "SecretManagement");
        await RuleAsync(target, "example.com", group);
        await OctoTenantProviderAsync(target, NormalizedSystemTenantId, group);
        var fromParent = await CreateTestUserAsync(NewName("f5a"));
        var fromOwn = await CreateTestUserAsync(NewName("f5b"));

        var provisioned = await DispatchAsync(host, Admin(),
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminWithGroupsMethodId,
            new ExternalTenantUserMappingProvisionAdminWithGroupsParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = fromParent.RtId.ToString(), SourceUserName = fromParent.UserName!
            });
        provisioned.Success.Should().BeTrue($"{provisioned.Error?.Code}: {string.Join(" | ", _errors)}");

        var ownTenantHolder = new CkMethodPrincipal(OctoObjectId.GenerateNewId().ToString(),
            [UserManagement, "SecretManagement"], ["octo_api"]) { TokenTenantId = target };
        var own = await DispatchAsync(host, ownTenantHolder,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminWithGroupsMethodId,
            new ExternalTenantUserMappingProvisionAdminWithGroupsParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = fromOwn.RtId.ToString(), SourceUserName = fromOwn.UserName!
            }, target);
        own.Success.Should().BeTrue($"{own.Error?.Code}: {string.Join(" | ", _errors)}");

        (await MappingAsync(target, fromParent.RtId.ToString())).Should().NotBeNull();
        (await MappingAsync(target, fromOwn.RtId.ToString())).Should().NotBeNull();
    }

    #endregion

    #region Admin provisioning grants only the roles the caller holds

    /// <summary>
    ///     B1: a caller with only <c>UserManagement</c> in the target tenant provisions a mapping with
    ///     <c>TenantManagement</c> (which would also join <c>TenantOwners</c>) for a user of a registry ancestor. Refused with
    ///     <c>role-not-held</c> on the method and with 403 on REST; nothing is written.
    /// </summary>
    [Fact]
    public async Task B1_ProvisionAdmin_ByAUserManagerWithTenantManagement_IsRefused_AndNothingIsWritten()
    {
        var host = Host();
        var target = await SharedChildTenantAsync();
        var mappingsBefore = await MappingCountAsync(target);
        var user = await CreateTestUserAsync(NewName("b1"));
        var tenantManagement = await RoleIdAsync(target, TenantManagement);

        var refused = await DispatchAsync(host, UserManager(target),
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
            new ExternalTenantUserMappingProvisionAdminParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = user.RtId.ToString(), SourceUserName = user.UserName!, RoleIds = [tenantManagement]
            }, target);

        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("reason", "role-not-held");
        refused.Error.Parameters["roleNames"].Split(',').Should().Contain(TenantManagement);

        using var http = FacadeCaller.User(UserManagement).Client(host);
        (await http.PostAsJsonAsync(ProvisioningUrl(target, ""), new
        {
            sourceTenantId = NormalizedSystemTenantId, sourceUserId = user.RtId.ToString(),
            sourceUserName = user.UserName, roleIds = new[] { tenantManagement }
        }, TestContext.Current.CancellationToken)).StatusCode.Should().Be(HttpStatusCode.Forbidden);

        (await MappingCountAsync(target)).Should().Be(mappingsBefore);
    }

    /// <summary>B2: <c>ProvisionAdminWithGroups</c> into <c>TenantOwners</c> by a <c>UserManagement</c>-only caller is refused.</summary>
    [Fact]
    public async Task B2_ProvisionAdminWithGroups_IntoTenantOwners_ByAUserManager_IsRefused()
    {
        var host = Host();
        var target = await SharedChildTenantAsync();
        var mappingsBefore = await MappingCountAsync(target);
        var user = await CreateTestUserAsync(NewName("b2"));
        var owners = await TenantOwnersGroupIdAsync(target);

        var refused = await DispatchAsync(host, UserManager(target),
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminWithGroupsMethodId,
            new ExternalTenantUserMappingProvisionAdminWithGroupsParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = user.RtId.ToString(), SourceUserName = user.UserName!, GroupIds = [owners]
            }, target);

        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("reason", "role-not-held");
        refused.Error.Parameters["roleNames"].Split(',').Should().Contain(TenantManagement);

        using var http = FacadeCaller.User(UserManagement).Client(host);
        (await http.PostAsJsonAsync(ProvisioningUrl(target, "withGroups"), new
        {
            sourceTenantId = NormalizedSystemTenantId, sourceUserId = user.RtId.ToString(),
            sourceUserName = user.UserName, groupIds = new[] { owners }
        }, TestContext.Current.CancellationToken)).StatusCode.Should().Be(HttpStatusCode.Forbidden);

        (await MappingCountAsync(target)).Should().Be(mappingsBefore);
    }

    /// <summary>
    ///     B3: a chosen group carries no role itself but nests a group with <c>TenantManagement</c>; the nested role
    ///     counts as granted and the call is refused.
    /// </summary>
    [Fact]
    public async Task B3_ProvisionAdminWithGroups_WithTenantManagementOnlyThroughANestedGroup_IsRefused()
    {
        var host = Host();
        var target = await SharedChildTenantAsync();
        var mappingsBefore = await MappingCountAsync(target);
        var user = await CreateTestUserAsync(NewName("b3"));
        var outer = new OctoObjectId(await GroupIdAsync(target));
        var inner = await GroupWithRoleAsync(target, TenantManagement);
        await NestGroupAsync(target, outer, inner);

        var refused = await DispatchAsync(host, UserManager(target),
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminWithGroupsMethodId,
            new ExternalTenantUserMappingProvisionAdminWithGroupsParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = user.RtId.ToString(), SourceUserName = user.UserName!, GroupIds = [outer.ToString()]
            }, target);

        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("reason", "role-not-held");
        refused.Error.Parameters["roleNames"].Split(',').Should().Equal(TenantManagement);
        (await MappingCountAsync(target)).Should().Be(mappingsBefore);
    }

    /// <summary>
    ///     B4: a caller with only <c>UserManagement</c> provisions itself into a child tenant. Refused on the method
    ///     and on REST; the child keeps no mapping.
    /// </summary>
    [Fact]
    public async Task B4_ProvisionCurrentUser_ByAUserManagerIntoAChild_IsRefused_AndNoMappingIsWritten()
    {
        var host = Host();
        var target = await SharedChildTenantAsync();
        var user = await CreateTestUserAsync(NewName("b4"));
        var caller = UserManager(NormalizedSystemTenantId) with { SubjectId = user.RtId.ToString() };

        var refused = await DispatchAsync(host, caller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionCurrentUserMethodId,
            new ExternalTenantUserMappingProvisionCurrentUserParameters { TargetTenantId = target });

        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("reason", "role-not-held");
        refused.Error.Parameters["roleNames"].Split(',').Should().Contain(TenantManagement);

        using var http = (FacadeCaller.User(UserManagement) with { Subject = user.RtId.ToString() }).Client(host);
        (await http.PostAsync(ProvisioningUrl(target, "provisionCurrentUser"), null, TestContext.Current.CancellationToken))
            .StatusCode.Should().Be(HttpStatusCode.Forbidden);

        (await MappingAsync(target, user.RtId.ToString())).Should().BeNull();
    }

    /// <summary>
    ///     B5: the role id is the child's <c>SecretManagement</c>; it is resolved in the child and refused for a caller
    ///     who lacks <c>SecretManagement</c> although it holds <c>TenantManagement</c> and <c>UserManagement</c>.
    /// </summary>
    [Fact]
    public async Task B5_ProvisionAdmin_WithTheChildsSecretManagement_ByACallerWithoutIt_IsRefused()
    {
        var host = Host();
        var target = await SharedChildTenantAsync();
        var mappingsBefore = await MappingCountAsync(target);
        var user = await CreateTestUserAsync(NewName("b5"));
        var secretManagement = await RoleIdAsync(target, "SecretManagement");
        var caller = new CkMethodPrincipal(OctoObjectId.GenerateNewId().ToString(), [TenantManagement, UserManagement],
            ["octo_api"]) { TokenTenantId = NormalizedSystemTenantId };

        var refused = await DispatchAsync(host, caller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
            new ExternalTenantUserMappingProvisionAdminParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = user.RtId.ToString(), SourceUserName = user.UserName!, RoleIds = [secretManagement]
            });

        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("reason", "role-not-held");
        refused.Error.Parameters["roleNames"].Split(',').Should().Equal("SecretManagement");
        (await MappingCountAsync(target)).Should().Be(mappingsBefore);
    }

    /// <summary>
    ///     B6 (decided by Odin: fail closed): a role id the target does not know - a random object id, no object
    ///     id, a role name in place of the id - is <c>METHOD_VALIDATION_FAILED</c> on <c>roleIds</c> (REST 400), even for a
    ///     caller who holds every role. It used to be stored.
    /// </summary>
    [Fact]
    public async Task B6_ProvisionAdmin_WithARoleIdTheTargetDoesNotKnow_IsAValidationError_AndNothingIsWritten()
    {
        var host = Host();
        var target = await SharedChildTenantAsync();
        var mappingsBefore = await MappingCountAsync(target);
        var user = await CreateTestUserAsync(NewName("b6"));
        using var http = FacadeCaller.User(_ownerRoles).Client(host);

        foreach (var roleId in new[] { OctoObjectId.GenerateNewId().ToString(), "no-object-id", TenantManagement })
        {
            var refused = await DispatchAsync(host, Admin(),
                SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
                new ExternalTenantUserMappingProvisionAdminParameters
                {
                    TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                    SourceUserId = user.RtId.ToString(), SourceUserName = user.UserName!, RoleIds = [roleId]
                });
            refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed, roleId);
            refused.Error.Parameters.Should().Contain("field", "roleIds");

            (await http.PostAsJsonAsync(ProvisioningUrl(target, ""), new
            {
                sourceTenantId = NormalizedSystemTenantId, sourceUserId = user.RtId.ToString(),
                sourceUserName = user.UserName, roleIds = new[] { roleId }
            }, TestContext.Current.CancellationToken)).StatusCode.Should().Be(HttpStatusCode.BadRequest, roleId);
        }

        (await MappingCountAsync(target)).Should().Be(mappingsBefore);
    }

    /// <summary>
    ///     B7 (regression): a caller who holds every granted role (a TenantOwners member) still provisions on all
    ///     three methods, and each method grants exactly what it names: <c>ProvisionAdmin</c> the given role and (because it
    ///     is <c>TenantManagement</c>) TenantOwners, <c>ProvisionAdminWithGroups</c> the chosen group and no direct role,
    ///     <c>ProvisionCurrentUser</c> TenantOwners and, through it or the role list, every target role but AiBudgetAdmin and
    ///     ClientProvisioning.
    /// </summary>
    [Fact]
    public async Task B7_ACallerHoldingEveryGrantedRole_StillProvisions_OnAllThreeMethods()
    {
        var host = Host();
        var target = await SharedChildTenantAsync();
        var mappingsBefore = await MappingCountAsync(target);
        var first = await CreateTestUserAsync(NewName("b7a"));
        var second = await CreateTestUserAsync(NewName("b7b"));
        var self = await CreateTestUserAsync(NewName("b7c"));
        var tenantManagement = await RoleIdAsync(target, TenantManagement);

        var withRoles = await DispatchAsync(host, Admin(),
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
            new ExternalTenantUserMappingProvisionAdminParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId, SourceUserId = first.RtId.ToString(),
                SourceUserName = first.UserName!, RoleIds = [tenantManagement]
            });
        withRoles.Success.Should().BeTrue($"{withRoles.Error?.Code}: {string.Join(" | ", _errors)}");
        var firstMapping = (await MappingAsync(target, first.RtId.ToString()))!;
        firstMapping.MappedRoleIds.Should().Equal(tenantManagement);
        (await GroupNamesAsync(target, firstMapping)).Should().Equal(CommonConstants.TenantOwnersGroup);

        var withGroups = await DispatchAsync(host, Admin(),
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminWithGroupsMethodId,
            new ExternalTenantUserMappingProvisionAdminWithGroupsParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId, SourceUserId = second.RtId.ToString(),
                SourceUserName = second.UserName!, GroupIds = [await TenantOwnersGroupIdAsync(target)]
            });
        withGroups.Success.Should().BeTrue($"{withGroups.Error?.Code}: {string.Join(" | ", _errors)}");
        var secondMapping = (await MappingAsync(target, second.RtId.ToString()))!;
        (secondMapping.MappedRoleIds?.ToList() ?? []).Should().BeEmpty("the chosen group carries the roles");
        (await GroupNamesAsync(target, secondMapping)).Should().Equal(CommonConstants.TenantOwnersGroup);

        var current = await DispatchAsync(host, Admin() with { SubjectId = self.RtId.ToString() },
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionCurrentUserMethodId,
            new ExternalTenantUserMappingProvisionCurrentUserParameters { TargetTenantId = target });
        current.Success.Should().BeTrue($"{current.Error?.Code}: {string.Join(" | ", _errors)}");
        var selfMapping = (await MappingAsync(target, self.RtId.ToString()))!;
        (await GroupNamesAsync(target, selfMapping)).Should().Equal(CommonConstants.TenantOwnersGroup);
        (await GrantedRoleNamesAsync(target, selfMapping)).Should()
            .BeEquivalentTo(await RoleNamesAsync(target), "every target role but AiBudgetAdmin and ClientProvisioning");
        // The caller does not hold ClientProvisioning (a TenantOwners administrator never does): provisioning neither
        // refuses it (role-not-held) nor grants it.
        Admin().Roles.Should().NotContain("ClientProvisioning");
        (await GrantedRoleNamesAsync(target, selfMapping)).Should().NotContain("ClientProvisioning");

        (await MappingCountAsync(target)).Should().Be(mappingsBefore + 3);
    }

    /// <summary>
    ///     B7b (positive, least privilege): a caller who holds exactly what it grants - <c>UserManagement</c> to
    ///     administer and <c>SecretManagement</c>, nothing else - provisions a mapping with only <c>SecretManagement</c>. The
    ///     grant rule judges what is granted, not a fixed owner role set; the mapping gets that role and no group.
    /// </summary>
    [Fact]
    public async Task B7b_ACallerHoldingExactlyTheGrantedRole_Provisions_AndTheMappingGetsOnlyThatRole()
    {
        var host = Host();
        var target = await SharedChildTenantAsync();
        var mappingsBefore = await MappingCountAsync(target);
        var user = await CreateTestUserAsync(NewName("b7d"));
        var secretManagement = await RoleIdAsync(target, "SecretManagement");
        var caller = new CkMethodPrincipal(OctoObjectId.GenerateNewId().ToString(), [UserManagement, "SecretManagement"],
            ["octo_api"]) { TokenTenantId = target };

        var provisioned = await DispatchAsync(host, caller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
            new ExternalTenantUserMappingProvisionAdminParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = user.RtId.ToString(), SourceUserName = user.UserName!, RoleIds = [secretManagement]
            }, target);

        provisioned.Success.Should().BeTrue($"{provisioned.Error?.Code}: {string.Join(" | ", _errors)}");
        var mapping = (await MappingAsync(target, user.RtId.ToString()))!;
        mapping.MappedRoleIds.Should().Equal(secretManagement);
        (await GroupNamesAsync(target, mapping)).Should().BeEmpty("SecretManagement does not join TenantOwners");
        (await MappingCountAsync(target)).Should().Be(mappingsBefore + 1);
    }

    #endregion

    #region A granted role whose name another role of the target carries is refused

    /// <summary>
    ///     Ambiguous name, <c>ProvisionAdmin</c> into a child: the child holds a custom role <c>Reports</c> and an app role
    ///     <c>Reports</c>. A caller with only <c>TenantManagement</c> maps the custom one; the token would carry
    ///     <c>Reports</c> and so the app role's rights, which need <c>UserManagement</c>. Refused on the method and on REST
    ///     with <c>role-not-held</c> and the name; nothing is written.
    /// </summary>
    [Fact]
    public async Task Ambiguous_ProvisionAdmin_IntoAChild_ACustomRoleNamedLikeAnAppRole_IsRefused_OnBothTransports()
    {
        var host = Host();
        // AB#9629: own tenant - its roles of one name make every lookup of that role name in the tenant ambiguous.
        var target = await CreateChildTenantAsync();
        var custom = await InsertRoleAsync(target, "Reports", null);
        await InsertRoleAsync(target, "Reports", "SomeApp.Reports");
        var methodUser = await CreateTestUserAsync(NewName("a1m"));
        var restUser = await CreateTestUserAsync(NewName("a1r"));
        var caller = new CkMethodPrincipal(OctoObjectId.GenerateNewId().ToString(), [TenantManagement], ["octo_api"])
        {
            TokenTenantId = NormalizedSystemTenantId
        };

        var refused = await DispatchAsync(host, caller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
            new ExternalTenantUserMappingProvisionAdminParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = methodUser.RtId.ToString(), SourceUserName = methodUser.UserName!, RoleIds = [custom]
            });

        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("reason", "role-not-held");
        refused.Error.Parameters["roleNames"].Split(',').Should().Equal("Reports");

        using var http = FacadeCaller.User(TenantManagement).Client(host);
        var rest = await http.PostAsJsonAsync(ProvisioningUrl(target, ""), new
        {
            sourceTenantId = NormalizedSystemTenantId, sourceUserId = restUser.RtId.ToString(),
            sourceUserName = restUser.UserName, roleIds = new[] { custom }
        }, TestContext.Current.CancellationToken);
        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden,
            await rest.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

        (await MappingCountAsync(target)).Should().Be(0);
    }

    /// <summary>
    ///     Ambiguous name, <c>ProvisionAdminWithGroups</c> into the call's own tenant: the chosen group carries the custom
    ///     <c>Reports</c>, and an app role <c>Reports</c> exists beside it. Refused for a <c>TenantManagement</c>-only caller;
    ///     nothing is written.
    /// </summary>
    [Fact]
    public async Task Ambiguous_ProvisionAdminWithGroups_IntoTheCallsOwnTenant_AGroupWithAnAmbiguousRole_IsRefused()
    {
        var host = Host();
        // AB#9629: own tenant - its roles of one name make every lookup of that role name in the tenant ambiguous.
        var target = await CreateChildTenantAsync();
        var custom = await InsertRoleAsync(target, "Reports", null);
        await InsertRoleAsync(target, "Reports", "SomeApp.Reports");
        var group = await GroupWithRoleIdAsync(target, new OctoObjectId(custom));
        var user = await CreateTestUserAsync(NewName("a2"));
        var caller = new CkMethodPrincipal(OctoObjectId.GenerateNewId().ToString(), [TenantManagement], ["octo_api"])
        {
            TokenTenantId = target
        };

        var refused = await DispatchAsync(host, caller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminWithGroupsMethodId,
            new ExternalTenantUserMappingProvisionAdminWithGroupsParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = user.RtId.ToString(), SourceUserName = user.UserName!, GroupIds = [group.ToString()]
            }, target);

        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("reason", "role-not-held");
        refused.Error.Parameters["roleNames"].Split(',').Should().Equal("Reports");
        (await MappingCountAsync(target)).Should().Be(0);
    }

    /// <summary>
    ///     Ambiguous name, <c>ProvisionCurrentUser</c> into a child: the self-provisioning grants every role of the child
    ///     (AiBudgetAdmin aside), both roles named <c>Reports</c> among them. Refused with the name even for a caller who
    ///     holds every other role; no mapping in the child.
    /// </summary>
    [Fact]
    public async Task Ambiguous_ProvisionCurrentUser_IntoAChildWithTwoRolesOfOneName_IsRefused()
    {
        var host = Host();
        // AB#9629: own tenant - its roles of one name make every lookup of that role name in the tenant ambiguous.
        var target = await CreateChildTenantAsync();
        await InsertRoleAsync(target, "Reports", null);
        await InsertRoleAsync(target, "Reports", "SomeApp.Reports");
        var self = await CreateTestUserAsync(NewName("a3"));

        var refused = await DispatchAsync(host, Admin() with { SubjectId = self.RtId.ToString() },
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionCurrentUserMethodId,
            new ExternalTenantUserMappingProvisionCurrentUserParameters { TargetTenantId = target });

        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("reason", "role-not-held");
        refused.Error.Parameters["roleNames"].Split(',').Should().Equal("Reports");
        (await MappingAsync(target, self.RtId.ToString())).Should().BeNull();
    }

    /// <summary>
    ///     Regression: a custom role whose name no other role of the child carries stays free for the same
    ///     <c>TenantManagement</c>-only caller; the mapping gets exactly that role.
    /// </summary>
    [Fact]
    public async Task Ambiguous_AUniqueCustomRole_StillProvisions_ForATenantManagementOnlyCaller()
    {
        var host = Host();
        // AB#9629: own tenant - it needs a tenant in which its role names are unique.
        var target = await CreateChildTenantAsync();
        var custom = await InsertRoleAsync(target, "Reports", null);
        await InsertRoleAsync(target, "Dashboards", "SomeApp.Dashboards");
        var user = await CreateTestUserAsync(NewName("a4"));
        var caller = new CkMethodPrincipal(OctoObjectId.GenerateNewId().ToString(), [TenantManagement], ["octo_api"])
        {
            TokenTenantId = NormalizedSystemTenantId
        };

        var provisioned = await DispatchAsync(host, caller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
            new ExternalTenantUserMappingProvisionAdminParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId,
                SourceUserId = user.RtId.ToString(), SourceUserName = user.UserName!, RoleIds = [custom]
            });

        provisioned.Success.Should().BeTrue($"{provisioned.Error?.Code}: {string.Join(" | ", _errors)}");
        (await MappingAsync(target, user.RtId.ToString()))!.MappedRoleIds.Should().Equal(custom);
    }

    #endregion

    #region TenantOwners never carries AiBudgetAdmin or ClientProvisioning

    /// <summary>
    ///     The tenant is fully set up first (System.Identity.Bootstrap applied, roles,
    ///     data and method permissions seeded), then the infrastructure migration 9→10 runs again, as another identity
    ///     replica does for a new tenant without a lock, and only then the system administrator provisions themselves.
    ///     Provisioning succeeds, deterministically, and TenantOwners does not gain AiBudgetAdmin or ClientProvisioning
    ///     (before the fix the migration gave the group every role and the provisioning was refused with role-not-held
    ///     [ClientProvisioning]).
    /// </summary>
    [Fact]
    public async Task ProvisionCurrentUser_AfterSeedingAndALateMigrationOfAnotherReplica_ProvisionsTheSystemAdministrator()
    {
        var host = Host();
        // AB#9629: own tenant - the association migration runs over the whole tenant.
        var target = await CreateChildTenantAsync();
        (await RoleNamesAsync(target)).Should().Contain(CommonConstants.TenantManagementRole,
            "the roles are seeded before the provisioning");

        await RunAssociationMigrationAsync(target);

        (await TenantOwnersRoleNamesAsync(target)).Should()
            .NotContain(["ClientProvisioning", "AiBudgetAdmin"], "the migration never widens TenantOwners");
        var user = await CreateTestUserAsync(NewName("lmr"));
        var caller = Admin() with { SubjectId = user.RtId.ToString() };

        var provisioned = await DispatchAsync(host, caller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionCurrentUserMethodId,
            new ExternalTenantUserMappingProvisionCurrentUserParameters { TargetTenantId = target });

        provisioned.Success.Should().BeTrue($"{provisioned.Error?.Code}: {string.Join(" | ", _errors)}");
        var mapping = (await MappingAsync(target, user.RtId.ToString()))!;
        (await GroupNamesAsync(target, mapping)).Should().Contain(CommonConstants.TenantOwnersGroup);
        (mapping.MappedRoleIds ?? Enumerable.Empty<string>()).Should().NotContain(
            [await RoleIdAsync(target, "ClientProvisioning"), await RoleIdAsync(target, "AiBudgetAdmin")]);
    }

    /// <summary>
    ///     An existing tenant whose TenantOwners still carries ClientProvisioning and AiBudgetAdmin (left by the old
    ///     migration; its setup has not run the repair yet): the provisioning takes the two direct edges off first, so the
    ///     system administrator is provisioned at once and the mapping receives neither role. No silent narrowing: the
    ///     group itself is clean afterwards.
    /// </summary>
    [Fact]
    public async Task ProvisionCurrentUser_IntoAnUnrepairedTenantOwners_RepairsTheGroupFirst_AndProvisions()
    {
        var host = Host();
        // AB#9629: own tenant - it changes the roles of the TenantOwners group, which every TenantOwners member gets.
        var target = await CreateChildTenantAsync();
        StartHost(host);
        var owners = new OctoObjectId(await TenantOwnersGroupIdAsync(target));
        await LinkGroupRoleAsync(target, owners, new OctoObjectId(await RoleIdAsync(target, "ClientProvisioning")));
        await LinkGroupRoleAsync(target, owners, new OctoObjectId(await RoleIdAsync(target, "AiBudgetAdmin")));
        var user = await CreateTestUserAsync(NewName("tcp"));
        var caller = Admin() with { SubjectId = user.RtId.ToString() };

        var provisioned = await DispatchAsync(host, caller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionCurrentUserMethodId,
            new ExternalTenantUserMappingProvisionCurrentUserParameters { TargetTenantId = target });

        provisioned.Success.Should().BeTrue($"{provisioned.Error?.Code}: {string.Join(" | ", _errors)}");
        (await TenantOwnersRoleNamesAsync(target)).Should().NotContain(["ClientProvisioning", "AiBudgetAdmin"]);
        var mapping = (await MappingAsync(target, user.RtId.ToString()))!;
        (await GroupNamesAsync(target, mapping)).Should().Contain(CommonConstants.TenantOwnersGroup);
    }

    /// <summary>
    ///     Abuse case, caller holds the excluded role: a group an administrator nested under TenantOwners carries
    ///     AiBudgetAdmin (the repair only takes direct TenantOwners edges off) and the system administrator holds
    ///     AiBudgetAdmin, so the grant rule alone would admit it. Every provisioning that would give the mapping the role is
    ///     refused with role-not-held [AiBudgetAdmin] - ProvisionCurrentUser (create, and the repair of an existing bare
    ///     mapping), ProvisionAdmin with TenantManagement (joins TenantOwners) and ProvisionAdminWithGroups choosing a group
    ///     that nests TenantOwners - and nothing is written: a provisioned administrator never receives AiBudgetAdmin.
    /// </summary>
    [Fact]
    public async Task Provisioning_WithAiBudgetAdminReachedThroughTenantOwners_IsRefused_EvenForAHolder()
    {
        var host = Host();
        // AB#9629: own tenant - it changes the roles of the TenantOwners group, which every TenantOwners member gets.
        var target = await CreateChildTenantAsync();
        var owners = new OctoObjectId(await TenantOwnersGroupIdAsync(target));
        var nested = await GroupWithRoleIdAsync(target, new OctoObjectId(await RoleIdAsync(target, "AiBudgetAdmin")));
        await NestGroupAsync(target, owners, nested);
        var parent = new OctoObjectId(await GroupIdAsync(target));
        await NestGroupAsync(target, parent, owners);
        var user = await CreateTestUserAsync(NewName("aba"));
        var bareUser = await CreateTestUserAsync(NewName("abb"));
        await InsertBareMappingAsync(target, bareUser.RtId.ToString(), bareUser.UserName!);
        var caller = Admin() with
        {
            SubjectId = user.RtId.ToString(), Roles = _ownerRoles.Append("AiBudgetAdmin").ToArray()
        };

        var current = await DispatchAsync(host, caller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionCurrentUserMethodId,
            new ExternalTenantUserMappingProvisionCurrentUserParameters { TargetTenantId = target });
        var repair = await DispatchAsync(host, caller with { SubjectId = bareUser.RtId.ToString() },
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionCurrentUserMethodId,
            new ExternalTenantUserMappingProvisionCurrentUserParameters { TargetTenantId = target });
        var admin = await DispatchAsync(host, caller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
            new ExternalTenantUserMappingProvisionAdminParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId, SourceUserId = user.RtId.ToString(),
                SourceUserName = user.UserName!, RoleIds = [await RoleIdAsync(target, TenantManagement)]
            });
        var withGroups = await DispatchAsync(host, caller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminWithGroupsMethodId,
            new ExternalTenantUserMappingProvisionAdminWithGroupsParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId, SourceUserId = user.RtId.ToString(),
                SourceUserName = user.UserName!, GroupIds = [parent.ToString()]
            });

        foreach (var refused in new[] { current, repair, admin, withGroups })
        {
            refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
            refused.Error.Parameters.Should().Contain("reason", "role-not-held");
            refused.Error.Parameters["roleNames"].Split(',').Should().Equal("AiBudgetAdmin");
        }

        (await MappingAsync(target, user.RtId.ToString())).Should().BeNull("nothing is written");
        var bare = (await MappingAsync(target, bareUser.RtId.ToString()))!;
        (bare.MappedRoleIds ?? Enumerable.Empty<string>()).Should().BeEmpty("the bare mapping is not repaired");
        (await GroupNamesAsync(target, bare)).Should().BeEmpty();
    }

    /// <summary>
    ///     Abuse case, the direct role list: a caller who holds the excluded role names it in ProvisionAdmin's role ids
    ///     (without TenantManagement, so the mapping does not join TenantOwners). Refused with role-not-held and the role
    ///     name; no mapping is written. The TenantOwners repair that runs first in the call's transaction (a left-over
    ///     ClientProvisioning edge) is committed even though the call is refused.
    /// </summary>
    [Theory]
    [InlineData("AiBudgetAdmin")]
    [InlineData("ClientProvisioning")]
    public async Task ProvisionAdmin_WithAnExcludedRoleInTheDirectList_IsRefused_EvenForAHolder(string excluded)
    {
        var host = Host();
        // AB#9629: own tenant - it changes the roles of the TenantOwners group, which every TenantOwners member gets.
        var target = await CreateChildTenantAsync();
        StartHost(host);
        var owners = new OctoObjectId(await TenantOwnersGroupIdAsync(target));
        await LinkGroupRoleAsync(target, owners, new OctoObjectId(await RoleIdAsync(target, "ClientProvisioning")));
        var user = await CreateTestUserAsync(NewName("dex"));
        var caller = Admin() with
        {
            SubjectId = user.RtId.ToString(), Roles = _ownerRoles.Append(excluded).ToArray()
        };

        var refused = await DispatchAsync(host, caller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminMethodId,
            new ExternalTenantUserMappingProvisionAdminParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId, SourceUserId = user.RtId.ToString(),
                SourceUserName = user.UserName!, RoleIds = [await RoleIdAsync(target, excluded)]
            });

        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("reason", "role-not-held");
        refused.Error.Parameters["roleNames"].Split(',').Should().Equal(excluded);
        (await MappingAsync(target, user.RtId.ToString())).Should().BeNull("nothing but the repair is written");
        (await TenantOwnersRoleNamesAsync(target)).Should().NotContain("ClientProvisioning",
            "the repair runs in the call's transaction and is committed also on a refusal");
    }

    /// <summary>
    ///     Abuse case, a chosen group: ProvisionAdminWithGroups choosing a group that carries ClientProvisioning is refused
    ///     with role-not-held [ClientProvisioning], also for a caller who holds it; no mapping is written.
    /// </summary>
    [Fact]
    public async Task ProvisionAdminWithGroups_WithClientProvisioningThroughTheChosenGroup_IsRefused_EvenForAHolder()
    {
        var host = Host();
        var target = await SharedChildTenantAsync();
        var group = await GroupWithRoleIdAsync(target, new OctoObjectId(await RoleIdAsync(target, "ClientProvisioning")));
        var user = await CreateTestUserAsync(NewName("gcp"));
        var caller = Admin() with
        {
            SubjectId = user.RtId.ToString(), Roles = _ownerRoles.Append("ClientProvisioning").ToArray()
        };

        var refused = await DispatchAsync(host, caller,
            SystemIdentityCkIds.ExternalTenantUserMappingProvisionAdminWithGroupsMethodId,
            new ExternalTenantUserMappingProvisionAdminWithGroupsParameters
            {
                TargetTenantId = target, SourceTenantId = NormalizedSystemTenantId, SourceUserId = user.RtId.ToString(),
                SourceUserName = user.UserName!, GroupIds = [group.ToString()]
            });

        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("reason", "role-not-held");
        refused.Error.Parameters["roleNames"].Split(',').Should().Equal("ClientProvisioning");
        (await MappingAsync(target, user.RtId.ToString())).Should().BeNull("nothing is written");
    }

    /// <summary>A bare mapping of <paramref name="sourceUserId" /> from the system tenant: no roles, no group.</summary>
    private async Task InsertBareMappingAsync(string tenantId, string sourceUserId, string sourceUserName)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        await repo.InsertOneRtEntityAsync(session, new RtExternalTenantUserMapping
        {
            RtId = OctoObjectId.GenerateNewId(), SourceTenantId = NormalizedSystemTenantId, SourceUserId = sourceUserId,
            SourceUserName = sourceUserName
        });
    }

    /// <summary>
    ///     Three tenants created one after the other, each with a late migration, are each
    ///     provisioned for the same system administrator.
    /// </summary>
    [Fact]
    public async Task ThreeConsecutiveTenants_AreEachProvisionedForTheSystemAdministrator()
    {
        var host = Host();
        var user = await CreateTestUserAsync(NewName("c3t"));
        var caller = Admin() with { SubjectId = user.RtId.ToString() };
        for (var i = 0; i < 3; i++)
        {
            // AB#9629: own tenant - the test is about three new tenants in a row.
            var target = await CreateChildTenantAsync();
            await RunAssociationMigrationAsync(target);

            var provisioned = await DispatchAsync(host, caller,
                SystemIdentityCkIds.ExternalTenantUserMappingProvisionCurrentUserMethodId,
                new ExternalTenantUserMappingProvisionCurrentUserParameters { TargetTenantId = target });

            provisioned.Success.Should().BeTrue($"tenant {i + 1}: {provisioned.Error?.Code}: {string.Join(" | ", _errors)}");
        }
    }

    /// <summary>Runs the infrastructure migration 9→10 on <paramref name="tenantId" /> again (a second replica's late run).</summary>
    private async Task RunAssociationMigrationAsync(string tenantId)
    {
        var systemContext = Factory.Services.GetRequiredService<ISystemContext>();
        var tenantContext = await systemContext.GetChildTenantContextAsync(tenantId);
        using var adminSession = await tenantContext.GetAdminSessionAsync();
        var result = await new IdentityServerPersistence.Services.Migrations.IdentityAssociationMigration(
                Microsoft.Extensions.Logging.Abstractions.NullLogger<
                    IdentityServerPersistence.Services.Migrations.IdentityAssociationMigration>.Instance)
            .MigrateAsync(adminSession, tenantContext);
        result.HasError.Should().BeFalse(result.ErrorText);
    }

    /// <summary>The names of the roles the TenantOwners group of <paramref name="tenantId" /> carries directly.</summary>
    private async Task<List<string>> TenantOwnersRoleNamesAsync(string tenantId)
    {
        var owners = new OctoObjectId(await TenantOwnersGroupIdAsync(tenantId));
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        var edges = await repo.GetRtAssociationsAsync(session,
            new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), owners),
            RtAssociationExtendedQueryOptions.Create(GraphDirections.Outbound,
                roleId: IdentityServerPersistence.IdentityAssociationConstants.AssignedRoleId));
        var names = new List<string>();
        foreach (var edge in edges.Items)
        {
            if (await repo.GetRtEntityByRtIdAsync<RtRole>(session, edge.TargetRtId) is { Name: { } name })
            {
                names.Add(name);
            }
        }

        await session.CommitTransactionAsync();
        return names;
    }

    /// <summary>Adds an <c>AssignedRole</c> edge from the group to the role.</summary>
    private async Task LinkGroupRoleAsync(string tenantId, OctoObjectId groupId, OctoObjectId roleId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.ApplyChangesAsync(session,
            [
                AssociationUpdateInfo.CreateInsert(new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), groupId),
                    new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtRole>(), roleId),
                    IdentityServerPersistence.IdentityAssociationConstants.AssignedRoleId)
            ],
            new OperationResult());
        await session.CommitTransactionAsync();
    }

    #endregion

    #region Helpers

    private CkMethodPrincipal Admin() =>
        new(OctoObjectId.GenerateNewId().ToString(), _ownerRoles, ["octo_api"])
        {
            TokenTenantId = NormalizedSystemTenantId
        };

    /// <summary>
    ///     The names of the roles of <paramref name="tenantId" /> that admin provisioning gives (all but AiBudgetAdmin and
    ///     ClientProvisioning).
    /// </summary>
    private async Task<List<string>> RoleNamesAsync(string tenantId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtRole>(session, RtEntityQueryOptions.Create())).Items
            .Select(r => r.Name!)
            .Where(n => !string.Equals(n, "AiBudgetAdmin", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(n, "ClientProvisioning", StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    /// <summary>The TenantOwners group of <paramref name="tenantId" />.</summary>
    private async Task<string> TenantOwnersGroupIdAsync(string tenantId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtGroup>(session, RtEntityQueryOptions.Create()
                .FieldEquals(nameof(RtGroup.NormalizedGroupName), "TENANTOWNERS")))
            .Items.Single().RtId.ToString();
    }

    /// <summary>Makes <paramref name="childGroupId" /> a nested (child) group of <paramref name="parentGroupId" />.</summary>
    private async Task NestGroupAsync(string tenantId, OctoObjectId parentGroupId, OctoObjectId childGroupId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.ApplyChangesAsync(session,
            [
                AssociationUpdateInfo.CreateInsert(
                    new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), parentGroupId),
                    new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), childGroupId),
                    IdentityServerPersistence.IdentityAssociationConstants.ChildGroupId)
            ],
            new OperationResult());
        await session.CommitTransactionAsync();
    }

    private static string NewName(string prefix) => $"{prefix}-{Guid.NewGuid():N}"[..20];

    private string ProvisioningUrl(string target, string path) =>
        TenantApiUrl(path.Length == 0 ? $"adminProvisioning/{target}" : $"adminProvisioning/{target}/{path}");

    /// <summary>
    ///     The host of a configuration, shared by the tests of this class (AB#9629, L3). A data policy
    ///     (<paramref name="evaluator" />) goes through one host whose switchable evaluator is set to the calling test's.
    /// </summary>
    private WebApplicationFactory<Program> Host(bool enforceTenantGate = false, bool roleEnforcementWarn = false,
        IRtDataPermissionEvaluator? evaluator = null)
    {
        if (evaluator != null)
        {
            _evaluator.Current = evaluator;
        }

        var audit = _audit;
        var eventHub = _eventHub;
        var probe = _probe;
        var errors = _errors;
        var switchable = _evaluator;
        var withPolicy = evaluator != null;
        return Factory.SharedWithWebHostBuilder(
            $"gate={enforceTenantGate};warn={roleEnforcementWarn};policy={withPolicy}", b =>
        {
            if (roleEnforcementWarn)
            {
                b.UseSetting("IdentityApiAuthorization:RoleEnforcement", "Warn");
            }

            if (enforceTenantGate)
            {
                b.UseSetting("TenantAuthorization:UserTokenEnforcement", "Enforce");
            }

            b.ConfigureTestServices(services =>
            {
                // The test host has no broker: drop the bus side of the method host (announcement, heartbeat).
                foreach (var descriptor in services
                             .Where(d => d.ImplementationType?.Name is "CkMethodHandlerStartupService"
                                 or "CkMethodHandlerHeartbeatService").ToList())
                {
                    services.Remove(descriptor);
                }

                services.AddSingleton(audit.Events);
                services.RemoveAll<IDistributionEventHubService>();
                services.AddSingleton(eventHub);
                services.AddSingleton<ICkInProcessAmbientStateProbe>(probe);
                services.AddSingleton<IStartupFilter, MarkRequestsStartupFilter>();
                services.AddLogging(l => l.AddProvider(new ErrorCapture(errors)));
                if (withPolicy)
                {
                    services.AddSingleton<IRtDataPermissionEvaluator>(switchable);
                }
            });
        });
    }

    /// <summary>
    ///     Starts <paramref name="host" /> now. Its start runs the setup of every tenant, which takes the TenantOwners edges
    ///     to AiBudgetAdmin/ClientProvisioning off; a test that seeds such an edge starts the host first, so the edge is
    ///     still there when the call under test runs.
    /// </summary>
    private static void StartHost(WebApplicationFactory<Program> host) => _ = host.Services;

    private async Task<CkMethodResponse> DispatchAsync(WebApplicationFactory<Program> host, CkMethodPrincipal caller,
        string methodId, object parameters, string? tenantId = null)
    {
        var request = new CkMethodRequest(tenantId ?? NormalizedSystemTenantId)
        {
            InvocationId = Guid.NewGuid(),
            MethodId = methodId,
            CkTypeId = IdentityMethodFacade.ExternalTenantUserMappingCkTypeId,
            TargetRtId = null,
            ParametersJson = JsonSerializer.Serialize(parameters, parameters.GetType(), CkMethodJson.Options),
            DeadlineUtc = DateTime.UtcNow.AddSeconds(90)
        };
        using (CkMethodPrincipalScope.Begin(caller))
        {
            return await host.Services.GetRequiredService<ICkMethodDispatcher>()
                .InvokeAsync(request, TestContext.Current.CancellationToken);
        }
    }

    /// <summary>
    ///     AB#9629: a child tenant the tests of this class share - slot "a", and slot "b" where a test needs a second one
    ///     that is no ancestor of the first. Every tenant setup imports the whole seed and every host start sets up every
    ///     tenant again, so a tenant per test was most of this class's run time. A test on a shared tenant writes only its
    ///     own users, groups and mappings and counts the mappings before and after; a test that changes what applies to the
    ///     whole tenant (an e-mail domain rule, an identity provider, two roles of one name, the TenantOwners group, a
    ///     migration) creates its own tenant with <see cref="CreateChildTenantAsync" /> and says why.
    /// </summary>
    private Task<string> SharedChildTenantAsync(string slot = "a") =>
        Factory.GetOrCreateSharedAsync($"admin-provisioning-child|{slot}", CreateChildTenantAsync);

    private async Task<string> CreateChildTenantAsync()
    {
        var childTenantId = $"apfc{Guid.NewGuid():N}"[..20];
        var systemContext = Factory.Services.GetRequiredService<ISystemContext>();
        using (var session = await systemContext.GetAdminSessionAsync())
        {
            session.StartTransaction();
            await systemContext.CreateChildTenantAsync(session, childTenantId, childTenantId);
            await session.CommitTransactionAsync();
        }

        using (var scope = CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDefaultConfigurationCreatorService>()
                .SetupAsync(childTenantId);
        }

        var deadline = DateTimeOffset.UtcNow + TenantRegistry.MissRefreshInterval + TimeSpan.FromSeconds(10);
        while (DateTimeOffset.UtcNow < deadline)
        {
            using var scope = CreateScope();
            if (await scope.ServiceProvider.IsTenantKnownAsync(childTenantId))
            {
                return childTenantId;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(500), TestContext.Current.CancellationToken);
        }

        throw new TimeoutException($"Tenant '{childTenantId}' did not appear in the registry.");
    }

    /// <summary>A data policy under which the caller may not write the group <paramref name="groupRtId" />; everything else is open.</summary>
    private static IRtDataPermissionEvaluator GroupNotWritable(string groupRtId)
    {
        var evaluator = Substitute.For<IRtDataPermissionEvaluator>();
        evaluator.EvaluateAsync(Arg.Any<IRuntimeRepository>(), Arg.Any<RtSecurityContext>(), Arg.Any<RtEntityId>(),
                Arg.Any<RtDataAction>(), Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns(call =>
                call.ArgAt<RtEntityId>(2).CkTypeId.ToString().EndsWith("/Group", StringComparison.Ordinal) &&
                call.ArgAt<RtEntityId>(2).RtId.ToString() == groupRtId &&
                call.ArgAt<RtDataAction>(3) != RtDataAction.Read
                    ? new RtDataPermissionVerdict(RtDataPermissionDecision.NotPermitted, RtDataPermissionReason.NoGrant)
                    : new RtDataPermissionVerdict(RtDataPermissionDecision.Allowed, RtDataPermissionReason.Open));
        evaluator.EvaluateTypeAsync(Arg.Any<IRuntimeRepository>(), Arg.Any<RtSecurityContext>(),
                Arg.Any<RtCkId<CkTypeId>>(), Arg.Any<RtDataAction>(), Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns(new RtDataPermissionVerdict(RtDataPermissionDecision.Allowed, RtDataPermissionReason.Open));
        return evaluator;
    }

    private static CkMethodPrincipal UserManager(string tenantId) =>
        new(OctoObjectId.GenerateNewId().ToString(), [UserManagement], ["octo_api"]) { TokenTenantId = tenantId };

    /// <summary>A new group of <paramref name="tenantId" /> that carries the seeded built-in role <paramref name="roleName" />.</summary>
    private async Task<OctoObjectId> GroupWithRoleAsync(string tenantId, string roleName) =>
        await GroupWithRoleIdAsync(tenantId, new OctoObjectId(await RoleIdAsync(tenantId, roleName)));

    /// <summary>A new role of <paramref name="tenantId" />; a custom role without <paramref name="wellKnownName" />.</summary>
    private async Task<string> InsertRoleAsync(string tenantId, string name, string? wellKnownName)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        var role = new RtRole
        {
            RtId = OctoObjectId.GenerateNewId(), Name = name, NormalizedName = name.ToUpperInvariant(),
            RtWellKnownName = wellKnownName
        };
        await repo.InsertOneRtEntityAsync(session, role);
        return role.RtId.ToString();
    }

    /// <summary>A new group of <paramref name="tenantId" /> that carries the role <paramref name="roleId" />.</summary>
    private async Task<OctoObjectId> GroupWithRoleIdAsync(string tenantId, OctoObjectId roleId)
    {
        var groupId = new OctoObjectId(await GroupIdAsync(tenantId));
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.ApplyChangesAsync(session,
            [
                AssociationUpdateInfo.CreateInsert(new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), groupId),
                    new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtRole>(), roleId),
                    IdentityServerPersistence.IdentityAssociationConstants.AssignedRoleId)
            ],
            new OperationResult());
        await session.CommitTransactionAsync();
        return groupId;
    }

    private async Task RuleAsync(string tenantId, string pattern, OctoObjectId groupId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        await repo.InsertOneRtEntityAsync(session, new RtEmailDomainGroupRule
        {
            RtId = OctoObjectId.GenerateNewId(), EmailDomainPattern = pattern, TargetGroupRtId = groupId.ToString()
        });
    }

    /// <summary>An enabled Octo tenant provider of <paramref name="tenantId" /> for logins from <paramref name="parentTenantId" />, self-registration off.</summary>
    private async Task OctoTenantProviderAsync(string tenantId, string parentTenantId, OctoObjectId defaultGroupId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        await repo.InsertOneRtEntityAsync(session, new RtOctoTenantIdentityProvider
        {
            RtId = OctoObjectId.GenerateNewId(), Name = NewName("otp"), IsEnabled = true, AllowSelfRegistration = false,
            ParentTenantId = parentTenantId, DefaultGroupRtId = defaultGroupId.ToString()
        });
    }

    private async Task<ITenantRepository> RepositoryAsync(string tenantId) =>
        (await Factory.Services.GetRequiredService<ISystemContext>().TryFindTenantRepositoryAsync(tenantId))!;

    private async Task<string> RoleIdAsync(string tenantId, string roleName)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtRole>(session, RtEntityQueryOptions.Create()
                .FieldEquals(nameof(RtRole.NormalizedName), roleName.ToUpperInvariant())))
            .Items.Single().RtId.ToString();
    }

    /// <summary>A new group of the target tenant (the default configuration seeds only TenantOwners).</summary>
    private async Task<string> GroupIdAsync(string tenantId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        var name = NewName("grp");
        var group = new RtGroup
        {
            RtId = OctoObjectId.GenerateNewId(), GroupName = name, NormalizedGroupName = name.ToUpperInvariant()
        };
        await repo.InsertOneRtEntityAsync(session, group);
        return group.RtId.ToString();
    }

    private async Task<RtExternalTenantUserMapping?> MappingAsync(string tenantId, string sourceUserId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtExternalTenantUserMapping>(session, RtEntityQueryOptions.Create()
                .FieldEquals(nameof(RtExternalTenantUserMapping.SourceUserId), sourceUserId)))
            .Items.SingleOrDefault();
    }

    private async Task<int> MappingCountAsync(string tenantId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtExternalTenantUserMapping>(session, RtEntityQueryOptions.Create()))
            .Items.Count();
    }

    private async Task<RtExternalTenantUserMapping> SeedMappingAsync(string tenantId, RtUser user)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        var mapping = new RtExternalTenantUserMapping
        {
            RtId = OctoObjectId.GenerateNewId(),
            SourceTenantId = NormalizedSystemTenantId,
            SourceUserId = user.RtId.ToString(),
            SourceUserName = user.UserName!
        };
        await repo.InsertOneRtEntityAsync(session, mapping);
        return mapping;
    }

    /// <summary>
    ///     The names of the roles a mapping grants: its own role list and the roles of the groups it is a member of.
    /// </summary>
    private async Task<List<string>> GrantedRoleNamesAsync(string tenantId, RtExternalTenantUserMapping mapping)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        var roleIds = new HashSet<OctoObjectId>((mapping.MappedRoleIds?.ToList() ?? []).Select(id => new OctoObjectId(id)));
        var memberships = await repo.GetRtAssociationsAsync(session, mapping.ToRtEntityId(),
            RtAssociationExtendedQueryOptions.Create(GraphDirections.Inbound,
                roleId: IdentityServerPersistence.IdentityAssociationConstants.GroupMemberId));
        foreach (var membership in memberships.Items)
        {
            var roleEdges = await repo.GetRtAssociationsAsync(session,
                new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), membership.OriginRtId),
                RtAssociationExtendedQueryOptions.Create(GraphDirections.Outbound,
                    roleId: IdentityServerPersistence.IdentityAssociationConstants.AssignedRoleId));
            roleIds.UnionWith(roleEdges.Items.Select(e => e.TargetRtId));
        }

        var names = new List<string>();
        foreach (var roleId in roleIds)
        {
            if (await repo.GetRtEntityByRtIdAsync<RtRole>(session, roleId) is { Name: { } name })
            {
                names.Add(name);
            }
        }

        return names;
    }

    private async Task<List<string>> GroupNamesAsync(string tenantId, RtExternalTenantUserMapping mapping)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        var edges = await repo.GetRtAssociationsAsync(session, mapping.ToRtEntityId(),
            RtAssociationExtendedQueryOptions.Create(GraphDirections.Inbound,
                roleId: IdentityServerPersistence.IdentityAssociationConstants.GroupMemberId));
        var names = new List<string>();
        foreach (var edge in edges.Items)
        {
            var group = await repo.GetRtEntityByRtIdAsync<RtGroup>(session, edge.OriginRtId);
            if (group != null)
            {
                names.Add(group.GroupName);
            }
        }

        return names.Order(StringComparer.Ordinal).ToList();
    }

    #endregion

    /// <summary>Error log lines of the host (exception type and message), so a failing handler names its cause.</summary>
    private sealed class ErrorCapture(System.Collections.Concurrent.ConcurrentQueue<string> sink)
        : Microsoft.Extensions.Logging.ILoggerProvider
    {
        public Microsoft.Extensions.Logging.ILogger CreateLogger(string categoryName) => new Logger(sink, categoryName);

        public void Dispose()
        {
        }

        private sealed class Logger(System.Collections.Concurrent.ConcurrentQueue<string> sink, string category)
            : Microsoft.Extensions.Logging.ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) =>
                logLevel >= Microsoft.Extensions.Logging.LogLevel.Error;

            public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId,
                TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            {
                if (IsEnabled(logLevel))
                {
                    sink.Enqueue($"{category}: {exception?.GetType().Name} {exception?.Message}");
                }
            }
        }
    }
}
