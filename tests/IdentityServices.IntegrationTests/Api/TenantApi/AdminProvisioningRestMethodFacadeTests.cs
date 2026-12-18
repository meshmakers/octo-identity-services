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
public class AdminProvisioningRestMethodFacadeTests : AdminProvisioningRestMethodFacadeTestBase
{
    public AdminProvisioningRestMethodFacadeTests(CustomWebApplicationFactory factory) : base(factory)
    {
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
        // AB#9629: the host knows both tenants, so the refusal below is the missing ancestry, not an unknown tenant
        await host.ShouldKnowTenantsInItsCachedRegistryAsync(target, unrelated);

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
}
