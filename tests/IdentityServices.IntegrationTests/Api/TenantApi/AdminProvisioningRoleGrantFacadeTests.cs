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
///     Admin provisioning grants only the roles the caller holds, refuses a granted role whose name another role of the
///     target carries, and never gives <c>TenantOwners</c> <c>AiBudgetAdmin</c> or <c>ClientProvisioning</c>. Split
///     from <see cref="AdminProvisioningRestMethodFacadeTests" /> so both run in parallel (AB#9629); fields, hosts and
///     helpers: <see cref="AdminProvisioningRestMethodFacadeTestBase" />.
/// </summary>
public class AdminProvisioningRoleGrantFacadeTests : AdminProvisioningRestMethodFacadeTestBase
{
    public AdminProvisioningRoleGrantFacadeTests(CustomWebApplicationFactory factory) : base(factory)
    {
    }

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

    #endregion
}
