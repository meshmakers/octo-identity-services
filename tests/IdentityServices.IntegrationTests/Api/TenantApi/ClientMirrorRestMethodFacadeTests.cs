using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.Services.Migrations;
using IdentityServerPersistence.SystemStores;
using IdentityServices.IntegrationTests.Infrastructure;
using Meshmakers.Octo.Backend.IdentityServices.Methods;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Meshmakers.Octo.Common.DistributionEventHub.Services;
using Meshmakers.Octo.Communication.Contracts.DataTransferObjects;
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
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.TenantApi;

/// <summary>
///     The client mirror write endpoints run their methods in-process (one event, nothing on the broker), REST and the
///     method leave the same mirror state, and the cross-tenant rule and abuse cases hold. Hosts, sinks and helpers:
///     <see cref="ClientMirrorRestMethodFacadeTestBase" /> (AB#9629).
/// </summary>
public class ClientMirrorRestMethodFacadeTests : ClientMirrorRestMethodFacadeTestBase,
    IClassFixture<ClientMirrorRestMethodFacadeTestBase.MirrorFacadeHosts>
{
    public ClientMirrorRestMethodFacadeTests(CustomWebApplicationFactory factory, MirrorFacadeHosts shared)
        : base(factory, shared)
    {
    }

    #region REST runs the method

    [Theory]
    [MemberData(nameof(SwitchValues))]
    public async Task EveryMirrorWriteEndpoint_RunsItsMethodInProcess_OutsideTheRequest_OneEvent_NothingOnTheBroker(
        bool switchOn)
    {
        var host = Host(switchOn);
        var ct = TestContext.Current.CancellationToken;
        var client = await NewClientAsync(flagged: false);
        var child = await SharedChildAsync();
        using var http = FacadeCaller.User(TenantManagement, SecretManagement).Client(host);
        var rtId = client.RtId.ToString();

        (await http.PatchAsJsonAsync(MirrorFlagUrl(client), new { enabled = true }, ct)).StatusCode.Should()
            .Be(HttpStatusCode.NoContent);
        var provisioned = await http.PostAsync(MirrorsUrl(client, $"provisionInTenant?childTenantId={child}"), null, ct);
        provisioned.StatusCode.Should().Be(HttpStatusCode.OK, await provisioned.Content.ReadAsStringAsync(ct));
        (await provisioned.Content.ReadFromJsonAsync<ClientMirrorProvisionResponseDto>(ct))!.FlaggedClientsConsidered
            .Should().BeGreaterThanOrEqualTo(1);
        var backfill = await http.PostAsync(MirrorsUrl(client, "provisionInExistingTenants"), null, ct);
        backfill.StatusCode.Should().Be(HttpStatusCode.OK, await backfill.Content.ReadAsStringAsync(ct));
        var rotated = await http.PostAsync(MirrorsUrl(client, $"{child}/secret"), null, ct);
        rotated.StatusCode.Should().Be(HttpStatusCode.OK, await rotated.Content.ReadAsStringAsync(ct));
        var secret = (await rotated.Content.ReadFromJsonAsync<JsonElement>(ct)).GetProperty("secret").GetString()!;
        (await http.DeleteAsync(MirrorsUrl(client, child), ct)).StatusCode.Should().Be(HttpStatusCode.NoContent);

        foreach (var methodId in new[]
                 {
                     SystemIdentityCkIds.ClientSetMirrorAutoProvisionMethodId,
                     SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
                     SystemIdentityCkIds.ClientProvisionMirrorsMethodId,
                     SystemIdentityCkIds.ClientRotateMirrorSecretMethodId,
                     SystemIdentityCkIds.ClientRemoveMirrorMethodId
                 })
        {
            _audit.For(methodId, rtId).Should().ContainSingle(methodId).Which["outcome"].Should().Be("SUCCESS");
        }

        (_probe.Calls - _probeCallsAtStart).Should().Be(5,
            "every REST call ran its method through the in-process transport");
        (_probe.Violations - _probeViolationsAtStart).Should().Be(0,
            "the facade opens no request state (session, transaction) around the call");
        AssertNothingReachedTheBroker();
        AssertSecretNowhere(secret);
        (await GetTrackingRowAsync(client.ClientId!, child)).Should().BeNull();
        (await FindMirrorAsync(child, client.ClientId!)).Should().BeNull();
    }

    [Fact]
    public void SwitchOff_TheRotationIsLocalOnly_TheOtherMirrorMethodsAreOnTheBus()
    {
        var off = new IdentityMethodsOptions();
        IdentityMethodHost.SelectHandlers(off).Select(h => h.MethodId).Should()
            .NotContain(SystemIdentityCkIds.ClientRotateMirrorSecretMethodId)
            .And.Contain(SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId)
            .And.Contain(SystemIdentityCkIds.ClientRemoveMirrorMethodId);
        IdentityMethodHost.SelectLocalOnlyHandlers(off).Select(h => h.MethodId).Should()
            .Contain(SystemIdentityCkIds.ClientRotateMirrorSecretMethodId);
        Host(false).Services.GetRequiredService<ICkInProcessMethodTransport>()
            .CanHandle(SystemIdentityCkIds.ClientRotateMirrorSecretMethodId).Should().BeTrue();
    }

    #endregion

    #region Same mirror state as REST

    [Fact]
    public async Task RestAndMethod_LeaveTheSameMirrorStateInParentAndChild_ForMirrorsFromTheChildSetup()
    {
        var host = Host(true);
        var ct = TestContext.Current.CancellationToken;
        var restClient = await NewClientAsync(flagged: true);
        var methodClient = await NewClientAsync(flagged: true);
        // AB#9629: own tenant - the original path: both clients exist before the child, the child's setup creates
        // the mirrors, and the explicit provisioning finds them present.
        var child = await CreateChildTenantAsync();
        using var http = FacadeCaller.User(TenantManagement, SecretManagement).Client(host);

        // provision into one child
        (await http.PostAsync(MirrorsUrl(restClient, $"provisionInTenant?childTenantId={child}"), null, ct)).StatusCode
            .Should().Be(HttpStatusCode.OK);
        var provisioned = await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
            methodClient.RtId.ToString(), new ClientProvisionMirrorInTenantParameters { ChildTenantId = child });
        provisioned.Success.Should().BeTrue(provisioned.Error?.Code);
        JsonDocument.Parse(provisioned.ResultJson!).RootElement.GetProperty("flaggedClientsConsidered").GetInt32()
            .Should().BeGreaterThanOrEqualTo(2);
        foreach (var client in new[] { restClient, methodClient })
        {
            (await GetTrackingRowAsync(client.ClientId!, child)).Should().NotBeNull();
            (await FindMirrorAsync(child, client.ClientId!)).Should().NotBeNull();
        }

        // rotate: each mirror gets its own secret, which authenticates in the child and only there
        var restSecret = (await (await http.PostAsync(MirrorsUrl(restClient, $"{child}/secret"), null, ct)).Content
            .ReadFromJsonAsync<JsonElement>(ct)).GetProperty("secret").GetString()!;
        var rotated = await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientRotateMirrorSecretMethodId,
            methodClient.RtId.ToString(), new ClientRotateMirrorSecretParameters { ChildTenantId = child });
        rotated.Success.Should().BeTrue(rotated.Error?.Code);
        var methodSecret = JsonSerializer.Deserialize<string>(rotated.ResultJson!)!;
        (await RequestTokenAsync(host, child, restClient.ClientId!, restSecret, ct)).Should().Be(HttpStatusCode.OK);
        (await RequestTokenAsync(host, child, methodClient.ClientId!, methodSecret, ct)).Should().Be(HttpStatusCode.OK);
        (await RequestTokenAsync(host, NormalizedSystemTenantId, methodClient.ClientId!, methodSecret, ct)).Should()
            .Be(HttpStatusCode.Unauthorized, "a mirror secret proves exactly one tenant");
        foreach (var client in new[] { restClient, methodClient })
        {
            (await FindMirrorAsync(child, client.ClientId!))!.ClientSecrets.Should()
                .ContainSingle(s => ClientMirrorSecrets.IsOwnSecret(s), "the mirror's own secret is marked for the sync");
        }

        // auto-provision flag
        (await http.PatchAsJsonAsync(MirrorFlagUrl(restClient), new { enabled = false }, ct)).StatusCode.Should()
            .Be(HttpStatusCode.NoContent);
        (await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientSetMirrorAutoProvisionMethodId,
            methodClient.RtId.ToString(), new ClientSetMirrorAutoProvisionParameters { Enabled = false })).Success
            .Should().BeTrue();
        (await LoadAsync(restClient)).AutoProvisionInChildTenants.Should().BeFalse();
        (await LoadAsync(methodClient)).AutoProvisionInChildTenants.Should().BeFalse();

        // a client without the flag: REST 400, the method AUTO_PROVISION_DISABLED; nothing is provisioned
        (await http.PostAsync(MirrorsUrl(restClient, "provisionInExistingTenants"), null, ct)).StatusCode.Should()
            .Be(HttpStatusCode.BadRequest);
        (await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientProvisionMirrorsMethodId,
                methodClient.RtId.ToString(), new ClientProvisionMirrorsParameters())).Error!.Code.Should()
            .Be(ClientMirrorMethodErrors.AutoProvisionDisabled);

        // remove: both mirrors and tracking rows go; a second remove is REST 404 / MIRROR_NOT_FOUND
        (await http.DeleteAsync(MirrorsUrl(restClient, child), ct)).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientRemoveMirrorMethodId, methodClient.RtId.ToString(),
            new ClientRemoveMirrorParameters { ChildTenantId = child })).Success.Should().BeTrue();
        foreach (var client in new[] { restClient, methodClient })
        {
            (await GetTrackingRowAsync(client.ClientId!, child)).Should().BeNull();
            (await FindMirrorAsync(child, client.ClientId!)).Should().BeNull();
        }

        (await http.DeleteAsync(MirrorsUrl(restClient, child), ct)).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientRemoveMirrorMethodId, methodClient.RtId.ToString(),
                new ClientRemoveMirrorParameters { ChildTenantId = child })).Error!.Code.Should()
            .Be(ClientMirrorMethodErrors.MirrorNotFound);
        AssertSecretNowhere(restSecret);
        AssertSecretNowhere(methodSecret);
    }

    [Fact]
    public async Task Backfill_RestAndMethod_ProvisionTheSameMirrors()
    {
        var host = Host(true);
        var ct = TestContext.Current.CancellationToken;
        // AB#9629: own tenant - isolated parent and child; the test proves nothing is written there, which another test's backfill into shared children would break
        var (restParent, restChild, restClient) = await IsolatedParentAsync();
        var (methodParent, methodChild, methodClient) = await IsolatedParentAsync();
        using var http = FacadeCaller.User(TenantManagement).Client(host);

        var rest = await http.PostAsync(MirrorsUrl(restClient, "provisionInExistingTenants", restParent), null, ct);
        var method = await DispatchAsync(host, Admin(methodParent), SystemIdentityCkIds.ClientProvisionMirrorsMethodId,
            methodClient.RtId.ToString(), new ClientProvisionMirrorsParameters(), methodParent);

        rest.StatusCode.Should().Be(HttpStatusCode.OK, await rest.Content.ReadAsStringAsync(ct));
        method.Success.Should().BeTrue(method.Error?.Code);
        var restBody = (await rest.Content.ReadFromJsonAsync<ClientMirrorBackfillResponseDto>(ct))!;
        using var methodBody = JsonDocument.Parse(method.ResultJson!);
        restBody.ChildTenantsConsidered.Should().Be(1);
        restBody.NewlyProvisioned.Should().Be(1);
        methodBody.RootElement.GetProperty("childTenantsConsidered").GetInt32().Should().Be(restBody.ChildTenantsConsidered);
        methodBody.RootElement.GetProperty("newlyProvisioned").GetInt32().Should().Be(restBody.NewlyProvisioned);
        methodBody.RootElement.GetProperty("alreadyPresent").GetInt32().Should().Be(restBody.AlreadyPresent);
        (await GetTrackingRowAsync(restClient.ClientId!, restChild, restParent)).Should().NotBeNull();
        (await GetTrackingRowAsync(methodClient.ClientId!, methodChild, methodParent)).Should().NotBeNull();
        (await FindMirrorAsync(restChild, restClient.ClientId!)).Should().NotBeNull();
        (await FindMirrorAsync(methodChild, methodClient.ClientId!)).Should().NotBeNull();
    }

    #endregion

    #region Cross-tenant rule and abuse cases

    [Fact]
    public async Task AChildOutsideTheCallersSubtree_IsRefused_AndNothingIsWrittenInEitherTenant()
    {
        var host = Host(true);
        // AB#9629: own tenant - isolated parent and a sibling outside its subtree; the test proves nothing is written in either
        var (parent, _, client) = await IsolatedParentAsync();
        var sibling = await CreateChildTenantAsync();
        // A caller whose token was issued for the parent; the sibling is not in its subtree.
        var caller = Admin(parent);

        foreach (var (methodId, parameters) in new (string, object)[]
                 {
                     (SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
                         new ClientProvisionMirrorInTenantParameters { ChildTenantId = sibling }),
                     (SystemIdentityCkIds.ClientRotateMirrorSecretMethodId,
                         new ClientRotateMirrorSecretParameters { ChildTenantId = sibling }),
                     (SystemIdentityCkIds.ClientRemoveMirrorMethodId, new ClientRemoveMirrorParameters { ChildTenantId = sibling })
                 })
        {
            var refusal = await DispatchAsync(host, caller, methodId, client.RtId.ToString(), parameters, parent);
            refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden, methodId);
            refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
            _audit.For(methodId, client.RtId.ToString()).Should().ContainSingle()
                .Which["outcome"].Should().Be(CkMethodErrorCodes.MethodForbidden);
        }

        (await GetTrackingRowAsync(client.ClientId!, sibling, parent)).Should().BeNull();
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().BeNull("no client is written in the foreign tenant");
    }

    [Fact]
    public async Task AChildThatIsNoTenantOfTheParentsSubtree_IsRefusedByTheServiceToo()
    {
        // The caller's token tenant is the system tenant (reaches everything); the method runs in a child tenant whose
        // subtree does not contain the sibling, so the parent-subtree rule of the mirror service refuses it.
        var host = Host(true);
        // AB#9629: own tenant - a parent and a sibling that is not in its subtree; the test proves the service refuses and writes nothing
        var parent = await CreateChildTenantAsync();
        var sibling = await CreateChildTenantAsync();
        var client = await NewClientAsync(flagged: true, tenantId: parent);

        var refusal = await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
            client.RtId.ToString(), new ClientProvisionMirrorInTenantParameters { ChildTenantId = sibling }, parent);

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().BeNull();
    }

    [Fact]
    public async Task ATokenOfAnotherTenant_IsRefused_AndNothingChanges()
    {
        var host = Host(true, enforceTenantGate: true);
        // AB#9629: own tenant - isolated parent and child; the test proves nothing is written there, which another test's backfill into shared children would break
        var (parent, child, client) = await IsolatedParentAsync();
        var foreign = Admin() with { IsFromAccessToken = true, TokenTenantId = "othertenantmf" };

        var method = await DispatchAsync(host, foreign, SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
            client.RtId.ToString(), new ClientProvisionMirrorInTenantParameters { ChildTenantId = child }, parent);

        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        method.Error.Parameters.Should().Contain("reason", "tenant-not-allowed");
        using var http = (FacadeCaller.User(TenantManagement) with { TokenTenant = "othertenantmf" }).Client(host);
        (await http.PostAsync(MirrorsUrl(client, $"provisionInTenant?childTenantId={child}", parent), null,
            TestContext.Current.CancellationToken)).StatusCode.Should().Be(HttpStatusCode.Forbidden);
        (await GetTrackingRowAsync(client.ClientId!, child, parent)).Should().BeNull();
        (await FindMirrorAsync(child, client.ClientId!)).Should().BeNull();
    }

    [Fact]
    public async Task ACallerWithoutTheDeclaredRole_IsRefused_AndNothingChanges()
    {
        var host = Host(true);
        // AB#9629: own tenant - isolated parent and child; the test proves nothing is written there, which another test's backfill into shared children would break
        var (parent, child, client) = await IsolatedParentAsync();
        var outsider = new CkMethodPrincipal(Guid.NewGuid().ToString("N"), ["CommunicationManagement"], ["octo_api"])
        {
            TokenTenantId = parent
        };

        foreach (var (methodId, parameters) in new (string, object)[]
                 {
                     (SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
                         new ClientProvisionMirrorInTenantParameters { ChildTenantId = child }),
                     (SystemIdentityCkIds.ClientProvisionMirrorsMethodId, new ClientProvisionMirrorsParameters()),
                     (SystemIdentityCkIds.ClientRotateMirrorSecretMethodId,
                         new ClientRotateMirrorSecretParameters { ChildTenantId = child }),
                     (SystemIdentityCkIds.ClientSetMirrorAutoProvisionMethodId,
                         new ClientSetMirrorAutoProvisionParameters { Enabled = false }),
                     (SystemIdentityCkIds.ClientRemoveMirrorMethodId, new ClientRemoveMirrorParameters { ChildTenantId = child })
                 })
        {
            (await DispatchAsync(host, outsider, methodId, client.RtId.ToString(), parameters, parent)).Error!.Code.Should()
                .Be(CkMethodErrorCodes.MethodForbidden, methodId);
        }

        using var http = FacadeCaller.User("CommunicationManagement").Client(host);
        (await http.PostAsync(MirrorsUrl(client, $"provisionInTenant?childTenantId={child}", parent), null,
            TestContext.Current.CancellationToken)).StatusCode.Should().Be(HttpStatusCode.Forbidden);
        (await GetTrackingRowAsync(client.ClientId!, child, parent)).Should().BeNull();
        (await LoadAsync(client, parent)).AutoProvisionInChildTenants.Should().BeTrue();
    }

    [Fact]
    public async Task AParentClientTheCallerCannotRead_Is404_AndNothingIsProvisioned()
    {
        var host = Host(true, denyAllReads: true);
        // AB#9629: own tenant - isolated parent and child; the test proves nothing is written there, which another test's backfill into shared children would break
        var (parent, child, client) = await IsolatedParentAsync();

        var method = await DispatchAsync(host, Admin(parent), SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
            client.RtId.ToString(), new ClientProvisionMirrorInTenantParameters { ChildTenantId = child }, parent);
        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodTargetNotFound);
        using var http = FacadeCaller.User(TenantManagement).Client(host);
        (await http.PostAsync(MirrorsUrl(client, $"provisionInTenant?childTenantId={child}", parent), null,
            TestContext.Current.CancellationToken)).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await GetTrackingRowAsync(client.ClientId!, child, parent)).Should().BeNull();
    }

    [Fact]
    public async Task TheRotation_NeedsTheSecretRole_WhenSecretManagementIsEnforced()
    {
        var host = Host(true, enforceSecretManagement: true);
        var client = await NewClientAsync(flagged: true);
        var child = await SharedChildAsync();
        await ProvisionAsync(host, client, child);
        var ownBefore = OwnSecretValues(await FindMirrorAsync(child, client.ClientId!));

        var refusal = await DispatchAsync(host,
            new CkMethodPrincipal(Guid.NewGuid().ToString("N"), [TenantManagement], ["octo_api"])
                { TokenTenantId = NormalizedSystemTenantId },
            SystemIdentityCkIds.ClientRotateMirrorSecretMethodId, client.RtId.ToString(),
            new ClientRotateMirrorSecretParameters { ChildTenantId = child });

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        OwnSecretValues(await FindMirrorAsync(child, client.ClientId!)).Should()
            .Equal(ownBefore, "no new mirror secret was issued");
    }

    [Fact]
    public async Task TheBackfill_InATenantOutsideTheCallersSubtree_IsRefused_AndNothingIsWritten()
    {
        var host = Host(true);
        // AB#9629: own tenant - isolated parent and a sibling outside its subtree; the test proves nothing is written in either
        var (parent, child, client) = await IsolatedParentAsync();
        var sibling = await CreateChildTenantAsync();
        // A caller past the tenant check whose token tenant is a sibling of the tenant it calls in, as an allow-listed
        // cross-tenant service client is: the backfill would write into the children of a tenant outside its subtree.
        var caller = Admin(sibling);

        var refusal = await DispatchAsync(host, caller, SystemIdentityCkIds.ClientProvisionMirrorsMethodId,
            client.RtId.ToString(), new ClientProvisionMirrorsParameters(), parent);

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        (await GetTrackingRowAsync(client.ClientId!, child, parent)).Should().BeNull();
        (await FindMirrorAsync(child, client.ClientId!)).Should().BeNull("no client is written in the child tenant");
    }

    [Fact]
    public async Task TheRotation_UnderRoleEnforcementWarn_IsStagedForItsRestFacadeOnly_NeverOnTheBus()
    {
        var host = Host(true, enforceSecretManagement: true, roleEnforcementWarn: true);
        var ct = TestContext.Current.CancellationToken;
        var client = await NewClientAsync(flagged: true);
        var child = await SharedChildAsync();
        await ProvisionAsync(host, client, child);
        var ownBefore = OwnSecretValues(await FindMirrorAsync(child, client.ClientId!));

        // A caller with TenantManagement only, without SecretManagement: refused over the bus (the GraphQL gateway).
        var refusal = await DispatchAsync(host,
            new CkMethodPrincipal(Guid.NewGuid().ToString("N"), [TenantManagement], ["octo_api"])
                { TokenTenantId = NormalizedSystemTenantId },
            SystemIdentityCkIds.ClientRotateMirrorSecretMethodId, client.RtId.ToString(),
            new ClientRotateMirrorSecretParameters { ChildTenantId = child });

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refusal.Error.Parameters.Should().Contain("reason", "role-required");
        OwnSecretValues(await FindMirrorAsync(child, client.ClientId!)).Should()
            .Equal(ownBefore, "no new mirror secret was issued over the bus");

        // The same caller through the REST facade keeps the staged answer of existing REST callers.
        using var http = FacadeCaller.User(TenantManagement).Client(host);
        var rotated = await http.PostAsync(MirrorsUrl(client, $"{child}/secret"), null, ct);
        rotated.StatusCode.Should().Be(HttpStatusCode.OK, await rotated.Content.ReadAsStringAsync(ct));
    }

    #endregion
}
