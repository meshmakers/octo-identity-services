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
///     Removing a stale mirror outside the provider's subtree: who may not remove it (siblings, other subtrees, untracked
///     children, callers without a known tenant), over REST and the method. Split from
///     <see cref="ClientMirrorStaleRemovalFacadeTests" /> so both halves run in parallel (AB#9629). Hosts, sinks and
///     helpers: <see cref="ClientMirrorRestMethodFacadeTestBase" />.
/// </summary>
public class ClientMirrorStaleRemovalRefusalFacadeTests : ClientMirrorRestMethodFacadeTestBase,
    IClassFixture<ClientMirrorRestMethodFacadeTestBase.MirrorFacadeHosts>
{
    public ClientMirrorStaleRemovalRefusalFacadeTests(CustomWebApplicationFactory factory, MirrorFacadeHosts shared)
        : base(factory, shared)
    {
    }

    #region Mirrors outside the provider's subtree: stale removal refused

    [Fact]
    public async Task OverRest_AnUntrackedChildOrAnotherTenantsCaller_StaysForbidden_AndNothingIsTouched()
    {
        var host = Host(true);
        var ct = TestContext.Current.CancellationToken;
        // AB#9629: own tenant - a stale mirror and an untracked child; the test proves nothing is touched in them
        var (provider, sibling, client) = await StaleMirrorAsync();
        var untracked = await CreateChildTenantAsync();
        await InsertChildClientAsync(untracked, client.ClientId!, markedBy: provider);

        using var own = (FacadeCaller.User(TenantManagement) with { TokenTenant = provider }).Client(host);
        (await own.DeleteAsync(MirrorsUrl(client, untracked, provider), ct)).StatusCode.Should()
            .Be(HttpStatusCode.Forbidden, "no tracking row for that child");
        using var foreign = (FacadeCaller.User(TenantManagement) with { TokenTenant = untracked }).Client(host);
        (await foreign.DeleteAsync(MirrorsUrl(client, sibling, provider), ct)).StatusCode.Should()
            .Be(HttpStatusCode.Forbidden, "the caller's tenant is not the provider");

        (await FindMirrorAsync(untracked, client.ClientId!)).Should().NotBeNull();
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().NotBeNull();
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().NotBeNull();
    }

    [Fact]
    public async Task ASiblingTenantsCaller_CannotRemoveTheProvidersStaleMirror_OnTheMethodPath()
    {
        // Abuse case: a caller past the tenant check whose token tenant is a sibling of the provider (an allow-listed
        // cross-tenant service client, a tenant admin while the tenant gate is not enforced), with write access to the
        // provider's client, names the provider's stale child. The child is outside the caller's subtree, but the
        // provider's tracking row must not turn that refusal into a removal.
        var host = Host(true);
        // AB#9629: own tenant - a stale mirror and a sibling caller; the test proves the mirror stays
        var (provider, staleChild, client) = await StaleMirrorAsync();
        var sibling = await CreateChildTenantAsync();

        var refusal = await DispatchAsync(host, Admin(sibling), SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = staleChild }, provider);

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        (await FindMirrorAsync(staleChild, client.ClientId!)).Should().NotBeNull("the provider's mirror stays");
        (await GetTrackingRowAsync(client.ClientId!, staleChild, provider)).Should().NotBeNull();
    }

    [Fact]
    public async Task ASiblingTenantsCaller_CannotRemoveTheProvidersLiveMirror_InItsOwnChild()
    {
        // Abuse case: the same sibling caller names a normal child inside the provider's subtree. The refusal (the child
        // is outside the caller's subtree) must not reach the provider's tracking row and erase its live mirror.
        var host = Host(true);
        // AB#9629: own tenant - isolated parent and a sibling caller; the test proves the live mirror stays
        var (parent, child, client) = await IsolatedParentAsync();
        var provisioned = await DispatchAsync(host, Admin(parent),
            SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId, client.RtId.ToString(),
            new ClientProvisionMirrorInTenantParameters { ChildTenantId = child }, parent);
        provisioned.Success.Should().BeTrue(provisioned.Error?.Code);
        var sibling = await CreateChildTenantAsync();

        var refusal = await DispatchAsync(host, Admin(sibling), SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = child }, parent);

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        (await FindMirrorAsync(child, client.ClientId!)).Should().NotBeNull("the provider's live mirror stays");
        (await GetTrackingRowAsync(client.ClientId!, child, parent)).Should().NotBeNull();
    }

    [Theory]
    [InlineData("service-client")]
    [InlineData("tenant-admin")]
    public async Task ACallerOfAnotherSubtreeThatHoldsTheStaleChild_CannotRemoveTheProvidersMirror(string kind)
    {
        // Abuse case: the stale child moved under another tenant A. A caller of A (an allow-listed cross-tenant service
        // client of A, or an admin of A) passes the caller's subtree check for that child; the stale removal is still
        // the provider's alone.
        var host = Host(true);
        // AB#9629: own tenant - two subtrees (provider, another tenant and its stale child); the test proves the mirror stays
        var other = await CreateChildTenantAsync();
        var provider = await CreateChildTenantAsync();
        var staleChild = await CreateChildTenantAsync(other);
        var client = await NewClientAsync(flagged: true, tenantId: provider);
        await InsertChildClientAsync(staleChild, client.ClientId!, markedBy: provider);
        await InsertTrackingRowAsync(provider, client.ClientId!, staleChild);
        var caller = kind == "service-client"
            ? new CkMethodPrincipal(null, [TenantManagement, SecretManagement], ["octo_api"], $"svc-{Guid.NewGuid():N}",
                null) { TokenTenantId = other }
            : Admin(other);

        var refusal = await DispatchAsync(host, caller, SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = staleChild }, provider);

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        (await FindMirrorAsync(staleChild, client.ClientId!)).Should().NotBeNull("the provider's mirror stays");
        (await GetTrackingRowAsync(client.ClientId!, staleChild, provider)).Should().NotBeNull();
    }

    [Fact]
    public async Task ACallerWithoutAKnownTenant_DoesNotEnterTheStaleRemoval()
    {
        // A refusal for a reason other than "the provider's child outside its subtree": the caller's tenant is unknown, so
        // the target rule refuses every child. That refusal stands; the provider's tracking row is not consulted.
        var host = Host(true);
        // AB#9629: own tenant - provider and sibling of a stale mirror; the test proves the stale mirror stays
        var (provider, staleChild, client) = await StaleMirrorAsync();
        var caller = new CkMethodPrincipal(Guid.NewGuid().ToString("N"), [TenantManagement, SecretManagement],
            ["octo_api"]);

        var refusal = await DispatchAsync(host, caller, SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = staleChild }, provider);

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        (await FindMirrorAsync(staleChild, client.ClientId!)).Should().NotBeNull("the provider's mirror stays");
        (await GetTrackingRowAsync(client.ClientId!, staleChild, provider)).Should().NotBeNull();
    }

    #endregion
}
