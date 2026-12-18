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
///     Removing a stale mirror outside the provider's subtree: who may remove it (the provider, the system tenant) and
///     what stays out of scope, over REST and the method. Who may not remove it (siblings, other subtrees, untracked
///     children): <see cref="ClientMirrorStaleRemovalRefusalFacadeTests" />. Hosts, sinks and helpers:
///     <see cref="ClientMirrorRestMethodFacadeTestBase" /> (AB#9629).
/// </summary>
public class ClientMirrorStaleRemovalFacadeTests : ClientMirrorRestMethodFacadeTestBase,
    IClassFixture<ClientMirrorRestMethodFacadeTestBase.MirrorFacadeHosts>
{
    public ClientMirrorStaleRemovalFacadeTests(CustomWebApplicationFactory factory, MirrorFacadeHosts shared)
        : base(factory, shared)
    {
    }

    #region Mirrors outside the provider's subtree: stale removal

    [Fact]
    public async Task AStaleMirrorOutsideTheSubtree_IsRemovedByTheProvider_WhenItTracksExactlyThatPair()
    {
        var host = Host(true);
        // AB#9629: own tenant - provider and sibling of a stale mirror; the test changes or removes that mirror and its tracking row
        var (provider, sibling, client) = await StaleMirrorAsync();

        var response = await DispatchAsync(host, Admin(provider), SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = sibling }, provider);

        response.Success.Should().BeTrue(response.Error?.Code);
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().BeNull("the provider's stale mirror is gone");
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().BeNull();
        _audit.For(SystemIdentityCkIds.ClientRemoveMirrorMethodId, client.RtId.ToString()).Should().ContainSingle()
            .Which.Should().Contain("staleOutOfSubtree", "true");
        _logs.Should().Contain(l => l.Level == LogLevel.Information &&
                                    l.Text.Contains("Removed a stale client mirror outside the provider's subtree"));
    }

    [Fact]
    public async Task AStaleMirrorOutsideTheSubtree_IsRemovedOverRest_UnderRoleEnforcementEnforce()
    {
        // The REST route keeps the scope filter; it passes the tracked pair on to the handler.
        var host = Host(true);
        var ct = TestContext.Current.CancellationToken;
        // AB#9629: own tenant - provider and sibling of a stale mirror; the test changes or removes that mirror and its tracking row
        var (provider, sibling, client) = await StaleMirrorAsync();
        using var http = (FacadeCaller.User(TenantManagement) with { TokenTenant = provider }).Client(host);

        var response = await http.DeleteAsync(MirrorsUrl(client, sibling.ToUpperInvariant(), provider), ct);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent, await response.Content.ReadAsStringAsync(ct));
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().BeNull("the provider's stale mirror is gone");
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().BeNull();
    }

    [Fact]
    public async Task AChildOutsideTheSubtree_WithoutATrackingRow_StaysOutOfScope_AndItsClientSurvives()
    {
        var host = Host(true);
        // AB#9629: own tenant - provider and an untracked sibling; the test proves the sibling's client survives
        var provider = await CreateChildTenantAsync();
        var sibling = await CreateChildTenantAsync();
        var client = await NewClientAsync(flagged: true, tenantId: provider);
        // A client of the sibling with the same id that even carries the provider's marker, but no tracking row.
        await InsertChildClientAsync(sibling, client.ClientId!, markedBy: provider);

        var refusal = await DispatchAsync(host, Admin(provider), SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = sibling }, provider);

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden, "never MIRROR_NOT_FOUND");
        refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().NotBeNull("nothing is touched without the row");
    }

    [Fact]
    public async Task TheSystemTenant_RemovesTheProvidersStaleMirror()
    {
        // The established rule: a caller of the system tenant reaches every tenant, so it may remove the stale mirror the
        // provider still tracks, exactly as the provider itself.
        var host = Host(true);
        // AB#9629: own tenant - provider and sibling of a stale mirror; the test changes or removes that mirror and its tracking row
        var (provider, staleChild, client) = await StaleMirrorAsync();

        var response = await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = staleChild }, provider);

        response.Success.Should().BeTrue(response.Error?.Code);
        (await FindMirrorAsync(staleChild, client.ClientId!)).Should().BeNull();
        (await GetTrackingRowAsync(client.ClientId!, staleChild, provider)).Should().BeNull();
    }

    [Fact]
    public async Task AStaleRow_WhoseChildHoldsOnlyAnUnmarkedClientOfThatId_DropsTheRow_TheClientSurvives()
    {
        var host = Host(true);
        // AB#9629: own tenant - provider and a child holding an unmarked client of that id; the test proves the row is dropped and the client survives
        var provider = await CreateChildTenantAsync();
        var sibling = await CreateChildTenantAsync();
        var client = await NewClientAsync(flagged: true, tenantId: provider);
        await InsertChildClientAsync(sibling, client.ClientId!, markedBy: null);
        await InsertTrackingRowAsync(provider, client.ClientId!, sibling);

        var response = await DispatchAsync(host, Admin(provider), SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = sibling }, provider);

        response.Success.Should().BeTrue(response.Error?.Code);
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().NotBeNull("a client of the child itself is never erased");
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().BeNull();
    }

    #endregion
}
