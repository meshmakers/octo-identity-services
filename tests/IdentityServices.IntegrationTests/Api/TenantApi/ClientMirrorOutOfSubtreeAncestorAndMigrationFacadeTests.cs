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
///     Mirrors outside the provider's subtree: ancestors that are not the system tenant cannot remove a stale mirror, and
///     the tenant id case migration of the tracking rows. Split from
///     <see cref="ClientMirrorOutOfSubtreeReconciliationFacadeTests" /> so both halves run in parallel (AB#9629). Hosts,
///     sinks and helpers: <see cref="ClientMirrorRestMethodFacadeTestBase" />.
/// </summary>
public class ClientMirrorOutOfSubtreeAncestorAndMigrationFacadeTests : ClientMirrorRestMethodFacadeTestBase,
    IClassFixture<ClientMirrorRestMethodFacadeTestBase.MirrorFacadeHosts>
{
    public ClientMirrorOutOfSubtreeAncestorAndMigrationFacadeTests(CustomWebApplicationFactory factory, MirrorFacadeHosts shared)
        : base(factory, shared)
    {
    }

    #region Mirrors outside the provider's subtree: ancestors, tenant id case

    [Theory]
    [InlineData("tenant-admin")]
    [InlineData("service-client")]
    public async Task AnAncestorOfTheProvider_ThatIsNotTheSystemTenant_CannotRemoveItsStaleMirror(string kind)
    {
        // Review app finding on ce6d98bf: provider P under G (G not the system tenant), the stale child moved from P to
        // another child Q of G. A caller of G passes the caller-subtree check for that child (it lies in G's subtree), but
        // G is neither the tenant of the call nor the system tenant, so the stale removal stays P's alone.
        var host = Host(true);
        // AB#9629: own tenant - an ancestor chain (grandparent, provider, other child, stale child); the test proves its stale mirror stays
        var grandParent = await CreateChildTenantAsync();
        var provider = await CreateChildTenantAsync(grandParent);
        var otherChild = await CreateChildTenantAsync(grandParent);
        var staleChild = await CreateChildTenantAsync(otherChild);
        var client = await NewClientAsync(flagged: true, tenantId: provider);
        await InsertChildClientAsync(staleChild, client.ClientId!, markedBy: provider);
        await InsertTrackingRowAsync(provider, client.ClientId!, staleChild);
        var caller = kind == "service-client"
            ? new CkMethodPrincipal(null, [TenantManagement, SecretManagement], ["octo_api"], $"svc-{Guid.NewGuid():N}",
                null) { TokenTenantId = grandParent }
            : Admin(grandParent);

        var refusal = await DispatchAsync(host, caller, SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = staleChild }, provider);

        refusal.Success.Should().BeFalse();
        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        (await FindMirrorAsync(staleChild, client.ClientId!)).Should().NotBeNull("the provider's mirror stays");
        (await GetTrackingRowAsync(client.ClientId!, staleChild, provider)).Should().NotBeNull();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AMixedCaseRowFromBeforeTheMigration_IsRemovedWithEitherSpelling_AfterIt(bool upperCaseInput)
    {
        var host = Host(true);
        // AB#9629: own tenant - isolated parent and child; the test proves nothing is written there, which another test's backfill into shared children would break
        var (provider, child, client) = await IsolatedParentAsync();
        await InsertChildClientAsync(child, client.ClientId!, markedBy: provider);
        await InsertTrackingRowAsync(provider, client.ClientId!, child.ToUpperInvariant());
        (await RemoveMirrorMethodAsync(host, provider, client, child)).Error!.Code.Should()
            .Be(ClientMirrorMethodErrors.MirrorNotFound, "before the migration the lower-case id misses the row");

        await MigrateAsync(provider);

        var response = await RemoveMirrorMethodAsync(host, provider, client,
            upperCaseInput ? child.ToUpperInvariant() : child);
        response.Success.Should().BeTrue(response.Error?.Code);
        (await FindMirrorAsync(child, client.ClientId!)).Should().BeNull();
        (await TrackingRowsAsync(provider, client.ClientId!)).Should().BeEmpty();
    }

    [Fact]
    public async Task TheMigration_LowerCasesAndMergesRows_ASecondRunChangesNothing_AndTenantDeleteCleanupFindsThem()
    {
        // AB#9629: own tenant - isolated parent and child; the test proves nothing is written there, which another test's backfill into shared children would break
        var (provider, child, client) = await IsolatedParentAsync();
        await InsertTrackingRowAsync(provider, client.ClientId!, child.ToUpperInvariant(), secretHashVersion: 4);
        await InsertTrackingRowAsync(provider, client.ClientId!, child, secretHashVersion: 1);

        await MigrateAsync(provider);
        var once = await TrackingRowsAsync(provider, client.ClientId!);
        await MigrateAsync(provider);
        var twice = await TrackingRowsAsync(provider, client.ClientId!);

        once.Should().ContainSingle();
        once[0].ChildTenantId.Should().Be(child);
        once[0].ParentTenantId.Should().Be(provider);
        once[0].SecretHashVersion.Should().Be(4);
        twice.Should().ContainSingle().Which.RtVersion.Should().Be(once[0].RtVersion, "the second run writes nothing");

        using var scope = CreateScope();
        var removed = await scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>()
            .RemoveMirrorsForChildTenantAsync(provider.ToUpperInvariant(), child.ToUpperInvariant());
        removed.Should().Be(1);
        (await TrackingRowsAsync(provider, client.ClientId!)).Should().BeEmpty();
    }

    #endregion
}
