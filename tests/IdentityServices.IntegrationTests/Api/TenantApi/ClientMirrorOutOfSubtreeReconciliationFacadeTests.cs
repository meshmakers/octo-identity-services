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
///     Mirrors outside the provider's subtree under reconciliation and provider changes (only narrowing changes reach
///     them). Ancestors that are not the system tenant and the tenant id case migration of the tracking rows:
///     <see cref="ClientMirrorOutOfSubtreeAncestorAndMigrationFacadeTests" />. Hosts, sinks and helpers:
///     <see cref="ClientMirrorRestMethodFacadeTestBase" /> (AB#9629).
/// </summary>
public class ClientMirrorOutOfSubtreeReconciliationFacadeTests : ClientMirrorRestMethodFacadeTestBase,
    IClassFixture<ClientMirrorRestMethodFacadeTestBase.MirrorFacadeHosts>
{
    public ClientMirrorOutOfSubtreeReconciliationFacadeTests(CustomWebApplicationFactory factory, MirrorFacadeHosts shared)
        : base(factory, shared)
    {
    }

    #region Mirrors outside the provider's subtree: reconciliation, provider changes

    [Fact]
    public async Task Reconciliation_OutsideTheSubtree_RemovesARotatedSecret_AddsNothing_KeepsTheRow()
    {
        // AB#9629: own tenant - provider and sibling of a stale mirror; the test changes or removes that mirror and its tracking row
        var (provider, sibling, client) = await StaleMirrorAsync(inheritedSecretHash: "old-hash");
        await RewriteSecretsAsync(provider, client, "new-hash");
        using var scope = CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>();

        var result = await service.ReconcileMirrorsAsync(provider, TestContext.Current.CancellationToken);

        result.MirrorsOutOfSubtree.Should().Be(1);
        var mirror = (await FindMirrorAsync(sibling, client.ClientId!))!;
        mirror.ClientSecrets.Should().NotContain(s => s.Value == "old-hash", "a secret the provider removed is removed");
        mirror.ClientSecrets.Should().NotContain(s => s.Value == "new-hash", "nothing widening reaches the child");
        mirror.ClientSecrets.Should().ContainSingle(s => ClientMirrorSecrets.IsOwnSecret(s), "the own secret stays");
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().NotBeNull("the row is kept");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OutsideTheSubtree_DisablingTheProvider_StrippingAScope_ShorteningTheLifetime_ReachTheMirror(bool viaSync)
    {
        // Invariant 4: revocation at the provider reaches a mirror outside its subtree, through reconciliation and sync.
        // AB#9629: own tenant - provider and sibling of a stale mirror; the test changes or removes that mirror and its tracking row
        var (provider, sibling, client) = await StaleMirrorAsync();
        await UpdateClientAsync(sibling, (await FindMirrorAsync(sibling, client.ClientId!))!,
            c => c.AccessTokenLifetime = 3600);
        var parent = await UpdateClientAsync(provider, client, c =>
        {
            c.Enabled = false;
            c.AllowedScopes = new AttributeStringValueList();
            c.AccessTokenLifetime = 120;
        });
        using var scope = CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>();

        if (viaSync)
        {
            (await service.SyncMirrorsForClientAsync(provider, parent)).MirrorsSkipped.Should().Be(1);
        }
        else
        {
            (await service.ReconcileMirrorsAsync(provider, TestContext.Current.CancellationToken)).MirrorsOutOfSubtree
                .Should().Be(1);
        }

        var mirror = (await FindMirrorAsync(sibling, client.ClientId!))!;
        mirror.Enabled.Should().BeFalse("disabling the provider's client disables its mirror");
        mirror.AllowedScopes.Should().BeEmpty("a scope the provider removed is removed");
        mirror.AccessTokenLifetime.Should().Be(120, "the shorter lifetime is taken");
        mirror.ProvisionedByParentTenantId.Should().Be(provider);
        mirror.ClientSecrets.Should().ContainSingle(s => ClientMirrorSecrets.IsOwnSecret(s), "the own secret stays");
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().NotBeNull("nothing is deleted");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OutsideTheSubtree_EnablingTheProvider_AddingAScope_ALongerLifetime_DoNotReachTheMirror(bool viaSync)
    {
        // AB#9629: own tenant - provider and sibling of a stale mirror; the test changes or removes that mirror and its tracking row
        var (provider, sibling, client) = await StaleMirrorAsync();
        var before = await UpdateClientAsync(sibling, (await FindMirrorAsync(sibling, client.ClientId!))!, c =>
        {
            c.Enabled = false;
            c.AccessTokenLifetime = 3600;
        });
        var parent = await UpdateClientAsync(provider, client, c =>
        {
            c.Enabled = true;
            c.AllowedScopes = new AttributeStringValueList { ApiScope, "widened_scope" };
            c.AccessTokenLifetime = before.AccessTokenLifetime + 3600;
            c.AllowedCorsOrigins = new AttributeRecordValueList<RtClientUriEntryRecord>
            {
                new RtClientUriEntryRecord { Uri = "https://widened.example", Source = "base" }
            };
            c.ClientSecrets.Add(new RtSecretRecord { Type = ClientMirrorSecrets.SharedSecretType, Value = "added-hash" });
        });
        using var scope = CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>();

        if (viaSync)
        {
            await service.SyncMirrorsForClientAsync(provider, parent);
        }
        else
        {
            await service.ReconcileMirrorsAsync(provider, TestContext.Current.CancellationToken);
        }

        var mirror = (await FindMirrorAsync(sibling, client.ClientId!))!;
        mirror.RtVersion.Should().Be(before.RtVersion, "nothing is written into the mirror");
        mirror.Enabled.Should().BeFalse();
        mirror.AllowedScopes.Should().BeEquivalentTo(new[] { ApiScope });
        mirror.AccessTokenLifetime.Should().Be(before.AccessTokenLifetime);
        (mirror.AllowedCorsOrigins?.ToList() ?? []).Should().NotContain(u => u.Uri == "https://widened.example");
        mirror.ClientSecrets.Should().NotContain(s => s.Value == "added-hash");
    }

    [Fact]
    public async Task Reconciliation_OutsideTheSubtree_MirrorDeletedByTheChildAdmin_IsNotReCreated_TheRowIsDropped()
    {
        // AB#9629: own tenant - provider and sibling of a stale mirror; the test changes or removes that mirror and its tracking row
        var (provider, sibling, client) = await StaleMirrorAsync();
        var repo = await RepositoryAsync(sibling);
        var mirror = (await FindMirrorAsync(sibling, client.ClientId!))!;
        using (var session = await repo.GetSessionAsync())
        {
            await repo.DeleteOneRtEntityByRtIdAsync<RtClient>(session, mirror.RtId, DeleteOptions.Erase);
        }

        using var scope = CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>();
        var result = await service.ReconcileMirrorsAsync(provider, TestContext.Current.CancellationToken);
        await service.ReconcileMirrorsAsync(provider, TestContext.Current.CancellationToken);

        result.MirrorsRemoved.Should().Be(1);
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().BeNull("never re-created outside the subtree");
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().BeNull();
    }

    [Fact]
    public async Task DeletingTheProviderClient_RemovesItsMirrorOutsideTheSubtree()
    {
        // AB#9629: own tenant - provider and sibling of a stale mirror; the test changes or removes that mirror and its tracking row
        var (provider, sibling, client) = await StaleMirrorAsync();
        using var scope = CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>();

        var result = await service.RemoveMirrorsForClientAsync(provider, client.ClientId!);

        result.MirrorsRemoved.Should().Be(1);
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().BeNull();
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().BeNull();
    }

    #endregion
}
