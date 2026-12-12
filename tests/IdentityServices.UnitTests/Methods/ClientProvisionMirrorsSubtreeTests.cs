using System.Security.Claims;
using System.Text.Json;
using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using IdentityServices.UnitTests.Controllers;
using Meshmakers.Octo.Backend.IdentityServices.Methods;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServices.UnitTests.Methods;

/// <summary>
///     The backfill <c>Client.ProvisionMirrors-1</c> of an ordinary provider tenant, through the real handler and the real
///     mirror service: a child the provider's own child rows still list but that lies outside its subtree gets no mirror.
/// </summary>
public class ClientProvisionMirrorsSubtreeTests
{
    private const string Provider = "provider";
    private const string Moved = "moved";
    private const string ClientId = "ci-deploy";

    private readonly ISystemContext _systemContext = Substitute.For<ISystemContext>();
    private readonly ITenantDiscoveryService _discovery = Substitute.For<ITenantDiscoveryService>();
    private readonly ITenantRepository _providerRepo = Substitute.For<ITenantRepository>();
    private readonly ITenantRepository _movedRepo = Substitute.For<ITenantRepository>();
    private readonly IOctoSession _providerSession = Substitute.For<IOctoSession>();
    private readonly IOctoSession _movedSession = Substitute.For<IOctoSession>();

    [Fact]
    public async Task TheBackfill_OfAProvider_WritesNoMirrorIntoAListedChildOutsideItsSubtree()
    {
        var client = new RtClientBuilder().WithClientId(ClientId).WithAutoProvisionInChildTenants().Build();
        ArrangeProvider(client);
        var service = new ClientMirrorProvisioningService(NullLogger<ClientMirrorProvisioningService>.Instance,
            _systemContext, _discovery);
        var clientStore = Substitute.For<IOctoClientStore>();
        clientStore.TenantId.Returns(Provider);
        var facade = new MirrorHandlerBackedFacade(clientStore, service, Provider);
        facade.Know(client);

        var response = await facade.InvokeAsync(IdentityMethodFacade.ClientCkTypeId,
            SystemIdentityCkIds.ClientProvisionMirrorsMethodId, client.RtId.ToString(),
            new ClientProvisionMirrorsParameters(), new ClaimsPrincipal(new ClaimsIdentity()),
            TestContext.Current.CancellationToken);

        response.Success.Should().BeTrue(response.Error?.Code);
        using var result = JsonDocument.Parse(response.ResultJson!);
        result.RootElement.GetProperty("childTenantsConsidered").GetInt32().Should().Be(0);
        result.RootElement.GetProperty("newlyProvisioned").GetInt32().Should().Be(0);
        await _systemContext.DidNotReceive().TryFindTenantRepositoryAsync(Moved);
        await _movedRepo.DidNotReceiveWithAnyArgs().InsertOneRtEntityAsync(default!, default(RtClient)!);
        await _providerRepo.DidNotReceiveWithAnyArgs().InsertOneRtEntityAsync(default!, default(RtClientMirror)!);
    }

    /// <summary>
    ///     The provider lists <see cref="Moved" /> among its own child rows, while its subtree (the registry walk) is empty.
    ///     Everything the old backfill needed to write a mirror into <see cref="Moved" /> is in place.
    /// </summary>
    private void ArrangeProvider(RtClient client)
    {
        _systemContext.TenantId.Returns(MirrorHandlerBackedFacade.TenantId);
        var context = Substitute.For<ITenantContext>();
        context.TenantId.Returns(Provider);
        context.GetTenantRepositoryAsAdmin().Returns(_providerRepo);
        var adminSession = Substitute.For<IOctoAdminSession>();
        context.GetAdminSessionAsync().Returns(adminSession);
        var children = Substitute.For<IResultSet<OctoTenant>>();
        children.Items.Returns(new[] { new OctoTenant(Moved, "db-" + Moved, Provider) });
        context.GetChildTenantsAsync(Arg.Any<IOctoAdminSession>(), Arg.Any<int?>(), Arg.Any<int?>()).Returns(children);
        _systemContext.TryFindTenantContextAsync(Provider).Returns(context);
        _discovery.GetScopeDescendantsAsync(Provider).Returns(new HashSet<string>(StringComparer.OrdinalIgnoreCase));

        _providerRepo.GetSessionAsync().Returns(_providerSession);
        _movedRepo.GetSessionAsync().Returns(_movedSession);
        _movedRepo.TenantId.Returns(Moved);
        _systemContext.TryFindTenantRepositoryAsync(Provider).Returns(_providerRepo);
        _systemContext.TryFindTenantRepositoryAsync(Moved).Returns(_movedRepo);

        var clients = Substitute.For<IResultSet<RtClient>>();
        clients.Items.Returns(new[] { client });
        _providerRepo.GetRtEntitiesByTypeAsync<RtClient>(_providerSession, Arg.Any<RtEntityQueryOptions>())
            .Returns(clients);
        var rows = Substitute.For<IResultSet<RtClientMirror>>();
        rows.Items.Returns(Array.Empty<RtClientMirror>());
        _providerRepo.GetRtEntitiesByTypeAsync<RtClientMirror>(_providerSession, Arg.Any<RtEntityQueryOptions>())
            .Returns(rows);
        var none = Substitute.For<IResultSet<RtClient>>();
        none.Items.Returns(Array.Empty<RtClient>());
        _movedRepo.GetRtEntitiesByTypeAsync<RtClient>(_movedSession, Arg.Any<RtEntityQueryOptions>()).Returns(none);
    }
}
