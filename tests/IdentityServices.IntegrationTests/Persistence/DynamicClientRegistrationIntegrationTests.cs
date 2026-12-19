using FluentAssertions;
using IdentityServerPersistence;
using IdentityServerPersistence.Configuration.Options;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.Services.DynamicClientRegistration;
using IdentityServices.IntegrationTests.Fixtures;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Persistence;

/// <summary>
/// End-to-end checks of RFC 7591 Dynamic Client Registration (AB#4338) against a real MongoDB
/// (Testcontainers) with the full Octo runtime engine. Pins the security gate, the system-tenant +
/// mirror placement, dedupe, and the per-tenant cap that Claude-Code-class interactive clients depend on.
/// </summary>
public class DynamicClientRegistrationIntegrationTests : IClassFixture<IdentityServicesFixture>
{
    private readonly IdentityServicesFixture _fixture;

    public DynamicClientRegistrationIntegrationTests(
        IdentityServicesFixture fixture, ITestOutputHelper outputHelper)
    {
        _fixture = fixture;
        _fixture.OutputHelper = outputHelper;
    }

    [Fact]
    public async Task ValidLoopbackRequest_CreatesSystemTenantClient_AndMirrorsIntoChild()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();
        var service = CreateService(systemContext);

        var childTenantId = await CreateChildTenantAsync($"dcr-child-{Guid.NewGuid():N}"[..24]);
        var redirect = UniqueLoopback();

        var result = await service.RegisterAsync(new DynamicClientRegistrationRequest
        {
            RedirectUris = [redirect],
            ClientName = "Test MCP client"
        }, TestContext.Current.CancellationToken);

        result.Outcome.Should().Be(DynamicClientRegistrationOutcome.Created);
        result.Response.Should().NotBeNull();
        result.Response!.ClientId.Should().StartWith("octo-dcr-");
        result.Response.TokenEndpointAuthMethod.Should().Be("none");
        result.Response.Scope.Should().Contain("octo_api");
        result.Response.RedirectUris.Should().Contain(redirect);

        // Persisted in the system tenant with the dynamic markers.
        var stored = await FindSystemClientAsync(systemContext, result.Response.ClientId);
        stored.Should().NotBeNull();
        stored!.DynamicRegistration.Should().BeTrue();
        stored.DynamicRegistrationExpiresAt.Should().NotBeNull();
        stored.AutoProvisionInChildTenants.Should().BeTrue();
        stored.RequirePkce.Should().BeTrue();
        stored.RequireClientSecret.Should().BeFalse();
        stored.AllowOfflineAccess.Should().BeTrue();

        // Mirrored into the existing child tenant so it resolves wherever the user authenticates.
        (await ChildHasClientAsync(systemContext, childTenantId, result.Response.ClientId)).Should().BeTrue();
    }

    [Fact]
    public async Task NonLoopbackRedirect_IsRejected()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();
        var service = CreateService(systemContext);

        var result = await service.RegisterAsync(new DynamicClientRegistrationRequest
        {
            RedirectUris = ["https://evil.example.com/callback"]
        }, TestContext.Current.CancellationToken);

        result.Outcome.Should().Be(DynamicClientRegistrationOutcome.Invalid);
        result.Error!.Error.Should().Be("invalid_redirect_uri");
    }

    [Fact]
    public async Task NoRedirectUris_IsRejected()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();
        var service = CreateService(systemContext);

        var result = await service.RegisterAsync(
            new DynamicClientRegistrationRequest(), TestContext.Current.CancellationToken);

        result.Outcome.Should().Be(DynamicClientRegistrationOutcome.Invalid);
        result.Error!.Error.Should().Be("invalid_redirect_uri");
    }

    [Fact]
    public async Task ConfidentialAuthMethod_IsRejected()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();
        var service = CreateService(systemContext);

        var result = await service.RegisterAsync(new DynamicClientRegistrationRequest
        {
            RedirectUris = [UniqueLoopback()],
            TokenEndpointAuthMethod = "client_secret_basic"
        }, TestContext.Current.CancellationToken);

        result.Outcome.Should().Be(DynamicClientRegistrationOutcome.Invalid);
        result.Error!.Error.Should().Be("invalid_client_metadata");
    }

    [Fact]
    public async Task UnsupportedGrantType_IsRejected()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();
        var service = CreateService(systemContext);

        var result = await service.RegisterAsync(new DynamicClientRegistrationRequest
        {
            RedirectUris = [UniqueLoopback()],
            GrantTypes = ["client_credentials"]
        }, TestContext.Current.CancellationToken);

        result.Outcome.Should().Be(DynamicClientRegistrationOutcome.Invalid);
        result.Error!.Error.Should().Be("invalid_client_metadata");
    }

    [Fact]
    public async Task Disabled_ReturnsDisabled()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();
        var service = CreateService(systemContext, enabled: false);

        var result = await service.RegisterAsync(new DynamicClientRegistrationRequest
        {
            RedirectUris = [UniqueLoopback()]
        }, TestContext.Current.CancellationToken);

        result.Outcome.Should().Be(DynamicClientRegistrationOutcome.Disabled);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IdenticalRedirectSet_IsDeduped_AtCapacity(bool unsetExpiry)
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();

        var currentCount = await CountSystemDynamicClientsAsync(systemContext);
        var service = CreateService(systemContext, maxClientsPerTenant: currentCount + 1);
        var firstUri = UniqueLoopback();
        var secondUri = UniqueLoopback();

        var first = await service.RegisterAsync(new DynamicClientRegistrationRequest
        {
            RedirectUris = [firstUri, secondUri]
        }, TestContext.Current.CancellationToken);
        first.Outcome.Should().Be(DynamicClientRegistrationOutcome.Created);
        var clientId = first.Response!.ClientId;
        if (unsetExpiry)
        {
            await SetRegistrationExpiryAsync(systemContext, clientId, null);
            (await FindSystemClientAsync(systemContext, clientId))!.DynamicRegistrationExpiresAt.Should().BeNull();
        }

        var second = await service.RegisterAsync(new DynamicClientRegistrationRequest
        {
            RedirectUris = [secondUri, firstUri, secondUri]
        }, TestContext.Current.CancellationToken);

        second.Outcome.Should().Be(DynamicClientRegistrationOutcome.ReturnedExisting);
        second.Response!.ClientId.Should().Be(clientId);
    }

    /// <summary>
    ///     A native client (an MCP client such as Codex) listens on a new loopback port at every login and
    ///     registers again. The port is not part of the registration's identity (RFC 8252 §7.3), so the second
    ///     login reuses the client instead of adding one per login.
    /// </summary>
    [Fact]
    public async Task SameLoopbackRedirectOnAnotherPort_ReusesTheRegistration()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();

        var currentCount = await CountSystemDynamicClientsAsync(systemContext);
        var service = CreateService(systemContext, maxClientsPerTenant: currentCount + 1);
        var path = $"/callback-{Guid.NewGuid():N}";

        var first = await service.RegisterAsync(new DynamicClientRegistrationRequest
        {
            RedirectUris = [$"http://127.0.0.1:50123{path}"]
        }, TestContext.Current.CancellationToken);
        first.Outcome.Should().Be(DynamicClientRegistrationOutcome.Created);

        var second = await service.RegisterAsync(new DynamicClientRegistrationRequest
        {
            RedirectUris = [$"http://127.0.0.1:61999{path}"]
        }, TestContext.Current.CancellationToken);

        second.Outcome.Should().Be(DynamicClientRegistrationOutcome.ReturnedExisting);
        second.Response!.ClientId.Should().Be(first.Response!.ClientId);
        (await CountSystemDynamicClientsAsync(systemContext)).Should().Be(currentCount + 1);

        var otherPath = await service.RegisterAsync(new DynamicClientRegistrationRequest
        {
            RedirectUris = [$"http://127.0.0.1:50123{path}-other"]
        }, TestContext.Current.CancellationToken);
        otherPath.Outcome.Should().Be(DynamicClientRegistrationOutcome.CapExceeded,
            "a different path is a different registration, and the cap of one new client is used up");
    }

    /// <summary>
    ///     Reuse follows the authorize check: a client whose loopback entry an administrator rewrote (source no
    ///     longer <c>dynamic</c>) accepts only its stored port, so a request on another port registers a new client
    ///     instead of getting one it cannot log in with. The stored port itself is still reused.
    /// </summary>
    [Fact]
    public async Task AdminEditedLoopbackEntry_IsReusedOnlyOnItsStoredPort()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();

        var service = CreateService(systemContext);
        var path = $"/callback-{Guid.NewGuid():N}";
        var storedUri = $"http://127.0.0.1:50123{path}";

        var first = await service.RegisterAsync(new DynamicClientRegistrationRequest
        {
            RedirectUris = [storedUri]
        }, TestContext.Current.CancellationToken);
        first.Outcome.Should().Be(DynamicClientRegistrationOutcome.Created);
        await SetRedirectSourceAsync(systemContext, first.Response!.ClientId, ClientUriSources.Api);
        (await FindSystemClientAsync(systemContext, first.Response.ClientId))!.RedirectUris
            .Should().OnlyContain(e => e.Source == ClientUriSources.Api);

        var samePort = await service.RegisterAsync(new DynamicClientRegistrationRequest
        {
            RedirectUris = [storedUri]
        }, TestContext.Current.CancellationToken);
        samePort.Outcome.Should().Be(DynamicClientRegistrationOutcome.ReturnedExisting);
        samePort.Response!.ClientId.Should().Be(first.Response.ClientId);

        var otherPort = await service.RegisterAsync(new DynamicClientRegistrationRequest
        {
            RedirectUris = [$"http://127.0.0.1:61999{path}"]
        }, TestContext.Current.CancellationToken);
        otherPort.Outcome.Should().Be(DynamicClientRegistrationOutcome.Created);
        otherPort.Response!.ClientId.Should().NotBe(first.Response.ClientId);
    }

    [Fact]
    public async Task ExpiredRegistration_DoesNotCountAgainstCapacityOrGetReissued()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();

        var currentCount = await CountSystemDynamicClientsAsync(systemContext);
        var service = CreateService(systemContext, maxClientsPerTenant: currentCount + 1);
        var request = new DynamicClientRegistrationRequest { RedirectUris = [UniqueLoopback()] };

        var first = await service.RegisterAsync(request, TestContext.Current.CancellationToken);
        first.Outcome.Should().Be(DynamicClientRegistrationOutcome.Created);
        await SetRegistrationExpiryAsync(systemContext, first.Response!.ClientId, DateTime.UtcNow.AddMinutes(-1));
        var expired = await FindSystemClientAsync(systemContext, first.Response.ClientId);
        expired!.DynamicRegistrationExpiresAt.Should().BeBefore(DateTime.UtcNow);

        var second = await service.RegisterAsync(request, TestContext.Current.CancellationToken);

        second.Outcome.Should().Be(DynamicClientRegistrationOutcome.Created);
        second.Response!.ClientId.Should().NotBe(first.Response.ClientId);
    }

    [Fact]
    public async Task PerTenantCap_Reached_RefusesRegistration()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();

        // Robust to accumulation from other tests: pin the cap at the current live count so any fresh
        // (non-deduped) registration is over the limit.
        var currentCount = await CountSystemDynamicClientsAsync(systemContext);
        var service = CreateService(systemContext, maxClientsPerTenant: currentCount);

        var result = await service.RegisterAsync(new DynamicClientRegistrationRequest
        {
            RedirectUris = [UniqueLoopback()]
        }, TestContext.Current.CancellationToken);

        result.Outcome.Should().Be(DynamicClientRegistrationOutcome.CapExceeded);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    public async Task Registration_OnlyConvergesItsOwnMirrors(int existingClientCount)
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();
        var childId = await CreateChildTenantAsync($"dcr-child-{Guid.NewGuid():N}"[..24]);
        var nestedId = await CreateChildTenantAsync($"dcr-nested-{Guid.NewGuid():N}"[..24], childId);
        var childIds = new[] { childId, nestedId };
        var service = CreateService(systemContext);
        var existingClientIds = new List<string>();
        for (var i = 0; i < existingClientCount; i++)
        {
            var result = await service.RegisterAsync(new DynamicClientRegistrationRequest
            {
                RedirectUris = [UniqueLoopback()]
            }, TestContext.Current.CancellationToken);
            result.Outcome.Should().Be(DynamicClientRegistrationOutcome.Created);
            existingClientIds.Add(result.Response!.ClientId);
        }

        var originalVersions = new Dictionary<(string TenantId, string ClientId), ulong>();
        foreach (var tenantId in childIds.Prepend(systemContext.TenantId))
        {
            foreach (var existingClientId in existingClientIds)
            {
                var client = await FindClientAsync(systemContext, tenantId, existingClientId);
                client.Should().NotBeNull();
                originalVersions.Add((tenantId, existingClientId), client!.RtVersion);
            }
        }

        var mirror = CreateMirrorService(systemContext);
        var touched = new List<(string ClientId, string ChildTenantId)>();
        mirror.BeforeTrackingRowWriteForTests = (clientId, childTenantId) =>
        {
            touched.Add((clientId, childTenantId));
            return Task.CompletedTask;
        };
        var measured = await CreateService(systemContext, mirror: mirror).RegisterAsync(
            new DynamicClientRegistrationRequest { RedirectUris = [UniqueLoopback()] },
            TestContext.Current.CancellationToken);

        measured.Outcome.Should().Be(DynamicClientRegistrationOutcome.Created);
        var newClientId = measured.Response!.ClientId;
        using var session = await systemContext.GetAdminSessionAsync();
        var tenants = await systemContext.GetAllTenantsAsync(session);
        var eligible = tenants.Items.Where(t => t.TenantId != systemContext.TenantId);
        touched.Should().BeEquivalentTo(eligible.Select(t => (newClientId, t.TenantId)));
        (await ChildHasClientAsync(systemContext, nestedId, newClientId)).Should().BeTrue();
        foreach (var ((tenantId, existingId), version) in originalVersions)
        {
            var client = await FindClientAsync(systemContext, tenantId, existingId);
            client.Should().NotBeNull();
            client!.RtVersion.Should().Be(version);
        }
    }

    [Fact]
    public async Task AFailingTenant_DoesNotBlockOtherMirrorsAndRetryRepairsTheFailure()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();
        var failingTenantId = await CreateChildTenantAsync($"dcr-child-{Guid.NewGuid():N}"[..24]);
        var healthyTenantId = await CreateChildTenantAsync($"dcr-child-{Guid.NewGuid():N}"[..24]);
        var mirror = CreateMirrorService(systemContext);
        mirror.BeforeTrackingRowWriteForTests = (_, tenantId) =>
            tenantId == failingTenantId
                ? Task.FromException(new InvalidOperationException("Simulated interruption before recording a mirror."))
                : Task.CompletedTask;
        var request = new DynamicClientRegistrationRequest { RedirectUris = [UniqueLoopback()] };
        var first = await CreateService(systemContext, mirror: mirror)
            .RegisterAsync(request, TestContext.Current.CancellationToken);

        first.Outcome.Should().Be(DynamicClientRegistrationOutcome.Created);
        var clientId = first.Response!.ClientId;
        (await ChildHasClientAsync(systemContext, healthyTenantId, clientId)).Should().BeTrue();
        var beforeRetry = await mirror.GetMirrorsAsync(systemContext.TenantId, clientId);
        beforeRetry.Should().NotContain(row => row.ChildTenantId == failingTenantId);

        var retried = await CreateService(systemContext)
            .RegisterAsync(request, TestContext.Current.CancellationToken);

        retried.Outcome.Should().Be(DynamicClientRegistrationOutcome.ReturnedExisting);
        retried.Response!.ClientId.Should().Be(clientId);
        (await ChildHasClientAsync(systemContext, failingTenantId, clientId)).Should().BeTrue();
        var afterRetry = await mirror.GetMirrorsAsync(systemContext.TenantId, clientId);
        afterRetry.Should().ContainSingle(row => row.ChildTenantId == failingTenantId);
    }

    [Fact]
    public async Task CancelledRegistration_DoesNotPersistANewClient()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();
        var service = CreateService(systemContext);
        var request = new DynamicClientRegistrationRequest { RedirectUris = [UniqueLoopback()] };
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        var attempt = () => service.RegisterAsync(request, cancellation.Token);
        await attempt.Should().ThrowAsync<OperationCanceledException>();

        var retry = await service.RegisterAsync(request, TestContext.Current.CancellationToken);
        retry.Outcome.Should().Be(DynamicClientRegistrationOutcome.Created);
    }

    [Fact]
    public async Task CancellationDuringMirroring_StopsTheSweepAndCanBeRetried()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();
        var childTenantId = await CreateChildTenantAsync($"dcr-child-{Guid.NewGuid():N}"[..24]);
        var mirror = CreateMirrorService(systemContext);
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        var startedMirrors = new List<string>();
        string? storedClientId = null;
        mirror.BeforeTrackingRowWriteForTests = (clientId, tenantId) =>
        {
            storedClientId = clientId;
            startedMirrors.Add(tenantId);
            cancellation.Cancel();
            return Task.CompletedTask;
        };
        var request = new DynamicClientRegistrationRequest { RedirectUris = [UniqueLoopback()] };
        var attempt = () => CreateService(systemContext, mirror: mirror).RegisterAsync(request, cancellation.Token);

        await attempt.Should().ThrowAsync<OperationCanceledException>();
        startedMirrors.Should().ContainSingle();
        storedClientId.Should().NotBeNull();

        var retried = await CreateService(systemContext)
            .RegisterAsync(request, TestContext.Current.CancellationToken);
        retried.Outcome.Should().Be(DynamicClientRegistrationOutcome.ReturnedExisting);
        retried.Response!.ClientId.Should().Be(storedClientId);
        (await ChildHasClientAsync(systemContext, childTenantId, storedClientId!)).Should().BeTrue();
    }

    [Fact]
    public async Task ConcurrentEquivalentRequests_ReuseOneRegistrationOnTheSameReplica()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        await EnsureSystemSetupAsync();
        var request = new DynamicClientRegistrationRequest { RedirectUris = [UniqueLoopback()] };
        var cancellationToken = TestContext.Current.CancellationToken;

        var results = await Task.WhenAll(CreateService(systemContext).RegisterAsync(request, cancellationToken),
            CreateService(systemContext).RegisterAsync(request, cancellationToken));

        results.Select(r => r.Outcome).Should().BeEquivalentTo(
            new[] { DynamicClientRegistrationOutcome.Created, DynamicClientRegistrationOutcome.ReturnedExisting });
        results.Select(r => r.Response!.ClientId).Distinct().Should().ContainSingle();
    }

    // ---- helpers -----------------------------------------------------------------------------

    private IDynamicClientRegistrationService CreateService(
        ISystemContext systemContext, bool enabled = true, int maxClientsPerTenant = 100, int ttlDays = 90,
        IClientMirrorProvisioningService? mirror = null)
    {
        var options = Options.Create(new OctoIdentityServicesOptions
        {
            DynamicClientRegistration = new DynamicClientRegistrationOptions
            {
                Enabled = enabled,
                MaxClientsPerTenant = maxClientsPerTenant,
                ClientTtlDays = ttlDays
            }
        });
        return new DynamicClientRegistrationService(
            systemContext, mirror ?? CreateMirrorService(systemContext), options,
            _fixture.GetService<ILogger<DynamicClientRegistrationService>>());
    }

    private ClientMirrorProvisioningService CreateMirrorService(ISystemContext systemContext) =>
        new(_fixture.GetService<ILogger<ClientMirrorProvisioningService>>(), systemContext,
            NSubstitute.Substitute.For<ITenantDiscoveryService>());

    private static string UniqueLoopback() => $"http://127.0.0.1:8976/callback-{Guid.NewGuid():N}";

    /// <summary>AB#9629: the system tenant and the fixture's test tenant are set up once per class.</summary>
    private async Task EnsureSystemSetupAsync()
    {
        await _fixture.EnsureSystemTenantSetUpAsync();
        await _fixture.GetOrCreateSharedAsync("test-tenant-setup", async () =>
        {
            await _fixture.GetService<IDefaultConfigurationCreatorService>().SetupAsync(_fixture.TestTenantId);
            return true;
        });
    }

    private async Task<string> CreateChildTenantAsync(string tenantId, string? parentTenantId = null)
    {
        var systemContext = _fixture.GetSystemContext();
        var parentContext = parentTenantId == null
            ? systemContext
            : await systemContext.GetChildTenantContextAsync(parentTenantId);
        using (var session = await parentContext.GetAdminSessionAsync())
        {
            session.StartTransaction();
            try
            {
                await parentContext.CreateChildTenantAsync(session, tenantId, tenantId);
                await session.CommitTransactionAsync();
            }
            catch
            {
                await session.AbortTransactionAsync();
                throw;
            }
        }

        var setup = _fixture.GetService<IDefaultConfigurationCreatorService>();
        await setup.SetupAsync(tenantId);
        return tenantId;
    }

    private static async Task<RtClient?> FindSystemClientAsync(ISystemContext systemContext, string clientId)
    {
        var repo = systemContext.GetSystemTenantRepositoryAsAdmin();
        using var session = await repo.GetSessionAsync();
        var result = await repo.GetRtEntitiesByTypeAsync<RtClient>(session,
            RtEntityQueryOptions.Create().FieldFilter(nameof(RtClient.ClientId), FieldFilterOperator.Equals, clientId));
        return result.Items.FirstOrDefault();
    }

    private static async Task SetRedirectSourceAsync(ISystemContext systemContext, string clientId, string source)
    {
        var client = await FindSystemClientAsync(systemContext, clientId);
        client.Should().NotBeNull();
        // Like the client API: assign a new entry list (an in-place change of the records is not written).
        var rewritten = new AttributeRecordValueList<RtClientUriEntryRecord>();
        foreach (var entry in client!.RedirectUris)
        {
            rewritten.Add(new RtClientUriEntryRecord { Uri = entry.Uri, Source = source });
        }

        client.RedirectUris = rewritten;

        var repository = systemContext.GetSystemTenantRepositoryAsAdmin();
        using var session = await repository.GetSessionAsync();
        session.StartTransaction();
        await repository.ReplaceOneRtEntityByIdAsync(session, client.RtId, client, client.RtVersion);
        await session.CommitTransactionAsync();
    }

    private static async Task SetRegistrationExpiryAsync(
        ISystemContext systemContext, string clientId, DateTime? expiration)
    {
        var client = await FindSystemClientAsync(systemContext, clientId);
        client.Should().NotBeNull();
        client!.DynamicRegistrationExpiresAt = expiration;
        var repository = systemContext.GetSystemTenantRepositoryAsAdmin();
        using var session = await repository.GetSessionAsync();
        session.StartTransaction();
        await repository.ReplaceOneRtEntityByIdAsync(session, client.RtId, client, client.RtVersion);
        await session.CommitTransactionAsync();
    }

    private static async Task<int> CountSystemDynamicClientsAsync(ISystemContext systemContext)
    {
        var repo = systemContext.GetSystemTenantRepositoryAsAdmin();
        using var session = await repo.GetSessionAsync();
        var result = await repo.GetRtEntitiesByTypeAsync<RtClient>(session,
            RtEntityQueryOptions.Create()
                .FieldFilter(nameof(RtClient.DynamicRegistration), FieldFilterOperator.Equals, true));
        var now = DateTime.UtcNow;
        return result.Items.Count(c =>
            !c.DynamicRegistrationExpiresAt.HasValue || c.DynamicRegistrationExpiresAt.Value > now);
    }

    private static async Task<bool> ChildHasClientAsync(
        ISystemContext systemContext, string childTenantId, string clientId) =>
        await FindClientAsync(systemContext, childTenantId, clientId) != null;

    private static async Task<RtClient?> FindClientAsync(
        ISystemContext systemContext, string tenantId, string clientId)
    {
        var repository = await systemContext.TryFindTenantRepositoryAsync(tenantId);
        if (repository == null)
        {
            return null;
        }

        using var session = await repository.GetSessionAsync();
        var result = await repository.GetRtEntitiesByTypeAsync<RtClient>(session,
            RtEntityQueryOptions.Create().FieldFilter(nameof(RtClient.ClientId), FieldFilterOperator.Equals, clientId));
        return result.Items.FirstOrDefault();
    }
}
