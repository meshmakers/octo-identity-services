using Meshmakers.Octo.ConstructionKit.Contracts.ModelCatalogs;
using IdentityServerPersistence;
using MartinCostello.Logging.XUnit;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Configuration;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Services;
using Meshmakers.Octo.Runtime.Engine.MongoDb.Services.Defaults;
using Meshmakers.Octo.Services.Infrastructure.Migrations;
using Meshmakers.Octo.Services.Notifications.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Xunit;

namespace IdentityServices.IntegrationTests.Fixtures;

/// <summary>
/// Base fixture that provides a service collection and service provider.
/// This is the foundation for all integration test fixtures.
/// </summary>
public abstract class ServiceCollectionFixture : ITestOutputHelperAccessor, IAsyncLifetime
{
    private bool _isInitialized;
    private IdentityServices.IntegrationTests.Infrastructure.TestHostTracker.Registration? _providerRegistration;

    /// <summary>In-memory CK catalog for models a test installs through the service path.</summary>
    public TestCkModelCatalog TestCkModelCatalog { get; } = new();

    protected ServiceCollectionFixture()
    {
        Services = new ServiceCollection();

        // System.Notification CK model + services. Production Program.cs registers this via
        // AddOctoNotification(); the fixture has to mirror it because Phase 3 PR #4 made
        // SetupTenantAsync call CreateTenantConfiguration unconditionally (previously it was
        // gated by the IdentitySchemaVersion < 17 check, which test setups skipped). Without
        // this registration RtNotificationTemplate / RtMailNotificationConfiguration BSON
        // class maps are missing and GetRtEntitiesByTypeAsync throws InvalidCastException.
        Services.AddOctoNotification();

        // Add runtime engine with identity persistence for testing
        // Note: We pass null for configureDistributionEventHub to skip RabbitMQ setup
        Services.AddRuntimeEngine()
            .AddOctoIdentityPersistence(
                _ => new OctoSystemConfiguration(),
                configureDistributionEventHub: null);

        // Historic System models (System.Identity 2.30.0) are installed through the service path from this in-memory
        // catalog: the caller overload of ImportCkModelAsync refuses service-managed models.
        Services.AddSingleton(TestCkModelCatalog);
        Services.AddSingleton<ICatalog>(TestCkModelCatalog);

        // AB#6722: AddOctoServiceInfrastructure registers the real distribution event hub even with a null configuration, and
        // a provisioning publishes CorsClientsUpdate (AB#5487) through it. On a host without a broker on localhost:5672 (every CI
        // agent) that publish blocked the test host forever. Tests have no broker: no-op hub, like CustomWebApplicationFactory.
        Services.RemoveAll<Meshmakers.Octo.Common.DistributionEventHub.Services.IDistributionEventHubService>();
        Services.AddSingleton<Meshmakers.Octo.Common.DistributionEventHub.Services.IDistributionEventHubService,
            IdentityServices.IntegrationTests.Infrastructure.TestDistributionEventHubService>();

        // Replace tenant notifications with default implementation (no RabbitMQ in tests)
        Services.AddSingleton<ITenantNotifications, DefaultTenantNotifications>();

        // MigrationService + the identity-service migrations themselves. Production
        // wires this in Program.cs; tests that exercise DefaultConfigurationCreatorService
        // (e.g. ClientMirrorProvisioningIntegrationTests) hit a DI failure without it
        // because the service has a required (nullable but resolved-by-DI) MigrationService
        // ctor argument.
        Services.AddMigrations(typeof(IdentityServiceConstants).Assembly);

        // Add logging with xUnit output.
        //
        // AB#5160: this used to be LogLevel.Trace, which routes every MongoDB command — including the full
        // BSON payload — into the xUnit output of every test. Together with the CI test task's
        // `--logger "console;verbosity=detailed"` that produced a 131 MB build log in which a genuine
        // failure was unfindable. Warning keeps the diagnostics that matter: failed assertions carry their
        // own message, the TRX logger still records every test, and the container/tenant progress markers
        // in DatabaseFixture / CustomWebApplicationFactory are Console writes, not ILogger calls, so they
        // survive. Raise this locally when a specific test needs the command stream.
        Services.AddLogging(loggingBuilder =>
        {
            loggingBuilder.ClearProviders();
            loggingBuilder.SetMinimumLevel(TestLogging.MinimumLevel);
            loggingBuilder.AddXUnit(this);
        });
    }

    public ServiceCollection Services { get; }

    public ServiceProvider? Provider { get; private set; }

    public ITestOutputHelper? OutputHelper { get; set; }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<Task<object>>> _shared = new();

    /// <summary>
    ///     Builds a value once per fixture (that is once per test class) and hands the same value to every later
    ///     call with the same <paramref name="key" />. For the expensive arrangement a class's tests only read (tenant
    ///     hierarchies, seeded tenants: every tenant setup imports the whole seed, seconds on a CI agent); a test that
    ///     writes into it uses its own users or compares before and after, so the tests stay independent of their order.
    /// </summary>
    public async Task<T> GetOrCreateSharedAsync<T>(string key, Func<Task<T>> factory) where T : notnull
    {
        var lazy = _shared.GetOrAdd(key, _ => new Lazy<Task<object>>(async () => await factory()));
        try
        {
            return (T)await lazy.Value;
        }
        catch
        {
            // AB#9629: a failed build is not cached; the next call tries again.
            _shared.TryRemove(new KeyValuePair<string, Lazy<Task<object>>>(key, lazy));
            throw;
        }
    }

    public void EnsureInitialized()
    {
        if (!_isInitialized)
        {
            throw new InvalidOperationException("Fixture is not initialized. Call InitializeAsync first.");
        }
    }

    public async ValueTask DisposeAsync()
    {
        await DisposeServicesAsync();

        if (Provider is not null)
        {
            await Provider.DisposeAsync();
            _providerRegistration?.Dispose();
        }

        await ReleaseAfterProviderDisposedAsync();
        IdentityServices.IntegrationTests.Infrastructure.TestHostTracker.AssertOwnerReleased(this);
    }

    public async ValueTask InitializeAsync()
    {
        if (_isInitialized)
        {
            return;
        }

        await InitializeServicesAsync();
    }

    protected virtual Task InitializeServicesAsync()
    {
        Provider = Services.BuildServiceProvider();
        // Counted and leak-guarded like the web hosts (TestHostTracker).
        _providerRegistration = IdentityServices.IntegrationTests.Infrastructure.TestHostTracker.Register(
            IdentityServices.IntegrationTests.Infrastructure.TestHostKind.FixtureProvider, this);
        _isInitialized = true;

        return Task.CompletedTask;
    }

    protected abstract Task DisposeServicesAsync();

    /// <summary>
    ///     Runs after the service provider is disposed, when nothing of the fixture uses its resources any more (for
    ///     example to drop the fixture's databases). Must not throw.
    /// </summary>
    protected virtual Task ReleaseAfterProviderDisposedAsync()
    {
        return Task.CompletedTask;
    }

    public T GetService<T>() where T : notnull
    {
        if (Provider == null)
        {
            throw new InvalidOperationException("Provider is not initialized. Call InitializeAsync first.");
        }

        return Provider.GetRequiredService<T>();
    }

    public ISystemContext GetSystemContext()
    {
        if (Provider == null)
        {
            throw new InvalidOperationException("Provider is not initialized. Call InitializeAsync first.");
        }

        return Provider.GetRequiredService<ISystemContext>();
    }
}
