using IdentityServerPersistence.Configuration.Options;
using IdentityServices.IntegrationTests.Configuration;
using IdentityServices.IntegrationTests.Fixtures;
using MassTransit;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.Backend.IdentityServices.Configuration;
using Meshmakers.Octo.Common.DistributionEventHub;
using Meshmakers.Octo.Common.DistributionEventHub.Services;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Configuration;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Services;
using Meshmakers.Octo.Runtime.Engine.MongoDb.Services.Defaults;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using NLog.Web;
using OpenIddict.Server;
using Xunit;

namespace IdentityServices.IntegrationTests.Infrastructure;

public class CustomWebApplicationFactory : WebApplicationFactory<Program>, IAsyncLifetime
{
    /// <summary>
    ///     Generated AES-256 key (base64) for the SecretEncryption key ring of this host (AB#5540).
    /// </summary>
    public string TestSecretEncryptionKey { get; } =
        Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));

    private readonly IntegrationTestConfiguration _configuration = new();
    private readonly IntegrationTestOptions _options;

    /// <summary>
    /// Unique per factory instance so every web-host fixture can share the one process-wide MongoDB
    /// server (<see cref="SharedMongoDbContainer" />) without colliding on the same database (AB#5117).
    /// </summary>
    private readonly string _systemDatabaseName = $"identityintegrationtests{Guid.NewGuid():N}";

    /// <summary>
    /// Unique per factory instance as well (AB#5117): a tenant id keys process-wide state, notably the
    /// static <c>DefaultConfigurationCreatorServiceBase.TenantsInHandling</c> guard that turns a
    /// concurrent <c>SetupAsync</c> for the same id into a no-op. Tests address this tenant through
    /// <c>IntegrationTestBase.NormalizedSystemTenantId</c>, never through a literal.
    /// </summary>
    private readonly string _systemTenantId = $"octosystem{Guid.NewGuid():N}"[..24];

    private string? _databaseHost;

    /// <summary>
    ///     Name of the host setting that switches the file watchers of the configuration files off.
    /// </summary>
    internal const string ReloadConfigOnChangeVariable = "DOTNET_hostBuilder__reloadConfigOnChange";

    /// <summary>
    ///     Every in-process host of this suite (each factory and each <c>WithWebHostBuilder</c> derivative) loads
    ///     <c>appsettings*.json</c> with reload-on-change, i.e. one file watcher per file and host. On a Linux CI agent the
    ///     inotify instance limit (128) was reached across the suite (AB#8019, PR build of #230), failing unrelated tests
    ///     at host start. Tests never change configuration files at run time, so the hosts read them once. Set before the
    ///     first host is built; <c>WebApplication.CreateBuilder</c> reads <c>DOTNET_</c> host settings from the process
    ///     environment.
    /// </summary>
    static CustomWebApplicationFactory()
    {
        Environment.SetEnvironmentVariable(ReloadConfigOnChangeVariable, "false");
    }

    public CustomWebApplicationFactory()
    {
        _options = new IntegrationTestOptions();
        _configuration.GetSection("integrationTest").Bind(_options);
    }

    public string MongoConnectionString => SharedMongoDbContainer.ConnectionString;

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<Task<object>>> _shared = new();

    /// <summary>
    ///     AB#9629: builds a value once per factory (that is once per test class) and hands the same value to every later
    ///     call with the same <paramref name="key" />, as <see cref="Fixtures.ServiceCollectionFixture.GetOrCreateSharedAsync{T}" />
    ///     does for the fixture classes. For the child tenants a class's tests share: every tenant setup imports the whole
    ///     seed and creates ~300 WiredTiger tables on the global schema lock of the shared test MongoDB, so a tenant per test
    ///     was the largest part of the run time. A test that writes into a shared tenant uses its own users, roles and
    ///     clients, so the tests stay independent of their order. A failed build is not cached: the next call tries again.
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
            _shared.TryRemove(new KeyValuePair<string, Lazy<Task<object>>>(key, lazy));
            throw;
        }
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<object>> _sharedValues = new();

    /// <summary>
    ///     AB#9629 (L3): the synchronous form of <see cref="GetOrCreateSharedAsync{T}" /> for values a test class's
    ///     constructor needs, e.g. the substitutes and capture objects a shared host (<see cref="SharedWithWebHostBuilder" />)
    ///     is configured with. One value per <paramref name="key" /> and factory, that is per test class; the tests of a
    ///     class run one after another, so each test resets the value's per-test state (received calls, captured events)
    ///     in its constructor.
    /// </summary>
    public T GetOrCreateShared<T>(string key, Func<T> factory) where T : class =>
        (T)_sharedValues.GetOrAdd(key, _ => new Lazy<object>(() => factory())).Value;

    private readonly Dictionary<string, DerivedWebApplicationFactory> _sharedHosts = new(StringComparer.Ordinal);

    /// <summary>
    ///     AB#9629 (L3): a derived host like <see cref="WithWebHostBuilder" />, built once per <paramref name="key" /> and
    ///     factory (that is once per test class and configuration) and handed to every later call with the same key. Every
    ///     host start costs a key ring read, a CK cache load and the whole service graph, and a derived host per test was
    ///     about 1000 host starts per run. The configuration must not capture per-test state: register objects shared
    ///     through <see cref="GetOrCreateShared{T}" /> instead and reset them per test. A test does not dispose the result
    ///     (a dispose is ignored); this factory disposes it when the test class ends. A test that needs a pristine host
    ///     (one whose state another test may have changed, e.g. a rate limiter or a cache it asserts on) keeps
    ///     <see cref="WithWebHostBuilder" />.
    /// </summary>
    public WebApplicationFactory<Program> SharedWithWebHostBuilder(string key, Action<IWebHostBuilder> configuration)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(configuration);
        lock (_sharedHosts)
        {
            if (!_sharedHosts.TryGetValue(key, out var shared))
            {
                shared = new DerivedWebApplicationFactory(this, configuration, isShared: true);
                lock (_derivedFactories)
                {
                    _derivedFactories.Add(shared);
                }

                _sharedHosts.Add(key, shared);
            }

            return shared;
        }
    }

    /// <summary>
    ///     AB#9629: waits until <paramref name="tenantId" />, created a moment ago, is known to the tenant registry of this
    ///     factory and of every shared host (<see cref="SharedWithWebHostBuilder" />) that has already started. Each host
    ///     has its own registry snapshot, and a lookup miss re-reads it only when it is older than
    ///     <see cref="IdentityServerPersistence.Services.TenantRegistry.MissRefreshInterval" />: a shared host that read
    ///     the registry for an earlier test less than that ago does not see the new tenant, so a call into it is refused
    ///     (no registry ancestry, tenant unknown) although the factory itself already knows the tenant. A shared host that
    ///     has not started yet reads the registry when it starts and needs no wait. Every class that creates a tenant and
    ///     then calls a shared host waits here, not on <see cref="WebApplicationFactory{TEntryPoint}.Services" /> alone.
    /// </summary>
    public async Task WaitUntilTenantKnownAsync(string tenantId, CancellationToken cancellationToken = default)
    {
        List<IServiceProvider> providers = [Services];
        lock (_sharedHosts)
        {
            providers.AddRange(_sharedHosts.Values.Where(h => h.HasStarted).Select(h => h.Services));
        }

        var deadline = DateTimeOffset.UtcNow + IdentityServerPersistence.Services.TenantRegistry.MissRefreshInterval +
                       TimeSpan.FromSeconds(10);
        var pending = providers;
        while (true)
        {
            var stillPending = new List<IServiceProvider>();
            foreach (var provider in pending)
            {
                using var scope = provider.CreateScope();
                if (!await scope.ServiceProvider.IsTenantKnownAsync(tenantId))
                {
                    stillPending.Add(provider);
                }
            }

            if (stillPending.Count == 0)
            {
                return;
            }

            if (DateTimeOffset.UtcNow >= deadline)
            {
                throw new TimeoutException(
                    $"Tenant '{tenantId}' did not appear in the tenant registry of {stillPending.Count} of {providers.Count} hosts.");
            }

            pending = stillPending;
            await Task.Delay(TimeSpan.FromMilliseconds(500), cancellationToken);
        }
    }

    /// <summary>
    ///     The system database of this host (unique per factory). Every MongoDB application name of the host's repository
    ///     clients for it contains this name (AB#8424, <see cref="TestHostMongoClientReleaseTests" />).
    /// </summary>
    internal string SystemDatabaseName => _systemDatabaseName;

    public async ValueTask InitializeAsync()
    {
        // Write to stderr for immediate output (stdout is buffered)
        Console.Error.WriteLine("[WebFactory] Acquiring the shared MongoDB container...");
        Console.Error.Flush();

        // No container of its own (AB#5117): the shared one is started by whichever fixture needs a
        // database first, and this factory isolates itself through _systemDatabaseName instead.
        _databaseHost = await SharedMongoDbContainer.GetHostAsync(_options);

        Console.Error.WriteLine(
            $"[WebFactory] MongoDB available at: {_databaseHost}, database '{_systemDatabaseName}'");
        Console.Error.Flush();

        // AB#5160: transactionLifetimeLimitSeconds is raised once, by SharedMongoDbContainer, right
        // after the shared server comes up — before any fixture writes to it.

        // Initialize system tenant before web host starts
        Console.Error.WriteLine("[WebFactory] Initializing system tenant...");
        Console.Error.Flush();
        await InitializeSystemTenantAsync();
        Console.Error.WriteLine("[WebFactory] System tenant initialized");
        Console.Error.Flush();
    }

    private async Task InitializeSystemTenantAsync()
    {
        if (_databaseHost == null)
        {
            throw new InvalidOperationException("MongoDB container not initialized");
        }

        var databaseHost = _databaseHost;

        // Build a temporary service provider for system tenant initialization
        var services = new ServiceCollection();

        services.AddLogging(builder =>
        {
            builder.AddConsole();
            builder.SetMinimumLevel(TestLogging.MinimumLevel);
        });

        // System.Notification CK model + services. Production Program.cs registers this via
        // AddOctoNotification(); the factory has to mirror it because Phase 3 PR #4 made
        // SetupTenantAsync call CreateTenantConfiguration unconditionally. Without this
        // registration RtNotificationTemplate / RtMailNotificationConfiguration BSON class
        // maps are missing and GetRtEntitiesByTypeAsync throws InvalidCastException.
        services.AddOctoNotification();

        services.AddRuntimeEngine()
            .AddOctoIdentityPersistence(
                _ => new OctoSystemConfiguration(),
                configureDistributionEventHub: null);

        services.AddSingleton<ITenantNotifications, DefaultTenantNotifications>();

        services.Configure<OctoSystemConfiguration>(t =>
        {
            t.SystemTenantId = _systemTenantId;
            t.SystemDatabaseName = _systemDatabaseName;
            t.DatabaseHost = databaseHost;
            // AB#9629: a disposed host stays reachable from the driver's heartbeat timer until it fires; the minimum bounds that.
            t.HeartbeatIntervalMs = OctoSystemConfiguration.MinHeartbeatIntervalMs;
            t.AdminUser = _options.AdminUser;
            t.AdminUserPassword = _options.AdminUserPassword;
            t.DatabaseUserPassword = _options.DatabaseUserPassword;
            t.UseDirectConnection = true;
        });

        await using var provider = services.BuildServiceProvider();
        var systemContext = provider.GetRequiredService<ISystemContext>();

        Console.Error.WriteLine("[WebFactory] Ensuring system CK model...");
        Console.Error.Flush();
        // Ensure the system CK model is available
        await systemContext.EnsureSystemCkModelAsync();
        Console.Error.WriteLine("[WebFactory] System CK model ensured");
        Console.Error.Flush();

        // Ensure clean state - delete if exists
        Console.Error.WriteLine("[WebFactory] Checking for existing system tenant...");
        Console.Error.Flush();
        for (var i = 0; i < 10; i++)
        {
            try
            {
                var exists = await systemContext.IsSystemTenantExistingAsync();
                Console.Error.WriteLine($"[WebFactory] Iteration {i}: System tenant exists = {exists}");
                Console.Error.Flush();

                if (i == 0 && exists)
                {
                    Console.Error.WriteLine("[WebFactory] Deleting existing system tenant...");
                    Console.Error.Flush();
                    await systemContext.DeleteSystemTenantAsync();
                    Console.Error.WriteLine("[WebFactory] System tenant deleted");
                    Console.Error.Flush();
                }

                if (await systemContext.IsSystemTenantExistingAsync())
                {
                    Console.Error.WriteLine($"[WebFactory] Tenant still exists, waiting 1s (iteration {i})...");
                    Console.Error.Flush();
                    await Task.Delay(1000);
                    continue;
                }

                Console.Error.WriteLine("[WebFactory] Tenant cleanup complete");
                Console.Error.Flush();
                break;
            }
            catch (TenantException ex)
            {
                Console.Error.WriteLine($"[WebFactory] TenantException during cleanup: {ex.Message}");
                Console.Error.Flush();
                // Ignore tenant exceptions during cleanup
            }
        }

        // Create system tenant
        Console.Error.WriteLine("[WebFactory] Creating system tenant...");
        Console.Error.Flush();
        await systemContext.CreateSystemTenantAsync();
        Console.Error.WriteLine("[WebFactory] System tenant created");
        Console.Error.Flush();

        // AB#10878: a production system tenant always holds System.Identity before a host reads its Data Protection
        // key ring; every host of the suite read it at start before its own setup imported the model (~100
        // KeyRingProvider errors per run).
        await InstalledSystemTenantModels.ImportAsync(systemContext);
        Console.Error.WriteLine("[WebFactory] System.Identity and System.Notification imported");
        Console.Error.Flush();
    }

    public new async ValueTask DisposeAsync()
    {
        // The shared MongoDB container outlives every factory instance and is disposed once per test
        // process by SharedMongoDbContainerDisposer. This factory's databases (system database and every
        // tenant database its registry names) are dropped once the host and its derived hosts are disposed,
        // so the shared server does not accumulate the databases of every finished test class.
        // First the derived hosts a test left undisposed (the base class no longer knows them, see
        // WithWebHostBuilder), then this factory's own host.
        await DisposeDerivedFactoriesAsync();
        await base.DisposeAsync();

        // Base.DisposeAsync can return before the host's container is disposed. Program's app.Run() disposes the
        // host on the entry-point thread as soon as the host stops, at the same time as the factory; whichever comes
        // second returns at once (the container disposes only once). Wait for the container of every host of this
        // factory before its databases are dropped and before the leak guard looks.
        await TestHostTracker.WaitForReleaseAsync(this);
        _ = FixtureDatabaseCleanup.ScheduleDropOfFixtureDatabases(_systemDatabaseName);

        // Leak guard: every host this factory built (its own and every WithWebHostBuilder derivative) must be
        // disposed by now; one that is not keeps its whole service graph for the rest of the test process.
        TestHostTracker.AssertOwnerReleased(this);
    }

    /// <summary>
    ///     Registers every host of this factory with <see cref="TestHostTracker" />. Derived factories
    ///     (<c>WithWebHostBuilder</c>) build their hosts through this method of the factory they came from, so their hosts
    ///     belong to this factory too. The registration ends when the host's service provider disposes its
    ///     <see cref="TestHostLifetimeMarker" />.
    /// </summary>
    protected override IHost CreateHost(IHostBuilder builder) => CreateTrackedHost(builder).Host;

    private (IHost Host, TestHostTracker.Registration Registration) CreateTrackedHost(IHostBuilder builder)
    {
        var host = base.CreateHost(builder);
        var registration = TestHostTracker.Register(TestHostKind.WebHost, this, host);
        host.Services.GetRequiredService<TestHostLifetimeMarker>().Attach(registration);
        return (host, registration);
    }

    /// <summary>
    ///     The derived hosts of this factory that are not disposed yet. Unlike the base class, which keeps every
    ///     derived factory in a private list until this factory ends (also the ones a test already disposed, so each kept
    ///     its whole service graph and test server for the rest of the test class), a derived factory leaves this set when
    ///     it is disposed and is collectable from then on.
    /// </summary>
    private readonly HashSet<DerivedWebApplicationFactory> _derivedFactories = [];

    /// <summary>
    ///     Creates a host with additional configuration, like <see cref="WebApplicationFactory{TEntryPoint}.WithWebHostBuilder" />,
    ///     but as a factory instance of its own that this factory does not keep after it was disposed. Hides the base method
    ///     for every caller that holds a <see cref="CustomWebApplicationFactory" />; dispose the result in the test (or the
    ///     test class's <c>DisposeAsync</c>), otherwise it lives until this factory ends. A derivative of the result
    ///     (<c>WithWebHostBuilder</c> on it) belongs to the result and ends with it.
    /// </summary>
    public new WebApplicationFactory<Program> WithWebHostBuilder(Action<IWebHostBuilder> configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var derived = new DerivedWebApplicationFactory(this, configuration);
        lock (_derivedFactories)
        {
            _derivedFactories.Add(derived);
        }

        return derived;
    }

    /// <summary>The derived hosts of this factory that are not disposed yet (leak guard tests).</summary>
    internal int UndisposedDerivedFactoryCount
    {
        get
        {
            lock (_derivedFactories)
            {
                return _derivedFactories.Count;
            }
        }
    }

    private void Release(DerivedWebApplicationFactory derived)
    {
        lock (_derivedFactories)
        {
            _derivedFactories.Remove(derived);
        }
    }

    private async ValueTask DisposeDerivedFactoriesAsync()
    {
        DerivedWebApplicationFactory[] remaining;
        lock (_derivedFactories)
        {
            remaining = [.. _derivedFactories];
        }

        foreach (var derived in remaining)
        {
            await derived.ReleaseAsync();
        }
    }

    /// <summary>
    ///     A derived host of a <see cref="CustomWebApplicationFactory" /> (see
    ///     <see cref="CustomWebApplicationFactory.WithWebHostBuilder" />). It builds its host with the configuration, host
    ///     creation and client setup of its parent plus its own configuration, as the base class's delegated factory does,
    ///     and leaves its parent's set when it is disposed.
    /// </summary>
    private sealed class DerivedWebApplicationFactory : WebApplicationFactory<Program>
    {
        private readonly CustomWebApplicationFactory _parent;
        private readonly Action<IWebHostBuilder> _configuration;
        private readonly bool _isShared;
        private int _released;
        private TestHostTracker.Registration? _registration;

        internal DerivedWebApplicationFactory(CustomWebApplicationFactory parent, Action<IWebHostBuilder> configuration,
            bool isShared = false)
        {
            _parent = parent;
            _configuration = configuration;
            _isShared = isShared;
        }

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            _parent.ConfigureWebHost(builder);
            _configuration(builder);
        }

        protected override IHost CreateHost(IHostBuilder builder)
        {
            var (host, registration) = _parent.CreateTrackedHost(builder);
            // The first host is this factory's own; a derivative of it (the base WithWebHostBuilder) builds its host
            // through here too and must not replace the registration this factory waits for.
            _registration ??= registration;
            return host;
        }

        protected override void ConfigureClient(HttpClient client) => _parent.ConfigureClient(client);

        /// <summary>Whether this factory has built its host (its <c>Services</c> can be read without starting one).</summary>
        internal bool HasStarted => Volatile.Read(ref _registration) != null;

        /// <summary>
        ///     A shared host (<see cref="CustomWebApplicationFactory.SharedWithWebHostBuilder" />) belongs to its parent: a
        ///     test that disposes it changes nothing, the parent releases it when the test class ends.
        /// </summary>
        public override ValueTask DisposeAsync() => _isShared ? ValueTask.CompletedTask : ReleaseAsync();

        /// <summary>
        ///     The synchronous <c>Dispose</c> of a shared host is ignored too: the base class would mark the factory disposed
        ///     and its later release would then leave the host running.
        /// </summary>
        protected override void Dispose(bool disposing)
        {
            if (_isShared && disposing)
            {
                return;
            }

            base.Dispose(disposing);
        }

        internal async ValueTask ReleaseAsync()
        {
            await base.DisposeAsync();

            // The host's container may still be disposing on the entry-point thread (see the parent's
            // DisposeAsync); a disposed derivative is disposed completely when this returns.
            if (_registration is { } registration)
            {
                await TestHostTracker.WaitForReleaseAsync([registration]);
            }

            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                _parent.Release(this);
            }
        }
    }

    /// <summary>
    ///     Clock of the security-stamp validator (AB#7859). Tests advance it to force the revalidation of a cookie
    ///     session; reset it afterwards (one factory per test class, tests of a class run one after another).
    /// </summary>
    public AdjustableTimeProvider SecurityStampClock { get; } = new();

    /// <summary>NLog provider option that registers the host's service provider in NLog's static LogFactory.</summary>
    internal const string NLogRegisterServiceProviderKey = "Logging:NLog:RegisterServiceProvider";

    private static readonly IServiceProvider NoServices = new ServiceCollection().BuildServiceProvider();

    /// <summary>
    ///     Program's <c>UseNLog()</c> stores the service provider of every host it builds in a static of
    ///     NLog.Web (<c>ServiceLocator.ServiceProvider</c>, set through <c>RegisterNLogWeb(serviceProvider)</c> whenever a
    ///     host creates its NLog logger provider), so the last host built stayed reachable after its dispose (memory dump of
    ///     the guard test: the only root of the disposed host). NLog offers no way to clear it; its public
    ///     <c>RegisterNLogWeb</c> points it at an empty provider when a host ends. nlog.config resolves no services.
    /// </summary>
    internal static void ReleaseNLogServiceLocator() =>
        NLog.SetupBuilderExtensions.SetupExtensions(NLog.LogManager.Setup(),
            extensions => extensions.RegisterNLogWeb(NoServices));

    /// <summary>AB#8341: the source tenant grant policy of this host; tests permit the pairs they arrange.</summary>
    public Helpers.TestSourceTenantGrantPolicy SourceTenantGrantPolicy { get; } = new();

    /// <summary>AB#8997: the tenant lifecycle store of this host; tests arrange the generations they need.</summary>
    public Helpers.TestTenantLifecycleStore TenantLifecycleStore { get; } = new();

    /// <summary>
    ///     Clients of this host and of its derived hosts wait longer than the test-host method deadline floor, so a
    ///     slow REST call that runs a CK method ends with the method's answer (or its <c>METHOD_TIMEOUT</c>) and not with
    ///     the client's 100 s default timeout.
    /// </summary>
    protected override void ConfigureClient(HttpClient client)
    {
        base.ConfigureClient(client);
        client.Timeout = TestHostMethodDeadlineFloor.ClientTimeout;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        Console.Error.WriteLine("[WebFactory] ConfigureWebHost called");
        Console.Error.Flush();

        // Disable RabbitMQ/Distribution Event Hub for tests
        Environment.SetEnvironmentVariable("OCTO_System__DistributionEventHub__Enabled", "false");
        Environment.SetEnvironmentVariable("OCTO_System__DistributionEventHub__HostName", "");

        // Use Development environment to skip production-only services (like AddOctoSigningCredential)
        builder.UseEnvironment("Development");

        // AB#8949: no user secrets of the developer. A host setting reaches Program as a command-line argument, so Program
        // removes them right after CreateBuilder, before it reads anything while it registers the services (a secret such as
        // Identity:DataProtectionKeysPath made tests fail on developer machines only). Inherited by WithWebHostBuilder.
        builder.UseSetting(UserSecretsConfiguration.DisableSettingKey, "true");

        // Program's UseNLog() registers every host's service provider in NLog's process-wide LogFactory
        // (LogManager.LogFactory.ServiceRepository), which keeps the provider of the last host built reachable after its
        // dispose - with a whole service graph per host, and the leak guard cannot see a disposed host collected. The
        // test hosts need no services in NLog (nlog.config resolves none), so they do not register it. A host setting
        // reaches Program as a command-line argument, before UseNLog reads its "Logging:NLog" options.
        builder.UseSetting(NLogRegisterServiceProviderKey, "false");

        // The errors the host logs (the cause behind a 500) are written to stderr and to the error file the CI
        // publishes; derived hosts (WithWebHostBuilder) pass through here too, so every host of the suite is covered.
        builder.ConfigureLogging(logging => logging.AddProvider(HostErrorLog.CreateProvider(_systemDatabaseName)));

        builder.ConfigureAppConfiguration((_, config) =>
        {
            Console.Error.WriteLine("[WebFactory] ConfigureAppConfiguration called");
            Console.Error.Flush();
            config.AddJsonFile("appsettings.test.json", optional: true);

            // Disable RabbitMQ/Distribution Event Hub for tests - must be set in configuration
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["System:DistributionEventHub:Enabled"] = "false",
                ["System:DistributionEventHub:HostName"] = "",
                // Override BrokerHost to empty to prevent RabbitMQ connection attempts
                ["Identity:BrokerHost"] = "",
                // AB#5540: key ring for Secret attributes (identity-provider ClientSecret).
                // Generated per factory instance — never a real key.
                ["SecretEncryption:Keys:k1"] = TestSecretEncryptionKey,
                ["SecretEncryption:ActiveKeyId"] = "k1",
                ["SecretEncryption:LegacyV1Key"] = TestSecretEncryptionKey,
            });
        });

        builder.ConfigureTestServices(services =>
        {
            Console.Error.WriteLine("[WebFactory] ConfigureTestServices called");
            Console.Error.Flush();

            // Add test authentication handler as an additional scheme.
            // Don't override the default schemes - IdentityServer needs its cookie auth.
            services.AddAuthentication()
                .AddScheme<TestAuthHandlerOptions, TestAuthHandler>(
                    TestAuthHandler.SchemeName, o => o.Roles = TestAuthDefaults.AdministratorRoles);

            // Configure the JWT Bearer scheme to forward all operations to the test
            // handler. This allows System API controllers (which require
            // AuthenticationSchemes = "Bearer") to use the test handler.
            // Remove JWT configure/post-configure services that would try to
            // connect to an authority or override our forwarding configuration.
            var jwtConfigureServices = services
                .Where(s =>
                    s.ImplementationType?.Name == "ConfigureJwtBearerOptions" ||
                    s.ImplementationType?.FullName == "Microsoft.AspNetCore.Authentication.JwtBearer.JwtBearerPostConfigureOptions")
                .ToList();
            foreach (var svc in jwtConfigureServices)
            {
                services.Remove(svc);
            }

            services.PostConfigure<Microsoft.AspNetCore.Authentication.JwtBearer.JwtBearerOptions>(
                "Bearer", options =>
                {
                    options.ForwardDefault = TestAuthHandler.SchemeName;
                });

            // Configure MongoDB connection using the shared test container
            if (_databaseHost != null)
            {
                var databaseHost = _databaseHost;

                services.Configure<OctoSystemConfiguration>(t =>
                {
                    t.SystemTenantId = _systemTenantId;
                    t.SystemDatabaseName = _systemDatabaseName;
                    t.DatabaseHost = databaseHost;
                    // AB#9629: a disposed host stays reachable from the driver's heartbeat timer until it fires; the minimum bounds that.
                    t.HeartbeatIntervalMs = OctoSystemConfiguration.MinHeartbeatIntervalMs;
                    t.AdminUser = _options.AdminUser;
                    t.AdminUserPassword = _options.AdminUserPassword;
                    t.DatabaseUserPassword = _options.DatabaseUserPassword;
                    t.UseDirectConnection = true;
                });
            }

            // Configure identity options for testing
            services.Configure<OctoIdentityServicesOptions>(opts =>
            {
                opts.KeyFilePath = "not-used-in-tests";
                opts.KeyFilePassword = "not-used-in-tests";
                opts.AuthorityUrl = "https://localhost:5003";
                opts.EnableTokenCleanup = false;
                // AB#8019: no background mirror reconciliation in the shared test host; tests run a pass explicitly
                // (IClientMirrorReconciliationJob), so a timer can never repair a state a test is asserting.
                opts.ClientMirrorReconciliationInterval = 0;
                // AB#7854: the whole suite signs in from one test-server address and reuses accounts; keep the
                // sign-in limits active (wiring, concurrency) but far above what the suite needs. The limit itself is
                // tested with a factory that lowers them (SignInAttemptConcurrencyTests).
                opts.SignInRateLimit.PermitsPerClientIpPerMinute = 100_000;
                opts.SignInRateLimit.PermitsPerAccountPerMinute = 10_000;
            });

            // AB#8564: test roles named platform-* count as platform roles; all others follow the real Bootstrap seed.
            services.AddSingleton<BootstrapPlatformRoleCatalog>();
            services.AddSingleton<IPlatformRoleCatalog, TestPlatformRoleCatalog>();

            // AB#7859: the security-stamp validator's clock, so a test can step past its revalidation interval.
            services.Configure<Microsoft.AspNetCore.Identity.SecurityStampValidatorOptions>(o =>
                o.TimeProvider = SecurityStampClock);

            // Configure cookie settings for testing (allow non-secure cookies over HTTP)
            // Configure ALL Identity cookies - Application, External, TwoFactorUserId, TwoFactorRememberMe
            // TenantCookieManager is already registered in Program.cs; ensure test cookie settings are compatible
            services.ConfigureApplicationCookie(options =>
            {
                options.Cookie.SecurePolicy = Microsoft.AspNetCore.Http.CookieSecurePolicy.None;
                options.Cookie.SameSite = Microsoft.AspNetCore.Http.SameSiteMode.Lax;
            });

            services.ConfigureExternalCookie(options =>
            {
                options.Cookie.SecurePolicy = Microsoft.AspNetCore.Http.CookieSecurePolicy.None;
                options.Cookie.SameSite = Microsoft.AspNetCore.Http.SameSiteMode.Lax;
            });

            // Configure Two-Factor User ID cookie (used between PasswordSignIn and 2FA verification)
            services.Configure<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>(
                Microsoft.AspNetCore.Identity.IdentityConstants.TwoFactorUserIdScheme,
                options =>
                {
                    options.Cookie.SecurePolicy = Microsoft.AspNetCore.Http.CookieSecurePolicy.None;
                    options.Cookie.SameSite = Microsoft.AspNetCore.Http.SameSiteMode.Lax;
                });

            // Configure Two-Factor Remember Me cookie
            services.Configure<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>(
                Microsoft.AspNetCore.Identity.IdentityConstants.TwoFactorRememberMeScheme,
                options =>
                {
                    options.Cookie.SecurePolicy = Microsoft.AspNetCore.Http.CookieSecurePolicy.None;
                    options.Cookie.SameSite = Microsoft.AspNetCore.Http.SameSiteMode.Lax;
                });

            // Signing/encryption: the host runs in the Development environment, where the
            // OpenIddict configuration registers development certificates (AB#4989/AB#4996).
            // AddDevelopmentSigningCertificate() publishes EVERY matching certificate from the
            // current user's X509 store (expired ones and concurrent-startup duplicates included),
            // so the JWKS depended on the CI agent's persistent store (AB#5880). Replace both
            // credential sets with one in-memory certificate. This Configure runs after the
            // application's (factory services are applied after Program's registrations) and
            // before OpenIddict's PostConfigure, which still derives key ids and validates.
            services.Configure<OpenIddictServerOptions>(options =>
            {
                var certificate = TestSigningCertificate.Certificate;
                options.SigningCredentials.Clear();
                options.SigningCredentials.Add(
                    new SigningCredentials(new X509SecurityKey(certificate), SecurityAlgorithms.RsaSha256));
                options.EncryptionCredentials.Clear();
                options.EncryptionCredentials.Add(new EncryptingCredentials(
                    new X509SecurityKey(certificate),
                    SecurityAlgorithms.RsaOAEP,
                    SecurityAlgorithms.Aes256CbcHmacSha512));
            });

            // Remove MassTransit hosted services that try to connect to RabbitMQ
            // This is critical - MassTransit registers a hosted service that connects on startup
            Console.Error.WriteLine("[WebFactory] Removing MassTransit hosted services...");
            Console.Error.Flush();
            var massTransitHostedServices = services
                .Where(s => s.ServiceType == typeof(IHostedService) &&
                            s.ImplementationType?.FullName?.Contains("MassTransit") == true)
                .ToList();
            foreach (var service in massTransitHostedServices)
            {
                Console.Error.WriteLine($"[WebFactory] Removing: {service.ImplementationType?.FullName}");
                services.Remove(service);
            }

            // Remove DynamicAuthSchemeServiceInitializer that tries to load identity providers
            // before the CK model is fully cached. It's registered as IAsyncInitializationService.
            var dynamicAuthServices = services
                .Where(s => s.ImplementationType?.FullName?.Contains("DynamicAuthSchemeServiceInitializer") == true)
                .ToList();
            foreach (var service in dynamicAuthServices)
            {
                Console.Error.WriteLine($"[WebFactory] Removing: {service.ImplementationType?.FullName}");
                services.Remove(service);
            }

            // Replace IDistributionEventHubService with a no-op test implementation
            services.RemoveAll<IDistributionEventHubService>();
            services.AddSingleton<IDistributionEventHubService, TestDistributionEventHubService>();

            // Replace IEventHubControl with a no-op to prevent EventHubStartupService
            // from calling busControl.StartAsync() which tries to connect to RabbitMQ.
            // Note: Removing MassTransit hosted services above is not sufficient because
            // HostedInitializer (not a MassTransit service) runs EventHubStartupService
            // which starts the bus via IEventHubControl.
            services.RemoveAll<IEventHubControl>();
            services.AddSingleton<IEventHubControl, TestEventHubControl>();

            // Replace ITenantNotifications with default (non-RabbitMQ) implementation
            services.RemoveAll<ITenantNotifications>();
            services.AddSingleton<ITenantNotifications, DefaultTenantNotifications>();

            // AB#7776: the method host is hosted with the default configuration (role methods carry no secret). The test host
            // has no broker, so drop the bus side of the host (endpoints, announcement, heartbeat); registration, caller token
            // validation, the invoker and the handlers stay and are called directly.
            foreach (var descriptor in services
                         .Where(d => d.ImplementationType?.Name is "CkMethodHandlerStartupService"
                             or "CkMethodHandlerHeartbeatService").ToList())
            {
                services.Remove(descriptor);
            }

            // Test-host method deadline floor: REST calls that run a CK method wait at least 120 s instead of the CK
            // default of 15 s, so a busy machine cannot turn a correct call into METHOD_TIMEOUT / 504. Rationale and
            // where the real deadline is proven: TestHostMethodDeadlineFloor.
            TestHostMethodDeadlineFloor.Register(services);

            // AB#8341: tests permit the sibling pairs they arrange; every other pair is decided by the production policy,
            // the allow-list each source tenant keeps (AB#8345, empty = nobody).
            services.RemoveAll<IdentityServerPersistence.Services.SourceTenantGrants.ISourceTenantGrantPolicy>();
            services.AddSingleton(SourceTenantGrantPolicy);
            services.AddScoped<IdentityServerPersistence.Services.SourceTenantGrants.AllowListSourceTenantGrantPolicy>();
            services.AddScoped<IdentityServerPersistence.Services.SourceTenantGrants.ISourceTenantGrantPolicy>(sp =>
                SourceTenantGrantPolicy.Over(sp.GetRequiredService<
                    IdentityServerPersistence.Services.SourceTenantGrants.AllowListSourceTenantGrantPolicy>()));

            // AB#8997: tests arrange the lifecycle record (tenant_gen) per tenant; every other read and every write
            // goes to the production store.
            var lifecycleDescriptor = services.Last(d =>
                d.ServiceType == typeof(Meshmakers.Octo.Runtime.Contracts.MongoDb.TenantLifecycle.ITenantLifecycleStore));
            services.RemoveAll<Meshmakers.Octo.Runtime.Contracts.MongoDb.TenantLifecycle.ITenantLifecycleStore>();
            var lifecycleType = lifecycleDescriptor.ImplementationType ?? throw new InvalidOperationException(
                "ITenantLifecycleStore is expected as a type registration; adapt the AB#8997 test decorator.");
            services.AddSingleton(lifecycleType);
            services.AddSingleton<Meshmakers.Octo.Runtime.Contracts.MongoDb.TenantLifecycle.ITenantLifecycleStore>(sp =>
                TenantLifecycleStore.Over(
                    (Meshmakers.Octo.Runtime.Contracts.MongoDb.TenantLifecycle.ITenantLifecycleStore)
                    sp.GetRequiredService(lifecycleType)));

            // AB#8337: ASP.NET Core's RateLimitingMiddleware never disposes its limiter, whose heartbeat timer then roots
            // this host (and the fixtures of the test that started it) for the rest of the process. Registered last, so it
            // stops before the server; derived factories (WithWebHostBuilder) inherit it.
            services.AddHostedService<RateLimiterReleaser>();

            // Ends the host's TestHostTracker registration when the host's container is disposed (a factory
            // registration, so the container owns and disposes it), after it released NLog's static reference to it.
            services.AddSingleton(_ => new TestHostLifetimeMarker(ReleaseNLogServiceLocator));

            Console.Error.WriteLine("[WebFactory] ConfigureTestServices completed");
            Console.Error.Flush();
        });

        Console.Error.WriteLine("[WebFactory] ConfigureWebHost completed");
        Console.Error.Flush();
    }
}

/// <summary>
/// Test implementation of IDistributionEventHubService that does nothing.
/// This prevents the tests from trying to connect to RabbitMQ.
/// </summary>
internal class TestDistributionEventHubService : IDistributionEventHubService
{
    public Task PublishAsync<T>(T message, CancellationToken? cancellationToken = null) where T : class
    {
        // No-op for tests
        return Task.CompletedTask;
    }

    public Task<Task> SendAsync<T>(Uri address, T message, CancellationToken? cancellationToken = null) where T : class
    {
        // No-op for tests - return completed task wrapped in another completed task
        return Task.FromResult(Task.CompletedTask);
    }

    public Task ScheduleRecurringSendAsync<T>(T message, string destinationQueueAddress,
        RecurringSchedulingOptions recurringSchedulingOptions) where T : class
    {
        // No-op for tests
        return Task.CompletedTask;
    }

    public Task CancelScheduledRecurringSendAsync(string scheduleId, string scheduleGroup)
    {
        // No-op for tests
        return Task.CompletedTask;
    }

    public Task SendToExchangeAsync<T>(string exchangeName, string routingKey, T message,
        CancellationToken? cancellationToken = null) where T : class
    {
        // No-op for tests
        return Task.CompletedTask;
    }

    public Task<TResponse> GetCommandResponseAsync<TRequest, TResponse>(string commandAddress, TRequest request,
        CancellationToken cancellationToken = default, TimeSpan? timeout = default)
        where TRequest : class where TResponse : class
    {
        // No-op for tests
        throw new NotImplementedException("GetCommandResponseAsync is not supported in test stub");
    }
}

/// <summary>
/// Test implementation of IEventHubControl that does nothing.
/// This prevents EventHubStartupService from starting the MassTransit bus
/// which would try to connect to RabbitMQ.
/// </summary>
internal class TestEventHubControl : IEventHubControl
{
    public Task StartAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

    public EndpointHandle RegisterRoutedEventConsumer<TMessage>(string destinationAddress, Func<TMessage, Task> handler)
        where TMessage : class =>
        throw new NotSupportedException("Not available in tests");

    public EndpointHandle RegisterRoutedEventConsumer<TMessage>(Func<TMessage, Task> handler)
        where TMessage : class =>
        throw new NotSupportedException("Not available in tests");

    public EndpointHandle RegisterRoutedEventConsumer<TMessage>(string exchangeName, string routingKey,
        Func<TMessage, Task> handler) where TMessage : class =>
        throw new NotSupportedException("Not available in tests");

    public EndpointHandle RegisterCommandConsumer<TMessage>(string commandName, ExecuteCommandHandler<TMessage> handler)
        where TMessage : class =>
        throw new NotSupportedException("Not available in tests");
}
