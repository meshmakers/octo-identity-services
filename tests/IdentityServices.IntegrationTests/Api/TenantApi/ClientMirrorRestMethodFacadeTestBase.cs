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
///     The client mirror write endpoints of <c>ClientMirrorController</c> and <c>ClientAutoProvisionFlagController</c> are
///     facades of <c>Client.ProvisionMirrors</c>, <c>ProvisionMirrorInTenant</c>, <c>RotateMirrorSecret</c>,
///     <c>RemoveMirror</c> and <c>SetMirrorAutoProvision</c>. Real MongoDB, real identity host, real child tenants. These
///     tests prove that every endpoint runs its method in-process outside the request with one <c>Identity.Method</c> event
///     and nothing on the broker, that REST and the method leave the same mirror state in parent and child, that the
///     rotated secret is never logged, audited or traced, the cross-tenant rule (a child outside the caller's subtree is
///     refused and nothing is written there) and the abuse cases.
///     <para>
///         Memory: every test host is a full identity host, and every child tenant imports the whole system
///         CK model. The hosts are therefore built once per class and variant (<see cref="MirrorFacadeHosts" />) and
///         shared by the cases; the capture sinks they write to are shared with them and reset at the start of every
///         case. Every case drops the child tenants it created when it ends.
///     </para>
///     <para>
///         AB#9629: the cases are split by topic into <see cref="ClientMirrorRestMethodFacadeTests" />,
///         <see cref="ClientMirrorStaleRemovalFacadeTests" />, <see cref="ClientMirrorStaleRemovalRefusalFacadeTests" />,
///         <see cref="ClientMirrorOutOfSubtreeReconciliationFacadeTests" /> and
///         <see cref="ClientMirrorOutOfSubtreeAncestorAndMigrationFacadeTests" />, so they run in parallel (one class ran
///         21 min on one thread); this base holds the hosts, the sinks and the helpers they share.
///     </para>
/// </summary>
public abstract class ClientMirrorRestMethodFacadeTestBase : IntegrationTestBase, IAsyncLifetime
{
    protected const string TenantManagement = "TenantManagement";
    protected const string SecretManagement = "SecretManagement";
    protected const string ApiScope = "client-mirror-facade-api";

    protected readonly MirrorFacadeHosts _shared;
    protected readonly FacadeAuditCapture _audit;
    protected readonly RequestStateProbe _probe;
    protected readonly IDistributionEventHubService _eventHub;
    protected readonly ConcurrentQueue<(LogLevel Level, string Text)> _logs;
    protected readonly int _probeCallsAtStart;
    protected readonly int _probeViolationsAtStart;
    protected readonly ConcurrentQueue<string> _activityTags = new();
    protected readonly ActivityListener _activities;

    /// <summary>The child tenants this case created, in creation order, with the parent each was created under.</summary>
    protected readonly List<(string TenantId, string? ParentTenantId)> _createdTenants = [];

    protected ClientMirrorRestMethodFacadeTestBase(CustomWebApplicationFactory factory, MirrorFacadeHosts shared) : base(factory)
    {
        _shared = shared;
        _shared.BeginCase();
        _audit = shared.Audit;
        _probe = shared.Probe;
        _eventHub = shared.EventHub;
        _logs = shared.Logs;
        _probeCallsAtStart = _probe.Calls;
        _probeViolationsAtStart = _probe.Violations;
        _activities = new ActivityListener
        {
            ShouldListenTo = _ => true,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity =>
            {
                _activityTags.Enqueue(activity.DisplayName);
                foreach (var tag in activity.TagObjects)
                {
                    _activityTags.Enqueue($"{tag.Key}={tag.Value}");
                }
            }
        };
        ActivitySource.AddActivityListener(_activities);
    }

    public static TheoryData<bool> SwitchValues => new() { false, true };

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    /// <summary>
    ///     Drops the child tenants of this case, children before their parents, and removes the case's activity listener.
    ///     xUnit calls only this method on a class that is both disposable kinds, so everything is released here.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        try
        {
            var systemContext = Factory.Services.GetRequiredService<ISystemContext>();
            for (var i = _createdTenants.Count - 1; i >= 0; i--)
            {
                var (tenantId, parentTenantId) = _createdTenants[i];
                try
                {
                    ITenantContext parentContext = parentTenantId == null
                        ? systemContext
                        : await systemContext.GetChildTenantContextAsync(parentTenantId);
                    using var session = await parentContext.GetAdminSessionAsync();
                    session.StartTransaction();
                    await parentContext.DropChildTenantAsync(session, tenantId);
                    await session.CommitTransactionAsync();
                }
                catch (Exception ex)
                {
                    // Clean-up is best effort: a tenant left behind costs memory, never a result.
                    TestContext.Current.TestOutputHelper?.WriteLine(
                        $"Dropping child tenant '{tenantId}' failed: {ex.Message}");
                }
            }
        }
        finally
        {
            _activities.Dispose();
        }
    }


    /// <summary>
    ///     A provider tenant and a sibling outside its subtree, holding a mirror of the provider's flagged client and the
    ///     provider's tracking row: the state a child is left in when it leaves the subtree by a path the tenant move does
    ///     not guard.
    /// </summary>
    protected async Task<(string Provider, string Sibling, RtClient Client)> StaleMirrorAsync(
        string inheritedSecretHash = "inherited-hash")
    {
        var provider = await CreateChildTenantAsync();
        var sibling = await CreateChildTenantAsync();
        var client = await NewClientAsync(flagged: true, tenantId: provider);
        await RewriteSecretsAsync(provider, client, inheritedSecretHash);
        await InsertChildClientAsync(sibling, client.ClientId!, markedBy: provider, inheritedSecretHash);
        await InsertTrackingRowAsync(provider, client.ClientId!, sibling);
        return (provider, sibling, client);
    }

    protected async Task RewriteSecretsAsync(string tenantId, RtClient client, string secretHash)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        var stored = (await repo.GetRtEntityByRtIdAsync<RtClient>(session, client.RtId))!;
        stored.ClientSecrets = new AttributeRecordValueList<RtSecretRecord>
        {
            new RtSecretRecord { Type = ClientMirrorSecrets.SharedSecretType, Value = secretHash }
        };
        await repo.ReplaceOneRtEntityByIdAsync(session, stored.RtId, stored, stored.RtVersion);
    }

    protected async Task<RtClient> UpdateClientAsync(string tenantId, RtClient client, Action<RtClient> change)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        var stored = (await repo.GetRtEntityByRtIdAsync<RtClient>(session, client.RtId))!;
        change(stored);
        await repo.ReplaceOneRtEntityByIdAsync(session, stored.RtId, stored, stored.RtVersion);
        return (await repo.GetRtEntityByRtIdAsync<RtClient>(session, client.RtId))!;
    }

    protected async Task InsertChildClientAsync(string childTenantId, string clientId, string? markedBy,
        string secretHash = "inherited-hash")
    {
        var repo = await RepositoryAsync(childTenantId);
        var client = new RtClientBuilder().WithClientId(clientId).WithGrantTypes("client_credentials")
            .WithScopes(ApiScope).RequireClientSecret().RequirePkce(false).Build();
        client.ProvisionedByParentTenantId = markedBy;
        client.ClientSecrets = new AttributeRecordValueList<RtSecretRecord>
        {
            new RtSecretRecord { Type = ClientMirrorSecrets.SharedSecretType, Value = secretHash },
            ClientMirrorSecrets.CreateOwnSecretRecord(ClientMirrorSecrets.GenerateSecret())
        };
        using var session = await repo.GetSessionAsync();
        await repo.InsertOneRtEntityAsync(session, client);
    }

    /// <summary>A tracking row as an older identity wrote it: the tenant ids exactly as given.</summary>
    protected async Task InsertTrackingRowAsync(string parentTenantId, string clientId, string childTenantId,
        int secretHashVersion = 0)
    {
        var repo = await RepositoryAsync(parentTenantId);
        using var session = await repo.GetSessionAsync();
        await repo.InsertOneRtEntityAsync(session, new RtClientMirror
        {
            RtId = OctoObjectId.GenerateNewId(),
            ParentClientId = clientId,
            ParentTenantId = parentTenantId,
            ChildTenantId = childTenantId,
            ProvisionedAt = DateTime.UtcNow,
            SecretHashVersion = secretHashVersion
        });
    }

    protected async Task<List<RtClientMirror>> TrackingRowsAsync(string parentTenantId, string clientId)
    {
        var repo = await RepositoryAsync(parentTenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtClientMirror>(session, RtEntityQueryOptions.Create()
            .FieldFilter(nameof(RtClientMirror.ParentClientId), FieldFilterOperator.Equals, clientId))).Items.ToList();
    }

    protected async Task MigrateAsync(string tenantId)
    {
        var tenantContext = await Factory.Services.GetRequiredService<ISystemContext>().GetChildTenantContextAsync(tenantId);
        using var adminSession = await tenantContext.GetAdminSessionAsync();
        var result = await new ClientMirrorTenantIdMigration(NullLogger<ClientMirrorTenantIdMigration>.Instance)
            .MigrateAsync(adminSession, tenantContext);
        result.HasError.Should().BeFalse(result.ErrorText);
    }

    protected Task<CkMethodResponse> RemoveMirrorMethodAsync(WebApplicationFactory<Program> host, string provider,
        RtClient client, string childTenantId) =>
        DispatchAsync(host, Admin(provider), SystemIdentityCkIds.ClientRemoveMirrorMethodId, client.RtId.ToString(),
            new ClientRemoveMirrorParameters { ChildTenantId = childTenantId }, provider);

    #region Helpers

    protected CkMethodPrincipal Admin(string? tokenTenantId = null) =>
        new(Guid.NewGuid().ToString("N"), [TenantManagement, SecretManagement], ["octo_api"])
        {
            TokenTenantId = tokenTenantId ?? NormalizedSystemTenantId
        };

    /// <summary>
    ///     An isolated parent: a child tenant of the system tenant with one child of its own and a flagged client inserted
    ///     after both (a new tenant mirrors the flagged clients of its parent at setup). The tests that prove "nothing was
    ///     written" run there, so the backfill of another test (which reaches the system tenant's flagged clients) cannot
    ///     provision this client.
    /// </summary>
    protected async Task<(string Parent, string Child, RtClient Client)> IsolatedParentAsync()
    {
        var parent = await CreateChildTenantAsync();
        var child = await CreateChildTenantAsync(parent);
        var client = await NewClientAsync(flagged: true, tenantId: parent);
        return (parent, child, client);
    }

    protected static List<string?> OwnSecretValues(RtClient? mirror) =>
        mirror?.ClientSecrets?.Where(ClientMirrorSecrets.IsOwnSecret).Select(s => s.Value).ToList() ?? [];

    protected string MirrorsUrl(RtClient client, string path, string? tenantId = null) =>
        TenantApiUrl($"clients/{client.ClientId}/mirrors/{path}", tenantId);

    protected string MirrorFlagUrl(RtClient client) => TenantApiUrl($"clients/{client.ClientId}/autoProvisionInChildTenants");

    protected async Task ProvisionAsync(WebApplicationFactory<Program> host, RtClient client, string child)
    {
        var provisioned = await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
            client.RtId.ToString(), new ClientProvisionMirrorInTenantParameters { ChildTenantId = child });
        provisioned.Success.Should().BeTrue(provisioned.Error?.Code);
    }

    /// <summary>
    ///     The test host of one configuration variant, built once per class (<see cref="MirrorFacadeHosts" />) and shared by
    ///     every case that asks for the same variant.
    /// </summary>
    protected WebApplicationFactory<Program> Host(bool enablePasswordMethods, bool enforceTenantGate = false,
        bool enforceSecretManagement = false, bool denyAllReads = false, bool roleEnforcementWarn = false)
    {
        var key = $"{enablePasswordMethods}|{enforceTenantGate}|{enforceSecretManagement}|{denyAllReads}|{roleEnforcementWarn}";
        return _shared.GetOrAdd(key, () => BuildHost(Factory, _shared, enablePasswordMethods, enforceTenantGate,
            enforceSecretManagement, denyAllReads ? FacadeDataPolicy.DenyAllReads() : null, roleEnforcementWarn));
    }

    protected static WebApplicationFactory<Program> BuildHost(CustomWebApplicationFactory factory, MirrorFacadeHosts shared,
        bool enablePasswordMethods, bool enforceTenantGate, bool enforceSecretManagement,
        IRtDataPermissionEvaluator? evaluator, bool roleEnforcementWarn)
    {
        return factory.WithWebHostBuilder(b =>
        {
            if (roleEnforcementWarn)
            {
                b.UseSetting("IdentityApiAuthorization:RoleEnforcement", "Warn");
            }

            b.UseSetting("Methods:Identity:EnablePasswordMethods", enablePasswordMethods ? "true" : "false");
            if (enforceTenantGate)
            {
                b.UseSetting("TenantAuthorization:UserTokenEnforcement", "Enforce");
            }

            if (enforceSecretManagement)
            {
                b.UseSetting("IdentityApiAuthorization:SecretManagementRoleEnforcement", "Enforce");
            }

            b.ConfigureTestServices(services =>
            {
                // The test host has no broker: drop the bus side of the method host (announcement, heartbeat).
                foreach (var descriptor in services
                             .Where(d => d.ImplementationType?.Name is "CkMethodHandlerStartupService"
                                 or "CkMethodHandlerHeartbeatService").ToList())
                {
                    services.Remove(descriptor);
                }

                services.AddSingleton(shared.Audit.Events);
                services.RemoveAll<IDistributionEventHubService>();
                services.AddSingleton(shared.EventHub);
                services.AddSingleton<ICkInProcessAmbientStateProbe>(shared.Probe);
                services.AddSingleton<IStartupFilter, MarkRequestsStartupFilter>();
                services.AddLogging(l => l.AddProvider(new LevelCapture(shared.Logs)));
                if (evaluator != null)
                {
                    services.AddSingleton(evaluator);
                }
            });
        });
    }

    /// <summary>The method as the GraphQL gateway reaches it: the dispatcher of the identity host, caller in scope.</summary>
    protected async Task<CkMethodResponse> DispatchAsync(WebApplicationFactory<Program> host, CkMethodPrincipal caller,
        string methodId, string targetRtId, object parameters, string? tenantId = null)
    {
        var request = new CkMethodRequest(tenantId ?? NormalizedSystemTenantId)
        {
            InvocationId = Guid.NewGuid(),
            MethodId = methodId,
            CkTypeId = IdentityMethodFacade.ClientCkTypeId,
            TargetRtId = targetRtId,
            ParametersJson = JsonSerializer.Serialize(parameters, parameters.GetType(), CkMethodJson.Options),
            DeadlineUtc = DateTime.UtcNow.AddSeconds(60)
        };
        using (CkMethodPrincipalScope.Begin(caller))
        {
            return await host.Services.GetRequiredService<ICkMethodDispatcher>()
                .InvokeAsync(request, TestContext.Current.CancellationToken);
        }
    }

    protected async Task<RtClient> NewClientAsync(bool flagged, string? tenantId = null)
    {
        var repo = await RepositoryAsync(tenantId ?? NormalizedSystemTenantId);
        await EnsureApiScopeAsync(repo);
        var builder = new RtClientBuilder().WithClientId($"mf-{Guid.NewGuid():N}")
            .WithGrantTypes("client_credentials").WithScopes(ApiScope).RequireClientSecret().RequirePkce(false);
        if (flagged)
        {
            builder.WithAutoProvisionInChildTenants();
        }

        // Inserted through the repository, not the client store: the store's hook would mirror a flagged client into every
        // child tenant at once, and these tests decide when a mirror is provisioned.
        var client = builder.Build();
        using var session = await repo.GetSessionAsync();
        await repo.InsertOneRtEntityAsync(session, client);
        return client;
    }

    protected async Task<RtClient> LoadAsync(RtClient client, string? tenantId = null)
    {
        var repo = await RepositoryAsync(tenantId ?? NormalizedSystemTenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntityByRtIdAsync<RtClient>(session, client.RtId))!;
    }

    protected static async Task EnsureApiScopeAsync(ITenantRepository repo)
    {
        using var session = await repo.GetSessionAsync();
        var existing = await repo.GetRtEntitiesByTypeAsync<RtApiScope>(session, RtEntityQueryOptions.Create()
            .FieldFilter(nameof(RtApiScope.Name), FieldFilterOperator.Equals, ApiScope));
        if (existing.Items.Any())
        {
            return;
        }

        await repo.InsertOneRtEntityAsync(session, new RtApiScope
        {
            RtId = OctoObjectId.GenerateNewId(),
            Name = ApiScope,
            DisplayName = "Client mirror facade API",
            Enabled = true,
            ShowInDiscoveryDocument = true
        });
    }

    /// <summary>
    ///     AB#9629: the plain child of the system tenant the tests of this class share; a test provisions its client into it
    ///     over the REST facade or the method, as production does. It is not dropped at the end of a test and collects the
    ///     mirrors of other tests' clients (their provisioning and backfills), so an assertion on it reads only the test's
    ///     own client id, never the whole tenant. Every other test
    ///     keeps its own tenants: they arrange a tenant topology (isolated parents, providers, siblings, stale children) and
    ///     prove that nothing was written there, which another test's backfill into the children of the system tenant would
    ///     break in a shared tenant.
    /// </summary>
    protected Task<string> SharedChildAsync()
        => Factory.GetOrCreateSharedAsync("mirror-facade-child", () => CreateChildTenantAsync(dropAtTheEnd: false));

    /// <summary>A new child tenant of the system tenant, or of <paramref name="parentTenantId" />.</summary>
    protected async Task<string> CreateChildTenantAsync(string? parentTenantId = null, bool dropAtTheEnd = true)
    {
        var childTenantId = $"mfac{Guid.NewGuid():N}"[..20];
        var systemContext = Factory.Services.GetRequiredService<ISystemContext>();
        if (parentTenantId == null)
        {
            using var session = await systemContext.GetAdminSessionAsync();
            session.StartTransaction();
            await systemContext.CreateChildTenantAsync(session, childTenantId, childTenantId);
            await session.CommitTransactionAsync();
        }
        else
        {
            var parentContext = await systemContext.GetChildTenantContextAsync(parentTenantId);
            using var session = await parentContext.GetAdminSessionAsync();
            session.StartTransaction();
            await parentContext.CreateChildTenantAsync(session, childTenantId, childTenantId);
            await session.CommitTransactionAsync();
        }

        if (dropAtTheEnd)
        {
            _createdTenants.Add((childTenantId, parentTenantId));
        }

        using (var scope = CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDefaultConfigurationCreatorService>()
                .SetupAsync(childTenantId);
        }

        await EnsureApiScopeAsync(await RepositoryAsync(childTenantId));
        await WaitUntilRegistryKnowsAsync(childTenantId);
        return childTenantId;
    }

    protected async Task WaitUntilRegistryKnowsAsync(string tenantId)
    {
        var deadline = DateTimeOffset.UtcNow + TenantRegistry.MissRefreshInterval + TimeSpan.FromSeconds(10);
        while (DateTimeOffset.UtcNow < deadline)
        {
            using var scope = CreateScope();
            if (await scope.ServiceProvider.IsTenantKnownAsync(tenantId))
            {
                return;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(500), TestContext.Current.CancellationToken);
        }

        throw new TimeoutException($"Tenant '{tenantId}' did not appear in the registry.");
    }

    protected async Task<ITenantRepository> RepositoryAsync(string tenantId) =>
        (await Factory.Services.GetRequiredService<ISystemContext>().TryFindTenantRepositoryAsync(tenantId))!;

    protected async Task<RtClient?> FindMirrorAsync(string childTenantId, string clientId)
    {
        var repo = await RepositoryAsync(childTenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtClient>(session, RtEntityQueryOptions.Create()
            .FieldFilter(nameof(RtClient.ClientId), FieldFilterOperator.Equals, clientId))).Items.SingleOrDefault();
    }

    protected async Task<RtClientMirror?> GetTrackingRowAsync(string clientId, string childTenantId,
        string? parentTenantId = null)
    {
        var repo = await RepositoryAsync(parentTenantId ?? NormalizedSystemTenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtClientMirror>(session, RtEntityQueryOptions.Create()
                .FieldFilter(nameof(RtClientMirror.ParentClientId), FieldFilterOperator.Equals, clientId)
                .FieldFilter(nameof(RtClientMirror.ChildTenantId), FieldFilterOperator.Equals, childTenantId)))
            .Items.SingleOrDefault();
    }

    protected static async Task<HttpStatusCode> RequestTokenAsync(WebApplicationFactory<Program> host, string tenantId,
        string clientId, string secret, CancellationToken ct)
    {
        using var http = host.CreateClient();
        var response = await http.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["client_secret"] = secret,
            ["scope"] = ApiScope,
            ["acr_values"] = $"tenant:{tenantId}"
        }), ct);
        return response.StatusCode;
    }

    protected void AssertNothingReachedTheBroker() =>
        _eventHub.ReceivedCalls().Where(c => c.GetArguments().Any(a => a is CkMethodRequest)).Should()
            .BeEmpty("the mirror methods run in-process; no method request is sent or published");

    /// <summary>The issued mirror secret (clear text and hash) is in no log line, no audit event and no trace tag.</summary>
    protected void AssertSecretNowhere(string secret)
    {
        var hash = OctoSecretHasher.HashSecret(secret);
        _logs.Should().NotContain(l => l.Text.Contains(secret, StringComparison.Ordinal), "logs");
        _logs.Where(l => l.Level >= LogLevel.Information).Should()
            .NotContain(l => l.Text.Contains(hash, StringComparison.Ordinal), "no hash at Information or above");
        _audit.All.SelectMany(e => e.Values).Should()
            .NotContain(v => v.Contains(secret, StringComparison.Ordinal) || v.Contains(hash, StringComparison.Ordinal),
                "audit");
        _activityTags.Should().NotContain(t => t.Contains(secret, StringComparison.Ordinal), "traces");
    }

    /// <summary>
    ///     The test hosts of the class, one per configuration variant, built on first use and disposed with the class
    ///     (a host per case ran the CI agent out of memory). The capture sinks the hosts write to live here too;
    ///     <see cref="BeginCase" /> resets them, so every case asserts only what happened during the case.
    /// </summary>
    public sealed class MirrorFacadeHosts : IDisposable
    {
        private readonly Dictionary<string, WebApplicationFactory<Program>> _hosts = new(StringComparer.Ordinal);

        internal FacadeAuditCapture Audit { get; } = new();

        internal RequestStateProbe Probe { get; } = new();

        internal IDistributionEventHubService EventHub { get; } = Substitute.For<IDistributionEventHubService>();

        internal ConcurrentQueue<(LogLevel Level, string Text)> Logs { get; } = new();

        /// <summary>
        ///     Clears what an earlier case left in the sinks. The audit events stay: every case asserts them for its own
        ///     new client, and the secret check over all of them only gets stricter. The probe counts on; a case compares
        ///     its counts with those at its start.
        /// </summary>
        internal void BeginCase()
        {
            EventHub.ClearReceivedCalls();
            Logs.Clear();
        }

        internal WebApplicationFactory<Program> GetOrAdd(string key, Func<WebApplicationFactory<Program>> create)
        {
            lock (_hosts)
            {
                if (!_hosts.TryGetValue(key, out var host))
                {
                    host = create();
                    _hosts.Add(key, host);
                }

                return host;
            }
        }

        public void Dispose()
        {
            lock (_hosts)
            {
                foreach (var host in _hosts.Values)
                {
                    host.Dispose();
                }

                _hosts.Clear();
            }
        }
    }

    protected sealed class LevelCapture(ConcurrentQueue<(LogLevel Level, string Text)> sink) : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) => new Logger(sink);

        public void Dispose()
        {
        }

        private sealed class Logger(ConcurrentQueue<(LogLevel Level, string Text)> sink) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                sink.Enqueue((logLevel, formatter(state, exception) + " " + exception));
                if (state is IEnumerable<KeyValuePair<string, object?>> values)
                {
                    foreach (var value in values)
                    {
                        sink.Enqueue((logLevel, $"{value.Key}={value.Value}"));
                    }
                }
            }
        }
    }

    #endregion
}
