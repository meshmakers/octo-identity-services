using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.Services.ClientGrants;
using IdentityServerPersistence.SystemStores;
using IdentityServices.IntegrationTests.Infrastructure;
using Meshmakers.Octo.Backend.IdentityServices.Methods;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Methods;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Meshmakers.Octo.Services.Methods;
using Meshmakers.Octo.Services.Methods.Authorization;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using MongoDB.Bson;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Configuration;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.Methods;

/// <summary>
///     AB#8019: a secret removed (or added, or expired) in the parent tenant reaches every child-tenant mirror through the
///     periodic reconciliation even when the immediate mirror sync after the write failed. Real MongoDB, real child tenant,
///     the real <c>Client.AddSecret</c> / <c>Client.RemoveSecret</c> handlers and the real token endpoint. The failure is
///     injected by a decorator of <see cref="IClientMirrorProvisioningService" /> whose <c>SyncMirrorsForClientAsync</c>
///     throws (child database unreachable); everything else, including the reconciliation, is the production service.
///     AB#9629: the tests share one child tenant (<see cref="SharedChildWithMirrorsAsync" />); a test whose name says
///     "FromTheChildSetup" keeps the original path, and a test that changes the whole child tenant keeps its own.
/// </summary>
public class ClientMirrorReconciliationTests : IntegrationTestBase, IDisposable
{
    private const string ApiScope = "client-mirror-reconcile-api";
    private static readonly string[] TenantAdminRoles = ["TenantManagement"];

    private readonly WebApplicationFactory<Program> _enabled;
    private readonly WebApplicationFactory<Program> _syncFails;
    private readonly CapturingLoggerProvider _logs;

    public ClientMirrorReconciliationTests(CustomWebApplicationFactory factory) : base(factory)
    {
        // AB#9629 (L3): one host per configuration for the class (the second one also fails the mirror sync); the log
        // they are built with is shared and reset per test.
        _logs = factory.GetOrCreateShared("logs", () => new CapturingLoggerProvider());
        _logs.Messages.Clear();
        _enabled = factory.SharedWithWebHostBuilder("enabled", ConfigureEnabled);
        _syncFails = factory.SharedWithWebHostBuilder("syncFails", b =>
        {
            ConfigureEnabled(b);
            b.ConfigureTestServices(services =>
            {
                services.RemoveAll<IClientMirrorProvisioningService>();
                services.AddScoped<IClientMirrorProvisioningService>(sp =>
                    new FailingSyncMirrorService(ActivatorUtilities.CreateInstance<ClientMirrorProvisioningService>(sp)));
            });
        });
    }

    private void ConfigureEnabled(Microsoft.AspNetCore.Hosting.IWebHostBuilder b)
    {
        b.UseSetting("Methods:Identity:EnablePasswordMethods", "true");
        b.ConfigureTestServices(services =>
        {
            // The test host has no broker: drop the bus side of the method host.
            foreach (var descriptor in services
                         .Where(d => d.ImplementationType?.Name is "CkMethodHandlerStartupService"
                             or "CkMethodHandlerHeartbeatService").ToList())
            {
                services.Remove(descriptor);
            }

            services.AddLogging(l => l.AddProvider(_logs));
        });
    }

    /// <summary>
    ///     The two hosts are shared by the class (AB#9629) and end with its factory: two hosts per class instead of two per
    ///     test (every host holds file watchers; ten tests with two hosts each once exhausted the inotify limit of 128).
    /// </summary>
    public void Dispose()
    {
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task RemovedSecret_OfAMirrorFromTheChildSetup_WhenTheMirrorSyncFails_StaysValidInTheChild_UntilTheJobRuns()
    {
        var ct = TestContext.Current.CancellationToken;
        var client = await CreateFlaggedClientAsync();
        var secret = (await AddAsync(client, ct)).Value!.Value!;
        // AB#9629: own tenant - the original path: the client exists before the child, the child's setup creates the mirror.
        var child = await CreateChildTenantAsync();
        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.OK,
            "the mirror carries the parent's secret");
        using var reconciled = CaptureReconciledMetric();

        var removed = await RemoveAsync(client, secret, ct, _syncFails);

        removed.IsSuccess.Should().BeTrue("the parent write committed; the mirror sync is best effort");
        (await RequestTokenAsync(NormalizedSystemTenantId, client.ClientId, secret, ct)).Should()
            .Be(HttpStatusCode.Unauthorized);
        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.OK,
            "the failed sync left the removed secret in the mirror (the gap of AB#8019)");

        var result = await RunJobAsync(ct);

        result.MirrorsRepaired.Should().BeGreaterThanOrEqualTo(1);
        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.Unauthorized,
            "the job removed the secret from the mirror");
        var mirror = await GetMirrorAsync(child, client.ClientId);
        mirror.ClientSecrets.Should().NotContain(s => s.Value == Sha256Base64(secret));
        mirror.ClientSecrets.Should().ContainSingle(s => ClientMirrorSecrets.IsOwnSecret(s),
            "the mirror's own secret survives the repair");
        (await GetTrackingRowAsync(client.ClientId, child))!.SecretHashVersion.Should().BeGreaterThan(0);
        reconciled.Measurements.Should().Contain(m => m.Outcome == "repaired" && m.Value >= 1);
        _logs.Messages.Should().NotContain(m => m.Text.Contains(secret), "no secret value in any log line");
        _logs.Messages.Where(m => m.Level >= LogLevel.Information).Should()
            .NotContain(m => m.Text.Contains(Sha256Base64(secret)), "no secret hash in a log line at Information or above");
    }

    [Fact]
    public async Task AddedSecret_WhenTheMirrorSyncFails_ReachesTheChildAfterTheJob()
    {
        var ct = TestContext.Current.CancellationToken;
        var client = await CreateFlaggedClientAsync();
        var child = await SharedChildWithMirrorsAsync();

        var secret = (await AddAsync(client, ct, _syncFails)).Value!.Value!;

        (await RequestTokenAsync(NormalizedSystemTenantId, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.OK);
        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.Unauthorized,
            "the failed sync did not copy the new secret");

        await RunJobAsync(ct);

        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task ExpiredParentSecret_IsExpiredInTheMirrorToo_AfterTheJob()
    {
        var ct = TestContext.Current.CancellationToken;
        var client = await CreateFlaggedClientAsync();
        var secret = (await AddAsync(client, ct)).Value!.Value!;
        var child = await SharedChildWithMirrorsAsync();
        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.OK);

        // An expiry written without a mirror sync (the stores sync only after their own writes).
        var parentRepo = await RepositoryAsync(NormalizedSystemTenantId);
        using (var session = await parentRepo.GetSessionAsync())
        {
            var stored = (await parentRepo.GetRtEntitiesByTypeAsync<RtClient>(session, ByClientId(client.ClientId)))
                .Items.Single();
            var record = stored.ClientSecrets[0];
            record.ExpirationDateTime = DateTime.UtcNow.AddMinutes(-1);
            stored.ClientSecrets[0] = record;
            await parentRepo.ReplaceOneRtEntityByIdAsync(session, stored.RtId, stored);
        }

        (await RequestTokenAsync(NormalizedSystemTenantId, client.ClientId, secret, ct)).Should()
            .Be(HttpStatusCode.Unauthorized);

        await RunJobAsync(ct);

        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.Unauthorized,
            "the mirror copies the expiry, so an expired parent secret is expired in the child too");
        (await GetMirrorAsync(child, client.ClientId)).ClientSecrets.Should()
            .Contain(s => s.Value == Sha256Base64(secret) && s.ExpirationDateTime != null);
    }

    [Fact]
    public async Task MirrorInSync_IsNotWritten()
    {
        var ct = TestContext.Current.CancellationToken;
        var client = await CreateFlaggedClientAsync(b => b.WithRedirectUris("https://app.example/cb")
            .WithPostLogoutRedirectUris("https://app.example/").WithCorsOrigins("https://app.example")
            .WithAccessTokenLifetime(1234).WithAllowOfflineAccess().WithFrontChannelLogoutUri("https://app.example/fc"));
        await AddAsync(client, ct);
        var child = await SharedChildWithMirrorsAsync();
        await RunJobAsync(ct);
        var before = await GetMirrorAsync(child, client.ClientId);
        var rowBefore = (await GetTrackingRowAsync(client.ClientId, child))!.SecretHashVersion;

        await RunJobAsync(ct);

        var after = await GetMirrorAsync(child, client.ClientId);
        after.RtVersion.Should().Be(before.RtVersion, "a mirror in sync is not rewritten");
        (await GetTrackingRowAsync(client.ClientId, child))!.SecretHashVersion.Should().Be(rowBefore);
    }

    [Fact]
    public async Task DeletedParentClient_WhoseMirrorCleanupFailed_LosesItsMirror_ThroughTheJob()
    {
        var ct = TestContext.Current.CancellationToken;
        var client = await CreateFlaggedClientAsync();
        var secret = (await AddAsync(client, ct)).Value!.Value!;
        var child = await SharedChildWithMirrorsAsync();
        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.OK);

        // The parent client is gone, its mirror cleanup never ran.
        var parentRepo = await RepositoryAsync(NormalizedSystemTenantId);
        using (var session = await parentRepo.GetSessionAsync())
        {
            await parentRepo.DeleteOneRtEntityByRtIdAsync<RtClient>(session, client.RtId, DeleteOptions.Erase);
        }

        (await RunJobAsync(ct)).MirrorsSkipped.Should().BeGreaterThanOrEqualTo(1, "a missing parent gets one grace pass");
        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.OK,
            "the mirror survives the grace pass");

        var result = await RunJobAsync(ct);

        result.MirrorsRemoved.Should().BeGreaterThanOrEqualTo(1);
        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.Unauthorized);
        (await FindMirrorAsync(child, client.ClientId)).Should().BeNull();
        (await GetTrackingRowAsync(client.ClientId, child)).Should().BeNull();
    }

    [Fact]
    public async Task ParallelPasses_OnTwoReplicas_ConvergeOnTheSameState_WithoutADuplicateMirror()
    {
        var ct = TestContext.Current.CancellationToken;
        var client = await CreateFlaggedClientAsync();
        var secret = (await AddAsync(client, ct)).Value!.Value!;
        var child = await SharedChildWithMirrorsAsync();
        await RemoveAsync(client, secret, ct, _syncFails);

        // Two scopes = two replicas working on the same databases at the same time.
        var passes = await Task.WhenAll(RunJobAsync(ct), RunJobAsync(ct));

        passes.Should().OnlyContain(p => p.MirrorsFailed == 0);
        var clients = await ChildClientsAsync(child, client.ClientId);
        clients.Should().ContainSingle("a concurrent repair never duplicates the mirror");
        clients[0].ClientSecrets.Should().NotContain(s => s.Value == Sha256Base64(secret));
        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task MirrorSecretRotation_BetweenTheJobsParentReadAndItsWrite_IsNotOverwritten()
    {
        var ct = TestContext.Current.CancellationToken;
        var client = await CreateFlaggedClientAsync();
        await AddAsync(client, ct);
        var child = await SharedChildWithMirrorsAsync();
        var ownBefore = await RotateMirrorSecretAsync(client.ClientId, child);
        (await RequestTokenAsync(child, client.ClientId, ownBefore, ct)).Should().Be(HttpStatusCode.OK);
        // The job has something to repair: a parent secret whose copy failed.
        var added = (await AddAsync(client, ct, _syncFails)).Value!.Value!;
        string? ownAfter = null;

        await RunJobWithHooksAsync(ct, beforeWrite: async (clientId, childTenantId) =>
        {
            if (clientId == client.ClientId && ownAfter == null)
            {
                ownAfter = await RotateMirrorSecretAsync(client.ClientId, child);
            }
        });

        ownAfter.Should().NotBeNull("the rotation ran between the job's reads and its write");
        (await RequestTokenAsync(child, client.ClientId, ownAfter!, ct)).Should().Be(HttpStatusCode.OK,
            "the rotated own secret survives the job");
        (await RequestTokenAsync(child, client.ClientId, ownBefore, ct)).Should().Be(HttpStatusCode.Unauthorized,
            "the job never writes the previous own secret back");
        (await RequestTokenAsync(child, client.ClientId, added, ct)).Should().Be(HttpStatusCode.OK,
            "the job still converged the mirror on its retry");
    }

    [Fact]
    public async Task ImmediateSync_BetweenTheJobsParentReadAndItsWrite_TheRemovedSecretDoesNotComeBack()
    {
        var ct = TestContext.Current.CancellationToken;
        var client = await CreateFlaggedClientAsync();
        var removed = (await AddAsync(client, ct)).Value!.Value!;
        var child = await SharedChildWithMirrorsAsync();
        var added = (await AddAsync(client, ct, _syncFails)).Value!.Value!;
        var fired = false;

        await RunJobWithHooksAsync(ct, beforeWrite: async (clientId, childTenantId) =>
        {
            if (clientId == client.ClientId && !fired)
            {
                fired = true;
                (await RemoveAsync(client, removed, ct, _enabled)).IsSuccess.Should().BeTrue();
            }
        });

        fired.Should().BeTrue();
        (await RequestTokenAsync(child, client.ClientId, removed, ct)).Should().Be(HttpStatusCode.Unauthorized,
            "the job's stale write lost against the newer sync");
        (await RequestTokenAsync(child, client.ClientId, added, ct)).Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task MissingMirror_WhoseRowIsRemovedBeforeTheInsert_LeavesNoUntrackedMirror()
    {
        var ct = TestContext.Current.CancellationToken;
        var client = await CreateFlaggedClientAsync();
        var secret = (await AddAsync(client, ct)).Value!.Value!;
        var child = await SharedChildWithMirrorsAsync();
        await EraseChildClientsAsync(child, client.ClientId);
        var fired = false;

        await RunJobWithHooksAsync(ct, beforeInsert: async clientId =>
        {
            if (clientId == client.ClientId && !fired)
            {
                fired = true;
                using var scope = _enabled.Services.CreateScope();
                (await scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>()
                    .RemoveMirrorAsync(NormalizedSystemTenantId, client.ClientId, child)).Should().BeTrue();
            }
        });

        fired.Should().BeTrue();
        (await ChildClientsAsync(child, client.ClientId)).Should().BeEmpty("the job withdrew its insert");
        (await GetTrackingRowAsync(client.ClientId, child)).Should().BeNull();
        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.Unauthorized);
    }

    /// <summary>
    ///     AB#8281 — a token request with a wrong secret must be answered 401, never 500, also while the MongoDB user of
    ///     the child tenant's database is missing and being re-created (AB#8177 healing). While the database cannot be
    ///     read the defined answer is 503 temporarily_unavailable (the secret cannot be checked); once the healer has
    ///     re-created the user and dropped the stale clients, the same request is 401 and the right secret works again.
    /// </summary>
    [Fact]
    public async Task WrongSecret_WhileTheChildDatabaseUserIsHealed_IsNever500_AndEndsAs401()
    {
        var ct = TestContext.Current.CancellationToken;
        var client = await CreateFlaggedClientAsync();
        var secret = (await AddAsync(client, ct)).Value!.Value!;
        // AB#9629: own tenant - the test drops the MongoDB user of the child's database.
        var child = await CreateChildTenantAsync();
        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.OK);

        // The user vanishes under the running tenant; connections already open stay authenticated, so drop the
        // token host's cached clients as a restart would: the next request has to authenticate again.
        await DropTenantDatabaseUserAsync(child, ct);
        await _enabled.Services.GetRequiredService<ISystemContext>()
            .InvalidateTenantRepositoryClientsAsync(child, child, ct);

        var answers = new List<HttpStatusCode>();
        var deadline = DateTimeOffset.UtcNow + TimeSpan.FromMinutes(2);
        while (DateTimeOffset.UtcNow < deadline)
        {
            var status = await RequestTokenAsync(child, client.ClientId, "not-the-secret", ct);
            answers.Add(status);
            if (status == HttpStatusCode.Unauthorized)
            {
                break;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(500), ct);
        }

        answers.Should().OnlyContain(s => s == HttpStatusCode.Unauthorized || s == HttpStatusCode.ServiceUnavailable,
            "a wrong secret is 401, a tenant database that cannot be read yet is 503 - never an unhandled 500");
        answers.Should().Contain(HttpStatusCode.ServiceUnavailable,
            "the first request after the user vanished runs into the authentication failure that starts the healing");
        answers[^1].Should().Be(HttpStatusCode.Unauthorized, "the healer re-created the user");
        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.OK,
            "the right secret works again after the healing");
    }

    [Fact]
    public async Task MissingMirror_TwoParallelPasses_RecreateExactlyOneMirror()
    {
        var ct = TestContext.Current.CancellationToken;
        var client = await CreateFlaggedClientAsync();
        var secret = (await AddAsync(client, ct)).Value!.Value!;
        var child = await SharedChildWithMirrorsAsync();
        await EraseChildClientsAsync(child, client.ClientId);

        await Task.WhenAll(RunJobAsync(ct), RunJobAsync(ct));

        (await ChildClientsAsync(child, client.ClientId)).Should().ContainSingle();
        (await GetTrackingRowAsync(client.ClientId, child)).Should().NotBeNull();
        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.OK);
    }

    // ------------------------------------------------------------------------------------------------------------------
    // AB#8054: every writer of a mirror writes with the version it read, so a write between the job's reads and its own
    // write makes the job's version check fail and the job re-reads (the hook runs once per parent read). With an
    // unversioned writer the write did not advance rtVersion, the job's stale write passed and the hook ran once.
    // ------------------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task ClientPutInTheChild_BetweenTheJobsReadsAndItsWrite_IsSeenByTheJobsVersionCheck()
    {
        var ct = TestContext.Current.CancellationToken;
        var client = await CreateFlaggedClientAsync();
        var child = await SharedChildWithMirrorsAsync();
        var added = (await AddAsync(client, ct, _syncFails)).Value!.Value!;
        var parentReads = 0;
        HttpStatusCode? putStatus = null;

        await RunJobWithHooksAsync(ct, beforeWrite: async (clientId, childTenantId) =>
        {
            // Only the row of this test's child: another host's start-up provisioning may have mirrored the client
            // into other child tenants of the shared database.
            if (clientId != client.ClientId || childTenantId != child)
            {
                return;
            }

            if (++parentReads == 1)
            {
                using var http = _enabled.CreateClient();
                http.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
                    "Bearer", "test-token");
                var response = await http.PutAsync($"/{child}/v1/clients/{client.ClientId}",
                    System.Net.Http.Json.JsonContent.Create(new { clientId = client.ClientId, clientName = "edited in the child" }),
                    ct);
                putStatus = response.StatusCode;
            }
        });

        putStatus.Should().Be(HttpStatusCode.OK, "the full client PUT in the child tenant is a versioned write");
        parentReads.Should().Be(2, "the PUT advanced rtVersion, so the job's write failed its version check and it re-read");
        var mirror = await GetMirrorAsync(child, client.ClientId);
        mirror.ClientName.Should().Be(client.ClientName, "the mirror follows its parent (derived data)");
        (await RequestTokenAsync(child, client.ClientId, added, ct)).Should().Be(HttpStatusCode.OK,
            "the job still converged the mirror on its retry");
    }

    [Fact]
    public async Task OctoCliGrantStep_BetweenTheJobsReadsAndItsWrite_IsSeenByTheJobsVersionCheck()
    {
        var ct = TestContext.Current.CancellationToken;
        // The grant step only touches clients called octo-cli. The web factory seeds none, and this collection runs its
        // classes one after the other, so the system-tenant client exists only during this test.
        var client = await CreateFlaggedClientAsync(b => b.WithClientId(OctoCliTokenExchangeGrant.ClientId)
            .WithGrantTypes("client_credentials", OctoCliTokenExchangeGrant.TokenExchangeGrantType));
        try
        {
            // AB#9629: own tenant - the test deletes the child's octo-cli grant marker, a configuration of the whole tenant.
            var child = await CreateChildTenantAsync();
            var childContext = (await Factory.Services.GetRequiredService<ISystemContext>()
                .TryFindTenantContextAsync(child))!;
            // The state of a tenant provisioned before the grant step: the mirror lacks the grant, no marker.
            var childRepo = await RepositoryAsync(child);
            using (var session = await childRepo.GetSessionAsync())
            {
                var mirror = await GetMirrorAsync(child, client.ClientId);
                mirror.AllowedGrantTypes = new AttributeStringValueList(new List<string> { "client_credentials" });
                await childRepo.ReplaceOneRtEntityByIdAsync(session, mirror.RtId, mirror, mirror.RtVersion);
            }

            using (var admin = await childContext.GetAdminSessionAsync())
            {
                await childContext.DeleteConfigurationAsync(admin, IdentityServerPersistence.IdentityServiceConstants
                    .OctoCliTokenExchangeGrantKey);
            }

            var parentReads = 0;
            OctoCliTokenExchangeGrantResult? grant = null;

            await RunJobWithHooksAsync(ct, beforeWrite: async (clientId, childTenantId) =>
            {
                if (clientId == client.ClientId && childTenantId == child && ++parentReads == 1)
                {
                    grant = await OctoCliTokenExchangeGrant.EnsureAsync(childContext,
                        Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance);
                }
            });

            grant!.Status.Should().Be(OctoCliTokenExchangeGrantStatus.Added);
            parentReads.Should().Be(2, "the grant step advanced rtVersion, so the job re-read before writing");
            (await GetMirrorAsync(child, client.ClientId)).AllowedGrantTypes.Should()
                .Contain(OctoCliTokenExchangeGrant.TokenExchangeGrantType);
        }
        finally
        {
            using var scope = _enabled.Services.CreateScope();
            await scope.ServiceProvider.GetRequiredService<IOctoClientStore>().DeleteAsync(client.ClientId);
        }
    }

    [Fact]
    public async Task ImmediateSync_InsertingAMissingMirror_BetweenTheJobsChildReadAndItsInsert_LeavesExactlyOneMirror()
    {
        var ct = TestContext.Current.CancellationToken;
        var client = await CreateFlaggedClientAsync();
        var secret = (await AddAsync(client, ct)).Value!.Value!;
        var child = await SharedChildWithMirrorsAsync();
        await EraseChildClientsAsync(child, client.ClientId);
        var fired = false;

        await RunJobWithHooksAsync(ct, beforeMissingWrite: async (clientId, childTenantId) =>
        {
            if (clientId == client.ClientId && childTenantId == child && !fired)
            {
                fired = true;
                using var scope = _enabled.Services.CreateScope();
                var synced = await scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>()
                    .SyncMirrorsForClientAsync(NormalizedSystemTenantId, client);
                synced.MirrorsSynced.Should().Be(1, "the sync re-created the mirror and claimed it on the tracking row");
            }
        });

        fired.Should().BeTrue();
        (await ChildClientsAsync(child, client.ClientId)).Should().ContainSingle(
            "the sync's versioned row write made the job's claim fail, so the job withdrew its duplicate insert");
        (await RequestTokenAsync(child, client.ClientId, secret, ct)).Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task TransactionalReadModifyWrite_ThatReadTheMirrorBeforeTheJobsWrite_CannotWriteTheRemovedSecretBack()
    {
        // The guarantee the blueprint seed upsert (engine ImportRt, ImportStrategy.Upsert) relies on: it reads the stored
        // client (to keep its Secret / TenantOwned attributes) and replaces it in ONE MongoDB transaction without an
        // expected rtVersion. A write that committed after the transaction's read makes the replace fail with a write
        // conflict, so such a writer can never put back a secret the reconciliation removed in between.
        var ct = TestContext.Current.CancellationToken;
        var client = await CreateFlaggedClientAsync();
        var removed = (await AddAsync(client, ct)).Value!.Value!;
        var child = await SharedChildWithMirrorsAsync();
        (await RemoveAsync(client, removed, ct, _syncFails)).IsSuccess.Should().BeTrue();
        var childRepo = await RepositoryAsync(child);

        using var session = await childRepo.GetSessionAsync();
        session.StartTransaction();
        var stale = (await childRepo.GetRtEntitiesByTypeAsync<RtClient>(session, ByClientId(client.ClientId))).Items.Single();
        stale.ClientSecrets.Should().Contain(s => s.Value == Sha256Base64(removed), "read before the repair");

        (await RunJobAsync(ct)).MirrorsRepaired.Should().BeGreaterThanOrEqualTo(1);

        var write = async () => await childRepo.ReplaceOneRtEntityByIdAsync(session, stale.RtId, stale);
        await write.Should().ThrowAsync<Exception>("a write that committed after the transaction's read is a conflict");
        try
        {
            await session.AbortTransactionAsync();
        }
        catch (Exception)
        {
            // Already aborted by the server.
        }

        (await GetMirrorAsync(child, client.ClientId)).ClientSecrets.Should()
            .NotContain(s => s.Value == Sha256Base64(removed));
        (await RequestTokenAsync(child, client.ClientId, removed, ct)).Should().Be(HttpStatusCode.Unauthorized);
    }

    #region Helpers

    /// <summary>One reconciliation pass of the system tenant with the test seams of the service set.</summary>
    private async Task RunJobWithHooksAsync(CancellationToken ct, Func<string, string, Task>? beforeWrite = null,
        Func<string, Task>? beforeInsert = null, Func<string, string, Task>? beforeMissingWrite = null)
    {
        using var scope = _enabled.Services.CreateScope();
        var service = ActivatorUtilities.CreateInstance<ClientMirrorProvisioningService>(scope.ServiceProvider);
        service.BeforeMirrorWriteForTests = beforeWrite;
        service.BeforeMirrorInsertForTests = beforeInsert;
        service.BeforeMissingMirrorWriteForTests = beforeMissingWrite;
        await service.ReconcileMirrorsAsync(NormalizedSystemTenantId, ct);
    }

    private async Task<string> RotateMirrorSecretAsync(string clientId, string child)
    {
        using var scope = _enabled.Services.CreateScope();
        var rotated = await scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>()
            .RotateMirrorSecretAsync(NormalizedSystemTenantId, clientId, child);
        return rotated!.Secret!;
    }

    private async Task EraseChildClientsAsync(string child, string clientId)
    {
        var repo = await RepositoryAsync(child);
        using var session = await repo.GetSessionAsync();
        foreach (var c in (await repo.GetRtEntitiesByTypeAsync<RtClient>(session, ByClientId(clientId))).Items)
        {
            await repo.DeleteOneRtEntityByRtIdAsync<RtClient>(session, c.RtId, DeleteOptions.Erase);
        }
    }

    private const string AdminSubject = "507f1f77bcf86cd799439012";

    private static CkMethodPrincipal Admin() => new(AdminSubject, TenantAdminRoles, ["octo_api"]);

    private static RtEntityQueryOptions ByClientId(string clientId) => RtEntityQueryOptions.Create()
        .FieldFilter(nameof(RtClient.ClientId), FieldFilterOperator.Equals, clientId);

    private async Task<ClientMirrorReconciliationResult> RunJobAsync(CancellationToken ct)
    {
        using var scope = _enabled.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<IClientMirrorReconciliationJob>().RunOnceAsync(ct);
    }

    /// <summary>Drops the MongoDB user of a tenant database directly on the server (AB#8177 failure mode).</summary>
    private async Task DropTenantDatabaseUserAsync(string databaseName, CancellationToken ct)
    {
        var configuration = _enabled.Services.GetRequiredService<IOptions<OctoSystemConfiguration>>().Value;
        var user = string.Format(configuration.DatabaseUser, databaseName.ToLowerInvariant());
        using var admin = new MongoDB.Driver.MongoClient(Factory.MongoConnectionString);
        await admin.GetDatabase(configuration.AuthenticationDatabaseName)
            .RunCommandAsync<BsonDocument>(new BsonDocument("dropUser", user), cancellationToken: ct);
    }

    private async Task<RtClient> CreateFlaggedClientAsync(Action<RtClientBuilder>? configure = null)
    {
        using var scope = _enabled.Services.CreateScope();
        await EnsureApiScopeAsync(await RepositoryAsync(NormalizedSystemTenantId));
        var builder = new RtClientBuilder().WithClientId($"m8019-{Guid.NewGuid():N}")
            .WithGrantTypes("client_credentials").WithScopes(ApiScope).RequireClientSecret().RequirePkce(false)
            .WithAutoProvisionInChildTenants();
        configure?.Invoke(builder);
        var client = builder.Build();
        await scope.ServiceProvider.GetRequiredService<IOctoClientStore>().CreateAsync(client);
        return client;
    }

    private static async Task EnsureApiScopeAsync(ITenantRepository repo)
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
            DisplayName = "Client mirror reconciliation API",
            Enabled = true,
            ShowInDiscoveryDocument = true,
            Claims = new AttributeStringValueList(),
            IsEmphasized = false,
            IsRequired = false
        });
    }

    /// <summary>
    ///     AB#9629: the child tenant the tests of this class share, with the mirrors of every flagged system client that
    ///     exists now. A test creates its client before this call; the mirror comes from
    ///     <see cref="IClientMirrorProvisioningService.ProvisionForChildTenantAsync" />, the production service the child's
    ///     setup and <c>Client.ProvisionMirrorInTenant</c> call.
    /// </summary>
    private async Task<string> SharedChildWithMirrorsAsync()
    {
        var child = await Factory.GetOrCreateSharedAsync("client-mirror-reconcile-child", CreateChildTenantAsync);
        using var scope = _enabled.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>()
            .ProvisionForChildTenantAsync(Factory.Services.GetRequiredService<ISystemContext>().TenantId, child);
        return child;
    }

    /// <summary>A child tenant of the system tenant; its setup provisions the mirrors of every flagged system client.</summary>
    private async Task<string> CreateChildTenantAsync()
    {
        var childTenantId = $"mrec{Guid.NewGuid():N}"[..20];
        var systemContext = Factory.Services.GetRequiredService<ISystemContext>();
        using (var session = await systemContext.GetAdminSessionAsync())
        {
            session.StartTransaction();
            await systemContext.CreateChildTenantAsync(session, childTenantId, childTenantId);
            await session.CommitTransactionAsync();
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

    private async Task WaitUntilRegistryKnowsAsync(string tenantId)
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

        throw new InvalidOperationException($"Tenant '{tenantId}' did not appear in the tenant registry");
    }

    private async Task<ITenantRepository> RepositoryAsync(string tenantId) =>
        (await Factory.Services.GetRequiredService<ISystemContext>().TryFindTenantRepositoryAsync(tenantId))!;

    private async Task<List<RtClient>> ChildClientsAsync(string childTenantId, string clientId)
    {
        var repo = await RepositoryAsync(childTenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtClient>(session, ByClientId(clientId))).Items.ToList();
    }

    private async Task<RtClient?> FindMirrorAsync(string childTenantId, string clientId) =>
        (await ChildClientsAsync(childTenantId, clientId)).SingleOrDefault();

    private async Task<RtClient> GetMirrorAsync(string childTenantId, string clientId) =>
        (await FindMirrorAsync(childTenantId, clientId))!;

    private async Task<RtClientMirror?> GetTrackingRowAsync(string clientId, string childTenantId)
    {
        var repo = await RepositoryAsync(NormalizedSystemTenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtClientMirror>(session, RtEntityQueryOptions.Create()
                .FieldFilter(nameof(RtClientMirror.ParentClientId), FieldFilterOperator.Equals, clientId)
                .FieldFilter(nameof(RtClientMirror.ChildTenantId), FieldFilterOperator.Equals, childTenantId)))
            .Items.SingleOrDefault();
    }

    private async Task<HttpStatusCode> RequestTokenAsync(string tenantId, string clientId, string secret,
        CancellationToken ct)
    {
        using var http = _enabled.CreateClient();
        var response = await http.PostAsync("/connect/token", new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = clientId,
                ["client_secret"] = secret,
                ["scope"] = ApiScope,
                ["acr_values"] = $"tenant:{tenantId}"
            }), ct);
        if ((int)response.StatusCode >= 500)
        {
            // AB#8281: a 5xx here is never the answer under test; keep the server's reason in the test output.
            var body = await response.Content.ReadAsStringAsync(ct);
            Console.Error.WriteLine(
                $"[ClientMirrorReconciliationTests] /connect/token for tenant '{tenantId}' answered " +
                $"{(int)response.StatusCode}: {body[..Math.Min(body.Length, 4000)]}");
            TestContext.Current.TestOutputHelper?.WriteLine(
                $"/connect/token for tenant '{tenantId}' answered {(int)response.StatusCode}: {body[..Math.Min(body.Length, 4000)]}");
        }

        return response.StatusCode;
    }

    private async Task<CkMethodOutcome<ClientAddSecretResult>> AddAsync(RtClient client, CancellationToken ct,
        WebApplicationFactory<Program>? factory = null)
    {
        using var scope = (factory ?? _enabled).Services.CreateScope();
        var handler = ActivatorUtilities.CreateInstance<ClientAddSecretHandler>(scope.ServiceProvider);
        var context = new CkMethodContext<ClientAddSecretParameters>(
            Request(SystemIdentityCkIds.ClientAddSecretMethodId, client.RtId.ToString()),
            new ClientAddSecretParameters()) { CallerPrincipal = Admin() };
        var outcome = await handler.HandleAsync(context, ct);
        outcome.IsSuccess.Should().BeTrue();
        return outcome;
    }

    private async Task<CkMethodOutcome> RemoveAsync(RtClient client, string secretValue, CancellationToken ct,
        WebApplicationFactory<Program> factory)
    {
        using var scope = factory.Services.CreateScope();
        var handler = ActivatorUtilities.CreateInstance<ClientRemoveSecretHandler>(scope.ServiceProvider);
        var context = new CkMethodContext<ClientRemoveSecretParameters>(
            Request(SystemIdentityCkIds.ClientRemoveSecretMethodId, client.RtId.ToString()),
            new ClientRemoveSecretParameters { SecretValue = secretValue }) { CallerPrincipal = Admin() };
        return await handler.HandleAsync(context, ct);
    }

    private CkMethodRequest Request(string methodId, string target) => new(NormalizedSystemTenantId)
    {
        InvocationId = Guid.NewGuid(),
        MethodId = methodId,
        CkTypeId = "System.Identity/Client",
        TargetRtId = target,
        DeadlineUtc = Infrastructure.TestHostMethodDeadlineFloor.DeadlineFromNow(),
        ParametersJson = "{}"
    };

    private static string Sha256Base64(string value) =>
        Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    private static ReconciledMetricCapture CaptureReconciledMetric() => new();

    /// <summary>Collects <c>identity.client_mirror.reconciled</c> measurements (process wide, so other tests may add to them).</summary>
    private sealed class ReconciledMetricCapture : IDisposable
    {
        private readonly MeterListener _listener = new();

        public ReconciledMetricCapture()
        {
            _listener.InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Meter.Name == ClientMirrorReconciliationMetrics.MeterName &&
                    instrument.Name == "identity.client_mirror.reconciled")
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>((_, value, tags, _) =>
            {
                string? outcome = null;
                foreach (var tag in tags)
                {
                    if (tag.Key == "outcome")
                    {
                        outcome = tag.Value as string;
                    }
                }

                Measurements.Add((outcome, value));
            });
            _listener.Start();
        }

        public ConcurrentBag<(string? Outcome, long Value)> Measurements { get; } = new();

        public void Dispose() => _listener.Dispose();
    }

    /// <summary>The production service with a failing immediate sync (child database unreachable).</summary>
    private sealed class FailingSyncMirrorService(IClientMirrorProvisioningService inner)
        : IClientMirrorProvisioningService
    {
        public Task<ClientMirrorSyncResult> SyncMirrorsForClientAsync(string parentTenantId, RtClient parentClient) =>
            throw new TimeoutException("injected: child tenant database not reachable");

        public Task<ClientMirrorReconciliationResult> ReconcileMirrorsAsync(string parentTenantId,
            CancellationToken cancellationToken = default) =>
            inner.ReconcileMirrorsAsync(parentTenantId, cancellationToken);

        public Task<ClientMirrorProvisioningResult> ProvisionForChildTenantAsync(string parentTenantId,
            string childTenantId) => inner.ProvisionForChildTenantAsync(parentTenantId, childTenantId);

        public Task<ClientMirrorCleanupResult> RemoveMirrorsForClientAsync(string parentTenantId,
            string parentClientId) => inner.RemoveMirrorsForClientAsync(parentTenantId, parentClientId);

        public Task<int> RemoveMirrorsForChildTenantAsync(string parentTenantId, string childTenantId) =>
            inner.RemoveMirrorsForChildTenantAsync(parentTenantId, childTenantId);

        public Task<ClientMirrorBackfillResult?> ProvisionForAllChildTenantsAsync(string parentTenantId,
            string parentClientId) => inner.ProvisionForAllChildTenantsAsync(parentTenantId, parentClientId);

        public Task ProvisionSingleClientAcrossTenantsAsync(string parentTenantId, string parentClientId,
            CancellationToken cancellationToken) =>
            inner.ProvisionSingleClientAcrossTenantsAsync(parentTenantId, parentClientId, cancellationToken);

        public Task<IReadOnlyList<RtClientMirror>> GetMirrorsAsync(string parentTenantId, string parentClientId) =>
            inner.GetMirrorsAsync(parentTenantId, parentClientId);

        public Task<ClientMirrorProvisioningResult> ProvisionInTenantAsync(string parentTenantId,
            string parentClientId, string childTenantId) =>
            inner.ProvisionInTenantAsync(parentTenantId, parentClientId, childTenantId);

        public Task<bool> RemoveMirrorAsync(string parentTenantId, string parentClientId, string childTenantId) =>
            inner.RemoveMirrorAsync(parentTenantId, parentClientId, childTenantId);

        public Task<bool> RemoveStaleMirrorAsync(string parentTenantId, string parentClientId, string childTenantId) =>
            inner.RemoveStaleMirrorAsync(parentTenantId, parentClientId, childTenantId);

        public Task<MirrorSecretRotationResult?> RotateMirrorSecretAsync(string parentTenantId,
            string parentClientId, string childTenantId) =>
            inner.RotateMirrorSecretAsync(parentTenantId, parentClientId, childTenantId);

        public Task<ClientMirrorRolesResult?> SetMirrorRolesAsync(string parentTenantId, string parentClientId,
            IReadOnlyList<string> roleNames, bool dryRun, CancellationToken cancellationToken = default,
            IReadOnlyList<string>? expectedStoredRoleNames = null) =>
            inner.SetMirrorRolesAsync(parentTenantId, parentClientId, roleNames, dryRun, cancellationToken,
                expectedStoredRoleNames);
    }

    private sealed class CapturingLoggerProvider : ILoggerProvider
    {
        public ConcurrentQueue<(LogLevel Level, string Text)> Messages { get; } = new();

        public ILogger CreateLogger(string categoryName) => new CapturingLogger(this);

        public void Dispose()
        {
        }

        private sealed class CapturingLogger(CapturingLoggerProvider owner) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
                Func<TState, Exception?, string> formatter)
                => owner.Messages.Enqueue((logLevel, formatter(state, exception) + exception));
        }
    }

    #endregion
}
