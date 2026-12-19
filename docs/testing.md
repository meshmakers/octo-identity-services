---
description: "Integration-test collections and fixtures, parallel-host rules, test-host leaks (memory, threads, user secrets, signing certificates)"
applies_to: "tests/**"
---

# Integration-test fixtures and parallel hosts

## Integration-test fixtures: five collections, five containers

> **State of the code (checked 2026-11-16):** the collection classes this section names
> (`IdentityPersistenceCollection`, `WebFactoryCollection`, the folder `tests/…/Collections/`) do not exist in this
> branch line. The integration tests share one MongoDB container through `Fixtures/SharedMongoDbContainer.cs`, and the
> test classes use `IClassFixture<…>`. Every test class is its own collection (AB#9629): the implicit collection
> `Sequential` without a definition is gone, because no class in it shared process-wide state (each fixture and factory
> has its own system database). A class that does share process-wide state gets a named collection with a
> `[CollectionDefinition]` that names that state in a comment. Look at a neighbouring test class before you
> follow the rule for new test classes below. The rules on process-wide state in the next section apply unchanged.
> The container counts, test counts and run times in this section and in the last section of this file were measured
> with the collection fixtures and do not describe the current code; the advice to re-run serially (`-m:1`) holds.

`IdentityServices.IntegrationTests` shares its MongoDB Testcontainers through **collection** fixtures, no longer through
`IClassFixture` (which creates one fixture instance **per test class** — formerly 32 containers per run, about 50 % of
the CI test time pure setup). The definitions live in `tests/…/Collections/`:

| Collection | Fixture | Used by |
| --- | --- | --- |
| `IdentityPersistence` | `IdentityServicesFixture` | 14 persistence classes |
| `DataProtectionKeySeed` | `IdentityServicesFixture` | only `DataProtectionKeySeedIntegrationTests` |
| `DataProtectionKeyEncryption` | `IdentityServicesFixture` | only `DataProtectionKeyEncryptionIntegrationTests` (empties the key store per fact) |
| `VirginBootstrap` | `VirginBootstrapFixture` | only `VirginSystemDatabaseBootstrapIntegrationTests` |
| `ZWebFactory` | `CustomWebApplicationFactory` | 15 HTTP classes (base `IntegrationTestBase`) |
| `ZSetupApi` | `CustomWebApplicationFactory` | only `SetupApiTests` |

**Rule for new test classes:** set `[Collection(IdentityPersistenceCollection.Name)]` or
`[Collection(WebFactoryCollection.Name)]` and create all entities with a GUID suffix
(`$"foo-{Guid.NewGuid():N}"`) — then the accumulated state of the sibling classes is invisible.
Whoever depends on the state of the **whole** database (expects an empty collection, deletes everything, drops the
system tenant) gets a collection of **its own** — like the three loners above. One more container is cheaper than a
flaky or vacuously green test; never weaken the assertion instead. Model: `octo-asset-repo-services` (7 collections) /
`octo-communication-controller-services`.

## 🔴 Collections run IN PARALLEL — process-wide state is the error class

`xunit.runner.json` keeps `parallelizeTestCollections: true` with `maxParallelThreads: 4`. (This doc used to claim
`false`; that was wrong.) Only **one** MongoDB container lives at a time — the isolation boundary is the **database**,
not the server —, but up to four collections build up and tear down hosts at the same time.

So **every piece of process-wide state is a race**, and that is the only class of error that really makes this suite
flaky. It has occurred three times so far:

| Shared state | Symptom | Handling |
| --- | --- | --- |
| Test tenant id `test-tenant` (⇒ DB name, server-wide namespace) | Fixtures overwrite each other | GUID suffix |
| System tenant id `octosystem` ⇒ static `DefaultConfigurationCreatorServiceBase.TenantsInHandling` | Fixtures silently skip the CK import, then `CkCacheException` | GUID suffix, prefix shortened |
| **static `NLog.LogManager.Configuration`** | `ConfigurationException: LogManager configuration not found` from `HostedInitializer.StartAsync`, a wandering set of tests | Caller tolerant |

**Machine-wide state counts too.** In the Development environment `OpenIddictConfiguration`
calls `AddDevelopmentSigningCertificate()`, which publishes **every** certificate with subject
`CN=OpenIddict Server Signing Certificate` from the current user's X509 store — expired ones and
duplicates created by concurrently starting hosts included. On a long-lived CI agent that store
persists across builds, so the JWKS depended on the agent (`TokenShapeGoldenTests.JwksDocument_*` saw
two keys on one long-lived CI agent only). `CustomWebApplicationFactory` therefore replaces the
signing and encryption credentials with one in-memory certificate (`Infrastructure/TestSigningCertificate.cs`),
and the JWKS test asserts that this is the only published key. Never let a test host read key material
from the user/machine store.

**Linux agents: inotify instance limit.** Every in-process host (each `CustomWebApplicationFactory` and each
`WithWebHostBuilder` derivative) used to load `appsettings*.json` with reload-on-change, i.e. one file watcher per file and host.
On the Linux CI agents the inotify instance limit (128) was reached across the suite and unrelated tests failed at host start
(`The configured user limit (128) on the number of inotify instances has been reached`). The static constructor of
`CustomWebApplicationFactory` therefore sets `DOTNET_hostBuilder__reloadConfigOnChange=false` for the test process (tests never
change configuration files at run time); `TestHostConfigurationTests` pins it. Dispose derived factories a test creates
(`WithWebHostBuilder`) at the end of the test (`GroupMethodTestBase`, `ClientMirrorReconciliationTests`, `UserRoleMethodTests`,
`UserChangePasswordMethodTests`); otherwise they live until the class fixture ends.

**No developer user secrets in the test hosts.** The factory runs the host in the Development environment, so
`WebApplication.CreateBuilder` adds the user secrets of `IdentityServices` (and `Program.cs` adds them again). A developer's
secret changed the host on that machine only: with `Identity:DataProtectionKeysPath` set, the key store imported an old unencrypted
`key-*.xml` and `DataProtectionKeyEncryptionHostTests` failed locally while CI (no user secrets) stayed green.
`CustomWebApplicationFactory` therefore passes the host setting `DisableUserSecrets=true` (`UseSetting`, inherited by every
`WithWebHostBuilder` derivative). A host setting reaches `Program` as a command-line argument, so `Program.cs` removes every
`secrets.json` source right after `CreateBuilder` and skips its own `AddUserSecrets`
(`Configuration/UserSecretsConfiguration.cs`). This happens before the values `Program` reads while it registers the services
(e.g. `Methods:Identity:EnablePasswordMethods`); the factory's `ConfigureAppConfiguration` would come too late for those.
Without the setting nothing changes. `TestHostConfigurationTests` and `UserSecretsConfigurationTests` pin it. A test that needs a
setting puts it into the factory's in-memory configuration or `appsettings.test.json`, never into user secrets.

**Test host memory: every in-process host must be collectable.** ASP.NET Core's `RateLimitingMiddleware`
(`app.UseRateLimiter()`, policies `tenant-discovery` and `dcr`) never disposes its `DefaultPartitionedRateLimiter`, whose 100 ms
heartbeat timer is a GC root for the whole request pipeline and the host's services, and whose captured `ExecutionContext` holds
xUnit's `TestContext` and with it the class fixtures. In production that is one pipeline per process; the suite builds ~300 hosts
and none was ever collected: the live heap after a full GC grew monotonically to **8.6 GB** (dump: 295 live meter providers,
3.6 GB OpenTelemetry `MetricPoint[]` alone), which hit the 9 GiB GC heap hard limit of a 12 Gi CI agent (OutOfMemoryException in
random tests, builds 65745, 65817). `CustomWebApplicationFactory` therefore registers `Infrastructure/RateLimiterReleaser` (hosted
service, last registration, inherited by every `WithWebHostBuilder` derivative): when the host stops it finds the middleware's
limiters by reflection over the built pipeline and disposes them. Measured locally (Mac mini, `GC.GetTotalMemory(true)` every 15 s,
engine-mongodb main incl. the disposal fix): live heap peak **8.6 GB → 3.3-3.5 GB**, suite duration unchanged (~9:40-10:00 min).
`RateLimiterReleaserTests` fails when a framework update changes the internal shape the walk relies on — fix the walk then, never
delete the test. Rules: a `StopAsync` of a test-only hosted service must never throw (it aborts the factory's dispose and leaks the
host); a new background timer or long-running loop in startup code needs a dispose path, or every test host keeps it.
The shared MongoDB container used to grow to ~10 GiB per run (outside the test process); the cause was the databases of
finished fixtures, which are now dropped (next section).

The Wave 2 REST deprecation tests use two class-scoped factories, one for each `Since` setting. Each factory owns its
system database and starts its web host on first use. These cases use a fresh HTTP client per request and either assert
an unauthenticated refusal or query a unique, nonexistent role. This lets the cases share their configured host without
sharing request state. Creating a derived factory for each row would keep it reachable through the parent factory until
the class completes, even after the derived host is stopped.

## Historic System models come from the test catalog

The engine refuses every caller import (`ImportCkModelAsync(CkCompiledModelRoot)`) of a `System` / `System.*` model with
`CK_SERVICE_MANAGED_MODEL`. A test that needs a tenant on a historic System model (for example the published
System.Identity 2.30.0 of `Persistence/SystemIdentityMajorUpgradeIntegrationTests`) installs it with
`fixture.TestCkModelCatalog.ImportThroughServicePathAsync(tenant, model)` (`Fixtures/TestCkModelCatalog.cs`, registered by
`ServiceCollectionFixture`): the model is put into an in-memory catalog that is asked first, imported by id through the
downgrade-guarded service path, and removed again, so no other test sees it.

## Disposed fixtures drop their databases

Every class fixture creates a system database of its own (`DatabaseFixture` / `IdentityServicesFixture`,
`CustomWebApplicationFactory`), and many tests create child tenants on top, each with a database of about 45 collections and
their indexes. Nothing dropped them: all of them stayed in the one shared mongod until the container was removed at the end of
the run. Measured locally (Mac mini, 1694 tests, DebugL): 469 databases, 21,447 collections, 95,783 open WiredTiger files and
12.7 GB mongod resident memory after 14 minutes, 598 databases at the end. Every later tenant setup created its collections and
indexes against that growing file set; on the CI agents the index builds (`UpdateIndexCoreAsync`) and majority commits of the
late tenant setups stalled for minutes and tests ended with `OperationCanceledException` from the CK import.

`Fixtures/FixtureDatabaseCleanup.cs` therefore drops, when a fixture is disposed, its system database and every database its
tenant registry names (`RtEntity_SystemTenant` of the system database, which holds a row for every tenant, children of child
tenants included):

- **After the hosts.** `CustomWebApplicationFactory.DisposeAsync` schedules the drop after it disposed the
  `WithWebHostBuilder` derivatives a test left undisposed and its own host; `DatabaseFixture` after its service provider is disposed
  (`ServiceCollectionFixture.ReleaseAfterProviderDisposedAsync`).
- **In the background.** The dispose does not wait for the drop. A `dropDatabase` waits for the locks of transactions still
  open on that database; one waited 304 s (the server's `transactionLifetimeLimitSeconds` of 300 s) in a local run. An awaited
  drop held the test thread that long and made the run slower (21:56 min instead of 18:56 min).
- **Bounded and quiet.** One fixture's cleanup gets 5 minutes; a failure is written to the console and leaves the databases to
  the end of the run, as before. The drops still running when the shared container is disposed are abandoned (the container goes
  away with them).
- **Only its own databases.** Database names are unique per fixture (GUID suffix), so a drop never reaches a database of another
  fixture. Never give a test tenant a fixed database name.

Measured locally with the cleanup (same machine and suite, two runs): peak 79 and 85 databases instead of 598, all tests green,
19:00 min (the local run was never I/O-bound, so its wall time stays the same; the CI agents are). `FixtureDatabaseCleanupTests`
pins the behaviour on the server (`listDatabases`): a disposed identity fixture loses its system database, its test tenant and a
tenant below the test tenant, a database of somebody else stays; a disposed web factory loses its system database.

**A stale DebugL feed starves the suite on driver threads.** Every repository client of the runtime engine is a
MongoDB driver cluster of its own (heartbeat, RTT monitor and pool maintenance thread each). Since the disposal fix
(engine-mongodb #229, 2026-11-05) a disposed host closes all of them; a `Meshmakers.Octo.Runtime.Engine.MongoDb` 999.0.0
in `../nuget` built **before** that keeps every cluster of every host the suite ever built. Measured on a Mac (16 cores,
2026-11-07, same identity commit): with the stale feed the test host passed 3,100 threads after 9.5 min with ~500 of ~1,000
tests done and throughput collapsing (thread stacks: ~390 × `ServerMonitor`, ~390 × `RoundTripTimeMonitor`, ~390 ×
`MaintenanceHelper`; dump: 497 clusters in `ClusterRegistry`, rooted only by the registry); with the library chain rebuilt
from main the same suite stays bounded (measured numbers were recorded with the change). CI is not affected (its feed is built from main). Symptoms of a
stale feed: thousands of threads at ~50 % CPU, transaction aborts, server-selection timeouts and canceled operations in
unrelated classes, a run that never ends. `Infrastructure/TestHostMongoClientReleaseTests` pins the release on the server
(`$currentOp` by the host's system database name) and turns red within seconds against such a feed — then rebuild the chain
(`Invoke-BuildRange` from `octo-construction-kit-engine-mongodb`, or the whole DebugL chain) before you hunt for test defects.

The NLog case is the only one that **cannot** be made unique per fixture: `Program.cs` loads the global configuration
at the entry point and clears it again in the `finally` with `LogManager.Shutdown()` (there against the segfault at
process end on Linux). Under `WebApplicationFactory<Program>` the entry point runs once per factory instance and
`app.Run()` is short-circuited — so the `finally` fires right after the host build, while another factory is just
reading the configuration. That is why `DefaultConfigurationCreatorService.InitializeAsync` catches the
`ConfigurationException` and only warns; `DiagnosticsService` itself **keeps throwing**, because its other caller is the
operator-visible `DiagnosticsController`, where a silent no-op would be the worse error.

**Rule for new tests and new startup code:** before you put something into a `static`, or read something from a
`static`, that a host touches at start or at dispose — assume that four hosts do it at the same time. A wandering set
of failed tests across several retry attempts is the signature of this class, never a test defect.

## 🔴 `dotnet test` on the solution starts all four test hosts at the same time

`dotnet test <sln>` builds and starts the four test projects **in parallel** (one test host process per project).
`IdentityServices.IntegrationTests` starts its MongoDB Testcontainers while the three unit-test hosts occupy the same
machine — container contention that does not exist for a single call. Before the switch to collection fixtures, when
every test class got its own container (32 containers per run), this was massive: the same integration project
**alone** took 4:48 with 188/188 green — **in the solution** 27 min, with sporadic `commitTransaction
... has been aborted`, because the tenant setup runs in a Mongo transaction and under load exceeded the 60 s default
limit.

The switch has weakened both causes (5 instead of 32 containers, `transactionLifetimeLimitSeconds = 300`); measured
afterwards: solution run 1:37, all 681 tests green. **The mechanism is not gone, though** — on a loaded machine the
parallel solution run remains the most fragile variant. When a run aborts in this area (transaction abort, Testcontainers
timeout), first check it serially before you treat it as a real test failure:

```bash
dotnet test Octo.Identity.sln -c DebugL -m:1      # projects one after the other
# or the projects individually:
dotnet test tests/IdentityServices.IntegrationTests/IdentityServices.IntegrationTests.csproj -c DebugL
dotnet test tests/IdentityServices.UnitTests/IdentityServices.UnitTests.csproj -c DebugL
dotnet test tests/IdentityServerPersistence.UnitTests/IdentityServerPersistence.UnitTests.csproj -c DebugL
dotnet test tests/Authentication.UnitTests/Authentication.UnitTests.csproj -c DebugL
```

This is a recommendation for the **way of running**, not a permission to leave projects out: all four must still be
green.

## Test hosts: one per class, derived hosts per test, and the leak guard

The suite builds several hundred in-process web hosts per run (1,094 web hosts and 56 fixture service providers for the 2,207 integration tests): one `CustomWebApplicationFactory` per
test class (class fixture) and, in classes that need their own services or settings, one `WithWebHostBuilder` derivative per
test. A host is a whole service graph with its test server, data protection, OpenIddict and MongoDB clients; a host that stays
reachable after its test keeps all of it.

**The leak (fixed).** `WebApplicationFactory<T>` keeps every factory `WithWebHostBuilder` created in a private list until the
parent factory itself is disposed, also the ones a test already disposed. A class with a derived host per test therefore held
one full host graph per test until the class ended (37-54 in the largest classes). Measured before the fix (Mac, DebugL, full
suite, run b2696 cancelled after 69 min): peak managed heap 13,373 MiB, peak GC heap 13,789 MiB, working set 6,836 MiB. The classes with a host per test were the ones in flight in the aborted CI builds (OutOfMemoryException,
`Test Run Aborted`).

**The rule for new test classes:**

1. Share the class fixture (`IClassFixture<CustomWebApplicationFactory>` via `IntegrationTestBase`); never create a
   `CustomWebApplicationFactory` per test.
2. A test that needs other services or settings calls `Factory.WithWebHostBuilder(...)` on the `CustomWebApplicationFactory`
   (static type `CustomWebApplicationFactory`, not `WebApplicationFactory<Program>`) and **disposes the result in the test**
   (`await using var host = Factory.WithWebHostBuilder(...)`, or the class's `DisposeAsync` for hosts kept in a field or list).
   `CustomWebApplicationFactory.WithWebHostBuilder` hides the base method: it returns a factory instance of its own that the
   class fixture forgets once it is disposed, so its host can be collected at once. A derivative the test forgets lives until
   the class fixture ends, which then disposes it. Calling `WithWebHostBuilder` through a `WebApplicationFactory<Program>`
   reference reaches the base method again: its derivatives stay reachable until that factory ends (fine for a derivative of a
   per-test host, which ends with the test; never do it on the class fixture).
3. Build a host only where the test needs one; a class whose tests all use the same extra configuration builds the derivative
   once per class: `Factory.SharedWithWebHostBuilder(key, configure)` (AB#9629) returns the class's host of that key, built on
   the first call and disposed with the class fixture (a test never disposes it; `Dispose`/`DisposeAsync` of the shared host
   is a no-op). The key names **every** configuration difference (settings, which substitutes are registered); the
   configuration delegate captures only objects that are themselves shared per class: substitutes, capture lists, loggers
   and probes come from `Factory.GetOrCreateShared(key, factory)` and are reset by each test in its constructor (lists
   cleared, `ClearReceivedCalls()`, `FacadeAuditCapture.Reset()`, `RequestStateProbe.Reset()`). A data permission evaluator
   that differs per test is registered once as `SwitchableDataPermissionEvaluator`, and each test sets `Current` before its
   first request. A test that replaces a service of the host for itself (a failing service, a broker that is down, an armed
   tenant resolver) keeps a host of its own with a one-line comment and disposes it. A class that caches state per host
   (`DataPermissionRestMethodFacadeTests`: the data policy tables) drops that cache in every shared host at the start of
   each test. No test runs a system setup or migration on a system database another running host reads.
   **A test that creates a tenant and then calls a shared host waits with `Factory.WaitUntilTenantKnownAsync(tenantId)`**
   (AB#9629), never on `Factory.Services` alone: every host keeps its own tenant registry snapshot, and a lookup miss
   re-reads it only when it is older than `TenantRegistry.MissRefreshInterval` (5 s). A shared host that read the
   registry for an earlier test less than that ago does not know the new tenant, so the call is refused (no registry
   ancestry, tenant unknown) although the factory knows it; it failed one CI run with `SOURCE_TENANT_NOT_PERMITTED` and
   passed locally, where the tenant setup took longer. The helper drops the snapshot of the factory and of every shared
   host that has started and waits until each knows the tenant (`SharedHostTenantRegistryTests`). A test that asserts
   such a refusal first asserts that its host knows every tenant of the call
   (`host.ShouldKnowTenantsInItsCachedRegistryAsync(...)`), so the refusal is the rule's and not an unknown tenant's.

**MongoDB heartbeat of the test hosts.** The MongoDB driver's server monitor (default heartbeat 10 s) keeps a timer whose
callback holds the cluster and with it the host's services until its next tick; a disposed host stayed reachable for up to
10 s, long enough for `TestHostLeakGuardTests` (collectable after dispose) to fail on a busy machine. The test hosts
(`CustomWebApplicationFactory`) and `DatabaseFixture` set `OctoSystemConfiguration.HeartbeatIntervalMs` to its minimum, 500 ms (`MinHeartbeatIntervalMs`; the
setting of octo-construction-kit-engine-mongodb, null = driver default; production keeps the default).

**Counted and guarded.** `Infrastructure/TestHostTracker` registers every web host (its owner and the test class that built it)
and every fixture service provider, samples working set, managed heap, GC heap size, threads and live hosts every 10 s into
`identity-test-hosts-<pid>.log` (directory `OCTO_TEST_HOST_ERROR_LOG_DIR`, else the test output directory) and writes one
`[TestHosts] summary` line at the end of the run (`webHosts`, `peakLiveWebHosts`, peak memory, the ten classes with most
hosts). CI prints the last sample and the summary in *Collect hang evidence* and publishes the file with the hang evidence.
The leak guard: a factory or fixture whose hosts are not all disposed when it ends fails its class
(`Host leak: …`, naming the hosts and the class that built them); `TestHostLeakGuardTests` pins that the guard counts
and fails, and that a disposed derived host is collectable while its class fixture still runs. For leak hunting set
`OCTO_TEST_HOST_RETENTION_PROBE=1` (or put an empty file of that name next to the test assembly): every 60 s a forced full GC
counts the disposed hosts that are still reachable, per class (off by default, because the forced collections lower the peak
the sampler measures).

**Two more holders of a disposed host (fixed).**

- *NLog.* Program's `UseNLog()` stores the service provider of every host it builds in process-wide statics of NLog:
  `LogManager.LogFactory.ServiceRepository` (provider option `RegisterServiceProvider`) and NLog.Web's
  `ServiceLocator.ServiceProvider` (set for every host, whatever the option says). The provider of the last host built
  stayed reachable after its dispose (a heap dump of `TestHostLeakGuardTests` showed it as the only root). The test hosts set
  `Logging:NLog:RegisterServiceProvider=false` (a host setting, so Program sees it before `UseNLog`), and when a host's
  container is disposed the factory points NLog.Web's static at an empty provider through the public
  `RegisterNLogWeb(provider)` (NLog has no way to clear it). nlog.config resolves no services, so the log output is the same.
- *The entry point disposes the host too.* `WebApplicationFactory` runs Program's `Main` on a thread of its own, which waits
  in `app.Run()`; when the factory stops the host, `app.Run()` disposes it in its `finally` at the same time as the factory.
  The container disposes once, and the second caller returns at once, so the factory's dispose could return while the host
  was still being disposed (the leak guard then failed 23 classes in CI build 170804, and the fixture databases could be
  dropped under a live host). A factory and every derivative now wait (at most 30 s,
  `TestHostTracker.WaitForReleaseAsync`) until the container of each of their hosts is disposed.

Measured after the fix (CI build 170935, def 91, the 12 Gi agent, one test job): peak working set 7,137 MiB, peak managed
heap 7,021 MiB, peak GC heap 7,033 MiB, peak live web hosts 13, 1,094 web hosts in 20:20 min, no class-cleanup failure; locally (Mac, run b2759, before the
NLog and dispose-race fixes) peak managed heap 6,092 MiB.

## Measuring the suite: run time, tenant setups and host creations

Measure a change to the shared tenants, hosts or collections like this, so the numbers stay comparable:

- **Run time**: the full identity integration run in octo-devstack (`lane_test`, `testHost` wsl, DebugL,
  `maxParallelThreads` unchanged at 4) on a quiet machine (Docker test lock free, no other build or test job, Windows
  power mode "Best performance" on AC power), **without** any instrumentation. Report the job time, the trx wall time,
  the summed test time and the test count (total, passed, skipped) of two consecutive runs.
- **Host creations**: the `webHosts` value of the `[TestHosts] summary` line that `TestHostTracker` writes at the end of
  the run (see *Counted and guarded* above).
- **Tenant setups and phase times**: a throw-away branch on top of the measured head adds timing log lines around host
  start, fixture initialisation, the phases of `SetupAsync`, the tenant registry wait and tenant create/drop; one
  instrumented run counts the `SetupAsync` calls the tests make and sums the phases. The instrumentation is never merged
  and adds about 14 % run time, so run times come from uninstrumented runs only. Do not wrap `ISystemContext` in a proxy
  to count calls: the system model restore of the setup refuses it (`RESTORE_SYSTEM_MODEL_REFUSED`).

## Load on the machine

Several agent lanes or a second checkout often build and test on the same machine. Measured on 2026-11-17: the
integration project took 17 min on a quiet machine and 35 min at a load average of 50-95 (14 cores), all 1309 tests green
with the two rules below. Without them two kinds of failures appeared only under load:

| Symptom | Cause | Rule |
| --- | --- | --- |
| REST role/group/client endpoints answered `METHOD_TIMEOUT` / HTTP 504 | the REST facades run CK methods in process with the CK deadline; methods without `timeoutSeconds` get the CK default of 15 s, and one call took longer on a loaded machine (slowest guard test 49 s in total) | `Infrastructure/TestHostMethodDeadlineFloor`: the factory host waits at least 120 s per method call of its REST facades, and tests that build a `CkMethodRequest` themselves (dispatcher or handler called directly) set `DeadlineUtc = TestHostMethodDeadlineFloor.DeadlineFromNow()`. The factory's HTTP clients (derived hosts included) wait `ClientTimeout` = floor + 60 s, so the client's 100 s default cannot end a call first. Pinned by `TestHostMethodDeadlineFloorTests` (factory and derived host use it; short timeouts raised, long ones and "unknown method" kept). The real deadline is proven in octo-common-services (`Methods.Tests/Dispatching/CkMethodTimeoutResolverTests`, `Methods.Tests/InProcess/InProcessTransportTests`, `Methods.IntegrationTests/CkMethodDispatcherBusTests`). |
| `IdentityCommandConsumerReplicaTests`: the ledger missed commands whose responses had arrived | the consumer responds before the consume observer's `PostConsume` records the message | `WaitUntilRecordedAsync`: wait (at most 30 s) until every expected id is recorded and no CreateIdentityData consume is in flight (a consume still running at the deadline fails the test), then assert exactly once and on which replica, unchanged |

A test that needs the real CK deadline of an identity method builds its own host instead of the factory. A new test that
reads what a consumer, an observer or a background step recorded waits for it with a bound; it never asserts right after
the response.


## Hang evidence in CI

The Test step of `azure-pipelines.yml` has a step timeout of 60 min. A suite that stalls used to end there
without saying which test was running or what MongoDB waited for. A healthy agent needs 10-22 min for the
whole step. A stall now leaves evidence in three places; read them in this order:

1. **Build log of the Test step, `[Long Running Test]` lines.** `xunit.runner.json` sets `longRunningTestSeconds: 120` and
   `diagnosticMessages: true` (the runner prints the notice only with diagnostic messages on), so a test that runs longer
   than 2 min is named in the log while it is still running, and again every further 2 min.
2. **`--blame-hang --blame-hang-timeout 8m --blame-hang-dump-type none`.** The test host is aborted when no test has
   started or finished for 8 min. vstest measures inactivity, not the run time of one test: every start or end of a test
   (also of the other parallel ones) resets the timer, so a hang is caught 8 min after the last test activity. The step then
   fails before its 60 min (8 min of silence after the last test activity, so a suite that is still busy for
   more than about 50 min can reach the step timeout first; the long-running notice and the Mongo samples remain), and the log names the tests in flight. No memory dump is written (GBs), only
   `Sequence_*.xml`. The steps *Collect hang evidence* and *Publish hang evidence* print the tests that had started and
   not completed, end with **one error line in the build summary** (`Test host aborted with N test(s) in flight: <first 10
   names>`, or that the Sequence file names none) and publish the pipeline artifact **`hang-evidence-<job>-<attempt>`** (one per job: `linux`, or `test_shard_<n>` on a main build) (`Sequence_*.xml`, `samples.log`, `host-errors/`) when the
   job failed. `host-errors/` holds the server errors (log level Error and above) of the in-process test hosts, one file
   per test process, written to the directory named by `OCTO_TEST_HOST_ERROR_LOG_DIR` (secrets redacted); the step also
   prints the first 200 lines of each file.
3. **Step *Mongo hang evidence*, filtered `$currentOp` summary of the Testcontainers MongoDB**
   (`scripts/ci/mongo-hang-diagnostics.sh`). A sampler started before the tests writes one heartbeat line a minute
   (`activeOps`, `notable`) and one line per operation that runs >= 20 s or waits for a lock: `op`, `ns`, `secs_running`,
   `waitingForLock`, `locks` (lock modes) and the resource names of `lockStats`. Nothing else is kept: no command
   documents, client addresses or credentials (`mongosh` runs inside the container and reads the container's own
   `MONGO_INITDB_ROOT_*` variables; no secret is on the agent's command line or in the log). The step runs on a failed or cancelled
   job before the cleanup step removes the container, prints the last 40 samples and one fresh snapshot (time-boxed to 3 min), and never fails the
   build. Reading it: an operation with growing `secs_running` and `waitingForLock: true` waits on a lock (index build or
   transaction of a tenant setup); `waitingForLock: false` with a high `secs_running` is a slow operation itself; no
   notable operation at all means the test host waits on something else (MongoDB is idle: look at the tests in flight).

The Test step no longer has `retryCountOnTaskFailure` (a retry re-ran the whole suite and could hide red tests); restore and
build keep theirs. Locally the sampler works the same way (set `MONGO_DIAG_CONTAINER_ID` to pin one container when several suites run on the machine): `scripts/ci/mongo-hang-diagnostics.sh start <dir> 10`, run the
tests, then `scripts/ci/mongo-hang-diagnostics.sh report <dir> Failed`.


## CI layout: integration test shards

A green identity CI run on `main` takes less than 15 minutes because the integration tests run in parallel jobs, each with
its own Docker daemon and its own MongoDB Testcontainer (the Mongo of one agent pod is never shared). Capacity decision: step 1 only. **Main builds are sharded; every other build keeps one test job**,
because three agents per run do not fit the 8-agent pool `meshmakers-ci-agents` when several runs overlap.

| Build | Layout | Jobs |
|---|---|---|
| `main` (CI or manual) | sharded | `build` -> `test_shard_1..3` (parallel) -> `publish` |
| pull request, `dev/*`, `test/*`, release tag `r*` | single | `linux` (restore, build, all tests, image) |
| any branch, queued by hand with `shardIntegrationTests=on` / main with `off` | forced | proves the sharded layout without a push to `main` / the way back |

**Jobs of the sharded layout.** `build`: version, checkout, guard, change filter, restore, Octo chain check, build (once), the
script tests of the shard plan, the shard plan, and two artifacts: `test-bin-<attempt>` (the Release output of the test projects
plus the plan in `.ci-shard-plan/`) and `publish-inputs-<attempt>` (packages, CK library output, `obj/project.assets.json` and
`packages.lock.json` of the build's restore). `test_shard_<n>`: checkout of the same commit, download of `test-bin`, then the
Docker diagnostics, hang sampler, test run and evidence steps of the single layout; no restore or build. `publish`: runs when
every shard is green or skipped and publishes what the single job published after its tests (CK validation and publish,
multi-arch image, artifacts) from the build job's restore results, so the image is checked against the restore that built the
tests. A failing shard turns the run red and nothing is pushed; a shard that hits its job timeout is Canceled, not Failed, so the condition of `publish` names the result of every shard (Succeeded, SucceededWithIssues or Skipped) instead of testing for failure. SucceededWithIssues (a `continueOnError` step such as the sources-link cleanup or the hang evidence failed) does not block the image: the Test step has no `continueOnError`, so red tests are always Failed.

The test build output holds the absolute sources path of the build job (`/azp/_work/<n>/s`: static web assets manifest, the
`[CallerFilePath]` of the golden files), and the agents of the pool number their work folders differently. A shard therefore
links that path to its own checkout (`test-shards.sh run`). If the path exists on the agent as a real directory (the leftover
workspace of an earlier job), the shard removes it first, but only when it has the shape `/azp/_work/<n>/s`; any other real
directory stops the shard. A last step of the shard (always runs, `test-shards.sh unlink`) removes the link again, so that no
directory is left on the agent for the next job.

**Shard plan** (`scripts/ci/test-shards.js`, called by `scripts/ci/test-shards.sh`). Nothing is listed by hand. The build job
discovers the tests of `IdentityServices.IntegrationTests.dll` (`dotnet test --list-tests`) and distributes the test **classes**
heaviest first to the lightest shard; the weight of a class is its number of tests plus 3 (one test host per class), or the
weight in `test-shards.json` (`classWeights`, about its measured seconds in a CI run, for the classes that ran 80 seconds or
longer). The unit test projects are one more item (`unitTestsWeight`, 30) and run in the shard that gets it. The same discovery list gives the same plan.
A **new test class lands in a shard on its own**; there is nothing to register. To rebalance after a measurement, give a class a
weight in `tests/IdentityServices.IntegrationTests/test-shards.json` (`classWeights`: `{"Ns.Class": 120}`), or change
`classCost` / `unitTestsWeight`. To run more or fewer shards change the `testShards` parameter of `azure-pipelines.yml`
(one entry per shard; every shard takes one agent of the pool). The condition of the `publish` job names every shard
(`test_shard_1..3`; an expression cannot loop), so a count other than 3 needs that condition extended in the same change: until
then the first step of the `build` job (*Shard count check*) fails the run red with a message that names the condition. A run never ends
green without an image.

**Every test in exactly one shard.** The plan is a partition of the discovered tests (script tests:
`node --test scripts/ci/test-shards.test.js`, run by the `build` job). Each shard then discovers the tests its VSTest filter
selects and compares them with the tests the plan gave it (`test-shards.js check`); a test that would run twice or not at all
fails that shard before it runs anything. A class is never split, so a class fixture is never started in two shards.

**Shard time warning.** A shard that runs longer than the pipeline variable `IntegrationTestShardWarnMinutes` (12, set in `azure-pipelines.yml`) writes a
pipeline warning (`##vso[task.logissue type=warning]`) so that growing test time shows before it breaks the 20-minute target.
Fix it by rebalancing (`test-shards.json`) or by adding a shard (`testShards` and the `publish` condition together, see above).
The warning itself leaves the shard *Succeeded*; a failing `continueOnError` step ends it as *SucceededWithIssues*, which the `publish` condition accepts.

**Path filter for npm-only changes** (`scripts/ci/classify-changes.sh`). When the only changed files are
`src/IdentityServices/ClientApp/package.json` and `package-lock.json` (an npm Dependabot PR), the .NET test jobs are skipped; the
build still runs (`npm run build` of the client is what covers such a change) and so does the image build. The comparison is
`HEAD^1..HEAD` of the pull request's merge commit. **The filter applies to pull request builds only.** Every other build reason
runs the tests, in particular every commit on `main` (CI or manual) and `dev/*`, `test/*`: the restore takes upstream packages from the floating
`0.1.*` range, so a main commit that changes only npm files can still bring untested upstream packages, and a main build pushes the image
(AB#10966). Anything else runs the tests too: a pull request build without a merge commit, an empty change list, a file outside the two names.
Script test: `node --test scripts/ci/classify-changes.test.js` (run by the `build` job). Pipeline variable `CiForceDotnetTests=true` turns the filter
off. To add another file to the npm-only list change `NPM_ONLY_REGEX` in the script.

**Reading a shard run.** Test results are published per shard (run title *Identity integration tests, shard n*); the hang
evidence artifact is `hang-evidence-test_shard_<n>-<attempt>`. The plan table is on the build summary page. The `[Long Running Test]`
lines, the blame-hang evidence and the Mongo samples of "Hang evidence in CI" apply to every shard unchanged.

## Slow tests

**Report on every run.** The step *Slowest tests (top 20)* of every test job (`scripts/ci/steps/run-tests.yml`, the single job
and every shard) runs `scripts/ci/test-duration-report.js` over the TRX files of the job: the 20 slowest tests with their
duration, the number of tests over 30 s and the summed test time, in the log (group *Slowest tests*) and on the build summary
page. It never fails the job (`continueOnError`, a missing TRX only prints a note); test names are data, so `##vso` commands in a
name are defused. Script tests: `scripts/ci/test-duration-report.test.js`, run by the `node --test` line of the build job.

**Budget: no integration test over 30 s on a CI agent.** Where the time of a slow test went, and the fixes:

- *Tenant setups.* Every tenant setup imports the whole seed (seconds on a CI agent). A class whose tests only read a tenant
  hierarchy builds it once per class with `ServiceCollectionFixture.GetOrCreateSharedAsync(key, factory)` and sets the tenants of
  one hierarchy up side by side (`Task.WhenAll`). A test that writes into the shared hierarchy uses its own users or compares
  before and after, so the tests stay independent of their order. Used by the ancestry, source-user lookup, user-store
  concurrency and service-account exchange gate tests.
  The same for the classes on a web host: `CustomWebApplicationFactory.GetOrCreateSharedAsync(key, factory)` builds a
  child tenant once per class (AB#9629; a failed build is not cached, in either helper). A class shares at most three
  tenants (slots); a test that changes what applies to the whole tenant - an e-mail domain rule, an identity provider
  or its self-registration setting, two roles of one name, the roles of TenantOwners, a migration - creates its own and
  says why in a comment `AB#9629: own tenant - <reason>` at that line. A test on a shared tenant that asserts
  "nothing written" counts before and after (the tests of one class run one after another) instead of expecting an
  empty tenant, or narrows the check to its own data (its source user's mappings and shadow users). Used by the
  admin-provisioning facade, cross-tenant second-factor, login-mapping and sibling-grant tests; the sibling-grant tests
  that change the source tenant's allow-list keep their own pair. Order assumption of shared hosts and tenants: every
  child-tenant setup repairs TenantOwners (the system tenant is only reported; `TenantOwnersExcludedRoles.RepairAsync`
  removes AiBudgetAdmin and ClientProvisioning), so a test on a shared tenant must not rely on a TenantOwners state
  that a later setup would change; tests that change TenantOwners keep their own tenant. A run in random order (an
  explicit xUnit seed) checks this assumption and stays part of the verification of such changes.
- *System setup per test.* `IdentityServicesFixture.EnsureSystemTenantSetUpAsync()` runs the default configuration
  of the system tenant once per class; the persistence tests call it instead of `SetupAsync` before every test. A test
  of what the setup itself does (`DataProtectionKeySeedIntegrationTests`) keeps calling the service.
- *Mirror tests.* A child's setup provisions the mirrors of the flagged clients that exist at that moment. The
  client-mirror classes share a child and give a client created after it its mirror through the production path:
  `IClientMirrorProvisioningService.ProvisionForChildTenantAsync` (the service the setup and
  `Client.ProvisionMirrorInTenant` call) or the REST facade, never a test-only hook. Each class keeps at least one test
  on the original path - client first, then a child whose setup creates the mirror - and names it so ("InItsSetup",
  "FromTheChildSetup"). A test that changes the whole child (drops its database user, deletes a tenant configuration)
  keeps its own. The client-mirror REST facade tests (`ClientMirrorRestMethodFacadeTests`,
  `ClientMirrorStaleRemovalFacadeTests`, `ClientMirrorStaleRemovalRefusalFacadeTests`,
  `ClientMirrorOutOfSubtreeReconciliationFacadeTests`, `ClientMirrorOutOfSubtreeAncestorAndMigrationFacadeTests`: the
  facade and refusal checks, the stale removal and its refusals, the out-of-subtree reconciliation, and the ancestor and
  migration cases, with their common arrangement in
  `ClientMirrorRestMethodFacadeTestBase`) share only their plain child: their other tests arrange tenant topologies
  and prove that nothing was written there, which the backfill of another test would break. The shared plain child is
  not dropped after a test and collects the mirrors that other tests provision or backfill into it, so an assertion
  there reads only the test's own client id. Each of their own tenants carries an `AB#9629: own tenant - <reason>`
  line. The five classes were one class of 30 tests that ran serially for about 20 minutes summed; split, they run in parallel, each its own
  collection with its own hosts.
- *Registry wait.* `TenantRegistry` re-reads its cached tenant list for an unknown id only when the snapshot is older than five
  seconds, so a test that polls for a tenant it just created waited up to five seconds per tenant.
  `Infrastructure/TenantRegistryTestSupport.IsTenantKnownAsync` drops the snapshot before the lookup; the tests that poll the
  registry use it. Production code is unchanged.
- *Shard balance.* `test-shards.json` `classWeights` carries the measured seconds of the classes that ran 80 s or longer.

Measured with the Test Results API (sum of the durations of every test result of one build, unit and integration, def 91):

| Build | Test results | Summed test time | Tests over 10 s | Tests over 30 s | Shards |
|---|---|---|---|---|---|
| 170026 (`main`, one test job, before) | 4,328 | 93.2 min | 117 | 15 | — |
| 171504 (`main`, sharded, before the fixes above) | — | 72.6 min | 83 | 6 | slowest 10.6 min |
| 171570 (branch, `shardIntegrationTests=on`, after) | 4,816 | 64.0 min | 36 | 2 | 9.0 / 7.8 / 7.3 min |

The two tests over 30 s in 171570 (`CrossTenantSecondFactorTests.Challenge_ReplayedAfterSuccess_IsVoid` 48.7 s,
`TenantSwitch_CallerNamesAnotherAncestorUser_IsRefused` 41.9 s) took about 10 s in the run before (171563), where four other
tests went over 30 s instead: single tests over 30 s now come from load on the agent, not from the test. A test that stays over
30 s in several runs is one to look at.
