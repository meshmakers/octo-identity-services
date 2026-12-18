using Microsoft.AspNetCore.Hosting;
using System.Runtime.CompilerServices;
using FluentAssertions;
using Xunit;

namespace IdentityServices.IntegrationTests.Infrastructure;

/// <summary>
///     The host leak guard of <see cref="TestHostTracker" />. A host that outlives its owner, or a disposed host
///     that is still reachable, keeps its whole service graph for the rest of the test process; with several hundred
///     hosts per run that filled the 12 Gi CI agent (OutOfMemoryException, <c>Test Run Aborted</c>).
/// </summary>
/// <remarks>
///     Own factories, independent of the shared web factory: the tests count and collect the hosts they build themselves.
/// </remarks>
public class TestHostLeakGuardTests
{
    [Fact]
    public async Task AFactory_DisposesEveryHostItBuilt_DerivedHostsIncluded()
    {
        var factory = new CustomWebApplicationFactory();
        var before = TestHostTracker.Created(TestHostKind.WebHost);
        try
        {
            await factory.InitializeAsync();
            using (var client = factory.CreateClient())
            {
                using var response = await client.GetAsync("/.well-known/openid-configuration",
                    TestContext.Current.CancellationToken);
            }

            // A derivative the test never disposes itself: the factory disposes it with its own host.
            var derived = factory.WithWebHostBuilder(_ => { });
            using (var client = derived.CreateClient())
            {
                using var response = await client.GetAsync("/.well-known/openid-configuration",
                    TestContext.Current.CancellationToken);
            }

            TestHostTracker.Created(TestHostKind.WebHost).Should().BeGreaterThanOrEqualTo(before + 2,
                "the tracker must count the factory's host and the derived host, otherwise the guard checks nothing");
            TestHostTracker.UndisposedOf(factory).Should().HaveCount(2);
            factory.UndisposedDerivedFactoryCount.Should().Be(1,
                "the factory keeps a derivative the test did not dispose, so it can dispose it at its end");
        }
        finally
        {
            await factory.DisposeAsync();
        }

        TestHostTracker.UndisposedOf(factory).Should().BeEmpty();
    }

    [Fact]
    public void AHostThatOutlivesItsOwner_FailsTheGuard_AndNamesTheTestClass()
    {
        var owner = new object();
        var released = TestHostTracker.Register(TestHostKind.WebHost, owner);
        released.Dispose();
        TestHostTracker.Register(TestHostKind.WebHost, owner);

        var act = () => TestHostTracker.AssertOwnerReleased(owner);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage($"*host leak: 1 host(s)*{nameof(TestHostLeakGuardTests)}*");
        TestHostTracker.UndisposedOf(owner).Should().BeEmpty("a reported leak is reported once, not again at the end");
    }

    [Fact]
    public async Task ADisposedDerivedHost_IsCollectable_WhileItsFactoryStillRuns()
    {
        var factory = new CustomWebApplicationFactory();
        try
        {
            await factory.InitializeAsync();
            using (var client = factory.CreateClient())
            {
                using var response = await client.GetAsync("/.well-known/openid-configuration",
                    TestContext.Current.CancellationToken);
            }

            var derivedServices = await StartUseAndDisposeDerivedHostAsync(factory);
            factory.UndisposedDerivedFactoryCount.Should().Be(0,
                "a derivative the test disposed must leave its class fixture's list");

            // The host's entry point (Program's app.Run() on its own thread) ends shortly after the dispose and holds the
            // host until then: give it a few seconds, far less than a test class runs.
            for (var attempt = 0; attempt < 40 && derivedServices.IsAlive; attempt++)
            {
                GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
                GC.WaitForPendingFinalizers();
                if (derivedServices.IsAlive)
                {
                    await Task.Delay(250, TestContext.Current.CancellationToken);
                }
            }

            derivedServices.IsAlive.Should().BeFalse(
                "a host a test disposed must not stay reachable until the end of its test class: every test that builds " +
                "a derived host (WithWebHostBuilder) would otherwise keep one full service graph per test");
            GC.KeepAlive(factory);
        }
        finally
        {
            await factory.DisposeAsync();
        }
    }

    [Fact]
    public async Task ASharedHost_IsBuiltOncePerKey_SurvivesATestsDispose_AndEndsWithItsFactory()
    {
        var factory = new CustomWebApplicationFactory();
        var before = TestHostTracker.Created(TestHostKind.WebHost);
        try
        {
            await factory.InitializeAsync();
            var configured = 0;
            void Configure(IWebHostBuilder _) => Interlocked.Increment(ref configured);

            var first = factory.SharedWithWebHostBuilder("a", Configure);
            var second = factory.SharedWithWebHostBuilder("a", Configure);
            var other = factory.SharedWithWebHostBuilder("b", Configure);

            second.Should().BeSameAs(first, "one host per key and factory");
            other.Should().NotBeSameAs(first, "another key is another configuration");

            using (var client = first.CreateClient())
            {
                using var response = await client.GetAsync("/.well-known/openid-configuration",
                    TestContext.Current.CancellationToken);
                response.IsSuccessStatusCode.Should().BeTrue();
            }

            var services = first.Services;

            // A test that disposes the shared host (await using, using) must not end it for the next test of its class.
            await first.DisposeAsync();
            first.Dispose();
            factory.SharedWithWebHostBuilder("a", Configure).Services.Should().BeSameAs(services);
            using (var client = first.CreateClient())
            {
                using var response = await client.GetAsync("/.well-known/openid-configuration",
                    TestContext.Current.CancellationToken);
                response.IsSuccessStatusCode.Should().BeTrue("the shared host still serves after a test disposed it");
            }

            configured.Should().Be(1, "only the host of key 'a' was started, once");
            TestHostTracker.Created(TestHostKind.WebHost).Should().BeGreaterThanOrEqualTo(before + 1);
            TestHostTracker.UndisposedOf(factory).Should().HaveCount(1,
                "only the shared host of key 'a' was started (the factory's own host and key 'b' were never used)");
            factory.UndisposedDerivedFactoryCount.Should().Be(2, "both shared hosts belong to the factory until it ends");
        }
        finally
        {
            await factory.DisposeAsync();
        }

        TestHostTracker.UndisposedOf(factory).Should().BeEmpty("the factory ends its shared hosts with its own host");
        factory.UndisposedDerivedFactoryCount.Should().Be(0);
    }

    [Fact]
    public void ASharedValue_IsCreatedOncePerKey()
    {
        var factory = new CustomWebApplicationFactory();
        var created = 0;
        object Create() => new { n = Interlocked.Increment(ref created) };

        var first = factory.GetOrCreateShared("x", Create);
        factory.GetOrCreateShared("x", Create).Should().BeSameAs(first);
        factory.GetOrCreateShared("y", Create).Should().NotBeSameAs(first);
        created.Should().Be(2);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static async Task<WeakReference> StartUseAndDisposeDerivedHostAsync(CustomWebApplicationFactory factory)
    {
        var derived = factory.WithWebHostBuilder(_ => { });
        using (var client = derived.CreateClient())
        {
            using var response = await client.GetAsync("/.well-known/openid-configuration",
                TestContext.Current.CancellationToken);
            response.IsSuccessStatusCode.Should().BeTrue();
        }

        var services = new WeakReference(derived.Services);
        await derived.DisposeAsync();
        return services;
    }
}
