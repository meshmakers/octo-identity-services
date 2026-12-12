using System.Runtime.CompilerServices;
using FluentAssertions;
using Xunit;

namespace IdentityServices.IntegrationTests.Infrastructure;

/// <summary>
///     AB#10903: the host leak guard of <see cref="TestHostTracker" />. A host that outlives its owner, or a disposed host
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
                "a derivative the test disposed must leave its class fixture's list (AB#10903)");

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
                "a derived host (WithWebHostBuilder) would otherwise keep one full service graph per test (AB#10903)");
            GC.KeepAlive(factory);
        }
        finally
        {
            await factory.DisposeAsync();
        }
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
