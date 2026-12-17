using FluentAssertions;
using IdentityServerPersistence.Services;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace IdentityServices.IntegrationTests.Infrastructure;

/// <summary>
///     AB#9629: a shared host (<see cref="CustomWebApplicationFactory.SharedWithWebHostBuilder" />) keeps its own tenant
///     registry snapshot. A tenant created after the host's last registry read is unknown to that host until the snapshot
///     ages, although the factory already knows it; in CI that refused a mapping create with
///     <c>SOURCE_TENANT_NOT_PERMITTED</c> (no registry ancestry for the new tenant).
///     <see cref="CustomWebApplicationFactory.WaitUntilTenantKnownAsync" /> waits for every started shared host.
/// </summary>
public class SharedHostTenantRegistryTests(CustomWebApplicationFactory factory) : IntegrationTestBase(factory)
{
    [Fact]
    public async Task ASharedHostThatReadTheRegistryBeforeATenantWasCreated_KnowsTheTenant_AfterTheFactoryWaited()
    {
        var host = Factory.SharedWithWebHostBuilder("registry-probe", _ => { });
        using (var scope = host.Services.CreateScope())
        {
            // The host reads the registry now: its snapshot predates the tenant below.
            await scope.ServiceProvider.GetRequiredService<ITenantRegistry>().GetRegisteredTenantsAsync();
        }

        var childTenantId = $"shreg{Guid.NewGuid():N}"[..20];
        var systemContext = Factory.Services.GetRequiredService<ISystemContext>();
        using (var session = await systemContext.GetAdminSessionAsync())
        {
            session.StartTransaction();
            await systemContext.CreateChildTenantAsync(session, childTenantId, childTenantId);
            await session.CommitTransactionAsync();
        }

        await Factory.WaitUntilTenantKnownAsync(childTenantId, TestContext.Current.CancellationToken);

        using (var scope = host.Services.CreateScope())
        {
            // The cached list (no miss refresh): without the wait it is the snapshot read before the tenant existed.
            (await scope.ServiceProvider.GetRequiredService<ITenantRegistry>().GetRegisteredTenantsAsync())
                .Select(t => t.TenantId).Should().Contain(childTenantId,
                    "the factory waits until every started shared host knows a tenant created a moment ago");
            (await scope.ServiceProvider.GetRequiredService<ICrossTenantAncestryGuard>()
                    .GetRegistryAncestorsAsync(childTenantId))
                .Should().Contain(id => string.Equals(id, NormalizedSystemTenantId, StringComparison.OrdinalIgnoreCase),
                    "the shared host resolves the new tenant's registry ancestry");
        }
    }
}
