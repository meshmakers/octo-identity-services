using System.Reflection;
using FluentAssertions;
using IdentityServerPersistence.Services;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServices.IntegrationTests.Infrastructure;

/// <summary>
///     Waiting for a tenant that a test created a moment ago to show up in <see cref="ITenantRegistry" />.
/// </summary>
/// <remarks>
///     The registry reads the tenant list into a cached snapshot and re-reads it for an unknown tenant id only when the
///     snapshot is older than <see cref="TenantRegistry.MissRefreshInterval" />. A test that creates a tenant while the
///     snapshot is young therefore sees the miss for up to that interval (five seconds) however often it asks, and a
///     suite that creates a few hundred tenants spent minutes in that wait. <see cref="IsTenantKnownAsync" /> drops the
///     snapshot first, so the next lookup reads the registry: the test still waits for the registry to know the tenant
///     (and for the polling loop around it), without waiting for the snapshot to age. Production code is not
///     touched.
/// </remarks>
internal static class TenantRegistryTestSupport
{
    private static readonly string? SnapshotCacheKey = typeof(TenantRegistry)
        .GetField("CacheKey", BindingFlags.NonPublic | BindingFlags.Static)?
        .GetRawConstantValue() as string;

    /// <summary>
    ///     Whether the registry behind <paramref name="services" /> knows <paramref name="tenantId" />; the cached
    ///     snapshot is dropped before the lookup. A registry whose snapshot key cannot be found (renamed) is asked as
    ///     it is, the caller's polling loop then waits for the snapshot to age, as before.
    /// </summary>
    public static async Task<bool> IsTenantKnownAsync(this IServiceProvider services, string tenantId)
    {
        if (SnapshotCacheKey != null)
        {
            services.GetService<IMemoryCache>()?.Remove(SnapshotCacheKey);
        }

        return await services.GetRequiredService<ITenantRegistry>().TryGetRepositoryAsync(tenantId) != null;
    }

    /// <summary>
    ///     AB#9629: asserts that the cached registry snapshot of <paramref name="host" /> (no miss refresh) lists every one
    ///     of <paramref name="tenantIds" />. A refusal test calls it before the refused call, so the refusal it asserts
    ///     comes from the rule under test and not from a tenant the host does not know yet (both answer
    ///     <c>SOURCE_TENANT_NOT_PERMITTED</c>).
    /// </summary>
    public static async Task ShouldKnowTenantsInItsCachedRegistryAsync(this WebApplicationFactory<Program> host,
        params string[] tenantIds)
    {
        using var scope = host.Services.CreateScope();
        (await scope.ServiceProvider.GetRequiredService<ITenantRegistry>().GetRegisteredTenantsAsync())
            .Select(t => t.TenantId).Should().Contain(tenantIds,
                "the host must know every tenant of the call before a refusal can be attributed to the rule under test");
    }
}
