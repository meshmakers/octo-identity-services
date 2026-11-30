using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;

namespace IdentityServices.IntegrationTests.Infrastructure;

/// <summary>
///     The <see cref="DeclaredRolePolicy" /> of production for tests that build the identity-data consumer by hand:
///     the real <see cref="BootstrapPlatformRoleCatalog" /> over the embedded <c>System.Identity.Bootstrap</c> seed.
/// </summary>
internal static class TestDeclaredRolePolicy
{
    private static readonly Lazy<BootstrapPlatformRoleCatalog> CatalogInstance = new(() =>
    {
        var services = new ServiceCollection();
        services.AddBlueprintSystemIdentityBootstrapV1();
        var provider = services.BuildServiceProvider();
        var catalog = new BootstrapPlatformRoleCatalog(
            provider.GetServices<Meshmakers.Octo.ConstructionKit.Contracts.BlueprintCatalogs.IBlueprintEmbeddedSource>(),
            NullLogger<BootstrapPlatformRoleCatalog>.Instance);
        if (catalog.WellKnownNames.Count == 0)
        {
            throw new InvalidOperationException("The embedded System.Identity.Bootstrap seed has no roles.");
        }

        return catalog;
    });

    private static readonly Lazy<DeclaredRolePolicy> Instance = new(() => new DeclaredRolePolicy(CatalogInstance.Value));

    /// <summary>The real platform role catalog over the embedded seed.</summary>
    public static BootstrapPlatformRoleCatalog Catalog => CatalogInstance.Value;

    /// <summary>The policy with the real platform role set.</summary>
    public static DeclaredRolePolicy Real => Instance.Value;
}
