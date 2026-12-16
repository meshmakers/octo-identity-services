using IdentityServerPersistence.Services;
using NSubstitute;

namespace IdentityServices.UnitTests.Authorization;

internal static class SourceUserLookups
{
    public static ICrossTenantAuthenticationService EverySourceUserExists()
    {
        var lookup = Substitute.For<ICrossTenantAuthenticationService>();
        lookup.UserExistsInTenantAsync(default!, default!).ReturnsForAnyArgs(true);
        return lookup;
    }
}
