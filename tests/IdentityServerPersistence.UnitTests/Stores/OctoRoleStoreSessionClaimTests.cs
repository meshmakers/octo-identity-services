using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.Services.Infrastructure.Services;
using NSubstitute;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Stores;

/// <summary>
///     Role claims flow into every session principal of the role's users. The sign-in method and the cross-tenant
///     binding of a session are stamped by identity at the sign-in, so a stored role claim of either kind never reaches
///     a session, in any spelling of its type.
/// </summary>
public class OctoRoleStoreSessionClaimTests
{
    [Theory]
    [InlineData(ClaimTypes.AuthenticationMethod, "cross_tenant")]
    [InlineData(ClaimTypes.AuthenticationMethod, "token_exchange")]
    [InlineData("xt_src_tid", "attacker-chosen-tenant")]
    [InlineData("xt_src_uid", "attacker-chosen-user")]
    [InlineData("xt_home_tid", "attacker-chosen-tenant")]
    [InlineData("xt_home_uid", "attacker-chosen-user")]
    [InlineData("XT_HOME_UID", "attacker-chosen-user")]
    public async Task GetClaims_NeverReturnsAStoredSessionClaim(string storedClaimType, string storedValue)
    {
        var role = new RtRoleBuilder()
            .WithClaim(storedClaimType, storedValue)
            .WithClaim("permission", "read")
            .Build();

        var roleClaims = await CreateStore().GetClaimsAsync(role, TestContext.Current.CancellationToken);

        roleClaims.Should().ContainSingle()
            .Which.Should().Match<Claim>(claim => claim.Type == "permission" && claim.Value == "read");
    }

    private static OctoRoleStore CreateStore() => new(Substitute.For<IMultiTenancyResolverService>(), null);
}
