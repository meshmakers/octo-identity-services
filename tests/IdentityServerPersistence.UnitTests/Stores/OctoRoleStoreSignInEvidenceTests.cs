using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.Services.Infrastructure.Services;
using NSubstitute;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Stores;

/// <summary>
///     Role claims flow into every session principal of the role's users. An <c>amr</c> value describes a sign-in, so
///     a role claim must never mint one: anything able to write a role (a restore writes the tenant database directly)
///     could otherwise give a planted shadow user the provenance of its home identity.
/// </summary>
public class OctoRoleStoreSignInEvidenceTests
{
    [Theory]
    [InlineData("amr", CrossTenantSignIn.AuthenticationMethod)]
    [InlineData("amr", CrossTenantSignIn.ExchangeAuthenticationMethod)]
    [InlineData("AMR", CrossTenantSignIn.AuthenticationMethod)]
    [InlineData("amr", "mfa")]
    public async Task GetClaims_NeverReturnsAStoredAuthenticationMethod(string storedClaimType, string storedValue)
    {
        var role = new RtRoleBuilder()
            .WithClaim(storedClaimType, storedValue)
            .WithClaim("permission", "read")
            .Build();

        var roleClaims = await CreateStore().GetClaimsAsync(role, TestContext.Current.CancellationToken);

        CrossTenantSignIn.IsFromVerifiedHomeIdentity(roleClaims).Should().BeFalse();
        SecondFactorEvidence.IsPresent(roleClaims).Should().BeFalse();
        roleClaims.Should().ContainSingle(claim => claim.Type == "permission" && claim.Value == "read");
        roleClaims.Should().NotContain(claim =>
            string.Equals(claim.Type, SecondFactorEvidence.AuthenticationMethodClaimType,
                StringComparison.OrdinalIgnoreCase));
    }

    private static OctoRoleStore CreateStore() => new(Substitute.For<IMultiTenancyResolverService>(), null);
}
