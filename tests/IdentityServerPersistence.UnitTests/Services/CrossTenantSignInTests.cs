using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence.Services;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Services;

public class CrossTenantSignInTests
{
    [Theory]
    [InlineData(CrossTenantSignIn.AuthenticationMethod)]
    [InlineData(CrossTenantSignIn.ExchangeAuthenticationMethod)]
    public void IsFromVerifiedHomeIdentity_WithAHomeVerifiedMethod_IsTrue(string authenticationMethod)
    {
        var claims = new[] { new Claim("sub", "u1"), new Claim("amr", authenticationMethod) };

        CrossTenantSignIn.IsFromVerifiedHomeIdentity(claims).Should().BeTrue();
    }

    [Theory]
    [InlineData("pwd")]
    [InlineData("external")]
    [InlineData("impersonation")]
    [InlineData("mfa")]
    [InlineData("CROSS_TENANT")]
    public void IsFromVerifiedHomeIdentity_WithAnyOtherMethod_IsFalse(string authenticationMethod)
    {
        var claims = new[] { new Claim("amr", authenticationMethod) };

        CrossTenantSignIn.IsFromVerifiedHomeIdentity(claims).Should().BeFalse();
    }

    [Fact]
    public void IsFromVerifiedHomeIdentity_TheValueUnderAnotherClaimType_IsFalse()
    {
        var claims = new[] { new Claim("acr", CrossTenantSignIn.AuthenticationMethod) };

        CrossTenantSignIn.IsFromVerifiedHomeIdentity(claims).Should().BeFalse();
    }

    [Fact]
    public void IsFromVerifiedHomeIdentity_WithoutClaims_IsFalse()
    {
        CrossTenantSignIn.IsFromVerifiedHomeIdentity(null).Should().BeFalse();
        CrossTenantSignIn.IsFromVerifiedHomeIdentity([]).Should().BeFalse();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SessionClaims_CarryTheProvenance_AndTheSecondFactorOnlyWhenVerified(bool secondFactorVerified)
    {
        var binding = new CrossTenantBinding("middle", "u2", "home", "u1");

        var sessionClaims = CrossTenantSignIn.SessionClaims(secondFactorVerified, binding);

        CrossTenantSignIn.IsFromVerifiedHomeIdentity(sessionClaims).Should().BeTrue();
        SecondFactorEvidence.IsPresent(sessionClaims).Should().Be(secondFactorVerified);
        CrossTenantBinding.Read(sessionClaims).Should().Be(binding);
    }
}
