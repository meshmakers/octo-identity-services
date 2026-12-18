using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence.Services;
using Meshmakers.Octo.Backend.IdentityServices.Controllers.Protocol;
using Xunit;

namespace IdentityServices.UnitTests.Controllers;

/// <summary>
///     A refreshed token is rebuilt from the user, and the claims that describe the sign-in come from the stored grant.
///     The provenance of a cross-tenant shadow user's session must survive that, or a refresh would end the home
///     fallback of a genuine session.
/// </summary>
public class RefreshGrantSessionClaimsTests
{
    [Theory]
    [InlineData(CrossTenantSignIn.AuthenticationMethod)]
    [InlineData(CrossTenantSignIn.ExchangeAuthenticationMethod)]
    public void CopySessionClaims_KeepsTheCrossTenantProvenance(string authenticationMethod)
    {
        var storedGrant = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "u1"), new Claim("amr", authenticationMethod), new Claim("amr", "mfa")], "stored"));
        var refreshedIdentity = new ClaimsIdentity([new Claim("sub", "u1")], "refreshed");

        TokenEndpointController.CopySessionClaims(storedGrant, refreshedIdentity);

        CrossTenantSignIn.IsFromVerifiedHomeIdentity(refreshedIdentity.Claims).Should().BeTrue();
        SecondFactorEvidence.IsPresent(refreshedIdentity.Claims).Should().BeTrue();
    }

    [Fact]
    public void CopySessionClaims_OfALocalSession_AddsNoProvenance()
    {
        var storedGrant = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "u1"), new Claim("amr", "pwd")], "stored"));
        var refreshedIdentity = new ClaimsIdentity([new Claim("sub", "u1")], "refreshed");

        TokenEndpointController.CopySessionClaims(storedGrant, refreshedIdentity);

        CrossTenantSignIn.IsFromVerifiedHomeIdentity(refreshedIdentity.Claims).Should().BeFalse();
    }
}
