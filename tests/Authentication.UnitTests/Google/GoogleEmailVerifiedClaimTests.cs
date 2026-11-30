using System.Security.Claims;
using System.Text.Json;
using FluentAssertions;
using Meshmakers.Octo.Backend.Authentication.DynamicAuth;
using Meshmakers.Octo.Backend.Authentication.Google;
using Meshmakers.Octo.Backend.Authentication.Secrets;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Microsoft.AspNetCore.Authentication.Google;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace Authentication.UnitTests.Google;

/// <summary>
///     AB#10232: Google's userinfo response carries <c>email_verified</c>, which the default claim actions of the Google
///     handler drop. The scheme creator maps it, so the login can tell a verified address from an unverified one.
/// </summary>
public class GoogleEmailVerifiedClaimTests
{
    [Theory]
    [InlineData("""{"sub":"1","email":"a@example.com","email_verified":true}""", "True")]
    [InlineData("""{"sub":"1","email":"a@example.com","email_verified":false}""", "False")]
    public void TheUserInfoEmailVerified_BecomesAClaim(string userInfo, string expected)
    {
        var identity = RunClaimActions(userInfo);

        identity.FindAll("email_verified").Select(c => c.Value).Should().Equal(expected);
    }

    [Fact]
    public void WithoutEmailVerifiedInTheUserInfo_NoClaimIsAdded()
    {
        RunClaimActions("""{"sub":"1","email":"a@example.com"}""").FindAll("email_verified").Should().BeEmpty();
    }

    private static ClaimsIdentity RunClaimActions(string userInfo)
    {
        var builder = Substitute.For<IDynamicAuthOptionsBuilder<GoogleOptions>>();
        var options = new GoogleOptions();
        builder.CreateOptions(Arg.Any<string>()).Returns(options);
        var creator = new GoogleAuthSchemeCreator(builder, Substitute.For<IIdentityProviderSecretReader>());

        creator.Create(new RtGoogleIdentityProvider
        {
            RtId = OctoObjectId.GenerateNewId(), Name = "Google", ClientId = "google-client"
        });

        var identity = new ClaimsIdentity("Google");
        using var json = JsonDocument.Parse(userInfo);
        foreach (var action in options.ClaimActions)
        {
            action.Run(json.RootElement, identity, "Google");
        }

        return identity;
    }
}
