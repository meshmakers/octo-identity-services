using System.Text;
using FluentAssertions;
using Meshmakers.Octo.Backend.IdentityServices.Methods;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Methods;
using Meshmakers.Octo.Services.Methods.Authorization;
using Xunit;

namespace IdentityServices.UnitTests.Methods;

/// <summary>
///     T2 of the sole-administrator exception on the method bus: the caller counts as "without actor" only when the
///     forwarded token is readable and carries no <c>act</c> claim. Every other case fails closed.
/// </summary>
public class IdentityMethodCallerRulesHasNoActorTests
{
    private static readonly CkMethodPrincipal Principal = new("user-1", [], [], null, "tenant-a");

    private static string Segment(string json) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string Jwt(string payload) =>
        $"{Segment("""{"alg":"none","typ":"JWT"}""")}.{Segment(payload)}.";

    [Fact]
    public void AReadableTokenWithoutAct_HasNoActor() =>
        IdentityMethodCallerRules.HasNoActor(Principal, Jwt("""{"sub":"user-1"}""")).Should().BeTrue();

    [Fact]
    public void AReadableTokenWithAct_HasAnActor() =>
        IdentityMethodCallerRules.HasNoActor(Principal, Jwt("""{"sub":"user-1","act":{"sub":"agent"}}"""))
            .Should().BeFalse();

    [Fact]
    public void AnEncryptedToken_FailsClosed()
    {
        // A JWE in compact form: header, encrypted key, IV, cipher text, tag; its claims cannot be read
        var jwe = string.Join(".", Segment("""{"alg":"RSA-OAEP","enc":"A256GCM","typ":"JWT"}"""), Segment("key"),
            Segment("iv"), Segment("""{"sub":"user-1","act":{"sub":"agent"}}"""), Segment("tag"));

        IdentityMethodCallerRules.HasNoActor(Principal, jwe).Should().BeFalse();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-token")]
    public void NoOrAnUnreadableToken_FailsClosed(string? token) =>
        IdentityMethodCallerRules.HasNoActor(Principal, token).Should().BeFalse();

    [Fact]
    public void NoPrincipal_FailsClosed() =>
        IdentityMethodCallerRules.HasNoActor(null, Jwt("""{"sub":"user-1"}""")).Should().BeFalse();
}
