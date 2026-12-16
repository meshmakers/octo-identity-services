using System.Security.Claims;
using System.Text;
using FluentAssertions;
using IdentityServerPersistence.Services;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.Backend.IdentityServices.Methods;
using Meshmakers.Octo.Services.Methods.Authorization;
using Xunit;

namespace IdentityServices.UnitTests.Authorization;

/// <summary>
///     The role change caller carries the source and home identities its token binds, on the REST path from the
///     bearer's claims and on the method path from the forwarded token; an incomplete binding carries none.
/// </summary>
public class RoleChangeCallerBoundIdentitiesTests
{
    private static readonly CrossTenantBinding Binding = new("parent", "source-user", "root", "home-user");

    private static readonly CkMethodPrincipal MethodPrincipal = new("shadow-1", [], [], null, "child");

    private static string Segment(string json) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string UnsignedJwt(string payload) =>
        $"{Segment("""{"alg":"none","typ":"JWT"}""")}.{Segment(payload)}.";

    [Fact]
    public void RestCaller_ReadsTheBoundSourceAndHomeIdentities()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "shadow-1"), .. Binding.ToClaims()]));

        RoleChangeCaller.FromPrincipal(principal).BoundIdentities.Should()
            .BeEquivalentTo([("parent", "source-user"), ("root", "home-user")]);
    }

    [Fact]
    public void RestCaller_WithAnIncompleteBinding_HasNoBoundIdentities()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "shadow-1"), new Claim(CrossTenantBinding.SourceUserClaimType, "source-user")]));

        RoleChangeCaller.FromPrincipal(principal).BoundIdentities.Should().BeEmpty();
    }

    [Fact]
    public void MethodCaller_ReadsTheBindingOfTheForwardedToken()
    {
        var token = UnsignedJwt(
            """{"sub":"shadow-1","xt_src_tid":"parent","xt_src_uid":"source-user","xt_home_tid":"root","xt_home_uid":"home-user"}""");

        IdentityMethodCallerRules.ToRoleChangeCaller(MethodPrincipal, token).BoundIdentities.Should()
            .BeEquivalentTo([("parent", "source-user"), ("root", "home-user")]);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("not-a-token")]
    public void MethodCaller_WithoutAReadableToken_HasNoBoundIdentities(string? token) =>
        IdentityMethodCallerRules.ToRoleChangeCaller(MethodPrincipal, token).BoundIdentities.Should().BeEmpty();
}
