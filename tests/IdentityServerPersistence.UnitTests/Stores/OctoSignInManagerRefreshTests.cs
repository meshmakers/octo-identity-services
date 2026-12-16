using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Stores;

/// <summary>
///     A session is signed in again after a change of the user (a removed external login, 2FA turned off). It keeps
///     every authentication method it had, so a shadow user's session neither loses its cross-tenant provenance nor its
///     second factor.
/// </summary>
public class OctoSignInManagerRefreshTests
{
    private const string SessionUserId = "68b0000000000000000000c3";

    private readonly IAuthenticationService _authenticationService = Substitute.For<IAuthenticationService>();
    private readonly UserManager<RtUser> _userManager = Substitute.For<UserManager<RtUser>>(
        Substitute.For<IUserStore<RtUser>>(), null, null, null, null, null, null, null, null);
    private readonly IUserClaimsPrincipalFactory<RtUser> _claimsFactory =
        Substitute.For<IUserClaimsPrincipalFactory<RtUser>>();

    private ClaimsPrincipal? _signedInPrincipal;

    public OctoSignInManagerRefreshTests()
    {
        _userManager.GetUserId(Arg.Any<ClaimsPrincipal>()).Returns(SessionUserId);
        _userManager.GetUserIdAsync(Arg.Any<RtUser>()).Returns(SessionUserId);
        _claimsFactory.CreateAsync(Arg.Any<RtUser>()).Returns(_ => new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, SessionUserId)], IdentityConstants.ApplicationScheme)));
        _authenticationService
            .SignInAsync(Arg.Any<HttpContext>(), Arg.Any<string>(), Arg.Do<ClaimsPrincipal>(principal =>
                _signedInPrincipal = principal), Arg.Any<AuthenticationProperties>())
            .Returns(Task.CompletedTask);
    }

    [Fact]
    public async Task Refresh_KeepsEveryAuthenticationMethodOfTheSession()
    {
        SessionWith(
            new Claim(SecondFactorEvidence.AuthenticationMethodClaimType, CrossTenantSignIn.AuthenticationMethod),
            SecondFactorEvidence.CreateClaim());

        await CreateManager().RefreshSignInAsync(new RtUserBuilder().WithUserName("xt_home_alice").Build());

        _signedInPrincipal.Should().NotBeNull();
        CrossTenantSignIn.IsFromVerifiedHomeIdentity(_signedInPrincipal!.Claims).Should().BeTrue();
        SecondFactorEvidence.IsPresent(_signedInPrincipal.Claims).Should().BeTrue();
    }

    [Fact]
    public async Task Refresh_OfASessionWithoutProvenance_AddsNone()
    {
        SessionWith(new Claim(SecondFactorEvidence.AuthenticationMethodClaimType, "pwd"));

        await CreateManager().RefreshSignInAsync(new RtUserBuilder().WithUserName("xt_home_alice").Build());

        _signedInPrincipal.Should().NotBeNull();
        CrossTenantSignIn.IsFromVerifiedHomeIdentity(_signedInPrincipal!.Claims).Should().BeFalse();
        SecondFactorEvidence.IsPresent(_signedInPrincipal.Claims).Should().BeFalse();
    }

    [Fact]
    public async Task Refresh_KeepsTheCrossTenantBindingOfTheSession()
    {
        var binding = new CrossTenantBinding("middle", "68b0000000000000000000d1", "home", "68b0000000000000000000d2");
        SessionWith([.. CrossTenantSignIn.SessionClaims(secondFactorVerified: false, binding)]);

        await CreateManager().RefreshSignInAsync(new RtUserBuilder().WithUserName("xt_middle_xt_home_alice").Build());

        CrossTenantBinding.Read(_signedInPrincipal!.Claims).Should().Be(binding);
    }

    [Fact]
    public async Task Refresh_WithoutAnAuthenticatedSession_FallsBackWithoutProvenanceOrBinding()
    {
        _authenticationService.AuthenticateAsync(Arg.Any<HttpContext>(), Arg.Any<string>())
            .Returns(AuthenticateResult.NoResult());

        await CreateManager().RefreshSignInAsync(new RtUserBuilder().WithUserName("xt_home_alice").Build());

        AssertNoCrossTenantSessionClaims();
    }

    [Fact]
    public async Task Refresh_OfAnotherUsersSession_FallsBackWithoutCarryingItsProvenanceOrBinding()
    {
        SessionWith([.. CrossTenantSignIn.SessionClaims(secondFactorVerified: true,
            CrossTenantBinding.ForLocalIdentity("home", "68b0000000000000000000d2"))]);
        _userManager.GetUserIdAsync(Arg.Any<RtUser>()).Returns("68b0000000000000000000ff");

        await CreateManager().RefreshSignInAsync(new RtUserBuilder().WithUserName("xt_home_mallory").Build());

        AssertNoCrossTenantSessionClaims();
    }

    private void AssertNoCrossTenantSessionClaims()
    {
        var signedInClaims = _signedInPrincipal?.Claims.ToList() ?? [];
        CrossTenantSignIn.IsFromVerifiedHomeIdentity(signedInClaims).Should().BeFalse();
        signedInClaims.Should().NotContain(claim => CrossTenantBinding.IsBindingClaimType(claim.Type));
    }

    private void SessionWith(params Claim[] authenticationMethods)
    {
        var sessionIdentity = new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, SessionUserId), .. authenticationMethods],
            IdentityConstants.ApplicationScheme);
        var sessionTicket = new AuthenticationTicket(new ClaimsPrincipal(sessionIdentity),
            IdentityConstants.ApplicationScheme);
        _authenticationService.AuthenticateAsync(Arg.Any<HttpContext>(), Arg.Any<string>())
            .Returns(AuthenticateResult.Success(sessionTicket));
    }

    private OctoSignInManager CreateManager()
    {
        var requestServices = new ServiceCollection()
            .AddSingleton(_authenticationService)
            .BuildServiceProvider();
        var contextAccessor = Substitute.For<IHttpContextAccessor>();
        contextAccessor.HttpContext.Returns(new DefaultHttpContext { RequestServices = requestServices });

        return new OctoSignInManager(_userManager, contextAccessor, _claimsFactory,
            Options.Create(new IdentityOptions()), Substitute.For<ILogger<SignInManager<RtUser>>>(),
            Substitute.For<IAuthenticationSchemeProvider>(), Substitute.For<IUserConfirmation<RtUser>>());
    }
}
