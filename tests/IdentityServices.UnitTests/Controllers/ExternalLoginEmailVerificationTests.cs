using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.Services.Login;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.Backend.Authentication;
using Meshmakers.Octo.Backend.Authentication.Services;
using Meshmakers.Octo.Backend.IdentityServices.Controllers.Api;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict.Interaction;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Configuration;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NSubstitute;
using OpenIddict.Abstractions;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Fakes;
using Xunit;

namespace IdentityServices.UnitTests.Controllers;

/// <summary>
///     The user an external login creates stores <c>EmailConfirmed</c> from the provider's verification
///     (<c>email_verified</c>, Entra ID <c>xms_edov</c>, LDAP by configuration), never from the presence of an e-mail, and
///     e-mail domain group rules read it (<c>LoginGroupAssignmentService</c>). These tests run the real login paths
///     (<c>ExternalLoginCallback</c>, <c>LdapLogin</c>) and read the user handed to <c>UserManager.CreateAsync</c>.
/// </summary>
public class ExternalLoginEmailVerificationTests
{
    private const string TenantId = "tenanta";
    private const string Email = "victim@example.com";

    private readonly IOctoInteractionService _interaction = Substitute.For<IOctoInteractionService>();
    private readonly IOctoIdentityProviderStore _providers = Substitute.For<IOctoIdentityProviderStore>();
    private readonly ILdapAuthenticationService _ldap = Substitute.For<ILdapAuthenticationService>();
    private readonly ILoginGroupAssignmentService _groups = Substitute.For<ILoginGroupAssignmentService>();
    private readonly IAuthenticationService _authentication = Substitute.For<IAuthenticationService>();
    private readonly UserManager<RtUser> _userManager;
    private readonly SignInManager<RtUser> _signInManager;
    private readonly AuthApiController _sut;
    private RtUser? _created;

    public ExternalLoginEmailVerificationTests()
    {
        _userManager = Substitute.For<UserManager<RtUser>>(Substitute.For<IUserStore<RtUser>>(),
            Substitute.For<IOptions<IdentityOptions>>(), Substitute.For<IPasswordHasher<RtUser>>(),
            Array.Empty<IUserValidator<RtUser>>(), Array.Empty<IPasswordValidator<RtUser>>(),
            Substitute.For<ILookupNormalizer>(), Substitute.For<IdentityErrorDescriber>(),
            Substitute.For<IServiceProvider>(), Substitute.For<ILogger<UserManager<RtUser>>>());
        _userManager.CreateAsync(Arg.Do<RtUser>(u => _created = u)).Returns(IdentityResult.Success);
        _userManager.AddLoginAsync(Arg.Any<RtUser>(), Arg.Any<UserLoginInfo>()).Returns(IdentityResult.Success);
        _signInManager = Substitute.For<SignInManager<RtUser>>(_userManager, Substitute.For<IHttpContextAccessor>(),
            Substitute.For<IUserClaimsPrincipalFactory<RtUser>>(), Substitute.For<IOptions<IdentityOptions>>(),
            Substitute.For<ILogger<SignInManager<RtUser>>>(), Substitute.For<IAuthenticationSchemeProvider>(),
            Substitute.For<IUserConfirmation<RtUser>>());
        _interaction.IsValidReturnUrl(Arg.Any<string?>()).Returns(true);
        _ldap.IsLdapSchemeAsync(Arg.Any<string>()).Returns(true);

        _sut = new AuthApiController(_interaction, Substitute.For<IAuthenticationSchemeProvider>(),
            Substitute.For<IOctoClientStore>(), _signInManager, _userManager, Substitute.For<IIdentityAuditService>(),
            Substitute.For<IOpenIddictTokenStore<RtOAuthToken>>(), _ldap, Substitute.For<ICrossTenantAuthenticationService>(),
            Substitute.For<IExternalTenantUserMappingStore>(), _providers, _groups,
            Substitute.For<IEntraIdVerifiedIdentifierEnrollmentService>(), new EphemeralDataProtectionProvider(),
            Substitute.For<ICrossTenantUserProvisioningService>(), Substitute.For<ICrossTenantSecondFactorVerifier>(),
            new RegisteredTenantsShadowUserChainResolver("OctoSystem"),
            Substitute.For<IOptionsMonitor<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>>(),
            Options.Create(new OctoSystemConfiguration { SystemTenantId = "OctoSystem" }),
            Substitute.For<Meshmakers.Octo.Backend.IdentityServices.Services.IUserCredentialChangeService>(),
            new Meshmakers.Octo.Backend.IdentityServices.Services.CrossTenantChallengeReplayGuard(
                new Microsoft.Extensions.Caching.Memory.MemoryCache(
                    new Microsoft.Extensions.Caching.Memory.MemoryCacheOptions())),
            new Meshmakers.Octo.Backend.IdentityServices.Services.SignInRateLimiter(
                Options.Create(new IdentityServerPersistence.Configuration.Options.OctoIdentityServicesOptions())),
            Substitute.For<IOctoTenantLoginProviders>(), Substitute.For<ICrossTenantAncestryGuard>(),
            Substitute.For<ICrossTenantBindingVerifier>(),
            Substitute.For<ILogger<AuthApiController>>());

        var services = new ServiceCollection().AddSingleton(_authentication).BuildServiceProvider();
        _sut.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext { RequestServices = services },
            RouteData = new RouteData(new RouteValueDictionary { { "tenantId", TenantId } })
        };
    }

    /// <summary>
    ///     Abuse case A2 (spoofed e-mail): a provider that does not say the address is verified creates an unconfirmed user,
    ///     so no e-mail domain rule applies. Facebook and Microsoft personal accounts never say it; Google and Entra ID
    ///     only when the user's address is verified.
    /// </summary>
    [Theory]
    [InlineData("google", null)]
    [InlineData("google", "false")]
    [InlineData("entra", null)]
    [InlineData("entra", "false")]
    [InlineData("facebook", null)]
    [InlineData("microsoft", null)]
    public async Task AnExternalLoginWithoutAVerifiedEmail_CreatesAnUnconfirmedUser(string kind, string? emailVerified)
    {
        await ExternalCallbackAsync(kind, Claims(Email, (ExternalEmailVerification.EmailVerifiedClaimType, emailVerified)));

        _created.Should().NotBeNull("the login creates the user");
        _created!.Email.Should().Be(Email);
        _created.EmailConfirmed.Should().BeFalse("an e-mail the provider did not verify is not confirmed");
        await _groups.Received(1).AssignGroupsAsync(_created, Arg.Any<RtIdentityProvider?>());
    }

    /// <summary>Entra ID sends an e-mail taken from the UPN only: unverified, even with <c>xms_edov</c>.</summary>
    [Fact]
    public async Task AnEntraLoginWhoseEmailComesFromTheUpn_CreatesAnUnconfirmedUser()
    {
        await ExternalCallbackAsync("entra",
        [
            new Claim(ClaimTypes.NameIdentifier, "ext-1"), new Claim("upn", Email),
            new Claim(ExternalEmailVerification.EntraEmailDomainOwnerVerifiedClaimType, "true")
        ]);

        _created!.Email.Should().Be(Email);
        _created.EmailConfirmed.Should().BeFalse();
    }

    /// <summary>Regression A4: a verified e-mail is confirmed (Google <c>email_verified</c>, Entra ID <c>xms_edov</c>).</summary>
    [Theory]
    [InlineData("google", "email_verified")]
    [InlineData("entra", "email_verified")]
    [InlineData("entra", "xms_edov")]
    public async Task AnExternalLoginWithAVerifiedEmail_CreatesAConfirmedUser(string kind, string claimType)
    {
        await ExternalCallbackAsync(kind, Claims(Email, (claimType, "true")));

        _created!.EmailConfirmed.Should().BeTrue();
    }

    /// <summary>A3: an LDAP / Active Directory login is verified by configuration and creates a confirmed user.</summary>
    [Fact]
    public async Task AnLdapLogin_CreatesAConfirmedUser()
    {
        var scheme = $"{TenantId}:corp-ldap";
        _providers.GetByNameAsync("corp-ldap").Returns(new RtOpenLdapIdentityProvider
        {
            RtId = OctoObjectId.GenerateNewId(), Name = "corp-ldap", IsEnabled = true, AllowSelfRegistration = true
        });
        var principal = new ClaimsPrincipal(new ClaimsIdentity(Claims(Email), "ldap"));
        _ldap.AuthenticateAsync(scheme, "victim", "pw").Returns(new LdapAuthenticationResult
        {
            Succeeded = true, LoginInfo = new ExternalLoginInfo(principal, scheme, "ldap-key-1", "LDAP")
        });

        var result = await _sut.LdapLogin(new LdapLoginRequestDto
        {
            Scheme = scheme, Username = "victim", Password = "pw", ReturnUrl = "/x"
        });

        result.Value!.Success.Should().BeTrue(result.Value.ErrorMessage);
        _created!.EmailConfirmed.Should().BeTrue();
    }

    /// <summary>
    ///     Pin: the claims of an external identity provider never reach the session. The sign-in method and the
    ///     cross-tenant binding are stamped by identity itself, so a provider sending them stamps nothing.
    /// </summary>
    [Theory]
    [InlineData("amr", "cross_tenant")]
    [InlineData(ClaimTypes.AuthenticationMethod, "token_exchange")]
    [InlineData("xt_src_tid", "attacker-chosen-tenant")]
    [InlineData("xt_src_uid", "attacker-chosen-user")]
    [InlineData("xt_home_tid", "attacker-chosen-tenant")]
    [InlineData("xt_home_uid", "attacker-chosen-user")]
    public async Task AnExternalLogin_NeverCarriesTheProvidersSignInClaimsIntoTheSession(string claimType,
        string claimValue)
    {
        await ExternalCallbackAsync("google", Claims(Email, (claimType, claimValue)));

        await _signInManager.Received(1).SignInAsync(_created!, false, null);
        await _signInManager.DidNotReceiveWithAnyArgs().SignInWithClaimsAsync(default!, default(bool), default!);
        await _userManager.DidNotReceiveWithAnyArgs().AddClaimAsync(default!, default!);
        await _userManager.DidNotReceiveWithAnyArgs().AddClaimsAsync(default!, default!);
    }

    private async Task ExternalCallbackAsync(string kind, List<Claim> claims)
    {
        var name = $"{kind}-provider";
        _providers.GetByNameAsync(name).Returns(Provider(kind, name));
        var ticket = new AuthenticationTicket(new ClaimsPrincipal(new ClaimsIdentity(claims, kind)),
            new AuthenticationProperties(new Dictionary<string, string?>
            {
                ["scheme"] = $"{TenantId}:{name}", ["returnUrl"] = "/x"
            }), OctoAuthSchemes.ExternalCookieScheme);
        _authentication.AuthenticateAsync(Arg.Any<HttpContext>(), OctoAuthSchemes.ExternalCookieScheme)
            .Returns(AuthenticateResult.Success(ticket));

        var result = await _sut.ExternalLoginCallback();

        result.Should().BeOfType<RedirectResult>().Which.Url.Should().Be("/x", "the login runs through to the end");
    }

    private static List<Claim> Claims(string email, params (string Type, string? Value)[] extra)
    {
        var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, "ext-1"), new(ClaimTypes.Email, email) };
        claims.AddRange(extra.Where(e => e.Value != null).Select(e => new Claim(e.Type, e.Value!)));
        return claims;
    }

    private static RtIdentityProvider Provider(string kind, string name)
    {
        var id = OctoObjectId.GenerateNewId();
        return kind switch
        {
            "google" => new RtGoogleIdentityProvider { RtId = id, Name = name, IsEnabled = true, AllowSelfRegistration = true },
            "entra" => new RtAzureEntraIdIdentityProvider { RtId = id, Name = name, IsEnabled = true, AllowSelfRegistration = true },
            "facebook" => new RtFacebookIdentityProvider { RtId = id, Name = name, IsEnabled = true, AllowSelfRegistration = true },
            _ => new RtMicrosoftIdentityProvider { RtId = id, Name = name, IsEnabled = true, AllowSelfRegistration = true }
        };
    }
}
