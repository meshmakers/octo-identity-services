using FluentAssertions;
using Meshmakers.Octo.Backend.IdentityServices.Methods;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Services.Methods.Authorization;
using Microsoft.AspNetCore.Identity;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.UnitTests.Methods;

/// <summary>
///     The acting user of the credential-change log line of <c>User.ResetPassword</c> and <c>User.DisableTwoFactor</c>:
///     the user name, else the token's client, else <c>(unknown)</c>; never the subject, and never <c>null</c> (which the
///     line would show as an anonymous reset token, misattributing an administrator's reset).
/// </summary>
public class UserResetPasswordActingUserTests
{
    private static readonly string Subject = OctoObjectId.GenerateNewId().ToString();

    private readonly UserManager<RtUser> _userManager = Substitute.For<UserManager<RtUser>>(
        Substitute.For<IUserStore<RtUser>>(), null, null, null, null, null, null, null, null);

    [Fact]
    public async Task ResolvedUser_IsNamedByUserName()
    {
        _userManager.FindByIdAsync(Subject).Returns(new RtUser { UserName = "admin" });

        var actor = await UserResetPasswordHandler.ActingUserAsync(_userManager,
            new CkMethodPrincipal(Subject, ["UserManagement"], ["octo_api"]) { TokenClientId = "studio" });

        actor.Should().Be("admin");
    }

    [Fact]
    public async Task UnresolvableUserCaller_IsNamedByTheTokenClient_NeverTheSubject()
    {
        _userManager.FindByIdAsync(Subject).Returns((RtUser?)null);

        var actor = await UserResetPasswordHandler.ActingUserAsync(_userManager,
            new CkMethodPrincipal(Subject, ["UserManagement"], ["octo_api"]) { TokenClientId = "studio" });

        actor.Should().Be("client studio").And.NotContain(Subject);
    }

    [Fact]
    public async Task UserCallerWithoutAnyClient_IsUnknown()
    {
        _userManager.FindByIdAsync(Subject).Returns((RtUser?)null);

        var actor = await UserResetPasswordHandler.ActingUserAsync(_userManager,
            new CkMethodPrincipal(Subject, ["UserManagement"], ["octo_api"]));

        actor.Should().Be(UserResetPasswordHandler.UnknownActor);
    }

    [Fact]
    public async Task ServiceToken_IsNamedByItsClient_WithAHostileClientIdNamedNone()
    {
        (await UserResetPasswordHandler.ActingUserAsync(_userManager,
                new CkMethodPrincipal(null, ["UserManagement"], ["octo_api"], "ops")))
            .Should().Be("client ops");
        (await UserResetPasswordHandler.ActingUserAsync(_userManager,
                new CkMethodPrincipal(null, ["UserManagement"], ["octo_api"], "ops\nFAKE")))
            .Should().Be("client none");
    }
}
