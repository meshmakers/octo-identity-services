using FluentAssertions;
using IdentityServerPersistence.SystemStores;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Stores;

/// <summary>
///     A cross-tenant shadow user signs in through its home tenant only. A password hash stored on it by any means
///     (a restore writes the tenant database directly) never signs it in.
/// </summary>
public class OctoUserManagerShadowUserPasswordTests
{
    private const string KnownPassword = "Kn0wn!pass";

    private readonly IUserPasswordStore<RtUser> _store =
        Substitute.For<IUserPasswordStore<RtUser>, IUserSecurityStampStore<RtUser>>();

    [Theory]
    [InlineData("xt_home_victim")]
    [InlineData("XT_home_victim")]
    public async Task ShadowUserWithAStoredPassword_IsRefused(string shadowUserName)
    {
        var shadowUser = UserWithStoredPassword(shadowUserName);

        var passwordAccepted = await CreateManager().CheckPasswordAsync(shadowUser, KnownPassword);

        passwordAccepted.Should().BeFalse();
    }

    [Fact]
    public async Task LocalUserWithTheRightPassword_IsAccepted()
    {
        var localUser = UserWithStoredPassword("alice");

        var passwordAccepted = await CreateManager().CheckPasswordAsync(localUser, KnownPassword);

        passwordAccepted.Should().BeTrue();
    }

    private RtUser UserWithStoredPassword(string userName)
    {
        var user = new RtUserBuilder().WithUserName(userName).Build();
        var storedHash = new PasswordHasher<RtUser>().HashPassword(user, KnownPassword);
        _store.GetPasswordHashAsync(user, Arg.Any<CancellationToken>()).Returns(storedHash);
        return user;
    }

    private OctoUserManager CreateManager() =>
        new(_store, Options.Create(new IdentityOptions()), new PasswordHasher<RtUser>(), [], [],
            new UpperInvariantLookupNormalizer(), new IdentityErrorDescriber(), Substitute.For<IServiceProvider>(),
            NullLogger<UserManager<RtUser>>.Instance);
}
