using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence.Services;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Shared.TestUtilities.Fakes;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Services;

/// <summary>
///     A shadow user's home is read from the ids bound on the verified crossing; a stored rename of the shadow user or of
///     a tier of its chain refuses the session instead of carrying it to another person.
/// </summary>
public class CrossTenantBindingVerifierTests
{
    private const string ShadowTenant = "target";
    private const string MiddleTenant = "middle";
    private const string HomeTenant = "home";
    private const string ShadowUserId = "68b0000000000000000000a1";
    private const string MalloryId = "68b0000000000000000000b1";
    private const string AdminId = "68b0000000000000000000b2";
    private const string MiddleShadowId = "68b0000000000000000000c1";

    private readonly ICrossTenantAuthenticationService _crossTenantAuth =
        Substitute.For<ICrossTenantAuthenticationService>();

    private readonly CrossTenantBindingVerifier _sut;

    public CrossTenantBindingVerifierTests()
    {
        _crossTenantAuth.FindUserNameByIdInTenantAsync(HomeTenant, MalloryId).Returns("mallory");
        _crossTenantAuth.FindUserNameByIdInTenantAsync(HomeTenant, AdminId).Returns("admin");
        _crossTenantAuth.FindUserNameByIdInTenantAsync(MiddleTenant, MiddleShadowId).Returns("xt_home_mallory");
        _sut = new CrossTenantBindingVerifier(_crossTenantAuth,
            new RegisteredTenantsShadowUserChainResolver(ShadowTenant, MiddleTenant, HomeTenant),
            Substitute.For<ILogger<CrossTenantBindingVerifier>>());
    }

    [Fact]
    public async Task LocalUser_IsItsOwnHome()
    {
        var binding = await _sut.VerifyAsync(HomeTenant, AdminId, "admin", []);

        binding.Should().Be(CrossTenantBinding.ForLocalIdentity(HomeTenant, AdminId));
    }

    [Theory]
    [InlineData("xt_home_mallory")]
    [InlineData("XT_home_mallory")]
    public async Task ShadowUserWithMatchingBinding_IsItsBoundHome(string shadowUserName)
    {
        var bound = CrossTenantBinding.ForLocalIdentity(HomeTenant, MalloryId);

        var binding = await _sut.VerifyAsync(ShadowTenant, ShadowUserId, shadowUserName, SessionOf(bound));

        binding.Should().Be(bound);
    }

    [Theory]
    [InlineData("xt_home_admin")]
    [InlineData("XT_home_admin")]
    public async Task StoredRenameAfterTheCrossing_IsRefused(string renamedShadowUserName)
    {
        var boundToMallory = CrossTenantBinding.ForLocalIdentity(HomeTenant, MalloryId);

        var binding = await _sut.VerifyAsync(ShadowTenant, ShadowUserId, renamedShadowUserName,
            SessionOf(boundToMallory));

        binding.Should().BeNull();
    }

    [Fact]
    public async Task StoredRenameOfAMiddleTier_IsRefused()
    {
        _crossTenantAuth.FindUserNameByIdInTenantAsync(MiddleTenant, MiddleShadowId).Returns("xt_home_admin");
        var bound = CrossTenantBinding.ForCrossing(MiddleTenant, MiddleShadowId,
            CrossTenantBinding.ForLocalIdentity(HomeTenant, MalloryId));

        var binding = await _sut.VerifyAsync(ShadowTenant, ShadowUserId, "xt_middle_xt_home_admin", SessionOf(bound));

        binding.Should().BeNull();
    }

    [Fact]
    public async Task ChainedShadowUserWithMatchingBinding_IsItsBoundHome()
    {
        var bound = CrossTenantBinding.ForCrossing(MiddleTenant, MiddleShadowId,
            CrossTenantBinding.ForLocalIdentity(HomeTenant, MalloryId));

        var binding = await _sut.VerifyAsync(ShadowTenant, ShadowUserId, "xt_middle_xt_home_mallory",
            SessionOf(bound));

        binding.Should().Be(bound);
    }

    [Fact]
    public async Task BindingOfAnotherTenant_IsRefused()
    {
        var bound = CrossTenantBinding.ForLocalIdentity(MiddleTenant, MalloryId);

        var binding = await _sut.VerifyAsync(ShadowTenant, ShadowUserId, "xt_home_mallory", SessionOf(bound));

        binding.Should().BeNull();
    }

    [Fact]
    public async Task BindingWithoutCrossTenantProvenance_IsRefused()
    {
        var forgedClaims = CrossTenantBinding.ForLocalIdentity(HomeTenant, MalloryId).ToClaims()
            .Append(new Claim(SecondFactorEvidence.AuthenticationMethodClaimType, "pwd"));

        var binding = await _sut.VerifyAsync(ShadowTenant, ShadowUserId, "xt_home_mallory", forgedClaims);

        binding.Should().BeNull();
    }

    [Fact]
    public async Task ProvenanceWithoutBinding_IsRefused()
    {
        var sessionClaims = new[]
        {
            new Claim(SecondFactorEvidence.AuthenticationMethodClaimType, CrossTenantSignIn.AuthenticationMethod)
        };

        var binding = await _sut.VerifyAsync(ShadowTenant, ShadowUserId, "xt_home_mallory", sessionClaims);

        binding.Should().BeNull();
    }

    [Fact]
    public async Task TwoBoundHomeUsers_AreRefused()
    {
        var sessionClaims = SessionOf(CrossTenantBinding.ForLocalIdentity(HomeTenant, MalloryId))
            .Append(new Claim(CrossTenantBinding.HomeUserClaimType, AdminId));

        var binding = await _sut.VerifyAsync(ShadowTenant, ShadowUserId, "xt_home_mallory", sessionClaims);

        binding.Should().BeNull();
    }

    [Fact]
    public async Task BoundUserThatCannotBeRead_IsRefused()
    {
        _crossTenantAuth.FindUserNameByIdInTenantAsync(HomeTenant, MalloryId).Returns((string?)null);

        var binding = await _sut.VerifyAsync(ShadowTenant, ShadowUserId, "xt_home_mallory",
            SessionOf(CrossTenantBinding.ForLocalIdentity(HomeTenant, MalloryId)));

        binding.Should().BeNull();
    }

    private static IEnumerable<Claim> SessionOf(CrossTenantBinding binding)
        => CrossTenantSignIn.SessionClaims(secondFactorVerified: false, binding);
}
