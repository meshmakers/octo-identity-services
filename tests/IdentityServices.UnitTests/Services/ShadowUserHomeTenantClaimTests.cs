using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Shared.TestUtilities.Fakes;
using Xunit;

namespace IdentityServices.UnitTests.Services;

/// <summary>
///     AB#5708 — the <c>home_tenant_id</c> claim of a cross-tenant shadow user is the nearest source
///     tenant of its <c>xt_{tenant}_{user}</c> name, split against the tenant registry. Tenant ids may
///     contain '_', so the first separator is not the end of the tenant id; an ambiguous or
///     unregistered prefix omits the claim (consumers fall back to <c>tenant_id</c>).
/// </summary>
public class ShadowUserHomeTenantClaimTests
{
    private const string LoginTenantId = "child";

    private readonly RegisteredTenantsShadowUserChainResolver _registry =
        new(LoginTenantId, "meshmakers", "karlplus", "home_tenant");

    private const string ChainTenantId = "meshmakers";

    private readonly ICrossTenantBindingVerifier _bindingVerifier = Substitute.For<ICrossTenantBindingVerifier>();

    private readonly ICrossTenantUserProvisioningService _provisioningService =
        Substitute.For<ICrossTenantUserProvisioningService>();

    private readonly OctoTokenClaimsService _sut;

    public ShadowUserHomeTenantClaimTests()
    {
        _provisioningService.GetRolesOfSessionUserAsync(Arg.Any<RtUser>(), Arg.Any<CrossTenantBinding?>())
            .Returns(Array.Empty<string>());

        var allowedTenantsResolver = Substitute.For<IAllowedTenantsResolver>();
        allowedTenantsResolver.ResolveAsync(Arg.Any<string>(), Arg.Any<RtUser>())
            .Returns(new List<string> { LoginTenantId, ChainTenantId });
        _bindingVerifier.VerifyAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string?>(),
                Arg.Is<IEnumerable<Claim>?>(claims => CrossTenantBinding.Read(claims) != null))
            .Returns(CrossTenantBinding.ForLocalIdentity(ChainTenantId, "home-user-1"));

        _sut = new OctoTokenClaimsService(
            allowedTenantsResolver,
            _registry,
            Substitute.For<IClientRoleStore>(),
            Substitute.For<IOctoResourceStore>(),
            _bindingVerifier,
            _provisioningService);
    }

    private async Task<string?> HomeTenantClaimOfAsync(string userName)
        => (await PopulateAsync(userName, CrossTenantSessionClaims.VerifiedFrom(ChainTenantId, "home-user-1")))
            .FindFirst(OctoClaimTypes.HomeTenantId)?.Value;

    private async Task<ClaimsIdentity> PopulateAsync(string userName, IEnumerable<Claim>? sessionClaims)
    {
        var identity = new ClaimsIdentity("test");
        var user = new RtUser { RtId = OctoObjectId.GenerateNewId(), UserName = userName };

        await _sut.PopulateUserClaimsAsync(identity, user, LoginTenantId, sessionClaims);

        return identity;
    }

    private static IReadOnlyList<string> AllowedTenantsOf(ClaimsIdentity identity)
        => identity.FindAll(OctoClaimTypes.AllowedTenants).Select(claim => claim.Value).ToList();

    [Fact]
    public async Task ShadowUserWithAVerifiedBinding_GetsTheTenantsOfItsChain()
    {
        var identity = await PopulateAsync("xt_meshmakers_gerald",
            CrossTenantSessionClaims.VerifiedFrom(ChainTenantId, "home-user-1"));

        AllowedTenantsOf(identity).Should().BeEquivalentTo([LoginTenantId, ChainTenantId]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ShadowUserWithoutAVerifiedBinding_IsOnlyAUserOfTheLoginTenant(bool withProvenance)
    {
        var sessionClaims = withProvenance ? CrossTenantSessionClaims.ProvenanceWithoutBinding() : [];

        var identity = await PopulateAsync("xt_meshmakers_gerald", sessionClaims);

        AllowedTenantsOf(identity).Should().Equal(LoginTenantId);
        identity.FindFirst(OctoClaimTypes.HomeTenantId).Should().BeNull();
    }

    [Fact]
    public async Task LocalUser_GetsItsResolvedTenantsWithoutABinding()
    {
        var identity = await PopulateAsync("meshmakers_gerald", []);

        AllowedTenantsOf(identity).Should().BeEquivalentTo([LoginTenantId, ChainTenantId]);
        await _bindingVerifier.DidNotReceiveWithAnyArgs().VerifyAsync(default!, default!, default, default);
    }

    [Fact]
    public async Task ShadowUser_CarriesItsSourceTenant()
        => (await HomeTenantClaimOfAsync("xt_meshmakers_gerald")).Should().Be("meshmakers");

    [Fact]
    public async Task NestedShadowUser_CarriesTheNearestSourceTenant()
        => (await HomeTenantClaimOfAsync("xt_karlplus_xt_meshmakers_gerald")).Should().Be("karlplus");

    [Fact]
    public async Task ShadowUserOfAnUnderscoreTenant_CarriesTheFullTenantId()
        => (await HomeTenantClaimOfAsync("xt_home_tenant_admin")).Should().Be("home_tenant",
            "the first-separator split used to stamp the non-existent tenant 'home'");

    [Fact]
    public async Task AmbiguousShadowName_OmitsTheClaim()
    {
        // "acme" and "acme_corp" both exist: xt_acme_corp_boss is boss@acme_corp or corp_boss@acme.
        _registry.Register("acme", "acme_corp");

        (await HomeTenantClaimOfAsync("xt_acme_corp_boss")).Should().BeNull();
    }

    [Fact]
    public async Task UnregisteredSourceTenant_OmitsTheClaim()
        => (await HomeTenantClaimOfAsync("xt_gone_admin")).Should().BeNull();

    [Fact]
    public async Task LocalUser_HasNoHomeTenantClaim()
        => (await HomeTenantClaimOfAsync("meshmakers_gerald")).Should().BeNull();

    [Fact]
    public async Task ShadowUserRoles_AreResolvedForTheVerifiedBinding()
    {
        var verifiedBinding = CrossTenantBinding.ForLocalIdentity(ChainTenantId, "home-user-1");
        _provisioningService.GetRolesOfSessionUserAsync(Arg.Any<RtUser>(), verifiedBinding)
            .Returns(["TenantOwner"]);

        var identity = await PopulateAsync("xt_meshmakers_gerald",
            CrossTenantSessionClaims.VerifiedFrom(ChainTenantId, "home-user-1"));

        identity.FindAll(global::OpenIddict.Abstractions.OpenIddictConstants.Claims.Role).Select(claim => claim.Value)
            .Should().BeEquivalentTo(["TenantOwner"]);
    }

    [Fact]
    public async Task ShadowUserWithoutAVerifiedBinding_RolesAreResolvedWithoutOne()
    {
        await PopulateAsync("xt_meshmakers_gerald", sessionClaims: null);

        await _provisioningService.Received(1).GetRolesOfSessionUserAsync(Arg.Any<RtUser>(), null);
        await _provisioningService.DidNotReceive()
            .GetRolesOfSessionUserAsync(Arg.Any<RtUser>(), Arg.Is<CrossTenantBinding?>(binding => binding != null));
    }
}
