using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence.Configuration.Options;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NSubstitute;
using OpenIddict.Server;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Shared.TestUtilities.Fakes;
using Xunit;

namespace IdentityServices.UnitTests.Services;

/// <summary>
///     AB#4966 — which source identity a token exchange runs from.
/// </summary>
/// <remarks>
///     The hierarchy under test mirrors the one that exposed the bug in production:
///     <c>octosystem → bernkopf → {bierok, tecob}</c>, where the bernkopf user is itself a shadow of an
///     octosystem user (<c>xt_octosystem_admin</c>). bernkopf IS an ancestor of bierok, so its own
///     mapping is the one describing this user there — rewriting to the home tenant skipped it and
///     produced a role-less token.
/// </remarks>
public class TenantExchangeSourceSelectionTests
{
    private const string Target = "bierok";
    private const string Source = "bernkopf";
    private const string Home = "octosystem";
    private const string SourceUserId = "source-user-1";
    private const string HomeUserId = "home-user-1";
    private const string ShadowUserName = "xt_octosystem_admin";

    private readonly ICrossTenantAuthenticationService _crossTenantAuth =
        Substitute.For<ICrossTenantAuthenticationService>();

    private readonly IExternalTenantUserMappingStore _mappingStore =
        Substitute.For<IExternalTenantUserMappingStore>();

    // The tenant registry the shadow user names are unwound against (AB#5708).
    private readonly RegisteredTenantsShadowUserChainResolver _registry = new(Target, Source, Home);

    private readonly IIdentityAuditService _auditService = Substitute.For<IIdentityAuditService>();

    private readonly Meshmakers.Octo.Backend.IdentityServices.CrossTenantAudit.ICrossTenantGrantAuditRecorder _grantAudit =
        Substitute.For<Meshmakers.Octo.Backend.IdentityServices.CrossTenantAudit.ICrossTenantGrantAuditRecorder>();

    private readonly TenantExchangeProcessor _sut;

    public TenantExchangeSourceSelectionTests()
    {
        var options = Options.Create(new OctoIdentityServicesOptions
        {
            AuthorityUrl = "https://identity.example.com/"
        });

        _sut = new TenantExchangeProcessor(
            Substitute.For<IOptionsMonitor<OpenIddictServerOptions>>(),
            options,
            _crossTenantAuth,
            Substitute.For<ICrossTenantUserProvisioningService>(),
            _registry,
            _mappingStore,
            Substitute.For<UserManager<RtUser>>(
                Substitute.For<IUserStore<RtUser>>(),
                Substitute.For<IOptions<IdentityOptions>>(),
                Substitute.For<IPasswordHasher<RtUser>>(),
                Array.Empty<IUserValidator<RtUser>>(),
                Array.Empty<IPasswordValidator<RtUser>>(),
                Substitute.For<ILookupNormalizer>(),
                Substitute.For<IdentityErrorDescriber>(),
                Substitute.For<IServiceProvider>(),
                Substitute.For<ILogger<UserManager<RtUser>>>()),
            Substitute.For<IHttpContextAccessor>(),
            _auditService,
            _grantAudit,
            Substitute.For<Meshmakers.Octo.Backend.IdentityServices.OpenIddict.IGrantTenantGenerationGuard>(),
            Substitute.For<IdentityServerPersistence.Services.ServiceAccountExchange.IServiceAccountExchangeGate>(),
            Substitute.For<ILogger<TenantExchangeProcessor>>());
    }

    private static CrossTenantAuthResult ResultFor(string tenantId, string userId) => new()
    {
        SourceTenantId = tenantId,
        SourceUserId = userId,
        SourceUserName = "whoever"
    };

    private static RtExternalTenantUserMapping Mapping() => new()
    {
        RtId = OctoObjectId.GenerateNewId()
    };

    private void GateAllows(string tenantId, string userId) =>
        _crossTenantAuth.ValidateCrossTenantAccessAsync(Target, tenantId, userId)
            .Returns(ResultFor(tenantId, userId));

    private void GateDenies(string tenantId, string userId) =>
        _crossTenantAuth.ValidateCrossTenantAccessAsync(Target, tenantId, userId)
            .Returns((CrossTenantAuthResult?)null);

    private void SourceIsShadowUser()
    {
        _crossTenantAuth.FindUserNameByIdInTenantAsync(Source, SourceUserId).Returns(ShadowUserName);
        _crossTenantAuth.FindUserNameByIdInTenantAsync(Home, HomeUserId).Returns("admin");
    }

    private static IReadOnlyList<Claim> VerifiedHomeSession(string homeTenantId = Home, string homeUserId = HomeUserId)
        => CrossTenantSessionClaims.VerifiedFrom(homeTenantId, homeUserId);

    [Fact]
    public async Task NestedShadowUser_WithMappingOnTheImmediateSource_ExchangesFromThatSource()
    {
        // Arrange: the source is a shadow user AND an ancestor of the target, and the target holds a
        // mapping for it. Before AB#4966 the home rewrite skipped that mapping and issued no roles.
        SourceIsShadowUser();
        GateAllows(Source, SourceUserId);
        GateAllows(Home, HomeUserId);
        _mappingStore.FindBySourceUserAsync(Source, SourceUserId).Returns(Mapping());
        _mappingStore.FindBySourceUserAsync(Home, HomeUserId).Returns((RtExternalTenantUserMapping?)null);

        // Act
        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId, subjectClaims: VerifiedHomeSession());

        // Assert
        result.Should().NotBeNull();
        result!.SourceTenantId.Should().Be(Source);
        result.SourceUserId.Should().Be(SourceUserId);
    }

    [Fact]
    public async Task SiblingSource_FallsBackToTheHomeIdentity()
    {
        // Arrange: a sibling is not an ancestor, so only the home identity can reach the target.
        SourceIsShadowUser();
        GateDenies(Source, SourceUserId);
        GateAllows(Home, HomeUserId);
        _mappingStore.FindBySourceUserAsync(Home, HomeUserId).Returns(Mapping());

        // Act
        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId, subjectClaims: VerifiedHomeSession());

        // Assert
        result.Should().NotBeNull();
        result!.SourceTenantId.Should().Be(Home);
        result.SourceUserId.Should().Be(HomeUserId);
    }

    [Fact]
    public async Task ShadowSource_SessionNotFromTheHomeIdentity_IsNeitherItsHomeNorItself()
    {
        SourceIsShadowUser();
        GateAllows(Source, SourceUserId);
        GateAllows(Home, HomeUserId);
        _mappingStore.FindBySourceUserAsync(Source, SourceUserId).Returns(Mapping());
        _mappingStore.FindBySourceUserAsync(Home, HomeUserId).Returns(Mapping());

        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId, subjectClaims: []);

        result.Should().BeNull();
        await _crossTenantAuth.DidNotReceive().FindUserIdByNameInTenantAsync(Home, Arg.Any<string>());
        await _crossTenantAuth.DidNotReceiveWithAnyArgs().ValidateCrossTenantAccessAsync(default!, default!, default!);
    }

    [Theory]
    [InlineData("xt_home_admin")]
    [InlineData("XT_home_admin")]
    public async Task ShadowSource_WhoseNameLookupFailed_IsStillRefusedWithoutProvenance(string gateUserName)
    {
        _crossTenantAuth.FindUserNameByIdInTenantAsync(Source, SourceUserId).Returns((string?)null);
        _crossTenantAuth.ValidateCrossTenantAccessAsync(Target, Source, SourceUserId)
            .Returns(new CrossTenantAuthResult
            {
                SourceTenantId = Source,
                SourceUserId = SourceUserId,
                SourceUserName = gateUserName
            });
        _mappingStore.FindBySourceUserAsync(Source, SourceUserId).Returns(Mapping());

        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId, subjectClaims: []);

        result.Should().BeNull();
    }

    [Fact]
    public async Task ShadowSource_WhoseNameLookupFailed_IsRefusedEvenWithABinding()
    {
        _crossTenantAuth.FindUserNameByIdInTenantAsync(Source, SourceUserId).Returns((string?)null);
        _crossTenantAuth.ValidateCrossTenantAccessAsync(Target, Source, SourceUserId)
            .Returns(new CrossTenantAuthResult
            {
                SourceTenantId = Source,
                SourceUserId = SourceUserId,
                SourceUserName = ShadowUserName
            });
        _mappingStore.FindBySourceUserAsync(Source, SourceUserId).Returns(Mapping());

        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId,
            subjectClaims: VerifiedHomeSession());

        result.Should().BeNull("a binding cannot be checked against a name that could not be read");
    }

    [Fact]
    public async Task ShadowSource_WithAProvenanceButNoBinding_IsRefused()
    {
        SourceIsShadowUser();
        GateAllows(Source, SourceUserId);
        GateAllows(Home, HomeUserId);
        _mappingStore.FindBySourceUserAsync(Arg.Any<string>(), Arg.Any<string>()).Returns(Mapping());
        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId,
            subjectClaims: CrossTenantSessionClaims.ProvenanceWithoutBinding());

        result.Should().BeNull("a session from before the binding fails closed and signs in again");
        await _crossTenantAuth.DidNotReceiveWithAnyArgs().ValidateCrossTenantAccessAsync(default!, default!, default!);
    }

    [Fact]
    public async Task Exchange_OfAShadowSessionWithoutABinding_IsAuditedAsNotFromAHomeIdentity()
    {
        const string reason = "session not established from a home identity";
        SourceIsShadowUser();

        var outcome = await _sut.ExchangeAsync(Source, SourceUserId, Target, subjectHasSecondFactor: false,
            subjectClaims: CrossTenantSessionClaims.ProvenanceWithoutBinding());

        outcome.Error.Should().Be(global::OpenIddict.Abstractions.OpenIddictConstants.Errors.AccessDenied);
        outcome.ShadowUser.Should().BeNull();
        await _grantAudit.Received(1).RecordExchangeRefusedAsync(Target, Source, SourceUserId, reason);
        await _auditService.Received(1).StoreFailureAsync("Token Exchange Failure",
            Arg.Is<string>(message => message.EndsWith(reason, StringComparison.Ordinal)));
        await _crossTenantAuth.DidNotReceiveWithAnyArgs().ValidateCrossTenantAccessAsync(default!, default!, default!);
    }

    [Fact]
    public async Task ShadowSource_WithABindingToAnotherHomeUser_IsRefused()
    {
        const string victimUserId = "victim-1";
        SourceIsShadowUser();
        _crossTenantAuth.FindUserNameByIdInTenantAsync(Home, victimUserId).Returns("victim");
        GateAllows(Home, victimUserId);
        _mappingStore.FindBySourceUserAsync(Home, victimUserId).Returns(Mapping());

        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId,
            subjectClaims: VerifiedHomeSession(homeUserId: victimUserId));

        result.Should().BeNull("the bound home user is not the one the shadow user's name unwinds to");
        await _crossTenantAuth.DidNotReceive().ValidateCrossTenantAccessAsync(Target, Home, victimUserId);
    }

    [Fact]
    public async Task LocalSource_WithoutCrossTenantProvenance_IsJudgedAsItself()
    {
        _crossTenantAuth.FindUserNameByIdInTenantAsync(Source, SourceUserId).Returns("kbernkopf");
        GateAllows(Source, SourceUserId);
        _mappingStore.FindBySourceUserAsync(Source, SourceUserId).Returns(Mapping());

        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId, subjectClaims: []);

        result.Should().NotBeNull();
        result!.SourceUserId.Should().Be(SourceUserId);
    }

    [Fact]
    public async Task MappingOnlyOnTheHomeIdentity_PrefersTheHomeIdentity()
    {
        // Arrange: both candidates may reach the target, but only the home one is mapped there.
        // Preferring the immediate source blindly would regress this configuration to no roles.
        SourceIsShadowUser();
        GateAllows(Source, SourceUserId);
        GateAllows(Home, HomeUserId);
        _mappingStore.FindBySourceUserAsync(Source, SourceUserId).Returns((RtExternalTenantUserMapping?)null);
        _mappingStore.FindBySourceUserAsync(Home, HomeUserId).Returns(Mapping());

        // Act
        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId, subjectClaims: VerifiedHomeSession());

        // Assert
        result.Should().NotBeNull();
        result!.SourceTenantId.Should().Be(Home);
    }

    [Fact]
    public async Task NoMappingAnywhere_StillExchangesFromAnAuthorizedCandidate()
    {
        // Arrange: nothing is mapped. The exchange should behave as before rather than be denied.
        SourceIsShadowUser();
        GateAllows(Source, SourceUserId);
        GateAllows(Home, HomeUserId);
        _mappingStore.FindBySourceUserAsync(Arg.Any<string>(), Arg.Any<string>())
            .Returns((RtExternalTenantUserMapping?)null);

        // Act
        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId, subjectClaims: VerifiedHomeSession());

        // Assert
        result.Should().NotBeNull();
        result!.SourceTenantId.Should().Be(Source);
    }

    [Fact]
    public async Task DirectUser_IsNeverRewrittenToAHomeTenant()
    {
        // Arrange: a plain local user carries no xt_ prefix, so there is no home identity to consider.
        _crossTenantAuth.FindUserNameByIdInTenantAsync(Source, SourceUserId).Returns("kbernkopf");
        GateAllows(Source, SourceUserId);
        _mappingStore.FindBySourceUserAsync(Source, SourceUserId).Returns(Mapping());

        // Act
        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId, subjectClaims: VerifiedHomeSession());

        // Assert
        result.Should().NotBeNull();
        result!.SourceTenantId.Should().Be(Source);
        await _crossTenantAuth.DidNotReceive().FindUserIdByNameInTenantAsync(Home, Arg.Any<string>());
    }

    [Fact]
    public async Task NoCandidateMayReachTheTarget_ReturnsNull()
    {
        // Arrange
        SourceIsShadowUser();
        GateDenies(Source, SourceUserId);
        GateDenies(Home, HomeUserId);

        // Act
        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId, subjectClaims: VerifiedHomeSession());

        // Assert
        result.Should().BeNull();
    }

    [Fact]
    public async Task UnresolvableHomeIdentity_RefusesTheShadowSession()
    {
        _crossTenantAuth.FindUserNameByIdInTenantAsync(Source, SourceUserId).Returns(ShadowUserName);
        _crossTenantAuth.FindUserNameByIdInTenantAsync(Home, HomeUserId).Returns((string?)null);
        GateAllows(Source, SourceUserId);
        _mappingStore.FindBySourceUserAsync(Source, SourceUserId).Returns(Mapping());

        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId,
            subjectClaims: VerifiedHomeSession());

        result.Should().BeNull("the bound home user no longer exists, so the binding cannot be confirmed");
    }

    // ---------- AB#5708: registry-aware home identity ----------

    [Fact]
    public async Task UnderscoreHomeTenant_FallsBackToTheRealHomeIdentity()
    {
        // Arrange: tenant ids may contain '_'. The shadow of "admin" from tenant "home_tenant" is
        // xt_home_tenant_admin; the first-separator split read it as user "tenant_admin" of "home".
        _registry.Register("home_tenant");
        _crossTenantAuth.FindUserNameByIdInTenantAsync(Source, SourceUserId).Returns("xt_home_tenant_admin");
        _crossTenantAuth.FindUserNameByIdInTenantAsync("home_tenant", HomeUserId).Returns("admin");
        GateDenies(Source, SourceUserId);
        GateAllows("home_tenant", HomeUserId);
        _mappingStore.FindBySourceUserAsync("home_tenant", HomeUserId).Returns(Mapping());

        // Act
        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId, subjectClaims: VerifiedHomeSession("home_tenant"));

        // Assert
        result.Should().NotBeNull();
        result!.SourceTenantId.Should().Be("home_tenant");
        result.SourceUserId.Should().Be(HomeUserId);
        await _crossTenantAuth.DidNotReceive().FindUserIdByNameInTenantAsync("home", Arg.Any<string>());
    }

    [Fact]
    public async Task SpoofedName_FromAnUnderscoreTenant_NeverExchangesAsTheVictim()
    {
        // Arrange: the victim is "corp_boss" of tenant "acme" (mapped in the target, acme an ancestor).
        // The attacker owns tenant "acme_corp" whose user "boss" has the shadow xt_acme_corp_boss in the
        // source — the first-separator split resolved it to the victim. Both tenants exist, so the name
        // is ambiguous: no home candidate, only the immediate source is judged (and it is no ancestor).
        _registry.Register("acme", "acme_corp");
        const string victimUserId = "victim-1";
        _crossTenantAuth.FindUserNameByIdInTenantAsync(Source, SourceUserId).Returns("xt_acme_corp_boss");
        _crossTenantAuth.FindUserIdByNameInTenantAsync("acme", "corp_boss").Returns(victimUserId);
        GateDenies(Source, SourceUserId);
        GateAllows("acme", victimUserId);
        _mappingStore.FindBySourceUserAsync("acme", victimUserId).Returns(Mapping());

        // Act
        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId, subjectClaims: VerifiedHomeSession());

        // Assert
        result.Should().BeNull("an ambiguous shadow name must not unwind to anybody's identity");
        await _crossTenantAuth.DidNotReceive().FindUserIdByNameInTenantAsync("acme", Arg.Any<string>());
        await _crossTenantAuth.DidNotReceive().ValidateCrossTenantAccessAsync(Target, "acme", Arg.Any<string>());
    }

    [Fact]
    public async Task UnregisteredHomeTenant_RefusesTheShadowSession()
    {
        _crossTenantAuth.FindUserNameByIdInTenantAsync(Source, SourceUserId).Returns("xt_gone_admin");
        GateAllows(Source, SourceUserId);
        _mappingStore.FindBySourceUserAsync(Source, SourceUserId).Returns(Mapping());

        var result = await _sut.ResolveExchangeSourceAsync(Target, Source, SourceUserId,
            subjectClaims: VerifiedHomeSession());

        result.Should().BeNull("a name that unwinds to no registered tenant cannot match its binding");
    }
}
