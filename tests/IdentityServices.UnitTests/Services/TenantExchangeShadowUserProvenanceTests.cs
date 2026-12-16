using System.Security.Cryptography;
using FluentAssertions;
using IdentityServerPersistence.Configuration.Options;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Common.Shared;
using Meshmakers.Octo.Backend.IdentityServices.CrossTenantAudit;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Meshmakers.Octo.Services.Infrastructure;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using NSubstitute;
using OpenIddict.Server;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Fakes;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServices.UnitTests.Services;

/// <summary>
///     A shadow user's name names its home identity, but only a session identity itself established from that home
///     identity may be exchanged as it. A shadow user written into a tenant database by other means (a restore) and
///     signed in locally must never reach the home identity's grants.
/// </summary>
public class TenantExchangeShadowUserProvenanceTests
{
    private const string Authority = "https://identity.example.com/";
    private const string TargetTenant = "target";
    private const string SiblingTenant = "sibling";
    private const string HomeTenant = "home";
    private const string ShadowUserId = "68b0000000000000000000a1";
    private const string ShadowUserName = "xt_home_victim";
    private const string HomeUserId = "68b0000000000000000000b2";

    private readonly RsaSecurityKey _signingKey = new(RSA.Create(2048)) { KeyId = "unit-test-key" };
    private readonly ICrossTenantAuthenticationService _crossTenantAuth =
        Substitute.For<ICrossTenantAuthenticationService>();
    private readonly TenantExchangeProcessor _sut;

    public TenantExchangeShadowUserProvenanceTests()
    {
        var serverOptions = Substitute.For<IOptionsMonitor<OpenIddictServerOptions>>();
        var openIddictOptions = new OpenIddictServerOptions();
        openIddictOptions.SigningCredentials.Add(new SigningCredentials(_signingKey, SecurityAlgorithms.RsaSha256));
        serverOptions.CurrentValue.Returns(openIddictOptions);

        var httpContextAccessor = Substitute.For<IHttpContextAccessor>();
        var httpContext = new DefaultHttpContext();
        httpContext.Items[InfrastructureCommon.TenantIdName] = TargetTenant;
        httpContextAccessor.HttpContext.Returns(httpContext);

        _crossTenantAuth.FindUserNameByIdInTenantAsync(SiblingTenant, ShadowUserId).Returns(ShadowUserName);
        _crossTenantAuth.FindUserNameByIdInTenantAsync(HomeTenant, HomeUserId).Returns("victim");
        _crossTenantAuth.ValidateCrossTenantAccessAsync(TargetTenant, SiblingTenant, ShadowUserId)
            .Returns((CrossTenantAuthResult?)null);
        _crossTenantAuth.ValidateCrossTenantAccessAsync(TargetTenant, HomeTenant, HomeUserId)
            .Returns(new CrossTenantAuthResult
            {
                SourceTenantId = HomeTenant, SourceUserId = HomeUserId, SourceUserName = "victim"
            });

        _sut = new TenantExchangeProcessor(
            serverOptions,
            Options.Create(new OctoIdentityServicesOptions { AuthorityUrl = Authority }),
            _crossTenantAuth,
            Substitute.For<ICrossTenantUserProvisioningService>(),
            new RegisteredTenantsShadowUserChainResolver(TargetTenant, SiblingTenant, HomeTenant),
            Substitute.For<IExternalTenantUserMappingStore>(),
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
            httpContextAccessor,
            Substitute.For<IIdentityAuditService>(),
            Substitute.For<ICrossTenantGrantAuditRecorder>(),
            Substitute.For<IGrantTenantGenerationGuard>(),
            Substitute.For<IdentityServerPersistence.Services.ServiceAccountExchange.IServiceAccountExchangeGate>(),
            Substitute.For<ILogger<TenantExchangeProcessor>>());
    }

    [Theory]
    [InlineData("pwd")]
    [InlineData("impersonation")]
    [InlineData("delegation")]
    [InlineData(null)]
    public async Task ShadowUserSignedInLocally_CrossesNoTenantBoundary(string? authenticationMethod)
    {
        var outcome = await ExchangeAsync(authenticationMethod);

        outcome.Error.Should().NotBeNull();
        outcome.ShadowUser.Should().BeNull();
        await _crossTenantAuth.DidNotReceiveWithAnyArgs()
            .ValidateCrossTenantAccessAsync(default!, default!, default!);
    }

    [Theory]
    [InlineData(TenantExchangeProcessor.AuthenticationMethod)]
    [InlineData(CrossTenantSignIn.AuthenticationMethod)]
    public async Task ShadowUserSessionFromItsHomeIdentity_IsJudgedAsItsHomeIdentity(string authenticationMethod)
    {
        await ExchangeAsync(authenticationMethod, CrossTenantBinding.ForLocalIdentity(HomeTenant, HomeUserId));

        await _crossTenantAuth.Received(1)
            .ValidateCrossTenantAccessAsync(TargetTenant, HomeTenant, HomeUserId);
    }

    [Theory]
    [InlineData(TenantExchangeProcessor.AuthenticationMethod)]
    [InlineData(CrossTenantSignIn.AuthenticationMethod)]
    public async Task ShadowUserSessionWithProvenanceButNoBinding_CrossesNoTenantBoundary(string authenticationMethod)
    {
        var outcome = await ExchangeAsync(authenticationMethod);

        outcome.Error.Should().NotBeNull("a subject token from before the binding fails closed");
        await _crossTenantAuth.DidNotReceiveWithAnyArgs()
            .ValidateCrossTenantAccessAsync(default!, default!, default!);
    }

    [Fact]
    public async Task ShadowUserSessionBoundToAnotherHomeUser_CrossesNoTenantBoundary()
    {
        const string malloryId = "68b0000000000000000000b9";
        _crossTenantAuth.FindUserNameByIdInTenantAsync(HomeTenant, malloryId).Returns("mallory");

        var outcome = await ExchangeAsync(CrossTenantSignIn.AuthenticationMethod,
            CrossTenantBinding.ForLocalIdentity(HomeTenant, malloryId));

        outcome.Error.Should().NotBeNull("the token was bound to mallory, the stored name names the victim");
        await _crossTenantAuth.DidNotReceive().ValidateCrossTenantAccessAsync(TargetTenant, HomeTenant, HomeUserId);
    }

    private Task<TenantExchangeProcessor.ExchangeOutcome> ExchangeAsync(string? authenticationMethod,
        CrossTenantBinding? subjectBinding = null) =>
        _sut.ProcessAsync(CreateSubjectToken(authenticationMethod, subjectBinding),
            "urn:ietf:params:oauth:token-type:access_token", $"tenant:{TargetTenant}",
            TestContext.Current.CancellationToken);

    private string CreateSubjectToken(string? authenticationMethod, CrossTenantBinding? subjectBinding)
    {
        var subjectClaims = new Dictionary<string, object>
        {
            [Claims.Subject] = ShadowUserId,
            ["tenant_id"] = SiblingTenant
        };
        if (authenticationMethod != null)
        {
            subjectClaims[Claims.AuthenticationMethodReference] = new[] { authenticationMethod };
        }

        foreach (var bindingClaim in subjectBinding?.ToClaims() ?? [])
        {
            subjectClaims[bindingClaim.Type] = bindingClaim.Value;
        }

        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            TokenType = "at+jwt",
            Issuer = Authority.EnsureEndsWith("/"),
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(_signingKey, SecurityAlgorithms.RsaSha256),
            Claims = subjectClaims
        });
    }
}
