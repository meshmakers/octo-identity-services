using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Web;
using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using IdentityServices.IntegrationTests.Infrastructure;
using IdentityServices.IntegrationTests.Persistence;
using Meshmakers.Octo.Backend.IdentityServices.Controllers.Api;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.Auth;

/// <summary>
///     The home identity of an <c>xt_</c> shadow user is bound at the verified crossing, by id. A later write of the
///     shadow user's name (a restore, a direct database write) must not turn the session into another user's.
/// </summary>
/// <remarks>
///     A is the factory's system tenant, B a child of A, C a child of B. Mallory and the victim are users of A; Mallory
///     signs into B (shadow <c>xt_A_mallory</c>), then the stored name of that shadow user is changed to name the
///     victim.
/// </remarks>
public class CrossTenantSourceBindingTests : IntegrationTestBase
{
    private const string AuthCodeClientId = "xtbind-spa";
    private const string AuthCodeRedirectUri = "https://xtbind.example/callback";
    private const string ExchangeClientId = "xtbind-exchange";
    private const string CodeVerifier = "xtbind-code-verifier-xtbind-code-verifier-1234567890";

    public CrossTenantSourceBindingTests(CustomWebApplicationFactory factory) : base(factory)
    {
    }

    private string HomeTenantId => NormalizedSystemTenantId;

    [Theory]
    [InlineData("xt_")]
    [InlineData("XT_")]
    public async Task GrandchildHop_AfterAStoredRenameOfTheShadowUser_IsRefused(string prefix)
    {
        var ct = TestContext.Current.CancellationToken;
        var arrangement = await ArrangeRenamedShadowSessionAsync(prefix, ct);
        var grandchildTenantId = await CreateChildTenantAsync(arrangement.ChildTenantId);

        var hop = await arrangement.MallorySession.PostAsJsonAsync(
            AuthApiUrl("cross-tenant-token", arrangement.ChildTenantId),
            new CrossTenantTokenRequestDto { TargetTenantId = grandchildTenantId }, ct);

        hop.StatusCode.Should().Be(HttpStatusCode.Forbidden,
            "the session was bound to Mallory at the crossing; the stored name now naming the victim proves nothing");
    }

    [Theory]
    [InlineData("xt_")]
    [InlineData("XT_")]
    public async Task TenantSwitch_AfterAStoredRenameOfTheShadowUser_DoesNotActAsTheVictim(string prefix)
    {
        var ct = TestContext.Current.CancellationToken;
        var arrangement = await ArrangeRenamedShadowSessionAsync(prefix, ct);

        var response = await arrangement.MallorySession.PostAsJsonAsync(
            AuthApiUrl("tenant-switch", arrangement.ChildTenantId),
            new TenantSwitchRequestDto
            {
                SourceTenantId = HomeTenantId, SourceUserId = arrangement.Victim.RtId.ToString()
            }, ct);
        var result = await response.Content.ReadFromJsonAsync<TenantSwitchResultDto>(ct);

        result!.Success.Should().BeFalse("the caller's source identity is the bound one, never the stored name's");
    }

    [Fact]
    public async Task TokenExchange_AfterAStoredRenameOfTheShadowUser_DoesNotActAsTheVictim()
    {
        var ct = TestContext.Current.CancellationToken;
        var arrangement = await ArrangeRenamedShadowSessionAsync("xt_", ct);
        var grandchildTenantId = await CreateChildTenantAsync(arrangement.ChildTenantId);
        await GrantRoleToHomeUserAsync(grandchildTenantId, arrangement.Victim);
        var subjectToken = await GetAccessTokenAsync(arrangement.MallorySession, arrangement.ChildTenantId, ct);

        var exchange = await CreateAnonymousClient().PostAsync("/connect/token", new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
                ["client_id"] = ExchangeClientId,
                ["subject_token"] = subjectToken,
                ["subject_token_type"] = "urn:ietf:params:oauth:token-type:access_token",
                ["acr_values"] = $"tenant:{grandchildTenantId}"
            }), ct);

        exchange.StatusCode.Should().NotBe(HttpStatusCode.OK,
            "the victim's grant in C must not be reached through a renamed shadow user (error: {0})",
            ErrorOf(await exchange.Content.ReadAsStringAsync(ct)));
    }

    [Fact]
    public async Task TokenOfARenamedShadowUser_CarriesNoRoleOfTheVictimsMapping()
    {
        var ct = TestContext.Current.CancellationToken;
        var arrangement = await ArrangeRenamedShadowSessionAsync("xt_", ct);
        var victimRoleName = await GrantRoleToHomeUserAsync(arrangement.ChildTenantId, arrangement.Victim);

        var accessToken = await GetAccessTokenAsync(arrangement.MallorySession, arrangement.ChildTenantId, ct);

        RolesOf(accessToken).Should().NotContain(victimRoleName,
            "a mapping applies to the identity bound at the crossing, never to the one the stored name now names");
    }

    [Fact]
    public async Task TokenOfAShadowUser_CarriesTheRoleOfTheMappingOfItsBoundHomeIdentity()
    {
        var ct = TestContext.Current.CancellationToken;
        var childTenantId = await CreateChildTenantAsync(HomeTenantId);
        var homeUser = await CreateTestUserAsync($"xtbind_owner_{Guid.NewGuid():N}", password: DefaultPassword);
        var mappedRoleName = await GrantRoleToHomeUserAsync(childTenantId, homeUser);
        var session = CreateCookieClient();
        var login = await session.PostAsJsonAsync(AuthApiUrl("login", childTenantId),
            new LoginRequestDto { Username = homeUser.UserName!, Password = DefaultPassword }, ct);
        (await login.Content.ReadFromJsonAsync<LoginResultDto>(ct))!.Success.Should().BeTrue();

        var accessToken = await GetAccessTokenAsync(session, childTenantId, ct);

        RolesOf(accessToken).Should().Contain(mappedRoleName);
    }

    [Fact]
    public async Task TenantSwitch_ThroughAnIntermediateTierOfAFourTierChain_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        var chain = await ArrangeFourTierSessionAsync(ct);

        var throughIntermediate = await SwitchAsync(chain.GreatGrandchildSession, chain.GreatGrandchildTenantId,
            chain.ChildTenantId, ct);

        throughIntermediate.Success.Should().BeFalse(
            "the intermediate tier of the chain is bound by no id; only the bound source and home identity may switch");
    }

    [Fact]
    public async Task TenantSwitch_ThroughTheBoundSourceTierOfAFourTierChain_Succeeds()
    {
        var ct = TestContext.Current.CancellationToken;
        var chain = await ArrangeFourTierSessionAsync(ct);

        var throughSource = await SwitchAsync(chain.GreatGrandchildSession, chain.GreatGrandchildTenantId,
            chain.GrandchildTenantId, ct);

        throughSource.Success.Should().BeTrue("the bound source identity is the caller's own: {0}",
            throughSource.ErrorMessage);
    }

    [Theory]
    [InlineData(ClaimTypes.AuthenticationMethod, CrossTenantSignIn.AuthenticationMethod)]
    [InlineData("xt_src_tid", "attacker-chosen-tenant")]
    [InlineData("xt_src_uid", "attacker-chosen-user")]
    [InlineData("xt_home_tid", "attacker-chosen-tenant")]
    [InlineData("xt_home_uid", "attacker-chosen-user")]
    [InlineData("XT_HOME_UID", "attacker-chosen-user")]
    public async Task StoredUserClaim_NeverReachesASession(string storedClaimType, string storedValue)
    {
        var userName = $"xtbind_stored_{Guid.NewGuid():N}";
        await CreateTestUserAsync(userName, password: DefaultPassword);
        using var scope = CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>();
        var stored = (await userManager.FindByNameAsync(userName))!;
        (await userManager.AddClaimAsync(stored, new Claim(storedClaimType, storedValue))).Succeeded.Should().BeTrue();
        (await userManager.AddClaimAsync(stored, new Claim("permission", "read"))).Succeeded.Should().BeTrue();

        var userClaims = await userManager.GetClaimsAsync(stored);

        userClaims.Should().ContainSingle(claim => claim.Type == "permission",
            "only identity stamps the sign-in method and the cross-tenant binding of a session");
        userClaims.Should().HaveCount(1);
    }

    [Fact]
    public async Task TokenExchange_NeverTakesTheBindingFromTheRequest()
    {
        var ct = TestContext.Current.CancellationToken;
        var arrangement = await ArrangeExchangeWithForgedBindingAsync(ct);

        var exchange = await CreateAnonymousClient().PostAsync("/connect/token",
            new FormUrlEncodedContent(arrangement.Form), ct);
        var raw = await exchange.Content.ReadAsStringAsync(ct);

        exchange.StatusCode.Should().Be(HttpStatusCode.OK, "Mallory's own grant admits her: {0}", ErrorOf(raw));
        var issued = new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(
            JsonNode.Parse(raw)!["access_token"]!.GetValue<string>());
        issued.Claims.Where(claim => CrossTenantBinding.IsBindingClaimType(claim.Type)).Select(claim => claim.Value)
            .Should().NotContain(arrangement.VictimId,
                "the binding is identity's own record of the crossing, never a request value");
        issued.GetClaim(CrossTenantBinding.HomeUserClaimType).Value.Should().Be(arrangement.MalloryId);
    }

    [Fact]
    public async Task TokenExchange_WithAnUnsignedClientAssertionCarryingABinding_IsRefusedAsClientAuthentication()
    {
        var ct = TestContext.Current.CancellationToken;
        var arrangement = await ArrangeExchangeWithForgedBindingAsync(ct);
        var form = new Dictionary<string, string>(arrangement.Form)
        {
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = UnsignedAssertion(arrangement.VictimId)
        };

        var exchange = await CreateAnonymousClient().PostAsync("/connect/token", new FormUrlEncodedContent(form), ct);
        var raw = await exchange.Content.ReadAsStringAsync(ct);

        ((int)exchange.StatusCode).Should().BeOneOf([400, 401], "the request is refused, not served: {0}", ErrorOf(raw));
        ErrorOf(raw).Should().StartWith("invalid_client:",
            "the unsigned assertion fails client authentication; no token and no binding come from it");
        JsonNode.Parse(raw)!["access_token"].Should().BeNull();
    }

    private sealed record ForgedBindingExchange(Dictionary<string, string> Form, string MalloryId, string VictimId);

    private async Task<ForgedBindingExchange> ArrangeExchangeWithForgedBindingAsync(CancellationToken ct)
    {
        var childTenantId = await CreateChildTenantAsync(HomeTenantId);
        var mallory = await CreateTestUserAsync($"xtbind_mallory_{Guid.NewGuid():N}", password: DefaultPassword);
        var victim = await CreateTestUserAsync($"xtbind_victim_{Guid.NewGuid():N}", password: DefaultPassword);
        var mallorySession = CreateCookieClient();
        var login = await mallorySession.PostAsJsonAsync(AuthApiUrl("login", childTenantId),
            new LoginRequestDto { Username = mallory.UserName!, Password = DefaultPassword }, ct);
        (await login.Content.ReadFromJsonAsync<LoginResultDto>(ct))!.Success.Should().BeTrue();
        var grandchildTenantId = await CreateChildTenantAsync(childTenantId);
        await GrantRoleToHomeUserAsync(grandchildTenantId, mallory);
        var subjectToken = await GetAccessTokenAsync(mallorySession, childTenantId, ct);
        var victimId = victim.RtId.ToString();
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
            ["client_id"] = ExchangeClientId,
            ["subject_token"] = subjectToken,
            ["subject_token_type"] = "urn:ietf:params:oauth:token-type:access_token",
            ["acr_values"] = $"tenant:{grandchildTenantId}",
            ["amr"] = CrossTenantSignIn.AuthenticationMethod,
            [CrossTenantBinding.SourceTenantClaimType] = HomeTenantId,
            [CrossTenantBinding.SourceUserClaimType] = victimId,
            [CrossTenantBinding.HomeTenantClaimType] = HomeTenantId,
            [CrossTenantBinding.HomeUserClaimType] = victimId
        };
        return new ForgedBindingExchange(form, mallory.RtId.ToString(), victimId);
    }

    private static string UnsignedAssertion(string victimId)
    {
        var header = Base64Url(Encoding.UTF8.GetBytes("{\"alg\":\"none\",\"typ\":\"JWT\"}"));
        var payload = Base64Url(Encoding.UTF8.GetBytes(
            $"{{\"iss\":\"{ExchangeClientId}\",\"sub\":\"{ExchangeClientId}\",\"amr\":[\"cross_tenant\"]," +
            $"\"xt_home_uid\":\"{victimId}\",\"xt_src_uid\":\"{victimId}\"}}"));
        return $"{header}.{payload}.";
    }

    private sealed record RenamedShadowSession(string ChildTenantId, RtUser Victim, HttpClient MallorySession);

    private sealed record FourTierSession(string ChildTenantId, string GrandchildTenantId,
        string GreatGrandchildTenantId, HttpClient GreatGrandchildSession);

    private async Task<FourTierSession> ArrangeFourTierSessionAsync(CancellationToken ct)
    {
        var childTenantId = await CreateChildTenantAsync(HomeTenantId);
        var grandchildTenantId = await CreateChildTenantAsync(childTenantId);
        var greatGrandchildTenantId = await CreateChildTenantAsync(grandchildTenantId);
        var userName = $"xtbind_tiers_{Guid.NewGuid():N}";
        await CreateTestUserAsync(userName, password: DefaultPassword);

        var childSession = CreateCookieClient();
        var login = await childSession.PostAsJsonAsync(AuthApiUrl("login", childTenantId),
            new LoginRequestDto { Username = userName, Password = DefaultPassword }, ct);
        (await login.Content.ReadFromJsonAsync<LoginResultDto>(ct))!.Success.Should().BeTrue();
        var grandchildSession = await HopAsync(childSession, childTenantId, grandchildTenantId, ct);
        var greatGrandchildSession = await HopAsync(grandchildSession, grandchildTenantId, greatGrandchildTenantId, ct);
        return new FourTierSession(childTenantId, grandchildTenantId, greatGrandchildTenantId, greatGrandchildSession);
    }

    private async Task<HttpClient> HopAsync(HttpClient fromSession, string fromTenantId, string toTenantId,
        CancellationToken ct)
    {
        var mint = await fromSession.PostAsJsonAsync(AuthApiUrl("cross-tenant-token", fromTenantId),
            new CrossTenantTokenRequestDto { TargetTenantId = toTenantId }, ct);
        mint.StatusCode.Should().Be(HttpStatusCode.OK, "cross-tenant token: {0}", await mint.Content.ReadAsStringAsync(ct));
        var crossTenantToken = (await mint.Content.ReadFromJsonAsync<CrossTenantTokenResultDto>(ct))!.Token;

        var toSession = CreateCookieClient();
        var login = await toSession.PostAsJsonAsync(AuthApiUrl("cross-tenant-login", toTenantId),
            new CrossTenantLoginRequestDto { Token = crossTenantToken }, ct);
        (await login.Content.ReadFromJsonAsync<LoginResultDto>(ct))!.Success.Should().BeTrue(
            "cross-tenant login into '{0}'", toTenantId);
        return toSession;
    }

    private async Task<TenantSwitchResultDto> SwitchAsync(HttpClient session, string tenantId, string sourceTenantId,
        CancellationToken ct)
    {
        var response = await session.PostAsJsonAsync(AuthApiUrl("tenant-switch", tenantId),
            new TenantSwitchRequestDto { SourceTenantId = sourceTenantId }, ct);
        return (await response.Content.ReadFromJsonAsync<TenantSwitchResultDto>(ct))!;
    }

    private static IReadOnlyList<string> RolesOf(string accessToken)
        => new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(accessToken).Claims
            .Where(claim => claim.Type == "role")
            .Select(claim => claim.Value)
            .ToList();

    private async Task<RenamedShadowSession> ArrangeRenamedShadowSessionAsync(string prefix, CancellationToken ct)
    {
        var childTenantId = await CreateChildTenantAsync(HomeTenantId);
        var malloryName = $"xtbind_mallory_{Guid.NewGuid():N}";
        await CreateTestUserAsync(malloryName, password: DefaultPassword);
        var victim = await CreateTestUserAsync($"xtbind_victim_{Guid.NewGuid():N}", password: DefaultPassword);

        var mallorySession = CreateCookieClient();
        var login = await mallorySession.PostAsJsonAsync(AuthApiUrl("login", childTenantId),
            new LoginRequestDto { Username = malloryName, Password = DefaultPassword }, ct);
        (await login.Content.ReadFromJsonAsync<LoginResultDto>(ct))!.Success.Should().BeTrue(
            "Mallory crosses into B with her own verified credentials");

        await RenameStoredUserAsync(childTenantId, $"xt_{HomeTenantId}_{malloryName}",
            $"{prefix}{HomeTenantId}_{victim.UserName}");
        return new RenamedShadowSession(childTenantId, victim, mallorySession);
    }

    private async Task RenameStoredUserAsync(string tenantId, string currentName, string storedName)
    {
        var repository = (await Factory.Services.GetRequiredService<ISystemContext>()
            .TryFindTenantRepositoryAsync(tenantId))!;
        using var scope = CreateScope();
        var services = scope.ServiceProvider;
        using var userManager = new UserManager<RtUser>(
            new OctoUserStore(new FixedTenantResolver(repository), services.GetRequiredService<IGroupRoleResolver>(),
                null),
            services.GetRequiredService<Microsoft.Extensions.Options.IOptions<IdentityOptions>>(),
            services.GetRequiredService<IPasswordHasher<RtUser>>(),
            services.GetServices<IUserValidator<RtUser>>(),
            services.GetServices<IPasswordValidator<RtUser>>(),
            services.GetRequiredService<ILookupNormalizer>(),
            services.GetRequiredService<IdentityErrorDescriber>(),
            services,
            services.GetRequiredService<Microsoft.Extensions.Logging.ILogger<UserManager<RtUser>>>());

        var shadowUser = (await userManager.FindByNameAsync(currentName))!;
        shadowUser.Should().NotBeNull("the crossing created the shadow user '{0}'", currentName);
        shadowUser.UserName = storedName;
        (await userManager.UpdateAsync(shadowUser)).Succeeded.Should().BeTrue();
    }

    private async Task<string> GrantRoleToHomeUserAsync(string tenantId, RtUser homeUser)
    {
        var repository = (await Factory.Services.GetRequiredService<ISystemContext>()
            .TryFindTenantRepositoryAsync(tenantId))!;
        var roleName = $"xtbindrole{Guid.NewGuid():N}"[..20];
        var roleId = OctoObjectId.GenerateNewId();

        using var session = await repository.GetSessionAsync();
        session.StartTransaction();
        await repository.InsertOneRtEntityAsync(session, new RtRole
        {
            RtId = roleId, Name = roleName, NormalizedName = roleName.ToUpperInvariant()
        });
        await repository.InsertOneRtEntityAsync(session, new RtExternalTenantUserMapping
        {
            RtId = OctoObjectId.GenerateNewId(),
            SourceTenantId = HomeTenantId,
            SourceUserId = homeUser.RtId.ToString(),
            SourceUserName = homeUser.UserName!,
            MappedRoleIds = new AttributeStringValueList { roleId.ToString() }
        });
        await session.CommitTransactionAsync();

        var clientStore = new ClientStore(new FixedTenantResolver(repository));
        if (await clientStore.FindRtClientByIdAsync(ExchangeClientId) == null)
        {
            await clientStore.CreateAsync(new RtClientBuilder()
                .WithClientId(ExchangeClientId)
                .WithClientName(ExchangeClientId)
                .WithGrantTypes("urn:ietf:params:oauth:grant-type:token-exchange")
                .WithScopes("openid")
                .RequirePkce(false)
                .Build());
        }

        return roleName;
    }

    private async Task<string> GetAccessTokenAsync(HttpClient browser, string tenantId, CancellationToken ct)
    {
        var repository = (await Factory.Services.GetRequiredService<ISystemContext>()
            .TryFindTenantRepositoryAsync(tenantId))!;
        var clientStore = new ClientStore(new FixedTenantResolver(repository));
        if (await clientStore.FindRtClientByIdAsync(AuthCodeClientId) == null)
        {
            await clientStore.CreateAsync(new RtClientBuilder()
                .WithClientId(AuthCodeClientId)
                .WithClientName(AuthCodeClientId)
                .WithGrantTypes("authorization_code")
                .WithScopes("openid", "profile")
                .WithRedirectUris(AuthCodeRedirectUri)
                .RequirePkce()
                .Build());
        }

        var codeChallenge = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(CodeVerifier)));
        var authorize = await browser.GetAsync("/connect/authorize" +
                                               $"?client_id={AuthCodeClientId}" +
                                               $"&redirect_uri={Uri.EscapeDataString(AuthCodeRedirectUri)}" +
                                               "&response_type=code" +
                                               $"&scope={Uri.EscapeDataString("openid profile")}" +
                                               "&state=xtbind-state&nonce=xtbind-nonce" +
                                               $"&code_challenge={codeChallenge}&code_challenge_method=S256" +
                                               $"&acr_values={Uri.EscapeDataString($"tenant:{tenantId}")}", ct);
        ((int)authorize.StatusCode).Should().BeInRange(302, 303, "authorize: {0}",
            await authorize.Content.ReadAsStringAsync(ct));
        var code = HttpUtility.ParseQueryString(authorize.Headers.Location!.Query)["code"];
        code.Should().NotBeNullOrEmpty("authorize must redirect with a code: {0}", authorize.Headers.Location);

        var tokenResponse = await CreateAnonymousClient().PostAsync("/connect/token", new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["client_id"] = AuthCodeClientId,
                ["code"] = code!,
                ["redirect_uri"] = AuthCodeRedirectUri,
                ["code_verifier"] = CodeVerifier,
                ["acr_values"] = $"tenant:{tenantId}"
            }), ct);
        var raw = await tokenResponse.Content.ReadAsStringAsync(ct);
        tokenResponse.StatusCode.Should().Be(HttpStatusCode.OK, "code redemption: {0}", ErrorOf(raw));
        return JsonNode.Parse(raw)!["access_token"]!.GetValue<string>();
    }

    private async Task<string> CreateChildTenantAsync(string parentTenantId)
    {
        var childTenantId = $"xtbind{Guid.NewGuid():N}"[..20];
        var systemContext = Factory.Services.GetRequiredService<ISystemContext>();
        using (var session = await systemContext.GetAdminSessionAsync())
        {
            session.StartTransaction();
            await systemContext.CreateChildTenantAsync(session, childTenantId, childTenantId);
            await session.CommitTransactionAsync();
        }

        using (var scope = CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDefaultConfigurationCreatorService>()
                .SetupAsync(childTenantId);
        }

        var childRepository = (await systemContext.TryFindTenantRepositoryAsync(childTenantId))!;
        using (var session = await childRepository.GetSessionAsync())
        {
            session.StartTransaction();
            await childRepository.InsertOneRtEntityAsync(session, new RtOctoTenantIdentityProvider
            {
                RtId = OctoObjectId.GenerateNewId(),
                Name = $"ParentTenant_{parentTenantId}",
                DisplayName = $"Login via {parentTenantId}",
                IsEnabled = true,
                AllowSelfRegistration = true,
                ParentTenantId = parentTenantId
            });
            await session.CommitTransactionAsync();
        }

        await WaitUntilRegistryKnowsAsync(childTenantId);
        return childTenantId;
    }

    private async Task WaitUntilRegistryKnowsAsync(string tenantId)
    {
        var deadline = DateTimeOffset.UtcNow + TenantRegistry.MissRefreshInterval + TimeSpan.FromSeconds(10);
        while (DateTimeOffset.UtcNow < deadline)
        {
            using var scope = CreateScope();
            if (await scope.ServiceProvider.IsTenantKnownAsync(tenantId))
            {
                return;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(500), TestContext.Current.CancellationToken);
        }

        throw new InvalidOperationException($"Tenant '{tenantId}' did not appear in the tenant registry");
    }

    private static string ErrorOf(string body)
    {
        try
        {
            var node = JsonNode.Parse(body);
            return $"{node?["error"]?.GetValue<string>() ?? "(none)"}: {node?["error_description"]?.GetValue<string>()}";
        }
        catch (System.Text.Json.JsonException)
        {
            return "(no JSON body)";
        }
    }

    private static string Base64Url(byte[] bytes)
        => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
