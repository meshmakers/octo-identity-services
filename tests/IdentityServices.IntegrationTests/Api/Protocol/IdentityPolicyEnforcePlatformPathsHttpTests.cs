using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Web;
using FluentAssertions;
using IdentityServerPersistence.SystemStores;
using IdentityServices.IntegrationTests.Infrastructure;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.DataPermissions;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Microsoft.Extensions.DependencyInjection;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.Protocol;

/// <summary>
///     Over the real endpoints: with an enforcing data policy on the identity types that blueprint 1.15.0
///     adds to <c>IdentityAdministrationPolicy</c> (<c>OAuthToken</c>, <c>OAuthAuthorization</c>,
///     <c>VerifiedExternalIdentifier</c>, next to <c>Client</c> and <c>User</c>), a caller without the permission is refused
///     those types, while the identity service's own paths keep working: client credentials (the stored client secret hash
///     is read by the identity service itself), authorization code with refresh, device code, token introspection (same
///     answer as without the policy), and the verified identifier lookup of the caller binding. These paths read and write without a caller context (system session), so no data
///     policy filters them. A dedicated policy stands in for 660…51 in Enforce, so the test does not depend on the
///     blueprint seed of the test tenant, and is removed afterwards.
/// </summary>
public class IdentityPolicyEnforcePlatformPathsHttpTests : IntegrationTestBase
{
    private const string ApiScope = "enforcetest-api";
    private const string ApiResource = "enforcetest-api-resource";
    private const string MachineSecret = "enforcetest-machine-secret-0123456789abcdef";
    private const string RedirectUri = "https://enforcetest.example/callback";

    private static readonly string[] EnforcedTypes =
    [
        "System.Identity/OAuthToken",
        "System.Identity/OAuthAuthorization",
        "System.Identity/VerifiedExternalIdentifier",
        "System.Identity/Client",
        "System.Identity/User"
    ];

    public IdentityPolicyEnforcePlatformPathsHttpTests(CustomWebApplicationFactory factory) : base(factory)
    {
    }

    [Fact]
    public async Task UnderEnforce_ACallerWithoutThePermission_IsRefusedTheNewTargets()
    {
        var permissionId = await EnforceAsync();
        try
        {
            var roleless = await ReadDecisionAsync(RtSecurityContext.ForUser("enforcetest-roleless", []));
            var unrelated = await ReadDecisionAsync(RtSecurityContext.ForUser("enforcetest-unrelated", ["DashboardViewer"]));

            foreach (var ckTypeId in EnforcedTypes)
            {
                roleless[ckTypeId].Should().Be(RtDataPermissionDecision.NotVisible,
                    $"{ckTypeId} is a target of the enforcing policy and the caller holds no role");
                unrelated[ckTypeId].Should().Be(RtDataPermissionDecision.NotVisible,
                    $"{ckTypeId} is a target of the enforcing policy and DashboardViewer holds no grant");
            }
        }
        finally
        {
            await RemoveAsync(permissionId);
        }
    }

    [Fact]
    public async Task UnderEnforce_ClientCredentials_IssuesAToken()
    {
        var ct = TestContext.Current.CancellationToken;
        var permissionId = await EnforceAsync();
        try
        {
            await EnsureApiResourcesAsync();
            await CreateClientAsync("enforcetest-machine", builder => builder
                .WithGrantTypes("client_credentials")
                .WithScopes(ApiScope)
                .WithSecret("SharedSecret",
                    Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(MachineSecret))))
                .RequireClientSecret()
                .RequirePkce(false));

            var token = await PostTokenAsync(CreateAnonymousClient(), new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = "enforcetest-machine",
                ["client_secret"] = MachineSecret,
                ["scope"] = ApiScope,
                ["acr_values"] = $"tenant:{NormalizedSystemTenantId}"
            }, ct);

            token.StatusCode.Should().Be(HttpStatusCode.OK, "client credentials failed under Enforce: {0}",
                token.Body?["error"]);
            token.Body!["access_token"]!.GetValue<string>().Should().NotBeNullOrEmpty();

            var wrong = await PostTokenAsync(CreateAnonymousClient(), new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = "enforcetest-machine",
                ["client_secret"] = "not-the-secret",
                ["scope"] = ApiScope,
                ["acr_values"] = $"tenant:{NormalizedSystemTenantId}"
            }, ct);
            wrong.StatusCode.Should().NotBe(HttpStatusCode.OK, "the stored hash still decides");
        }
        finally
        {
            await RemoveAsync(permissionId);
        }
    }

    [Fact]
    public async Task UnderEnforce_AuthorizationCode_ThenRefresh_Work()
    {
        var ct = TestContext.Current.CancellationToken;
        var permissionId = await EnforceAsync();
        try
        {
            await EnsureApiResourcesAsync();
            await CreateClientAsync("enforcetest-spa", builder => builder
                .WithGrantTypes("authorization_code")
                .WithScopes("openid", "profile", "offline_access", ApiScope)
                .WithRedirectUris(RedirectUri)
                .WithAllowOfflineAccess()
                .RequirePkce());
            await CreateTestUserAsync("enforcetestuser", "enforcetest@example.com");
            var browser = await LoginAndGetAuthenticatedClientAsync("enforcetestuser", DefaultPassword, ct);
            browser.Should().NotBeNull();

            const string codeVerifier = "enforcetest-code-verifier-enforcetest-code-verifier-enforcetest";
            var authorize = await browser!.GetAsync("/connect/authorize" +
                                                    "?client_id=enforcetest-spa" +
                                                    $"&redirect_uri={Uri.EscapeDataString(RedirectUri)}" +
                                                    "&response_type=code" +
                                                    $"&scope={Uri.EscapeDataString($"openid profile offline_access {ApiScope}")}" +
                                                    "&state=s&nonce=n" +
                                                    $"&code_challenge={Base64UrlSha256(codeVerifier)}&code_challenge_method=S256" +
                                                    $"&acr_values={Uri.EscapeDataString($"tenant:{NormalizedSystemTenantId}")}",
                ct);
            ((int)authorize.StatusCode).Should().BeInRange(302, 303);
            var code = HttpUtility.ParseQueryString(authorize.Headers.Location!.Query)["code"];
            code.Should().NotBeNullOrEmpty();

            var http = CreateAnonymousClient();
            var redeemed = await PostTokenAsync(http, new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["client_id"] = "enforcetest-spa",
                ["code"] = code!,
                ["redirect_uri"] = RedirectUri,
                ["code_verifier"] = codeVerifier
            }, ct);
            redeemed.StatusCode.Should().Be(HttpStatusCode.OK, "code redemption failed under Enforce: {0}",
                redeemed.Body?["error"]);

            var refreshed = await PostTokenAsync(http, new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["client_id"] = "enforcetest-spa",
                ["refresh_token"] = redeemed.Body!["refresh_token"]!.GetValue<string>(),
                ["acr_values"] = $"tenant:{NormalizedSystemTenantId}"
            }, ct);
            refreshed.StatusCode.Should().Be(HttpStatusCode.OK, "refresh failed under Enforce: {0}",
                refreshed.Body?["error"]);
            refreshed.Body!["access_token"]!.GetValue<string>().Should().NotBeNullOrEmpty();
        }
        finally
        {
            await RemoveAsync(permissionId);
        }
    }

    [Fact]
    public async Task UnderEnforce_DeviceCode_Works()
    {
        var ct = TestContext.Current.CancellationToken;
        var permissionId = await EnforceAsync();
        try
        {
            await EnsureApiResourcesAsync();
            await CreateClientAsync("enforcetest-device", builder => builder
                .WithGrantTypes("urn:ietf:params:oauth:grant-type:device_code")
                .WithScopes("openid", "profile", ApiScope)
                .RequirePkce(false));

            var http = CreateAnonymousClient();
            var device = await http.PostAsync("/connect/deviceauthorization", new FormUrlEncodedContent(
                new Dictionary<string, string>
                {
                    ["client_id"] = "enforcetest-device",
                    ["scope"] = $"openid profile {ApiScope}",
                    ["acr_values"] = $"tenant:{NormalizedSystemTenantId}"
                }), ct);
            device.StatusCode.Should().Be(HttpStatusCode.OK, "device authorization failed under Enforce");
            var deviceBody = JsonNode.Parse(await device.Content.ReadAsStringAsync(ct))!.AsObject();

            await CreateTestUserAsync("enforcetestdevice", "enforcetest-device@example.com");
            var browser = await LoginAndGetAuthenticatedClientAsync("enforcetestdevice", DefaultPassword, ct);
            browser.Should().NotBeNull();
            var approve = await browser!.PostAsync("/connect/deviceverification",
                new FormUrlEncodedContent(new List<KeyValuePair<string, string>>
                {
                    new("user_code", deviceBody["user_code"]!.GetValue<string>()),
                    new("scopes_consented", "openid"),
                    new("scopes_consented", "profile"),
                    new("scopes_consented", ApiScope)
                }), ct);
            approve.StatusCode.Should().Be(HttpStatusCode.OK, "device approval failed under Enforce");

            var token = await PostTokenAsync(http, new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
                ["client_id"] = "enforcetest-device",
                ["device_code"] = deviceBody["device_code"]!.GetValue<string>()
            }, ct);
            token.StatusCode.Should().Be(HttpStatusCode.OK, "device code redemption failed under Enforce: {0}",
                token.Body?["error"]);
        }
        finally
        {
            await RemoveAsync(permissionId);
        }
    }

    /// <summary>
    ///     Token introspection authenticates clients, and no client holds the introspection endpoint permission (the
    ///     API resource secrets of the former resource introspection authenticate nothing). The endpoint therefore refuses
    ///     every caller; what this pins is that the enforcing policy does not change its answer.
    /// </summary>
    [Fact]
    public async Task UnderEnforce_Introspection_AnswersAsWithoutThePolicy()
    {
        var ct = TestContext.Current.CancellationToken;
        await EnsureApiResourcesAsync();
        await CreateClientAsync("enforcetest-introspect", builder => builder
            .WithGrantTypes("client_credentials")
            .WithScopes(ApiScope)
            .WithSecret("SharedSecret",
                Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(MachineSecret))))
            .RequireClientSecret()
            .RequirePkce(false));

        var token = await PostTokenAsync(CreateAnonymousClient(), new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = "enforcetest-introspect",
            ["client_secret"] = MachineSecret,
            ["scope"] = ApiScope,
            ["acr_values"] = $"tenant:{NormalizedSystemTenantId}"
        }, ct);
        token.StatusCode.Should().Be(HttpStatusCode.OK);
        var accessToken = token.Body!["access_token"]!.GetValue<string>();

        var before = await IntrospectAsync(accessToken, ct);
        var permissionId = await EnforceAsync();
        try
        {
            var under = await IntrospectAsync(accessToken, ct);

            under.StatusCode.Should().Be(before.StatusCode, "the enforcing policy must not change the introspection answer");
            var underError = under.Body?["error"]?.ToJsonString();
            var underActive = under.Body?["active"]?.ToJsonString();
            underError.Should().Be(before.Body?["error"]?.ToJsonString());
            underActive.Should().Be(before.Body?["active"]?.ToJsonString());
        }
        finally
        {
            await RemoveAsync(permissionId);
        }
    }

    [Fact]
    public async Task UnderEnforce_TheVerifiedIdentifierLookup_OfTheCallerBinding_Works()
    {
        var permissionId = await EnforceAsync();
        try
        {
            var user = await CreateTestUserAsync($"enforcetestbind{Guid.NewGuid():N}"[..24]);
            var value = $"enforcetest-{Guid.NewGuid():N}@example.com";
            using var scope = CreateScope();
            var resolver = scope.ServiceProvider.GetRequiredService<IVerifiedIdentifierResolver>();
            await resolver.StoreBindingAsync(new VerifiedIdentifierBinding(RtIdentifierKindEnum.EmailAddress, value,
                user.RtId, RtTrustLevelEnum.Strong, RtIdentifierSourceEnum.Admin));

            try
            {
                var resolution = await resolver.ResolveAsync(RtIdentifierKindEnum.EmailAddress, value,
                    RtTrustLevelEnum.Strong);

                resolution.Should().NotBeNull("the identity service resolves bindings without a caller context");
                resolution!.User.RtId.Should().Be(user.RtId);
            }
            finally
            {
                await resolver.RemoveBindingAsync(RtIdentifierKindEnum.EmailAddress, value);
            }
        }
        finally
        {
            await RemoveAsync(permissionId);
        }
    }

    #region Helpers

    private sealed record TokenResult(HttpStatusCode StatusCode, JsonObject? Body);

    /// <summary>An enforcing Read/Write/Delete policy on <see cref="EnforcedTypes" />, granted to no role.</summary>
    private async Task<string> EnforceAsync()
    {
        var permissionId = $"enforcetest.{Guid.NewGuid():N}";
        using var scope = CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IDataPermissionStore>();
        await store.CreateAsync(permissionId, "Test: stands in for IdentityAdministrationPolicy in Enforce");
        await store.CreatePolicyAsync(permissionId, EnforcedTypes, ["Read", "Write", "Delete"], RtDataPolicyScopeEnum.All,
            RtDataPolicyEnforcementModeEnum.Enforce);
        Invalidate(scope);
        return permissionId;
    }

    private async Task RemoveAsync(string permissionId)
    {
        using var scope = CreateScope();
        await scope.ServiceProvider.GetRequiredService<IDataPermissionStore>().RemoveAsync(permissionId);
        Invalidate(scope);
    }

    private void Invalidate(IServiceScope scope)
    {
        scope.ServiceProvider.GetService<IDataPermissionResolver>()?.Invalidate(NormalizedSystemTenantId);
    }

    private async Task<Dictionary<string, RtDataPermissionDecision>> ReadDecisionAsync(RtSecurityContext caller)
    {
        using var scope = CreateScope();
        var repository = scope.ServiceProvider.GetRequiredService<IMultiTenancyResolverService>().GetTenantRepository();
        var evaluator = scope.ServiceProvider.GetRequiredService<IRtDataPermissionEvaluator>();
        var result = new Dictionary<string, RtDataPermissionDecision>(StringComparer.Ordinal);
        foreach (var ckTypeId in EnforcedTypes)
        {
            var verdict = await evaluator.EvaluateTypeAsync(repository, caller, new RtCkId<CkTypeId>(ckTypeId),
                RtDataAction.Read, cancellationToken: TestContext.Current.CancellationToken);
            result[ckTypeId] = verdict.Decision;
        }

        return result;
    }

    private static async Task<TokenResult> PostTokenAsync(HttpClient http, Dictionary<string, string> form,
        CancellationToken ct)
    {
        var response = await http.PostAsync("/connect/token", new FormUrlEncodedContent(form), ct);
        var raw = await response.Content.ReadAsStringAsync(ct);
        JsonObject? body = null;
        try
        {
            body = JsonNode.Parse(raw) as JsonObject;
        }
        catch (JsonException)
        {
            // not JSON - the assertions report the status
        }

        return new TokenResult(response.StatusCode, body);
    }

    private async Task<TokenResult> IntrospectAsync(string accessToken, CancellationToken ct)
    {
        var response = await CreateAnonymousClient().PostAsync("/connect/introspect", new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["client_id"] = "enforcetest-introspect",
                ["client_secret"] = MachineSecret,
                ["token"] = accessToken
            }), ct);
        var raw = await response.Content.ReadAsStringAsync(ct);
        JsonObject? body = null;
        try
        {
            body = JsonNode.Parse(raw) as JsonObject;
        }
        catch (JsonException)
        {
            // not JSON - the assertions compare the status
        }

        return new TokenResult(response.StatusCode, body);
    }

    private async Task EnsureApiResourcesAsync()
    {
        using var scope = CreateScope();
        var resourceStore = scope.ServiceProvider.GetRequiredService<IOctoResourceStore>();
        if (await resourceStore.GetApiScopeByNameAsync(ApiScope) == null)
        {
            await resourceStore.CreateApiScopeAsync(new RtApiScope
            {
                RtId = OctoObjectId.GenerateNewId(),
                Name = ApiScope,
                DisplayName = "Enforce test API",
                Enabled = true,
                ShowInDiscoveryDocument = true,
                Claims = new AttributeStringValueList(),
                IsEmphasized = false,
                IsRequired = false
            });
        }

        if (await resourceStore.GetApiResourceByNameAsync(ApiResource) == null)
        {
            await resourceStore.CreateApiResourceAsync(new RtApiResource
            {
                RtId = OctoObjectId.GenerateNewId(),
                Name = ApiResource,
                DisplayName = "Enforce test API resource",
                Enabled = true,
                ShowInDiscoveryDocument = true,
                Claims = new AttributeStringValueList(),
                Scopes = new AttributeStringValueList { ApiScope }
            });
        }
    }

    private async Task CreateClientAsync(string clientId, Action<RtClientBuilder> configure)
    {
        using var scope = CreateScope();
        var clientStore = scope.ServiceProvider.GetRequiredService<IOctoClientStore>();
        if (await clientStore.FindRtClientByIdAsync(clientId) != null)
        {
            return;
        }

        var builder = new RtClientBuilder().WithClientId(clientId).WithClientName(clientId);
        configure(builder);
        await clientStore.CreateAsync(builder.Build());
    }

    private static string Base64UrlSha256(string value)
        => Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(value)))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

    #endregion
}
