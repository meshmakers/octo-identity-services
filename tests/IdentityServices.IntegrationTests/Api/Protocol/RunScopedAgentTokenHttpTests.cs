using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using FluentAssertions;
using IdentityServerPersistence;
using IdentityServerPersistence.Configuration.Options;
using IdentityServerPersistence.SystemStores;
using IdentityServices.IntegrationTests.Infrastructure;
using Meshmakers.Common.Shared;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Infrastructure.Authorization;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using NSubstitute;
using OpenIddict.Server;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.Protocol;

/// <summary>
///     Run-scoped agent tokens over the real token endpoint. The parameter <c>octo_run</c> is accepted on exactly two
///     requests: <c>client_credentials</c> of an agent client, and on-behalf-of through an agent client by an actor
///     holding a <c>MayActAs</c> edge. The delegated token runs on the user, carries the agent-and-user role
///     intersection, <c>act</c> = the agent, <c>octo_run</c>, and no scope but <c>octo_agent</c>. Abuse cases: the run
///     token presented as a subject again, <c>octo_run</c> from a non-agent client, a malformed or repeated run id,
///     delegation without a run or without the edge, and any scope but <c>octo_agent</c>.
/// </summary>
public sealed class RunScopedAgentTokenHttpTests : IntegrationTestBase, IAsyncLifetime
{
    private const string AgentScope = "octo_agent";
    private const string ApiScope = "octo_api";
    private const string OnBehalfOf = "urn:meshmakers:params:oauth:grant-type:on-behalf-of";
    private const string Impersonate = "urn:meshmakers:params:oauth:grant-type:impersonate";
    private const string TokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange";
    private const string AccessTokenType = "urn:ietf:params:oauth:token-type:access_token";

    private const string AgentClientId = "agent-run-builder";
    private const string AgentSecret = "agent-run-builder-secret";
    private const string ActorClientId = "agent-run-ai-service";
    private const string ActorSecret = "agent-run-ai-service-secret";
    private const string PlainServiceAccountId = "agent-run-plain-sa";
    private const string PlainServiceAccountSecret = "agent-run-plain-sa-secret";
    private const string ExchangeClientId = "agent-run-exchanger";
    private const string ExchangeSecret = "agent-run-exchange-secret";

    private const string SharedRole = "AgentRunSharedRole";
    private const string AgentOnlyRole = "AgentRunAgentOnlyRole";
    private const string UserOnlyRole = "AgentRunUserOnlyRole";
    private const string RunId = "6741f0c2a9e3b1d4c5f60789";

    private static readonly string[] CreatedClients =
        [AgentClientId, ActorClientId, PlainServiceAccountId, ExchangeClientId];

    private static readonly string[] CreatedRoles = [SharedRole, AgentOnlyRole, UserOnlyRole];

    private readonly WebApplicationFactory<Program> _host;
    private readonly IIdentityAuditService _audit = Substitute.For<IIdentityAuditService>();
    private readonly List<OctoObjectId> _createdScopeIds = [];
    private readonly List<string> _createdRoles = [];
    private OctoObjectId? _userRtId;

    public RunScopedAgentTokenHttpTests(CustomWebApplicationFactory factory) : base(factory)
    {
        _host = factory.WithWebHostBuilder(b => b.ConfigureTestServices(services =>
        {
            services.RemoveAll<IIdentityAuditService>();
            services.AddSingleton(_audit);
        }));
    }

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync()
    {
        using (var scope = _host.Services.CreateScope())
        {
            var store = scope.ServiceProvider.GetRequiredService<IOctoClientStore>();
            foreach (var clientId in CreatedClients)
            {
                if (await store.FindRtClientByIdAsync(clientId) is { } client)
                {
                    await store.DeleteAsync(client.ClientId!);
                }
            }

            var resourceStore = scope.ServiceProvider.GetRequiredService<IOctoResourceStore>();
            foreach (var scopeId in _createdScopeIds)
            {
                await resourceStore.DeleteApiScopeAsync(scopeId);
            }

            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>();
            if (_userRtId is { } userRtId && await userManager.FindByIdAsync(userRtId.ToString()) is { } user)
            {
                await userManager.DeleteAsync(user);
            }

            var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<RtRole>>();
            foreach (var roleName in _createdRoles)
            {
                if (await roleManager.FindByNameAsync(roleName) is { } role)
                {
                    await roleManager.DeleteAsync(role);
                }
            }
        }

        await _host.DisposeAsync();
    }

    // ---------- the two admitted requests ----------

    [Fact]
    public async Task AgentClientCredentials_WithRun_TokenCarriesTheRun_AndNoAct()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: false);

        var (status, body) = await PostAsync(new()
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = AgentClientId,
            ["client_secret"] = AgentSecret,
            ["octo_run"] = RunId
        }, ct);

        status.Should().Be(HttpStatusCode.OK, "{0}", body.ToJsonString());
        body.ContainsKey("refresh_token").Should().BeFalse();
        var token = new JsonWebToken(body["access_token"]!.GetValue<string>());
        token.GetClaim("octo_run").Value.Should().Be(RunId);
        token.GetClaim("client_id").Value.Should().Be(AgentClientId);
        token.TryGetPayloadValue<string>("act", out _).Should()
            .BeFalse("act marks an exchanged token; MCP's agent exchange refuses a subject carrying it");
        token.TryGetPayloadValue<string>("sub", out _).Should().BeFalse();
        Scopes(token).Should().BeEquivalentTo([AgentScope]);
    }

    [Fact]
    public async Task AgentClientCredentials_WithoutRun_IsUnchanged()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: false);

        var (status, body) = await PostAsync(new()
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = AgentClientId,
            ["client_secret"] = AgentSecret
        }, ct);

        status.Should().Be(HttpStatusCode.OK, "{0}", body.ToJsonString());
        new JsonWebToken(body["access_token"]!.GetValue<string>()).TryGetPayloadValue<string>("octo_run", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task OnBehalfOfThroughAgent_WithRun_IsARunScopedAgentTokenOfTheUser()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await DelegateThroughAgentAsync(MintUserToken(), ct);

        status.Should().Be(HttpStatusCode.OK, "{0}", body.ToJsonString());
        body.ContainsKey("refresh_token").Should().BeFalse("a delegated token is never refreshable");
        var token = new JsonWebToken(body["access_token"]!.GetValue<string>());
        token.GetClaim("sub").Value.Should().Be(_userRtId.ToString());
        token.GetClaim("act").Value.Should().Be(AgentClientId, "act names the agent the run acts as");
        token.GetClaim("client_id").Value.Should().Be(ActorClientId, "the presenting actor stays client_id");
        token.GetClaim("octo_run").Value.Should().Be(RunId);
        token.GetClaim("tenant_id").Value.Should().Be(NormalizedSystemTenantId);
        Scopes(token).Should().BeEquivalentTo([AgentScope], "a run token opens no platform API but MCP");
        token.Claims.Where(c => c.Type == "role").Select(c => c.Value).Should()
            .BeEquivalentTo([SharedRole], "roles = agent roles intersected with user roles");
    }

    /// <summary>A8e: the issued run token is an agent token for every OctoMesh API (403 AgentTokenNotAccepted).</summary>
    [Fact]
    public async Task RunToken_IsRefusedAsAnAgentToken_ByEveryNonMcpApi()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var (_, body) = await DelegateThroughAgentAsync(MintUserToken(), ct);
        var runToken = body["access_token"]!.GetValue<string>();

        // Validated exactly like a resource server validates it (signature, issuer, lifetime), then the platform rule
        // that answers 403 AgentTokenNotAccepted on every endpoint but the MCP agent endpoint is applied.
        var validation = await new JsonWebTokenHandler().ValidateTokenAsync(runToken, new TokenValidationParameters
        {
            ValidIssuer = Authority().EnsureEndsWith("/"),
            ValidateAudience = false,
            IssuerSigningKeys = SigningCredentials().Select(c => c.Key)
        });

        validation.IsValid.Should().BeTrue(validation.Exception?.Message);
        AgentTokens.IsAgentToken(new ClaimsPrincipal(validation.ClaimsIdentity)).Should().BeTrue();
    }

    [Fact]
    public async Task PlainOnBehalfOf_OfANonAgentServiceAccount_IsUnchanged()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: false);

        var (status, body) = await PostAsync(new()
        {
            ["grant_type"] = OnBehalfOf,
            ["client_id"] = PlainServiceAccountId,
            ["client_secret"] = PlainServiceAccountSecret,
            ["subject_token"] = MintUserToken(),
            ["subject_token_type"] = AccessTokenType,
            ["scope"] = ApiScope
        }, ct);

        status.Should().Be(HttpStatusCode.OK, "{0}", body.ToJsonString());
        var token = new JsonWebToken(body["access_token"]!.GetValue<string>());
        token.TryGetPayloadValue<string>("octo_run", out _).Should().BeFalse();
        token.GetClaim("act").Value.Should().Be(PlainServiceAccountId);
        Scopes(token).Should().BeEquivalentTo([ApiScope]);
    }

    // ---------- A7: a run token is never a subject again ----------

    [Fact]
    public async Task A7_RunToken_AsSubjectOfAnotherRunScopedDelegation_IsRefused_InvalidGrant()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var runToken = await IssueRunTokenAsync(ct);

        var (status, body) = await DelegateThroughAgentAsync(runToken, ct, runId: "another-run");

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_grant");
        body.ContainsKey("access_token").Should().BeFalse();
        await _audit.Received().StoreFailureAsync("Delegation Failure", Arg.Is<string>(m => m.Contains("agent token")));
    }

    [Fact]
    public async Task A7_RunToken_AsSubjectOfAPlainDelegation_IsRefused_InvalidGrant()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var runToken = await IssueRunTokenAsync(ct);

        var (status, body) = await PostAsync(new()
        {
            ["grant_type"] = OnBehalfOf,
            ["client_id"] = PlainServiceAccountId,
            ["client_secret"] = PlainServiceAccountSecret,
            ["subject_token"] = runToken,
            ["subject_token_type"] = AccessTokenType,
            ["scope"] = ApiScope
        }, ct);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_grant");
        body.ContainsKey("access_token").Should().BeFalse();
    }

    [Fact]
    public async Task A7_RunToken_AsSubjectOfTheTokenExchange_IsRefused_InvalidGrant()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var runToken = await IssueRunTokenAsync(ct);

        var (status, body) = await PostAsync(new()
        {
            ["grant_type"] = TokenExchange,
            ["client_id"] = ExchangeClientId,
            ["client_secret"] = ExchangeSecret,
            ["subject_token"] = runToken,
            ["subject_token_type"] = AccessTokenType,
            ["scope"] = ApiScope
        }, ct);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_grant");
        body.ContainsKey("access_token").Should().BeFalse();
    }

    // ---------- A8: octo_run only for agent tokens ----------

    [Fact]
    public async Task A8_NonAgentClientCredentials_WithRun_IsRefused_InvalidRequest()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: false);

        var (status, body) = await PostAsync(new()
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = PlainServiceAccountId,
            ["client_secret"] = PlainServiceAccountSecret,
            ["scope"] = ApiScope,
            ["octo_run"] = RunId
        }, ct);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_request");
        body.ContainsKey("access_token").Should().BeFalse();
        await _audit.Received().StoreFailureAsync("Token Exchange Failure",
            Arg.Is<string>(m => m.Contains("octo_run on a request that issues no run-scoped agent token")));
    }

    [Fact]
    public async Task A8_OnBehalfOfThroughANonAgentServiceAccount_WithRun_IsRefused_InvalidRequest()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: false);

        var (status, body) = await PostAsync(new()
        {
            ["grant_type"] = OnBehalfOf,
            ["client_id"] = PlainServiceAccountId,
            ["client_secret"] = PlainServiceAccountSecret,
            ["subject_token"] = MintUserToken(),
            ["subject_token_type"] = AccessTokenType,
            ["scope"] = ApiScope,
            ["octo_run"] = RunId
        }, ct);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_request");
    }

    [Fact]
    public async Task A8_ImpersonationWithRun_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await PostAsync(new()
        {
            ["grant_type"] = Impersonate,
            ["client_id"] = ActorClientId,
            ["client_secret"] = ActorSecret,
            ["requested_client_id"] = AgentClientId,
            ["octo_run"] = RunId
        }, ct);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().BeOneOf("unauthorized_client", "invalid_request");
        body.ContainsKey("access_token").Should().BeFalse();
    }

    [Fact]
    public async Task A8b_OnBehalfOfThroughAgent_WithoutRun_IsRefused_UnauthorizedClient()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await DelegateThroughAgentAsync(MintUserToken(), ct, runId: null);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("unauthorized_client",
            "a delegated agent token is always run-scoped, whatever MayActAs edge exists");
    }

    [Fact]
    public async Task A8b_OnBehalfOfThroughAgent_WithRun_WithoutMayActAsEdge_IsRefused_InvalidGrant()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: false);

        var (status, body) = await DelegateThroughAgentAsync(MintUserToken(), ct);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_grant");
        body.ContainsKey("access_token").Should().BeFalse();
    }

    /// <summary>A scope the actor may request (octo_api) is still refused for a run-scoped delegation.</summary>
    [Fact]
    public async Task A8c_OnBehalfOfThroughAgent_OctoApi_IsRefused_InvalidScope()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await DelegateThroughAgentAsync(MintUserToken(), ct, scope: ApiScope);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_scope");
        body.ContainsKey("access_token").Should().BeFalse();
        await _audit.Received().StoreFailureAsync("Token Exchange Failure",
            Arg.Is<string>(m => m.Contains("scope other than octo_agent")));
    }

    /// <summary>
    ///     Naming octo_agent explicitly next to another scope is refused too; OpenIddict's own scope-permission check
    ///     (the actor may not request octo_agent itself) can answer before the run rule does.
    /// </summary>
    [Fact]
    public async Task A8c_OnBehalfOfThroughAgent_OctoAgentPlusOctoApi_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await DelegateThroughAgentAsync(MintUserToken(), ct, scope: $"{AgentScope} {ApiScope}");

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().BeOneOf("invalid_scope", "invalid_request");
        body.ContainsKey("access_token").Should().BeFalse();
    }

    [Theory]
    [InlineData("-starts-with-dash")]
    [InlineData("has space")]
    [InlineData("slash/inside")]
    [InlineData("quote\"inside")]
    public async Task A8d_MalformedRun_IsRefused_InvalidRequest(string runId)
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: false);

        var (status, body) = await PostAsync(new()
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = AgentClientId,
            ["client_secret"] = AgentSecret,
            ["octo_run"] = runId
        }, ct);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_request");
    }

    [Fact]
    public async Task A8d_TooLongRun_IsRefused_InvalidRequest()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: false);

        var (status, body) = await PostAsync(new()
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = AgentClientId,
            ["client_secret"] = AgentSecret,
            ["octo_run"] = new string('a', 129)
        }, ct);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_request");
    }

    [Fact]
    public async Task A8d_RepeatedRun_IsRefused_InvalidRequest()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: false);

        using var http = _host.CreateClient();
        var response = await http.PostAsync("/connect/token", new FormUrlEncodedContent(
        [
            new KeyValuePair<string, string>("grant_type", "client_credentials"),
            new KeyValuePair<string, string>("client_id", AgentClientId),
            new KeyValuePair<string, string>("client_secret", AgentSecret),
            new KeyValuePair<string, string>("acr_values", $"tenant:{NormalizedSystemTenantId}"),
            new KeyValuePair<string, string>("octo_run", "run-a"),
            new KeyValuePair<string, string>("octo_run", "run-b")
        ]), ct);
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(ct))!.AsObject();

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body.ContainsKey("access_token").Should().BeFalse();
    }

    // ---------- arrangement ----------

    private static IEnumerable<string> Scopes(JsonWebToken token) =>
        token.Claims.Where(c => c.Type == "scope").SelectMany(c => c.Value.Split(' '));

    private static string Hash(string secret) =>
        Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));

    private string Authority() =>
        _host.Services.GetRequiredService<IOptions<OctoIdentityServicesOptions>>().Value.AuthorityUrl;

    private IList<SigningCredentials> SigningCredentials() =>
        _host.Services.GetRequiredService<IOptionsMonitor<OpenIddictServerOptions>>().CurrentValue.SigningCredentials;

    /// <summary>A user access token (typ at+jwt) of the test user, signed with the server's own key.</summary>
    private string MintUserToken() =>
        new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Authority().EnsureEndsWith("/"),
            TokenType = "at+jwt",
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = SigningCredentials()[0],
            Claims = new Dictionary<string, object>
            {
                ["sub"] = _userRtId!.Value.ToString(),
                ["tenant_id"] = NormalizedSystemTenantId,
                ["client_id"] = "agent-run-studio",
                ["scope"] = ApiScope
            }
        });

    private async Task<string> IssueRunTokenAsync(CancellationToken ct)
    {
        var (status, body) = await DelegateThroughAgentAsync(MintUserToken(), ct);
        status.Should().Be(HttpStatusCode.OK, "the run token could not be issued: {0}", body.ToJsonString());
        return body["access_token"]!.GetValue<string>();
    }

    private Task<(HttpStatusCode Status, JsonObject Body)> DelegateThroughAgentAsync(string subjectToken,
        CancellationToken ct, string? runId = RunId, string? scope = null)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = OnBehalfOf,
            ["client_id"] = ActorClientId,
            ["client_secret"] = ActorSecret,
            ["requested_client_id"] = AgentClientId,
            ["subject_token"] = subjectToken,
            ["subject_token_type"] = AccessTokenType
        };
        if (runId != null)
        {
            form["octo_run"] = runId;
        }

        if (scope != null)
        {
            form["scope"] = scope;
        }

        return PostAsync(form, ct);
    }

    private async Task<(HttpStatusCode Status, JsonObject Body)> PostAsync(Dictionary<string, string> form,
        CancellationToken ct)
    {
        using var http = _host.CreateClient();
        form["acr_values"] = $"tenant:{NormalizedSystemTenantId}";
        var response = await http.PostAsync("/connect/token", new FormUrlEncodedContent(form), ct);
        return (response.StatusCode, JsonNode.Parse(await response.Content.ReadAsStringAsync(ct))!.AsObject());
    }

    private async Task ArrangeAsync(bool withMayActAsEdge)
    {
        using (var scope = _host.Services.CreateScope())
        {
            var resourceStore = scope.ServiceProvider.GetRequiredService<IOctoResourceStore>();
            foreach (var name in new[] { AgentScope, ApiScope })
            {
                if (await resourceStore.GetApiScopeByNameAsync(name) == null)
                {
                    var scopeId = OctoObjectId.GenerateNewId();
                    _createdScopeIds.Add(scopeId);
                    await resourceStore.CreateApiScopeAsync(new RtApiScope
                    {
                        RtId = scopeId,
                        Name = name,
                        DisplayName = name,
                        Enabled = true,
                        ShowInDiscoveryDocument = false,
                        Claims = new AttributeStringValueList(),
                        IsEmphasized = false,
                        IsRequired = false
                    });
                }
            }

            var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<RtRole>>();
            foreach (var roleName in CreatedRoles)
            {
                if (await roleManager.FindByNameAsync(roleName) == null)
                {
                    await roleManager.CreateAsync(new RtRoleBuilder().WithName(roleName).Build());
                    _createdRoles.Add(roleName);
                }
            }
        }

        await CreateClientAsync(AgentClientId, b => b
            .WithGrantTypes("client_credentials")
            .WithScopes(AgentScope)
            .WithSecret("SharedSecret", Hash(AgentSecret))
            .RequireClientSecret()
            .RequirePkce(false), SharedRole, AgentOnlyRole);
        await CreateClientAsync(ActorClientId, b => b
            .WithGrantTypes(OnBehalfOf, Impersonate)
            .WithScopes(ApiScope)
            .WithSecret("SharedSecret", Hash(ActorSecret))
            .RequireClientSecret()
            .RequirePkce(false));
        await CreateClientAsync(PlainServiceAccountId, b => b
            .WithGrantTypes("client_credentials", OnBehalfOf)
            .WithScopes(ApiScope)
            .WithSecret("SharedSecret", Hash(PlainServiceAccountSecret))
            .RequireClientSecret()
            .RequirePkce(false), SharedRole);
        await CreateClientAsync(ExchangeClientId, b => b
            .WithGrantTypes(TokenExchange)
            .WithScopes(ApiScope)
            .WithSecret("SharedSecret", Hash(ExchangeSecret))
            .RequireClientSecret()
            .RequirePkce(false));

        if (withMayActAsEdge)
        {
            await WriteMayActAsEdgeAsync((await FindClientAsync(ActorClientId))!.RtId,
                (await FindClientAsync(AgentClientId))!.RtId);
        }

        await CreateUserAsync(SharedRole, UserOnlyRole);
    }

    private async Task CreateUserAsync(params string[] roleNames)
    {
        using var scope = _host.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>();
        var userName = $"agent-run-user-{Guid.NewGuid():N}";
        var user = new RtUserBuilder().WithUserName(userName).WithEmail($"{userName}@example.com")
            .WithEmailConfirmed().Build();
        (await userManager.CreateAsync(user)).Succeeded.Should().BeTrue();
        _userRtId = user.RtId;
        foreach (var roleName in roleNames)
        {
            (await userManager.AddToRoleAsync(user, roleName)).Succeeded.Should().BeTrue();
        }
    }

    private async Task CreateClientAsync(string clientId, Action<RtClientBuilder> configure, params string[] roles)
    {
        using var scope = _host.Services.CreateScope();
        var clientStore = scope.ServiceProvider.GetRequiredService<IOctoClientStore>();
        if (await clientStore.FindRtClientByIdAsync(clientId) is { } existing)
        {
            await clientStore.DeleteAsync(existing.ClientId!);
        }

        var builder = new RtClientBuilder().WithClientId(clientId).WithClientName(clientId);
        configure(builder);
        await clientStore.CreateAsync(builder.Build());

        var created = await clientStore.FindRtClientByIdAsync(clientId);
        var clientRoleStore = scope.ServiceProvider.GetRequiredService<IClientRoleStore>();
        foreach (var roleName in roles)
        {
            await clientRoleStore.AddRoleAsync(created!.RtId, roleName);
        }
    }

    private async Task<RtClient?> FindClientAsync(string clientId)
    {
        using var scope = _host.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<IOctoClientStore>().FindRtClientByIdAsync(clientId);
    }

    private async Task WriteMayActAsEdgeAsync(OctoObjectId actorRtId, OctoObjectId targetRtId)
    {
        using var scope = _host.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IMultiTenancyResolverService>().GetTenantRepository();
        var clientCkTypeId = RtEntityExtensions.GetRtCkTypeId<RtClient>();
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        var operationResult = new OperationResult();
        await repo.ApplyChangesAsync(session,
            [
                AssociationUpdateInfo.CreateInsert(new RtEntityId(clientCkTypeId, actorRtId),
                    new RtEntityId(clientCkTypeId, targetRtId), IdentityAssociationConstants.MayActAsId)
            ],
            operationResult);
        await session.CommitTransactionAsync();
        operationResult.HasErrors.Should().BeFalse(string.Join("; ", operationResult.GetMessages()));
    }
}
