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
    private const string McpExchangeClientId = "octo-mcpServices-agent-exchange";
    private const string McpExchangeSecret = "agent-run-mcp-exchange-secret";

    private const string SharedRole = "AgentRunSharedRole";
    private const string AgentOnlyRole = "AgentRunAgentOnlyRole";
    private const string UserOnlyRole = "AgentRunUserOnlyRole";
    private const string RunId = "6741f0c2a9e3b1d4c5f60789";

    private static readonly string[] CreatedClients =
        [AgentClientId, ActorClientId, PlainServiceAccountId, ExchangeClientId, McpExchangeClientId];

    private static readonly string[] CreatedRoles = [SharedRole, AgentOnlyRole, UserOnlyRole];

    private readonly WebApplicationFactory<Program> _host;
    private readonly IIdentityAuditService _audit;
    private readonly List<OctoObjectId> _createdScopeIds = [];
    private readonly List<string> _createdRoles = [];
    private OctoObjectId? _userRtId;

    public RunScopedAgentTokenHttpTests(CustomWebApplicationFactory factory) : base(factory)
    {
        // AB#9629 (L3): one host for the whole class; the audit substitute it is built with is reset per test.
        var audit = factory.GetOrCreateShared("audit", () => Substitute.For<IIdentityAuditService>());
        audit.ClearReceivedCalls();
        _audit = audit;
        _host = factory.SharedWithWebHostBuilder("audit", b => b.ConfigureTestServices(services =>
        {
            services.RemoveAll<IIdentityAuditService>();
            services.AddSingleton(audit);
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
    public async Task RunToken_IsClassifiedAsAnAgentToken_ByThePlatformRule()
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
    public async Task A7_RunToken_AsSubjectOfTheTokenExchange_ByAnotherClient_IsRefused()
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
        body["error"]!.GetValue<string>().Should().Be("unauthorized_client",
            "a run-scoped delegated token is exchanged only by MCP's agent-exchange client");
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
        body["error"]!.GetValue<string>().Should().Be("invalid_request");
        body.ContainsKey("access_token").Should().BeFalse();
    }

    /// <summary>
    ///     P3: a repeated octo_proposal never binds one confirm token to two proposals. Without one well-formed value
    ///     the request is a plain on-behalf-of naming an agent client, which the agent-client rule refuses first.
    /// </summary>
    [Fact]
    public async Task P3_RepeatedProposal_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        using var http = _host.CreateClient();
        var response = await http.PostAsync("/connect/token", new FormUrlEncodedContent(
        [
            new KeyValuePair<string, string>("grant_type", OnBehalfOf),
            new KeyValuePair<string, string>("client_id", ActorClientId),
            new KeyValuePair<string, string>("client_secret", ActorSecret),
            new KeyValuePair<string, string>("requested_client_id", AgentClientId),
            new KeyValuePair<string, string>("subject_token", MintUserToken()),
            new KeyValuePair<string, string>("subject_token_type", AccessTokenType),
            new KeyValuePair<string, string>("acr_values", $"tenant:{NormalizedSystemTenantId}"),
            new KeyValuePair<string, string>("octo_proposal", Proposal),
            new KeyValuePair<string, string>("octo_proposal", OtherProposal)
        ]), ct);
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(ct))!.AsObject();

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("unauthorized_client");
        body.ContainsKey("access_token").Should().BeFalse();
    }

    // ---------- IX: MCP's agent exchange of a run-scoped delegated token ----------

    [Fact]
    public async Task IX_RunToken_AgentExchange_IssuesAShortLivedApiTokenOfTheUser_WithTheIntersection()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var runToken = await IssueRunTokenAsync(ct);

        var (status, body) = await AgentExchangeAsync(runToken, ct);

        status.Should().Be(HttpStatusCode.OK, "{0}", body.ToJsonString());
        body.ContainsKey("refresh_token").Should().BeFalse("X8: no refresh token");
        var token = new JsonWebToken(body["access_token"]!.GetValue<string>());
        token.GetClaim("sub").Value.Should().Be(_userRtId.ToString(), "the downstream token runs on the user");
        token.GetClaim("act").Value.Should().Be(AgentClientId);
        token.GetClaim("octo_run").Value.Should().Be(RunId);
        token.GetClaim("amr").Value.Should().Be("agent_exchange");
        Scopes(token).Should().BeEquivalentTo([ApiScope]);
        token.Claims.Where(c => c.Type == "role").Select(c => c.Value).Should()
            .BeEquivalentTo([SharedRole], "roles = agent roles intersected with user roles, never the user's own");
        (token.ValidTo - token.IssuedAt).Should().BeLessThanOrEqualTo(TimeSpan.FromMinutes(5), "X8: at most 5 minutes");
    }

    [Fact]
    public async Task IX_X1_PlainUserToken_WithAgentScope_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await AgentExchangeAsync(MintToken(new()
        {
            ["sub"] = _userRtId!.Value.ToString(),
            ["tenant_id"] = NormalizedSystemTenantId,
            ["client_id"] = "agent-run-studio",
            ["scope"] = AgentScope
        }), ct);

        AssertRefused(status, body);
    }

    [Fact]
    public async Task IX_X2_ClientToken_WithForgedAct_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await AgentExchangeAsync(MintToken(new()
        {
            ["client_id"] = AgentClientId,
            ["tenant_id"] = NormalizedSystemTenantId,
            ["scope"] = AgentScope,
            ["act"] = ActorClientId,
            ["octo_run"] = RunId
        }), ct);

        AssertRefused(status, body);
    }

    [Theory]
    [InlineData("agent-run-unknown-agent")]
    [InlineData(PlainServiceAccountId)]
    public async Task IX_X3_ActNamingNoAgentClientOfTheTenant_IsRefused(string act)
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await AgentExchangeAsync(MintDelegatedRunToken(act: act), ct);

        AssertRefused(status, body);
        await _audit.Received().StoreFailureAsync("Token Exchange Failure",
            Arg.Is<string>(m => m.Contains("agent exchange")));
    }

    [Fact]
    public async Task IX_X3_SubjectOfAnotherTenant_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await AgentExchangeAsync(MintDelegatedRunToken(tenantId: "agent-run-other-tenant"), ct);

        status.Should().NotBe(HttpStatusCode.OK, "{0}", body.ToJsonString());
        body.ContainsKey("access_token").Should().BeFalse();
    }

    [Fact]
    public async Task IX_X4_ExpiredSubject_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) =
            await AgentExchangeAsync(MintDelegatedRunToken(expires: DateTime.UtcNow.AddMinutes(-2)), ct);

        AssertRefused(status, body);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("-not-well-formed")]
    public async Task IX_X4_MissingOrMalformedRun_IsRefused(string? runId)
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await AgentExchangeAsync(MintDelegatedRunToken(runId: runId), ct);

        AssertRefused(status, body);
    }

    [Fact]
    public async Task IX_X5_DownstreamToken_AsSubjectAgain_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var (_, first) = await AgentExchangeAsync(await IssueRunTokenAsync(ct), ct);
        var downstream = first["access_token"]!.GetValue<string>();

        var (status, body) = await AgentExchangeAsync(downstream, ct);
        AssertRefused(status, body);

        var (userStatus, userBody) = await PostAsync(new()
        {
            ["grant_type"] = TokenExchange,
            ["client_id"] = ExchangeClientId,
            ["client_secret"] = ExchangeSecret,
            ["subject_token"] = downstream,
            ["subject_token_type"] = AccessTokenType,
            ["scope"] = ApiScope
        }, ct);
        AssertRefused(userStatus, userBody);
    }

    [Fact]
    public async Task IX_X5_NestedAct_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await AgentExchangeAsync(MintDelegatedRunToken(act: new Dictionary<string, object>
        {
            ["sub"] = AgentClientId,
            ["act"] = new Dictionary<string, object> { ["sub"] = "agent-run-other" }
        }), ct);

        AssertRefused(status, body);
    }

    [Fact]
    public async Task IX_X6_UserLockedOutAfterTheDelegation_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var runToken = await IssueRunTokenAsync(ct);
        using (var scope = _host.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>();
            var user = await userManager.FindByIdAsync(_userRtId!.Value.ToString());
            await userManager.SetLockoutEnabledAsync(user!, true);
            (await userManager.SetLockoutEndDateAsync(user!, DateTimeOffset.UtcNow.AddHours(1))).Succeeded
                .Should().BeTrue();
        }

        var (status, body) = await AgentExchangeAsync(runToken, ct);

        AssertRefused(status, body);
    }

    [Fact]
    public async Task IX_X6_UserDeletedAfterTheDelegation_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var runToken = await IssueRunTokenAsync(ct);
        using (var scope = _host.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>();
            var user = await userManager.FindByIdAsync(_userRtId!.Value.ToString());
            (await userManager.DeleteAsync(user!)).Succeeded.Should().BeTrue();
        }

        var (status, body) = await AgentExchangeAsync(runToken, ct);

        AssertRefused(status, body);
    }

    [Fact]
    public async Task IX_X7_RolesAreRecomputedAtExchange_ARoleRemovedFromTheUserIsGone()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var runToken = await IssueRunTokenAsync(ct);
        using (var scope = _host.Services.CreateScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>();
            var user = await userManager.FindByIdAsync(_userRtId!.Value.ToString());
            (await userManager.RemoveFromRoleAsync(user!, SharedRole)).Succeeded.Should().BeTrue();
        }

        var (status, body) = await AgentExchangeAsync(runToken, ct);

        status.Should().Be(HttpStatusCode.OK, "{0}", body.ToJsonString());
        new JsonWebToken(body["access_token"]!.GetValue<string>()).Claims.Where(c => c.Type == "role").Should()
            .BeEmpty("the user no longer holds the shared role, so the intersection is empty");
    }

    [Fact]
    public async Task IX_MayActAsEdgeRemovedAfterTheDelegation_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var runToken = await IssueRunTokenAsync(ct);
        await WriteMayActAsEdgeAsync((await FindClientAsync(ActorClientId))!.RtId,
            (await FindClientAsync(AgentClientId))!.RtId, delete: true);

        var (status, body) = await AgentExchangeAsync(runToken, ct);

        AssertRefused(status, body);
    }

    [Fact]
    public async Task IX_RunToken_PresentedByAnotherClientThanMcpsExchangeClient_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var runToken = await IssueRunTokenAsync(ct);

        var (status, body) = await AgentExchangeAsync(runToken, ct, ExchangeClientId, ExchangeSecret);

        status.Should().NotBe(HttpStatusCode.OK, "{0}", body.ToJsonString());
        body.ContainsKey("access_token").Should().BeFalse();
    }

    [Fact]
    public async Task IX_Regression_ClientCredentialsAgentToken_IsExchangedAsBefore()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: false);
        var (_, agent) = await PostAsync(new()
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = AgentClientId,
            ["client_secret"] = AgentSecret,
            ["octo_run"] = RunId
        }, ct);

        var (status, body) = await AgentExchangeAsync(agent["access_token"]!.GetValue<string>(), ct);

        status.Should().Be(HttpStatusCode.OK, "{0}", body.ToJsonString());
        var token = new JsonWebToken(body["access_token"]!.GetValue<string>());
        token.TryGetPayloadValue<string>("sub", out _).Should().BeFalse("the client path stays client-shaped");
        token.GetClaim("act").Value.Should().Be(AgentClientId);
        token.Claims.Where(c => c.Type == "role").Select(c => c.Value).Should()
            .BeEquivalentTo([SharedRole, AgentOnlyRole]);
    }

    // ---------- Security Office conditions on the run token (M1, L3) ----------

    /// <summary>
    ///     M1: a run token lives at most 15 minutes. The token endpoint sets that lifetime on every run token
    ///     (<c>AgentRunConstants.RunTokenLifetime</c>); this test runs with the server's default client lifetime.
    /// </summary>
    [Fact]
    public async Task M1_RunToken_LifetimeIsCappedAt15Minutes()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var token = new JsonWebToken(await IssueRunTokenAsync(ct));

        (token.ValidTo - token.IssuedAt).Should().BeLessThanOrEqualTo(TimeSpan.FromMinutes(15));
        (token.ValidTo - token.IssuedAt).Should().BeGreaterThanOrEqualTo(TimeSpan.FromMinutes(10),
            "the run token must outlive the 10-minute turn deadline");
    }

    /// <summary>L3: a locked-out user gets no run token (the first on-behalf-of checks lockout like the exchange).</summary>
    [Fact]
    public async Task L3_OnBehalfOfThroughAgent_LockedOutUser_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        await LockOutUserAsync();

        var (status, body) = await DelegateThroughAgentAsync(MintUserToken(), ct);

        AssertRefused(status, body);
    }

    /// <summary>A plain on-behalf-of (no octo_run, a pipeline service account) refuses a locked-out user as well.</summary>
    [Fact]
    public async Task L3_PlainOnBehalfOf_LockedOutUser_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: false);
        await LockOutUserAsync();

        var (status, body) = await PostAsync(new()
        {
            ["grant_type"] = OnBehalfOf,
            ["client_id"] = PlainServiceAccountId,
            ["client_secret"] = PlainServiceAccountSecret,
            ["subject_token"] = MintUserToken(),
            ["subject_token_type"] = AccessTokenType,
            ["scope"] = ApiScope
        }, ct);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_grant");
        body.ContainsKey("access_token").Should().BeFalse();
    }

    // ---------- Confirm tokens (octo_proposal) ----------

    private const string Proposal = "6751a0c2a9e3b1d4c5f60789:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private const string OtherProposal =
        "6751a0c2a9e3b1d4c5f60790:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    /// <summary>P3/P4: a confirm token binds the proposal, runs on the user through the agent, lives at most 5 minutes.</summary>
    [Fact]
    public async Task P_OnBehalfOfThroughAgent_WithProposal_IsAConfirmTokenOfTheUser()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await DelegateThroughAgentAsync(MintUserToken(), ct, runId: null, proposal: Proposal);

        status.Should().Be(HttpStatusCode.OK, "{0}", body.ToJsonString());
        body.ContainsKey("refresh_token").Should().BeFalse("P4: no refresh token");
        var token = new JsonWebToken(body["access_token"]!.GetValue<string>());
        token.GetClaim("sub").Value.Should().Be(_userRtId.ToString());
        token.GetClaim("act").Value.Should().Be(AgentClientId);
        token.GetClaim("octo_proposal").Value.Should().Be(Proposal);
        token.TryGetPayloadValue<string>("octo_run", out _).Should().BeFalse("P7: a confirm token is no run token");
        Scopes(token).Should().BeEquivalentTo([AgentScope]);
        token.Claims.Where(c => c.Type == "role").Select(c => c.Value).Should().BeEquivalentTo([SharedRole]);
        (token.ValidTo - token.IssuedAt).Should().BeLessThanOrEqualTo(TimeSpan.FromMinutes(5), "P4: at most 5 minutes");
    }

    /// <summary>P7: octo_run and octo_proposal are never on one request.</summary>
    [Fact]
    public async Task P7_ProposalTogetherWithRun_IsRefused_InvalidRequest()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await DelegateThroughAgentAsync(MintUserToken(), ct, runId: RunId, proposal: Proposal);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_request");
    }

    /// <summary>P1: an agent's own client_credentials never carry a proposal binding.</summary>
    [Fact]
    public async Task P1_AgentClientCredentials_WithProposal_IsRefused_InvalidRequest()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await PostAsync(new()
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = AgentClientId,
            ["client_secret"] = AgentSecret,
            ["scope"] = AgentScope,
            ["octo_proposal"] = Proposal
        }, ct);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_request");
    }

    /// <summary>P1: on-behalf-of through a service account that is no agent client gets no confirm token.</summary>
    [Fact]
    public async Task P1_OnBehalfOfThroughANonAgent_WithProposal_IsRefused_InvalidRequest()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await PostAsync(new()
        {
            ["grant_type"] = OnBehalfOf,
            ["client_id"] = PlainServiceAccountId,
            ["client_secret"] = PlainServiceAccountSecret,
            ["subject_token"] = MintUserToken(),
            ["subject_token_type"] = AccessTokenType,
            ["scope"] = ApiScope,
            ["octo_proposal"] = Proposal
        }, ct);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_request");
    }

    /// <summary>P1: without the MayActAs edge (the AI service's) no client obtains a confirm token.</summary>
    [Fact]
    public async Task P1_OnBehalfOfThroughAgent_WithProposal_WithoutMayActAsEdge_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: false);

        var (status, body) = await DelegateThroughAgentAsync(MintUserToken(), ct, runId: null, proposal: Proposal);

        AssertRefused(status, body);
    }

    [Theory]
    [InlineData("6751a0c2a9e3b1d4c5f60789")]
    [InlineData("6751a0c2a9e3b1d4c5f60789:0123")]
    [InlineData("6751a0c2a9e3b1d4c5f60789:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef")]
    [InlineData(":0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")]
    public async Task P3_MalformedProposal_IsRefused(string proposal)
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await DelegateThroughAgentAsync(MintUserToken(), ct, runId: null, proposal: proposal);

        // Without a well-formed binding the request is an on-behalf-of naming an agent client, which the agent-client
        // rule refuses first (unauthorized_client); the proposal rule would answer invalid_request. Either way no token.
        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().BeOneOf("unauthorized_client", "invalid_request");
        body.ContainsKey("access_token").Should().BeFalse();
    }

    /// <summary>P6: a confirm token is never the subject of another on-behalf-of.</summary>
    [Fact]
    public async Task P6_ConfirmToken_AsSubjectOfOnBehalfOf_IsRefused_InvalidGrant()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var confirmToken = await IssueConfirmTokenAsync(ct);

        var (status, body) = await DelegateThroughAgentAsync(confirmToken, ct, runId: null, proposal: Proposal);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_grant");
    }

    /// <summary>P6: a confirm token is exchanged only by MCP's agent exchange client.</summary>
    [Fact]
    public async Task P6_ConfirmToken_PresentedByAnotherClientThanMcpsExchangeClient_IsRefused()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var confirmToken = await IssueConfirmTokenAsync(ct);

        var (status, body) = await AgentExchangeAsync(confirmToken, ct, ExchangeClientId, ExchangeSecret);

        AssertRefused(status, body);
    }

    /// <summary>P3: MCP's agent exchange keeps the proposal binding on a 5-minute octo_api token of the user.</summary>
    [Fact]
    public async Task P_ConfirmToken_AgentExchange_KeepsTheBinding_AndIsADeadEnd()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var confirmToken = await IssueConfirmTokenAsync(ct);

        var (status, body) = await AgentExchangeAsync(confirmToken, ct);

        status.Should().Be(HttpStatusCode.OK, "{0}", body.ToJsonString());
        var downstream = body["access_token"]!.GetValue<string>();
        var token = new JsonWebToken(downstream);
        token.GetClaim("sub").Value.Should().Be(_userRtId.ToString());
        token.GetClaim("act").Value.Should().Be(AgentClientId);
        token.GetClaim("octo_proposal").Value.Should().Be(Proposal);
        token.TryGetPayloadValue<string>("octo_run", out _).Should().BeFalse();
        Scopes(token).Should().BeEquivalentTo([ApiScope]);
        (token.ValidTo - token.IssuedAt).Should().BeLessThanOrEqualTo(TimeSpan.FromMinutes(5));

        var (againStatus, againBody) = await AgentExchangeAsync(downstream, ct);
        AssertRefused(againStatus, againBody);
    }

    /// <summary>P7: a forged delegated token carrying both claims is refused by the agent exchange.</summary>
    [Fact]
    public async Task P7_DelegatedTokenWithRunAndProposal_IsRefused_ByTheAgentExchange()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var claims = new Dictionary<string, object>
        {
            ["sub"] = _userRtId!.Value.ToString(),
            ["tenant_id"] = NormalizedSystemTenantId,
            ["client_id"] = ActorClientId,
            ["act"] = AgentClientId,
            ["amr"] = "delegation",
            ["scope"] = AgentScope,
            ["octo_run"] = RunId,
            ["octo_proposal"] = Proposal
        };

        var (status, body) = await AgentExchangeAsync(MintToken(claims), ct);

        AssertRefused(status, body);
    }

    // ---------- Security Office review of PR 350: abuse cases 2-5 ----------

    /// <summary>A13 (identity side): a run token never mints a confirm token as on-behalf-of subject.</summary>
    [Fact]
    public async Task A13_RunToken_AsSubjectOfAConfirmRequest_IsRefused_InvalidGrant()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var runToken = await IssueRunTokenAsync(ct);

        var (status, body) = await DelegateThroughAgentAsync(runToken, ct, runId: null, proposal: Proposal);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_grant");
        body.ContainsKey("access_token").Should().BeFalse();
    }

    /// <summary>A13 (identity side): an agent's own client_credentials token (no user subject) never mints a confirm token.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A13_AgentClientCredentialsToken_AsSubjectOfAConfirmRequest_IsRefused(bool withRun)
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = AgentClientId,
            ["client_secret"] = AgentSecret
        };
        if (withRun)
        {
            form["octo_run"] = RunId;
        }

        var (agentStatus, agent) = await PostAsync(form, ct);
        agentStatus.Should().Be(HttpStatusCode.OK, "{0}", agent.ToJsonString());

        var (status, body) = await DelegateThroughAgentAsync(agent["access_token"]!.GetValue<string>(), ct,
            runId: null, proposal: Proposal);

        AssertRefused(status, body);
    }

    /// <summary>
    ///     c1a: a user token carrying the agent scope (no octo_run, no octo_proposal) is an agent token and never the
    ///     subject of an on-behalf-of, also not of a confirm request.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task C1a_UserTokenWithAgentScope_AsSubjectOfOnBehalfOf_IsRefused_InvalidGrant(bool confirmRequest)
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var subject = MintToken(new()
        {
            ["sub"] = _userRtId!.Value.ToString(),
            ["tenant_id"] = NormalizedSystemTenantId,
            ["client_id"] = "agent-run-studio",
            ["scope"] = AgentScope
        });

        var (status, body) = confirmRequest
            ? await DelegateThroughAgentAsync(subject, ct, runId: null, proposal: Proposal)
            : await DelegateThroughAgentAsync(subject, ct);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_grant");
        body.ContainsKey("access_token").Should().BeFalse();
        await _audit.Received().StoreFailureAsync("Delegation Failure", Arg.Is<string>(m => m.Contains("agent token")));
    }

    /// <summary>
    ///     The agent exchange's downstream token (octo_api with octo_run or octo_proposal) is never the subject of an
    ///     on-behalf-of: not through the agent client (run or confirm request), not through a plain service account.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IX_X5_DownstreamToken_AsSubjectOfOnBehalfOf_IsRefused(bool fromConfirmToken)
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var subject = fromConfirmToken ? await IssueConfirmTokenAsync(ct) : await IssueRunTokenAsync(ct);
        var (exchangeStatus, exchanged) = await AgentExchangeAsync(subject, ct);
        exchangeStatus.Should().Be(HttpStatusCode.OK, "{0}", exchanged.ToJsonString());
        var downstream = exchanged["access_token"]!.GetValue<string>();

        var (runStatus, runBody) = await DelegateThroughAgentAsync(downstream, ct);
        AssertRefused(runStatus, runBody);

        var (confirmStatus, confirmBody) = await DelegateThroughAgentAsync(downstream, ct, runId: null,
            proposal: Proposal);
        AssertRefused(confirmStatus, confirmBody);

        var (plainStatus, plainBody) = await PostAsync(new()
        {
            ["grant_type"] = OnBehalfOf,
            ["client_id"] = PlainServiceAccountId,
            ["client_secret"] = PlainServiceAccountSecret,
            ["subject_token"] = downstream,
            ["subject_token_type"] = AccessTokenType,
            ["scope"] = ApiScope
        }, ct);
        plainStatus.Should().Be(HttpStatusCode.BadRequest, "{0}", plainBody.ToJsonString());
        plainBody["error"]!.GetValue<string>().Should().Be("invalid_grant");
        plainBody.ContainsKey("access_token").Should().BeFalse();
    }

    /// <summary>
    ///     octo_run and octo_proposal are refused on the token exchange (a valid request that reaches the token
    ///     endpoint). For refresh token, authorization code and device code OpenIddict refuses an invalid grant before
    ///     the endpoint, so their rule is pinned by the unit test <c>AgentRunGrantRuleTests</c>.
    /// </summary>
    [Theory]
    [InlineData("octo_run", RunId)]
    [InlineData("octo_proposal", Proposal)]
    public async Task RunOrProposal_OnTheTokenExchange_IsRefused_InvalidRequest(string parameter, string value)
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await PostAsync(new()
        {
            ["grant_type"] = TokenExchange,
            ["client_id"] = McpExchangeClientId,
            ["client_secret"] = McpExchangeSecret,
            ["subject_token"] = await IssueRunTokenAsync(ct),
            ["subject_token_type"] = AccessTokenType,
            ["scope"] = ApiScope,
            [parameter] = value
        }, ct);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_request");
        body.ContainsKey("access_token").Should().BeFalse();
    }

    /// <summary>
    ///     An actor disabled after it obtained a run or confirm token can no longer use it: the agent exchange checks
    ///     that the actor exists and is enabled at exchange time.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IX_ActorDisabledAfterTheDelegation_IsRefused(bool confirmToken)
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);
        var subject = confirmToken ? await IssueConfirmTokenAsync(ct) : await IssueRunTokenAsync(ct);
        using (var scope = _host.Services.CreateScope())
        {
            var store = scope.ServiceProvider.GetRequiredService<IOctoClientStore>();
            (await store.MutateAsync(ActorClientId, client =>
            {
                client.Enabled = false;
                return true;
            }))!.Enabled.Should().BeFalse();
        }

        var (status, body) = await AgentExchangeAsync(subject, ct);

        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().Be("invalid_grant");
        body.ContainsKey("access_token").Should().BeFalse();
        await _audit.Received().StoreFailureAsync(Arg.Any<string>(),
            Arg.Is<string>(m => m.Contains("the actor client does not exist or is disabled")));
    }

    /// <summary>The same exchange succeeds while the actor is enabled (the refusal above is the disable, nothing else).</summary>
    [Fact]
    public async Task IX_ActorEnabled_ConfirmToken_IsExchanged()
    {
        var ct = TestContext.Current.CancellationToken;
        await ArrangeAsync(withMayActAsEdge: true);

        var (status, body) = await AgentExchangeAsync(await IssueConfirmTokenAsync(ct), ct);

        status.Should().Be(HttpStatusCode.OK, "{0}", body.ToJsonString());
    }

    private async Task<string> IssueConfirmTokenAsync(CancellationToken ct)
    {
        var (status, body) = await DelegateThroughAgentAsync(MintUserToken(), ct, runId: null, proposal: Proposal);
        status.Should().Be(HttpStatusCode.OK, "the confirm token could not be issued: {0}", body.ToJsonString());
        return body["access_token"]!.GetValue<string>();
    }

    private async Task LockOutUserAsync()
    {
        using var scope = _host.Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>();
        var user = await userManager.FindByIdAsync(_userRtId!.Value.ToString());
        await userManager.SetLockoutEnabledAsync(user!, true);
        (await userManager.SetLockoutEndDateAsync(user!, DateTimeOffset.UtcNow.AddHours(1))).Succeeded.Should().BeTrue();
    }

    private static void AssertRefused(HttpStatusCode status, JsonObject body)
    {
        status.Should().Be(HttpStatusCode.BadRequest, "{0}", body.ToJsonString());
        body["error"]!.GetValue<string>().Should().BeOneOf("invalid_grant", "unauthorized_client");
        body.ContainsKey("access_token").Should().BeFalse();
    }

    private Task<(HttpStatusCode Status, JsonObject Body)> AgentExchangeAsync(string subjectToken,
        CancellationToken ct, string clientId = McpExchangeClientId, string secret = McpExchangeSecret) =>
        PostAsync(new()
        {
            ["grant_type"] = TokenExchange,
            ["client_id"] = clientId,
            ["client_secret"] = secret,
            ["subject_token"] = subjectToken,
            ["subject_token_type"] = AccessTokenType,
            ["scope"] = ApiScope
        }, ct);

    /// <summary>
    ///     A token shaped like a run-scoped delegated agent token (signed with the server's key), with one part varied.
    /// </summary>
    private string MintDelegatedRunToken(object? act = null, string? runId = RunId, string? tenantId = null,
        DateTime? expires = null)
    {
        var claims = new Dictionary<string, object>
        {
            ["sub"] = _userRtId!.Value.ToString(),
            ["tenant_id"] = tenantId ?? NormalizedSystemTenantId,
            ["client_id"] = ActorClientId,
            ["act"] = act ?? AgentClientId,
            ["amr"] = "delegation",
            ["scope"] = AgentScope
        };
        if (runId != null)
        {
            claims["octo_run"] = runId;
        }

        return MintToken(claims, expires);
    }

    private string MintToken(Dictionary<string, object> claims, DateTime? expires = null)
    {
        var exp = expires ?? DateTime.UtcNow.AddMinutes(5);
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Authority().EnsureEndsWith("/"),
            TokenType = "at+jwt",
            NotBefore = exp.AddMinutes(-10),
            IssuedAt = exp.AddMinutes(-10),
            Expires = exp,
            SigningCredentials = SigningCredentials()[0],
            Claims = claims
        });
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
        CancellationToken ct, string? runId = RunId, string? scope = null, string? proposal = null)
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

        if (proposal != null)
        {
            form["octo_proposal"] = proposal;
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

        await CreateClientAsync(McpExchangeClientId, b => b
            .WithGrantTypes(TokenExchange)
            .WithScopes(ApiScope)
            .WithSecret("SharedSecret", Hash(McpExchangeSecret))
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

    private async Task WriteMayActAsEdgeAsync(OctoObjectId actorRtId, OctoObjectId targetRtId, bool delete = false)
    {
        using var scope = _host.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IMultiTenancyResolverService>().GetTenantRepository();
        var clientCkTypeId = RtEntityExtensions.GetRtCkTypeId<RtClient>();
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        var operationResult = new OperationResult();
        await repo.ApplyChangesAsync(session,
            [
                delete
                    ? AssociationUpdateInfo.CreateDelete(new RtEntityId(clientCkTypeId, actorRtId),
                        new RtEntityId(clientCkTypeId, targetRtId), IdentityAssociationConstants.MayActAsId)
                    : AssociationUpdateInfo.CreateInsert(new RtEntityId(clientCkTypeId, actorRtId),
                        new RtEntityId(clientCkTypeId, targetRtId), IdentityAssociationConstants.MayActAsId)
            ],
            operationResult);
        await session.CommitTransactionAsync();
        operationResult.HasErrors.Should().BeFalse(string.Join("; ", operationResult.GetMessages()));
    }
}
