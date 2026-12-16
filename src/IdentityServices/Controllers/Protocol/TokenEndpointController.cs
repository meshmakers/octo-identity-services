using System.Security.Claims;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using Microsoft.AspNetCore;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Meshmakers.Octo.Backend.IdentityServices.Services;
using Meshmakers.Octo.Services.Infrastructure.TenantGeneration;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Meshmakers.Octo.Backend.IdentityServices.Controllers.Protocol;

/// <summary>
///     OpenIddict token endpoint passthrough (AB#4990/AB#4992): builds the principal for every
///     grant OpenIddict cannot complete on its own and re-validates redeemed user grants.
///     <list type="bullet">
///         <item><c>client_credentials</c>: the issuing <c>tenant_id</c> via
///             <see cref="ClientCredentialsTenantProcessor" /> (AB#5032, refusing an ambiguous
///             binding per AB#5058) plus the effective client role claims (AB#4183) — both parity
///             with the former <c>ClientCredentialsRoleTokenValidator</c>.</item>
///         <item>RFC 8693 token exchange: cross-tenant gate via
///             <see cref="TenantExchangeProcessor" />, token minted on the B-shadow subject.</item>
///         <item><c>authorization_code</c> / <c>refresh_token</c> /
///             <c>urn:ietf:params:oauth:grant-type:device_code</c>: the stored principal is
///             refreshed — user existence/lockout re-checked, roles and tenant claims re-resolved
///             on every redemption (our clients set <c>UpdateAccessTokenClaimsOnRefresh</c>, so
///             role/tenant changes must take effect without a re-login). Before anything else the
///             generation the grant stored at issuance is checked against the current generation of its
///             tenant (AB#9017, <see cref="IGrantTenantGenerationGuard" />): a grant of an earlier tenant
///             with the same id is refused with <c>invalid_grant</c> and is not redeemed (a refused refresh
///             token is not rotated).</item>
///     </list>
///     OpenIddict has already authenticated the client (secret validation via
///     <c>OctoApplicationManager</c>) and validated grant/scope permissions before this action runs.
/// </summary>
[ApiController]
[AllowAnonymous]
[IgnoreAntiforgeryToken]
public class TokenEndpointController(
    IOctoClientStore clientStore,
    IOctoTokenClaimsService tokenClaimsService,
    TenantExchangeProcessor tenantExchangeProcessor,
    OnBehalfOfProcessor onBehalfOfProcessor,
    ImpersonationProcessor impersonationProcessor,
    ClientCredentialsTenantProcessor clientCredentialsTenantProcessor,
    IGrantTenantGenerationGuard grantTenantGenerationGuard,
    UserManager<RtUser> userManager,
    SignInManager<RtUser> signInManager,
    IDelegatedIdentityResolver delegatedIdentityResolver,
    IImpersonatedIdentityResolver impersonatedIdentityResolver,
    ILogger<TokenEndpointController> logger) : ControllerBase
{
    [HttpPost("~/connect/token")]
    [Produces("application/json")]
    public async Task<IActionResult> Exchange()
    {
        var request = HttpContext.GetOpenIddictServerRequest() ??
                      throw new InvalidOperationException("The OpenIddict request cannot be retrieved.");

        // Every token an agent client gets carries octo_agent, so every OctoMesh API but the MCP agent endpoint
        // can refuse it. The class is closed here, for every grant type: an agent client gets tokens only through
        // client_credentials (where octo_agent is always added), and only with the scope octo_agent.
        var agentRefusal = await RefuseAgentClientGrantAsync(request);
        if (agentRefusal != null)
        {
            return agentRefusal;
        }

        // octo_run is accepted only on the two requests that issue a run-scoped agent token.
        var runRefusal = await RefuseRunParameterAsync(request);
        if (runRefusal != null)
        {
            return runRefusal;
        }

        // octo_proposal (confirm token) only on on-behalf-of through an agent client, never with octo_run.
        var proposalRefusal = await RefuseProposalParameterAsync(request);
        if (proposalRefusal != null)
        {
            return proposalRefusal;
        }

        if (request.IsClientCredentialsGrantType())
        {
            return await HandleClientCredentialsAsync(request);
        }

        if (request.IsTokenExchangeGrantType())
        {
            return await HandleTokenExchangeAsync(request);
        }

        if (string.Equals(request.GrantType, DelegationConstants.OnBehalfOfGrantType, StringComparison.Ordinal))
        {
            return await HandleOnBehalfOfAsync(request);
        }

        if (string.Equals(request.GrantType, ImpersonationConstants.ImpersonationGrantType, StringComparison.Ordinal))
        {
            return await HandleImpersonationAsync(request);
        }

        if (request.IsAuthorizationCodeGrantType() || request.IsRefreshTokenGrantType() ||
            request.IsDeviceCodeGrantType())
        {
            return await HandleUserGrantAsync(request);
        }

        return ForbidWithError(Errors.UnsupportedGrantType, "The specified grant type is not supported.");
    }

    /// <summary>
    ///     The token rules of an agent client (a client whose allowed scopes contain <c>octo_agent</c>). It gets tokens
    ///     only through <c>client_credentials</c> (any other grant type - token exchange, on-behalf-of, impersonation,
    ///     authorization code, device code, refresh token - is refused with <c>unauthorized_client</c>, even when an
    ///     administrator allowed it on the client), and it requests no scope but <c>octo_agent</c> (<c>invalid_scope</c>,
    ///     e.g. for <c>octo_agent octo_api</c>). No other client gets a token as an agent client either: an impersonation
    ///     request whose <c>requested_client_id</c> names an agent client is refused with <c>unauthorized_client</c>,
    ///     whatever MayActAs edge an administrator set up, and so is an on-behalf-of request naming an agent client
    ///     without a well-formed <c>octo_run</c>. With <c>octo_run</c> the on-behalf-of request goes on: the actor still
    ///     needs the MayActAs edge (<see cref="OnBehalfOfProcessor" />) and the token carries only <c>octo_agent</c>
    ///     (<see cref="HandleOnBehalfOfAsync" />). Every refusal is audited like the other agent exchange refusals.
    ///     Returns <c>null</c> when the request may go on.
    /// </summary>
    private async Task<IActionResult?> RefuseAgentClientGrantAsync(OpenIddictRequest request)
    {
        if (string.IsNullOrEmpty(request.ClientId))
        {
            return null;
        }

        if (string.Equals(request.GrantType, DelegationConstants.OnBehalfOfGrantType, StringComparison.Ordinal) ||
            string.Equals(request.GrantType, ImpersonationConstants.ImpersonationGrantType, StringComparison.Ordinal))
        {
            var requestedClientId = (string?)request[ImpersonationConstants.RequestedClientIdParameter];
            var isRunScopedDelegation =
                string.Equals(request.GrantType, DelegationConstants.OnBehalfOfGrantType, StringComparison.Ordinal) &&
                (AgentRunConstants.IsWellFormed(ReadRunParameter(request)) ||
                 AgentRunConstants.IsWellFormedProposal(ReadProposalParameter(request))) &&
                !string.Equals(requestedClientId, request.ClientId, StringComparison.Ordinal);
            if (!string.IsNullOrEmpty(requestedClientId) && !isRunScopedDelegation &&
                IsAgentClient(await clientStore.FindRtClientByIdAsync(requestedClientId)))
            {
                logger.LogWarning(
                    "Token request of client {ClientId} refused: grant type {GrantType} names the agent client {AgentClientId}",
                    request.ClientId, request.GrantType, requestedClientId);
                await AuditAgentRefusalAsync(request, requestedClientId,
                    $"client '{request.ClientId}' asked for a token as the agent client ({request.GrantType})");
                return ForbidWithError(Errors.UnauthorizedClient,
                    "no client gets a token as an agent client; an agent client gets tokens only through client_credentials");
            }
        }

        var client = await clientStore.FindRtClientByIdAsync(request.ClientId);
        if (!IsAgentClient(client))
        {
            return null;
        }

        if (!request.IsClientCredentialsGrantType())
        {
            logger.LogWarning("Token request of agent client {ClientId} refused: grant type {GrantType}",
                request.ClientId, request.GrantType);
            await AuditAgentRefusalAsync(request, request.ClientId,
                $"an agent client gets tokens only through client_credentials ({request.GrantType})");
            return ForbidWithError(Errors.UnauthorizedClient,
                "an agent client gets tokens only through client_credentials");
        }

        if (request.GetScopes().Any(scope => !string.Equals(scope, AgentExchangeConstants.AgentScope, StringComparison.Ordinal)))
        {
            logger.LogWarning("Token request of agent client {ClientId} refused: a scope other than octo_agent",
                request.ClientId);
            await AuditAgentRefusalAsync(request, request.ClientId, "an agent client requested a scope other than octo_agent");
            return ForbidWithError(Errors.InvalidScope, "an agent client requests no scope but octo_agent");
        }

        return null;
    }

    /// <summary>
    ///     The run-parameter rule: <c>octo_run</c> is accepted only on <c>client_credentials</c> of an agent client and
    ///     on on-behalf-of through an agent client (<c>requested_client_id</c> names an agent client other than the
    ///     authenticated actor). Anywhere else, or malformed or repeated, it is refused with <c>invalid_request</c> and
    ///     audited. Returns <c>null</c> when the request carries no <c>octo_run</c> or may go on.
    /// </summary>
    private async Task<IActionResult?> RefuseRunParameterAsync(OpenIddictRequest request)
    {
        if (request[AgentRunConstants.RunParameter] is null)
        {
            return null;
        }

        var subjectClientId = await RunScopedClientIdAsync(request);
        if (subjectClientId == null)
        {
            logger.LogWarning(
                "Token request of client {ClientId} refused: octo_run on a {GrantType} request that issues no agent token",
                request.ClientId ?? "(none)", request.GrantType);
            await AuditAgentRefusalAsync(request, request.ClientId ?? "(none)",
                $"octo_run on a request that issues no run-scoped agent token ({request.GrantType})");
            return ForbidWithError(Errors.InvalidRequest,
                "octo_run is accepted only on client_credentials of an agent client and on on-behalf-of through an agent client");
        }

        if (!AgentRunConstants.IsWellFormed(ReadRunParameter(request)))
        {
            logger.LogWarning("Token request of client {ClientId} refused: malformed octo_run", request.ClientId);
            await AuditAgentRefusalAsync(request, subjectClientId, "malformed octo_run");
            return ForbidWithError(Errors.InvalidRequest,
                $"octo_run must be one value of 1-{AgentRunConstants.MaxRunIdLength} characters [A-Za-z0-9._:-], starting with a letter or digit");
        }

        return null;
    }

    /// <summary>
    ///     The agent client a run-scoped token would be issued for, or <c>null</c> when the request is none of the two
    ///     that may carry <c>octo_run</c>.
    /// </summary>
    private async Task<string?> RunScopedClientIdAsync(OpenIddictRequest request)
    {
        if (string.IsNullOrEmpty(request.ClientId) || !AgentRunConstants.GrantMayCarryRun(request.GrantType))
        {
            return null;
        }

        if (request.IsClientCredentialsGrantType())
        {
            return IsAgentClient(await clientStore.FindRtClientByIdAsync(request.ClientId)) ? request.ClientId : null;
        }

        if (string.Equals(request.GrantType, DelegationConstants.OnBehalfOfGrantType, StringComparison.Ordinal))
        {
            var requestedClientId = (string?)request[ImpersonationConstants.RequestedClientIdParameter];
            if (!string.IsNullOrEmpty(requestedClientId) &&
                !string.Equals(requestedClientId, request.ClientId, StringComparison.Ordinal) &&
                IsAgentClient(await clientStore.FindRtClientByIdAsync(requestedClientId)))
            {
                return requestedClientId;
            }
        }

        return null;
    }

    /// <summary>
    ///     The proposal-parameter rule: <c>octo_proposal</c> is accepted only on on-behalf-of through an agent
    ///     client (<c>requested_client_id</c> names an agent client other than the authenticated actor; the actor's
    ///     <c>MayActAs</c> edge is checked by <see cref="OnBehalfOfProcessor" />), never together with <c>octo_run</c>
    ///     (a run token never carries it), and only well-formed (<c>&lt;proposal id&gt;:&lt;sha256 hex&gt;</c>). Anything
    ///     else is refused with <c>invalid_request</c> and audited. Returns <c>null</c> when the request carries no
    ///     <c>octo_proposal</c> or may go on.
    /// </summary>
    private async Task<IActionResult?> RefuseProposalParameterAsync(OpenIddictRequest request)
    {
        if (request[AgentRunConstants.ProposalParameter] is null)
        {
            return null;
        }

        async Task<IActionResult> RefuseAsync(string auditClientId, string reason, string description)
        {
            logger.LogWarning("Token request of client {ClientId} refused: {Reason}", request.ClientId ?? "(none)",
                reason);
            await AuditAgentRefusalAsync(request, auditClientId, reason);
            return ForbidWithError(Errors.InvalidRequest, description);
        }

        if (request[AgentRunConstants.RunParameter] is not null)
        {
            return await RefuseAsync(request.ClientId ?? "(none)", "octo_proposal together with octo_run",
                "octo_proposal and octo_run are never carried by the same token");
        }

        var subjectClientId = AgentRunConstants.GrantMayCarryProposal(request.GrantType)
            ? await RunScopedClientIdAsync(request)
            : null;
        if (subjectClientId == null)
        {
            return await RefuseAsync(request.ClientId ?? "(none)",
                $"octo_proposal on a request that issues no confirm token ({request.GrantType})",
                "octo_proposal is accepted only on on-behalf-of through an agent client");
        }

        if (!AgentRunConstants.IsWellFormedProposal(ReadProposalParameter(request)))
        {
            return await RefuseAsync(subjectClientId, "malformed octo_proposal",
                "octo_proposal must be one value '<proposal id>:<sha256 as 64 lowercase hex digits>'");
        }

        return null;
    }

    /// <summary>The single string value of <c>octo_proposal</c>; <c>null</c> when absent or repeated.</summary>
    private static string? ReadProposalParameter(OpenIddictRequest request) =>
        request[AgentRunConstants.ProposalParameter] is { } parameter && parameter.GetRawValue() is string single
            ? single
            : null;

    /// <summary>The single string value of <c>octo_run</c>; <c>null</c> when absent or not one string (repeated).</summary>
    private static string? ReadRunParameter(OpenIddictRequest request) =>
        request[AgentRunConstants.RunParameter] is { } parameter && parameter.GetRawValue() is string single
            ? single
            : null;

    private static bool IsAgentClient(RtClient? client) =>
        client?.AllowedScopes?.Contains(AgentExchangeConstants.AgentScope, StringComparer.Ordinal) == true;

    /// <summary>
    ///     Audits an agent-client refusal of the token endpoint (event <c>Token Exchange Failure</c>, like every agent
    ///     exchange refusal), in the tenant the request names (<c>acr_values=tenant:…</c>).
    /// </summary>
    private async Task AuditAgentRefusalAsync(OpenIddictRequest request, string agentClientId, string reason)
    {
        var tenantId = request.GetAcrValues()
            .Select(v => v.StartsWith("tenant:", StringComparison.Ordinal) ? v["tenant:".Length..] : null)
            .FirstOrDefault(v => !string.IsNullOrEmpty(v)) ?? "(no tenant named)";
        await tenantExchangeProcessor.RecordAgentExchangeRefusedAsync(agentClientId, tenantId, reason);
    }

    private async Task<IActionResult> HandleClientCredentialsAsync(OpenIddictRequest request)
    {
        // The client is already authenticated by OpenIddict at this point.
        var client = await clientStore.FindRtClientByIdAsync(request.ClientId!);
        if (client == null)
        {
            return ForbidWithError(Errors.InvalidClient, "The client application cannot be found.");
        }

        // Which tenant is this token for (AB#5032)? Refuses the request outright when the client id
        // is mirrored and the caller sent no acr_values, instead of guessing the system tenant
        // (AB#5058). Runs BEFORE any claim is composed, so a refused request can never carry a
        // guessed tenant_id.
        var tenantBinding = await clientCredentialsTenantProcessor.ResolveAsync(request.ClientId!, client);
        if (tenantBinding.Error != null)
        {
            return ForbidWithError(tenantBinding.Error,
                tenantBinding.ErrorDescription ?? "the issuing tenant cannot be determined");
        }

        var identity = CreateIdentity();

        // OpenIddict requires a subject on the sign-in principal; client_credentials access
        // tokens must NOT carry sub (TenantAuthorizationMiddleware identifies service tokens by
        // its absence) — OctoAccessTokenShapeHandler strips it at token generation.
        identity.SetClaim(Claims.Subject, request.ClientId);

        // The issuing tenant (AB#5032) — stamped BEFORE the roles, so a client without any role
        // still carries it. This is the claim the platform's tenant gate authorizes on; without it
        // TenantAuthorizationMiddleware has nothing to check a service token against.
        if (tenantBinding.TenantId != null)
        {
            identity.SetClaim(OctoClaimTypes.TenantId, tenantBinding.TenantId);
        }

        // Effective client roles (direct AssignedRole + group-inherited), unprefixed (AB#4183).
        await tokenClaimsService.PopulateClientClaimsAsync(identity, client);

        var scopes = request.GetScopes();
        // A token of an agent client always carries octo_agent, also when the request named no scope. Every
        // OctoMesh API but the MCP agent endpoint refuses a token with octo_agent (403 AgentTokenNotAccepted); a
        // scope-less agent token would carry nothing to refuse and could read where no scope is required (GraphQL
        // queries of the asset repository).
        if (client.AllowedScopes?.Contains(AgentExchangeConstants.AgentScope, StringComparer.Ordinal) == true &&
            !scopes.Contains(AgentExchangeConstants.AgentScope, StringComparer.Ordinal))
        {
            scopes = scopes.Add(AgentExchangeConstants.AgentScope);
        }

        // A run-scoped agent token names its run (RefuseRunParameterAsync admitted octo_run only for an agent client).
        // client_id already names the agent; no act: act marks an exchanged or delegated token, and MCP's agent exchange
        // refuses a subject that carries it.
        if (ReadRunParameter(request) is { } runId)
        {
            identity.SetClaim(AgentRunConstants.RunParameter, runId);
        }

        identity.SetScopes(scopes);
        identity.SetResources(await tokenClaimsService.ResolveAudiencesAsync(scopes));
        identity.SetDestinations(OctoClaimsDestinations.Resolve);

        return SignIn(new ClaimsPrincipal(identity), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private async Task<IActionResult> HandleTokenExchangeAsync(OpenIddictRequest request)
    {
        var outcome = await tenantExchangeProcessor.ProcessAsync(
            (string?)request[Parameters.SubjectToken],
            (string?)request[Parameters.SubjectTokenType],
            (string?)request["acr_values"],
            HttpContext.RequestAborted,
            request.ClientId);

        if (outcome.Error == null && outcome.AgentClientId != null)
        {
            return await SignInAgentExchangeAsync(request, outcome);
        }

        if (outcome.Error == null && outcome.ShadowClient != null)
        {
            return await SignInServiceAccountExchangeAsync(request, outcome);
        }

        if (outcome.Error == Errors.TemporarilyUnavailable)
        {
            // OpenIddict answers this error raised through Forbid with HTTP 400; an outage must be a 5xx so a caller
            // does not take it for a refusal of the target tenant.
            return TemporarilyUnavailable(outcome.ErrorDescription ?? "token exchange is temporarily unavailable");
        }

        if (outcome.Error != null || outcome.ShadowUser == null || outcome.SessionBinding == null)
        {
            return ForbidWithError(outcome.Error ?? Errors.InvalidGrant,
                outcome.ErrorDescription ?? "token exchange failed");
        }

        var identity = CreateIdentity();

        // The linchpin: claims are built for the B-shadow subject against the B tenant repository
        // (wired into the request by OidcTenantResolutionMiddleware) — B roles, tenant_id=B.
        // AB#7804: second-factor evidence of the subject token travels on (chained exchanges, grandchild tenants).
        identity.SetClaims(Claims.AuthenticationMethodReference, outcome.SecondFactorVerified
            ? [TenantExchangeProcessor.AuthenticationMethod, SecondFactorEvidence.MultiFactorMethod]
            : [TenantExchangeProcessor.AuthenticationMethod]);
        identity.AddClaims(outcome.SessionBinding.ToClaims());
        await tokenClaimsService.PopulateUserClaimsAsync(identity, outcome.ShadowUser, outcome.TargetTenantId!,
            identity.Claims.ToList());

        // v1 semantics: exchanged tokens are short-lived and re-exchanged from the still-valid A
        // token — never grant offline_access, so no refresh token is issued.
        var scopes = request.GetScopes().Remove(Scopes.OfflineAccess);
        identity.SetScopes(scopes);
        identity.SetResources(await tokenClaimsService.ResolveAudiencesAsync(scopes));
        identity.SetDestinations(OctoClaimsDestinations.Resolve);

        return SignIn(new ClaimsPrincipal(identity), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    /// <summary>
    ///     The token of an admitted service-account exchange is client-credentials-shaped FOR THE SHADOW CLIENT
    ///     of the target tenant, like an impersonated token: <c>sub</c> carries the shadow client id only
    ///     because OpenIddict requires a subject; <see cref="OctoAccessTokenShapeHandler" /> re-stamps <c>client_id</c>
    ///     to it and strips <c>sub</c> (a service token is recognized by the absence of <c>sub</c>). <c>tenant_id</c> is the
    ///     target tenant, the roles are exactly the shadow client's roles there, <c>act</c> names the subject service
    ///     account of the source tenant; <c>tenant_gen</c> of the target is stamped by
    ///     <c>OctoTenantGenerationClaimHandler</c>. No refresh token.
    /// </summary>
    private async Task<IActionResult> SignInServiceAccountExchangeAsync(OpenIddictRequest request,
        TenantExchangeProcessor.ExchangeOutcome outcome)
    {
        var identity = CreateIdentity();
        identity.SetClaim(Claims.Subject, outcome.ShadowClient!.ClientId);
        identity.SetClaim(OctoClaimTypes.TenantId, outcome.TargetTenantId);
        foreach (var roleName in outcome.ShadowClientRoleNames!)
        {
            identity.AddClaim(new Claim(Claims.Role, roleName));
        }

        identity.AddClaim(new Claim(DelegationConstants.ActClaimType, outcome.SourceClientId!));
        identity.SetClaim(Claims.AuthenticationMethodReference, TenantExchangeProcessor.AuthenticationMethod);

        var scopes = request.GetScopes().Remove(Scopes.OfflineAccess);
        identity.SetScopes(scopes);
        identity.SetResources(await tokenClaimsService.ResolveAudiencesAsync(scopes));
        identity.SetDestinations(OctoClaimsDestinations.Resolve);

        // Short-lived whatever the shadow client's own lifetime says; the exchange issues it as the "issued token".
        var principal = new ClaimsPrincipal(identity);
        principal.SetIssuedTokenLifetime(TenantExchangeProcessor.ServiceAccountTokenLifetime);
        principal.SetAccessTokenLifetime(TenantExchangeProcessor.ServiceAccountTokenLifetime);

        return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    /// <summary>
    ///     Issues the <c>octo_api</c> token of an admitted agent exchange (see
    ///     <see cref="TenantExchangeProcessor" />, agent rules). Before it signs anything it checks, against the directory of
    ///     the agent's tenant (wired into the request), that
    ///     <list type="bullet">
    ///         <item>the presenting client is the confidential, enabled, exchange-only client
    ///             <see cref="AgentExchangeConstants.ExchangeClientId" /> (a public client of that id, which a tenant
    ///             administrator could create, would let the agent exchange its own token without MCP);</item>
    ///         <item>the agent client exists and is enabled (a disabled agent gets no downstream token);</item>
    ///         <item>the request asks for no other scope than <see cref="AgentExchangeConstants.IssuedScope" />.</item>
    ///     </list>
    ///     The token is client-credentials-shaped for the agent client (<c>client_id</c> = agent client, no <c>sub</c>,
    ///     the agent client's effective roles, the agent's tenant), carries <c>act</c> = the agent client id (flat string,
    ///     <see cref="DelegationConstants.ActClaimType" />) and <c>amr</c> = <see cref="AgentExchangeConstants.AuthenticationMethod" />,
    ///     scope <c>octo_api</c> only, lives 5 minutes and has no refresh token. Because it carries <c>act</c> it can never
    ///     be exchanged again.
    /// </summary>
    private async Task<IActionResult> SignInAgentExchangeAsync(OpenIddictRequest request,
        TenantExchangeProcessor.ExchangeOutcome outcome)
    {
        var presenter = await clientStore.FindRtClientByIdAsync(request.ClientId!);
        if (presenter is not { Enabled: true, RequireClientSecret: true } ||
            presenter.ClientSecrets?.Any() != true ||
            presenter.AllowOfflineAccess ||
            presenter.RedirectUris?.Any() == true ||
            (presenter.AllowedGrantTypes?.ToList() ?? []) is not [GrantTypes.TokenExchange])
        {
            logger.LogWarning(
                "Agent exchange rejected: the presenting client '{ClientId}' of tenant '{TenantId}' is not a confidential, exchange-only client",
                request.ClientId, outcome.TargetTenantId);
            await tenantExchangeProcessor.RecordAgentExchangeRefusedAsync(outcome.AgentClientId!,
                outcome.TargetTenantId!, "the presenting client is not a confidential, exchange-only client");
            return ForbidWithError(Errors.UnauthorizedClient,
                $"the client '{AgentExchangeConstants.ExchangeClientId}' must be confidential and allow only the token exchange");
        }

        var requested = request.GetScopes();
        if (requested.Any(s => !string.Equals(s, AgentExchangeConstants.IssuedScope, StringComparison.Ordinal)))
        {
            await tenantExchangeProcessor.RecordAgentExchangeRefusedAsync(outcome.AgentClientId!,
                outcome.TargetTenantId!, "a scope other than octo_api was requested");
            return ForbidWithError(Errors.InvalidScope,
                $"an agent exchange issues only the scope '{AgentExchangeConstants.IssuedScope}'");
        }

        var agentClient = await clientStore.FindRtClientByIdAsync(outcome.AgentClientId!);
        if (agentClient is not { Enabled: true } ||
            !string.Equals(agentClient.ClientId, outcome.AgentClientId, StringComparison.Ordinal))
        {
            logger.LogWarning(
                "Agent exchange rejected: agent client '{AgentClientId}' does not exist or is disabled in tenant '{TenantId}'",
                outcome.AgentClientId, outcome.TargetTenantId);
            await tenantExchangeProcessor.RecordAgentExchangeRefusedAsync(outcome.AgentClientId!,
                outcome.TargetTenantId!, "the agent client does not exist or is disabled");
            return ForbidWithError(Errors.InvalidGrant, "the agent client does not exist or is disabled");
        }

        if (outcome.DelegatedUserSubjectId != null)
        {
            return await SignInRunDelegationExchangeAsync(outcome, agentClient);
        }

        var identity = CreateIdentity();
        identity.SetClaim(Claims.Subject, agentClient.ClientId);
        identity.SetClaim(OctoClaimTypes.TenantId, outcome.TargetTenantId);
        await tokenClaimsService.PopulateClientClaimsAsync(identity, agentClient);
        identity.AddClaim(new Claim(DelegationConstants.ActClaimType, agentClient.ClientId!));
        identity.SetClaim(Claims.AuthenticationMethodReference, AgentExchangeConstants.AuthenticationMethod);

        string[] scopes = [AgentExchangeConstants.IssuedScope];
        identity.SetScopes(scopes);
        identity.SetResources(await tokenClaimsService.ResolveAudiencesAsync(scopes));
        identity.SetDestinations(OctoClaimsDestinations.Resolve);

        var principal = new ClaimsPrincipal(identity);
        principal.SetIssuedTokenLifetime(TenantExchangeProcessor.ServiceAccountTokenLifetime);
        principal.SetAccessTokenLifetime(TenantExchangeProcessor.ServiceAccountTokenLifetime);

        logger.LogInformation("Agent exchange: issued an octo_api token for agent client '{AgentClientId}' of tenant '{TenantId}'",
            agentClient.ClientId, outcome.TargetTenantId);
        return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    /// <summary>
    ///     The agent exchange of a run-scoped delegated agent token (invariant IX). The subject passed the claim
    ///     rules (<see cref="TenantExchangeProcessor.ReadRunDelegation" />); here the directory decides, at exchange time:
    ///     <list type="bullet">
    ///         <item>the client in <c>act</c> is an agent client of the tenant (allowed scopes contain <c>octo_agent</c>);</item>
    ///         <item>the actor (<c>client_id</c> of the subject) still exists, is enabled and holds the <c>MayActAs</c>
    ///         edge to it (a disabled actor's run and confirm tokens stop working at once);</item>
    ///         <item>the user exists in the tenant and may sign in (not disabled or locked out);</item>
    ///         <item>roles = agent client's roles ∩ user's roles, recomputed now (never the user's full roles).</item>
    ///     </list>
    ///     The token runs on the user (<c>sub</c>), carries <c>act</c> = the agent client, <c>octo_run</c>, <c>amr</c> =
    ///     <see cref="AgentExchangeConstants.AuthenticationMethod" />, scope <c>octo_api</c> only, lives 5 minutes and has
    ///     no refresh token. Because it carries <c>octo_run</c> without <c>octo_agent</c> it is never exchanged again.
    ///     Every refusal is audited; the log names user, agent client and run, never a token.
    /// </summary>
    private async Task<IActionResult> SignInRunDelegationExchangeAsync(TenantExchangeProcessor.ExchangeOutcome outcome,
        RtClient agentClient)
    {
        var tenantId = outcome.TargetTenantId!;
        var userId = outcome.DelegatedUserSubjectId!;
        // A confirm token names its proposal instead of a run; the log and audit name whichever it carries.
        var runId = outcome.RunId ?? $"proposal {outcome.ProposalBinding}";

        async Task<IActionResult> RefuseAsync(string reason, string description)
        {
            logger.LogWarning(
                "Agent exchange of run '{RunId}' rejected: agent client '{AgentClientId}', actor '{ActorClientId}' of tenant '{TenantId}': {Reason}",
                runId, agentClient.ClientId, outcome.DelegationActorClientId, tenantId, reason);
            await tenantExchangeProcessor.RecordAgentExchangeRefusedAsync(agentClient.ClientId!, tenantId,
                $"run-scoped delegation (run '{runId}', user '{userId}'): {reason}");
            return ForbidWithError(Errors.InvalidGrant, description);
        }

        if (!IsAgentClient(agentClient))
        {
            return await RefuseAsync("the client in act is no agent client",
                "the subject_token does not act as an agent client of this tenant");
        }

        // The actor authenticated when the run or confirm token was issued, not now: a client disabled since then
        // must not keep delegating through tokens it already holds (Security Office, review of PR 350).
        var actorClient = await clientStore.FindRtClientByIdAsync(outcome.DelegationActorClientId!);
        if (actorClient is not { Enabled: true } ||
            !string.Equals(actorClient.ClientId, outcome.DelegationActorClientId, StringComparison.Ordinal))
        {
            return await RefuseAsync("the actor client does not exist or is disabled",
                "the delegating client does not exist or is disabled");
        }

        var edge = await impersonatedIdentityResolver.AuthorizeActorAsync(outcome.DelegationActorClientId!,
            agentClient.ClientId!, HttpContext.RequestAborted);
        if (edge != ImpersonationDenialReason.None)
        {
            return await RefuseAsync($"the actor may no longer act as the agent client ({edge})",
                "the delegating client may not act as the agent client");
        }

        var user = await userManager.FindByIdAsync(userId);
        if (user == null || !await signInManager.CanSignInAsync(user) || await userManager.IsLockedOutAsync(user))
        {
            return await RefuseAsync("the user does not exist or may not sign in",
                "the subject_token does not identify a user in this tenant");
        }

        var delegation = await delegatedIdentityResolver.ResolveAsync(agentClient.ClientId!, userId,
            HttpContext.RequestAborted);
        if (!delegation.IsGranted)
        {
            return await RefuseAsync($"the delegation is not granted ({delegation.DenialReason})",
                "the subject_token does not identify a user in this tenant");
        }

        var identity = CreateIdentity();
        await tokenClaimsService.PopulateUserClaimsAsync(identity, user, tenantId, sessionClaims: null);
        OnBehalfOfProcessor.ApplyDelegationClaims(identity, agentClient.ClientId!, delegation.EffectiveRoleNames);
        if (outcome.ProposalBinding != null)
        {
            identity.SetClaim(AgentRunConstants.ProposalParameter, outcome.ProposalBinding);
        }
        else
        {
            identity.SetClaim(AgentRunConstants.RunParameter, outcome.RunId);
        }

        identity.SetClaim(Claims.AuthenticationMethodReference, AgentExchangeConstants.AuthenticationMethod);

        string[] scopes = [AgentExchangeConstants.IssuedScope];
        identity.SetScopes(scopes);
        identity.SetResources(await tokenClaimsService.ResolveAudiencesAsync(scopes));
        identity.SetDestinations(OctoClaimsDestinations.Resolve);

        var principal = new ClaimsPrincipal(identity);
        principal.SetIssuedTokenLifetime(TenantExchangeProcessor.ServiceAccountTokenLifetime);
        principal.SetAccessTokenLifetime(TenantExchangeProcessor.ServiceAccountTokenLifetime);

        logger.LogInformation(
            "Agent exchange: issued an octo_api token of a user through agent client '{AgentClientId}' for run '{RunId}' of tenant '{TenantId}' with {RoleCount} role(s)",
            agentClient.ClientId, runId, tenantId, delegation.EffectiveRoleNames.Count);
        return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private async Task<IActionResult> HandleOnBehalfOfAsync(OpenIddictRequest request)
    {
        // Run-scoped delegation through an agent client (RefuseRunParameterAsync admitted octo_run only for that): the
        // token is an agent token and carries no scope but octo_agent, so every OctoMesh API but the MCP agent endpoint
        // refuses it. Checked before any lookup.
        var runId = ReadRunParameter(request);
        var proposalBinding = ReadProposalParameter(request);
        if ((runId != null || proposalBinding != null) && request.GetScopes().Any(scope =>
                !string.Equals(scope, AgentExchangeConstants.AgentScope, StringComparison.Ordinal)))
        {
            var requestedAgentClientId = (string?)request[ImpersonationConstants.RequestedClientIdParameter] ?? "(none)";
            logger.LogWarning(
                "Run-scoped delegation of client {ClientId} through agent client {AgentClientId} refused: a scope other than octo_agent",
                request.ClientId, requestedAgentClientId);
            await AuditAgentRefusalAsync(request, requestedAgentClientId,
                "run-scoped delegation requested a scope other than octo_agent");
            return ForbidWithError(Errors.InvalidScope,
                "a run-scoped delegation through an agent client carries no scope but octo_agent");
        }

        var outcome = await onBehalfOfProcessor.ProcessAsync(
            request.ClientId,
            // AB#5114: an authorized actor (MayActAs edge) may name the service account it
            // delegates through instead of authenticating as the SA itself.
            (string?)request[ImpersonationConstants.RequestedClientIdParameter],
            (string?)request[Parameters.SubjectToken],
            (string?)request[Parameters.SubjectTokenType],
            (string?)request["acr_values"],
            request.GetScopes(),
            HttpContext.RequestAborted);

        if (outcome.Error != null || outcome.UserSubjectId == null)
        {
            return ForbidWithError(outcome.Error ?? Errors.InvalidGrant,
                outcome.ErrorDescription ?? "delegation failed");
        }

        var user = await userManager.FindByIdAsync(outcome.UserSubjectId);
        // A locked-out user gets no delegated token either (the agent exchange checks the same, Security Office L3).
        if (user == null || !await signInManager.CanSignInAsync(user) || await userManager.IsLockedOutAsync(user))
        {
            return ForbidWithError(Errors.InvalidGrant,
                "the subject_token does not identify a user in this tenant");
        }

        // The load-bearing half of the delegation grant: the user claims are populated normally
        // (which resolves the user's FULL role set), then the naturally resolved role claims are
        // REPLACED by the service-account ∩ user intersection. Without this replacement the
        // delegation would silently grant the user's full authority. An empty intersection removes
        // every role claim and adds none back — the token is issued but authorizes nothing, so
        // role-gated consumers fail closed.
        var identity = CreateIdentity();
        await tokenClaimsService.PopulateUserClaimsAsync(identity, user, outcome.TenantId!, sessionClaims: null);

        // act names the service account so consumers and the audit trail can tell a delegated
        // token apart from one the user obtained themselves (flat client_id string, v1 shape).
        // With the AB#5114 extension this is the SA the delegation ran THROUGH — never the actor
        // that authenticated: downstream consumers keep seeing the identity that acted.
        OnBehalfOfProcessor.ApplyDelegationClaims(identity, outcome.ServiceAccountClientId!,
            outcome.EffectiveRoleNames!);
        identity.SetClaim(Claims.AuthenticationMethodReference, DelegationConstants.AuthenticationMethod);

        // Never a refresh token for delegated identities (the processor already rejected explicit
        // offline_access requests; this keeps implicit grants out too).
        var scopes = request.GetScopes().Remove(Scopes.OfflineAccess);
        if (runId != null)
        {
            identity.SetClaim(AgentRunConstants.RunParameter, runId);
            scopes = [AgentExchangeConstants.AgentScope];
        }

        // A confirm token binds one proposal and its payload hash, carries only octo_agent and lives at most
        // five minutes (RefuseProposalParameterAsync admitted octo_proposal only here and never with octo_run).
        if (proposalBinding != null)
        {
            identity.SetClaim(AgentRunConstants.ProposalParameter, proposalBinding);
            scopes = [AgentExchangeConstants.AgentScope];
        }

        identity.SetScopes(scopes);
        identity.SetResources(await tokenClaimsService.ResolveAudiencesAsync(scopes));
        identity.SetDestinations(OctoClaimsDestinations.Resolve);

        var signInPrincipal = new ClaimsPrincipal(identity);
        if (runId != null)
        {
            // Security Office M1: a run token never outlives the turn by much, whatever lifetime the presenting
            // client has configured.
            signInPrincipal.SetIssuedTokenLifetime(AgentRunConstants.RunTokenLifetime);
            signInPrincipal.SetAccessTokenLifetime(AgentRunConstants.RunTokenLifetime);
        }

        if (proposalBinding != null)
        {
            signInPrincipal.SetIssuedTokenLifetime(AgentRunConstants.ProposalTokenLifetime);
            signInPrincipal.SetAccessTokenLifetime(AgentRunConstants.ProposalTokenLifetime);
            logger.LogInformation(
                "Confirm token: issued for a user through agent client '{AgentClientId}' (actor '{ActorClientId}', proposal '{ProposalBinding}') of tenant '{TenantId}' with {RoleCount} role(s)",
                outcome.ServiceAccountClientId, request.ClientId, proposalBinding,
                outcome.TenantId, outcome.EffectiveRoleNames!.Count);
        }

        return SignIn(signInPrincipal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private async Task<IActionResult> HandleImpersonationAsync(OpenIddictRequest request)
    {
        var outcome = await impersonationProcessor.ProcessAsync(
            request.ClientId,
            (string?)request[ImpersonationConstants.RequestedClientIdParameter],
            (string?)request["acr_values"],
            request.GetScopes(),
            HttpContext.RequestAborted);

        if (outcome.Error != null || outcome.TargetClientId == null)
        {
            return ForbidWithError(outcome.Error ?? Errors.InvalidGrant,
                outcome.ErrorDescription ?? "impersonation failed");
        }

        // The issued token is client-credentials-shaped FOR THE TARGET: sub is set to the target's
        // client id purely because OpenIddict requires a subject on the sign-in principal —
        // OctoAccessTokenShapeHandler re-stamps client_id to this value and strips sub, exactly
        // mirroring the client_credentials handling (a service token is recognized platform-wide
        // by the ABSENCE of sub).
        var identity = CreateIdentity();
        identity.SetClaim(Claims.Subject, outcome.TargetClientId);

        // The issuing tenant — stamped BEFORE the roles, like client_credentials, so a target
        // without any role still carries the claim TenantAuthorizationMiddleware gates on.
        identity.SetClaim(OctoClaimTypes.TenantId, outcome.TenantId);

        // The TARGET's effective roles (direct + group-inherited) plus act = the ACTOR — the only
        // trace of the caller on the issued token.
        ImpersonationProcessor.ApplyImpersonationClaims(identity, request.ClientId!,
            outcome.EffectiveRoleNames!);
        identity.SetClaim(Claims.AuthenticationMethodReference, ImpersonationConstants.AuthenticationMethod);

        // Never a refresh token for impersonated identities (the processor already rejected
        // explicit offline_access requests; this keeps implicit grants out too).
        var scopes = request.GetScopes().Remove(Scopes.OfflineAccess);
        identity.SetScopes(scopes);
        identity.SetResources(await tokenClaimsService.ResolveAudiencesAsync(scopes));
        identity.SetDestinations(OctoClaimsDestinations.Resolve);

        return SignIn(new ClaimsPrincipal(identity), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private async Task<IActionResult> HandleUserGrantAsync(OpenIddictRequest request)
    {
        // Retrieve the principal stored in the authorization code / refresh token / device code.
        var result = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (result is not { Succeeded: true, Principal: not null })
        {
            return ForbidWithError(Errors.InvalidGrant, "The token is no longer valid.");
        }

        var storedPrincipal = result.Principal;
        var subject = storedPrincipal.GetClaim(Claims.Subject);
        var loginTenantId = storedPrincipal.GetClaim(OctoClaimTypes.TenantId) ?? string.Empty;

        // AB#9017: the grant must belong to the current tenant with its tenant_id. Checked before any lookup and before
        // OpenIddict redeems the grant (that happens during the sign-in below), so a refused refresh token is not rotated
        // and a refused code stays as it is.
        var storedGeneration = ReadStoredGeneration(storedPrincipal);
        var generationCheck = await grantTenantGenerationGuard.CheckAsync(loginTenantId, storedGeneration.Claim,
            UserGrantType(request), request.ClientId, HttpContext.RequestAborted);
        if (generationCheck.IsRefused)
        {
            logger.LogWarning(
                "Grant redemption refused: {GrantType} of client '{ClientId}' for tenant '{TenantId}' failed the tenant generation check ({Outcome})",
                UserGrantType(request), request.ClientId ?? "(none)", loginTenantId, generationCheck.Outcome);
            return ForbidWithError(generationCheck.Error!, generationCheck.ErrorDescription!);
        }

        if (generationCheck.Outcome == TenantGenerationOutcome.Mismatch && storedGeneration.RawValue != null &&
            !string.IsNullOrWhiteSpace(loginTenantId))
        {
            // LogOnly let a mismatched grant through: the rotated refresh token keeps the old value, so the evidence is
            // not laundered into a valid stamp and Enforce still refuses it later.
            HttpContext.Features.Get<OpenIddictServerAspNetCoreFeature>()?.Transaction?.Properties[
                    OctoTenantGenerationClaimHandler.CarriedGrantGenerationPropertyName] =
                new OctoTenantGenerationClaimHandler.CarriedGrantGeneration(
                    OctoTenantGenerationClaimHandler.NormalizeTenantId(loginTenantId), storedGeneration.RawValue);
        }

        var user = subject != null ? await userManager.FindByIdAsync(subject) : null;
        if (user == null || !await signInManager.CanSignInAsync(user))
        {
            logger.LogWarning("Grant redemption rejected: the user no longer exists or cannot sign in");
            return ForbidWithError(Errors.InvalidGrant, "The user is no longer allowed to sign in.");
        }

        // Rebuild the user claims fresh (roles / allowed_tenants may have changed since issuance —
        // our interactive clients set UpdateAccessTokenClaimsOnRefresh, so redemption must
        // re-resolve them), while the session claims (amr/idp/auth_time/sid) survive from the
        // original authentication.
        var identity = CreateIdentity();
        await tokenClaimsService.PopulateUserClaimsAsync(identity, user, loginTenantId, storedPrincipal.Claims);
        CopySessionClaims(storedPrincipal, identity);

        var scopes = storedPrincipal.GetScopes();
        identity.SetScopes(scopes);
        identity.SetResources(await tokenClaimsService.ResolveAudiencesAsync(scopes));

        // Honor the client's AlwaysIncludeUserClaimsInIdToken on redemption/refresh too —
        // the Studio reads its identity, tenant and roles from the (refreshed) id_token.
        var redeemingClient = request.ClientId != null
            ? await clientStore.FindRtClientByIdAsync(request.ClientId)
            : null;
        identity.SetDestinations(
            OctoClaimsDestinations.ForClient(redeemingClient?.AlwaysIncludeUserClaimsInIdToken == true));

        return SignIn(new ClaimsPrincipal(identity), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    /// <summary>The <c>grant_type</c> metric label of a user grant (AB#9017).</summary>
    private static string UserGrantType(OpenIddictRequest request)
    {
        if (request.IsAuthorizationCodeGrantType())
        {
            return GrantTenantGenerationGrantTypes.AuthorizationCode;
        }

        return request.IsRefreshTokenGrantType()
            ? GrantTenantGenerationGrantTypes.RefreshToken
            : GrantTenantGenerationGrantTypes.DeviceCode;
    }

    /// <summary>
    ///     The private generation claim of a stored grant (AB#9017): the claim the check evaluates (<c>null</c> when the
    ///     grant carries none, i.e. it was issued before AB#9017) and its raw value for the carry-over of a mismatch.
    /// </summary>
    internal static (TenantGenerationClaim? Claim, string? RawValue) ReadStoredGeneration(ClaimsPrincipal principal)
    {
        var claims = principal.FindAll(OctoClaimTypes.GrantTenantGeneration).ToList();
        return claims.Count switch
        {
            0 => (null, null),
            // Stored by this service as a string claim; anything else is not well formed (a mismatch).
            1 => (TenantGenerationClaim.FromValue(claims[0].Value), claims[0].Value),
            _ => (TenantGenerationClaim.FromValue(null, isString: false), null)
        };
    }

    private static ClaimsIdentity CreateIdentity() => new(
        TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);

    internal static void CopySessionClaims(ClaimsPrincipal source, ClaimsIdentity target)
    {
        foreach (var type in (string[])
                 [
                     Claims.AuthenticationMethodReference, "idp", Claims.AuthenticationTime, "sid",
                     ..CrossTenantBinding.ClaimTypes
                 ])
        {
            foreach (var claim in source.Claims.Where(c => c.Type == type))
            {
                if (!target.HasClaim(c => c.Type == type && c.Value == claim.Value))
                {
                    target.AddClaim(new Claim(claim.Type, claim.Value, claim.ValueType));
                }
            }
        }
    }

    /// <summary>
    ///     <c>temporarily_unavailable</c> with HTTP 503, <c>Retry-After</c> and <c>no-store</c>, in the OAuth error shape
    ///     (like <c>TokenEndpointDatabaseFailureMiddleware</c>).
    /// </summary>
    private IActionResult TemporarilyUnavailable(string description)
    {
        Response.Headers.RetryAfter = "60";
        Response.Headers.CacheControl = "no-store";
        return new JsonResult(new Dictionary<string, string>
        {
            [Parameters.Error] = Errors.TemporarilyUnavailable,
            [Parameters.ErrorDescription] = description
        })
        {
            StatusCode = StatusCodes.Status503ServiceUnavailable
        };
    }

    private IActionResult ForbidWithError(string error, string description) => Forbid(
        new AuthenticationProperties(new Dictionary<string, string?>
        {
            [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
            [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description
        }),
        OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
}
