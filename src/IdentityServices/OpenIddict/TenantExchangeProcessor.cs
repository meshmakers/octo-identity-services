using System.Security.Claims;
using IdentityServerPersistence.Configuration.Options;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.Services.ServiceAccountExchange;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Common.Shared;
using Meshmakers.Octo.Backend.IdentityServices.CrossTenantAudit;
using Meshmakers.Octo.Backend.IdentityServices.Services;
using Meshmakers.Octo.Services.Infrastructure;
using Meshmakers.Octo.Services.Infrastructure.TenantGeneration;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Meshmakers.Octo.Backend.IdentityServices.OpenIddict;

/// <summary>
///     RFC 8693 cross-tenant token exchange on OpenIddict (AB#4992), replacing the former
///     <c>TenantExchangeGrantValidator</c>: mints a <b>target-tenant (B)</b> access token for an
///     already-authenticated user, proven by their current home-tenant (A) access token
///     (<c>subject_token</c>), with the roles re-resolved in B.
/// </summary>
/// <remarks>
///     <para>
///         <b>The security linchpin is unchanged:</b> the result carries the <b>B-shadow user</b>
///         (<c>xt_{A}_{user}</c>, found/created via
///         <see cref="ICrossTenantUserProvisioningService.FindOrCreateCrossTenantUserAsync" />; a new one is
///         created only when B's mappings grant it a role, AB#8304),
///         never the A user with a swapped <c>tenant_id</c>. The claims for the issued token are
///         built for THIS subject against the B tenant repository, so <c>tenant_id=B</c> and
///         B-resolved roles are stamped automatically — A's roles never leak into B.
///     </para>
///     <para>
///         Fail-closed at each step (invalid subject token, missing target tenant, target tenant
///         not wired into the request by <c>OidcTenantResolutionMiddleware</c>, non-ancestor
///         relationship, failed shadow provisioning) with an OAuth error and a persisted failure
///         audit event. v1 semantics preserved: no refresh token is issued for exchanged tokens. Since AB#9017 a subject
///         token of an earlier tenant A with the same id (its <c>tenant_gen</c> differs from A's current generation, or
///         it has none while Enforce is on) is refused with <c>invalid_grant</c> before the shadow user is resolved
///         (<see cref="IGrantTenantGenerationGuard" />).
///     </para>
///     <para>
///         <b>Ancestry is not authority (AB#6839, decision Gerald 2026-10-17).</b> Being a user of an
///         ancestor tenant only lets the exchange <i>reach</i> the target tenant; the roles of the issued
///         token come exclusively from explicit provisioning in B (an <c>ExternalTenantUserMapping</c>
///         with roles or groups, a group membership or a direct role of the shadow user). When the
///         B-shadow user resolves to no role at all the exchange is refused with
///         <see cref="Errors.AccessDenied" /> and a description starting with
///         <see cref="NotProvisionedMarker" />, so clients (octo-cli) can show a clear denial instead of
///         a later 403 on the first call. A token without roles could not pass role enforcement anyway.
///     </para>
///     <para>
///         <b>Service-account subjects.</b> A client-credentials token of A (no <c>sub</c>, a
///         <c>client_id</c>) is judged by <see cref="IServiceAccountExchangeGate" /> instead of the user rules: B must be
///         A's registry parent, sibling or child, the client unmirrored, and B must hold its own enabled shadow client
///         <c>xt_{A}_{clientId}</c> with at least one role (and, for a parent or sibling B, A's allow-list must permit B).
///         The request must be presented by that shadow client. The issued token is client-shaped for the shadow client
///         with its B roles (<c>docs/cross-tenant-authentication.md</c>, "Service-account subjects").
///     </para>
/// </remarks>
public class TenantExchangeProcessor(
    IOptionsMonitor<OpenIddictServerOptions> serverOptions,
    IOptions<OctoIdentityServicesOptions> octoIdentityOptions,
    ICrossTenantAuthenticationService crossTenantAuthService,
    ICrossTenantUserProvisioningService crossTenantUserProvisioningService,
    ICrossTenantShadowUserChainResolver shadowUserChainResolver,
    IExternalTenantUserMappingStore externalTenantUserMappingStore,
    IHttpContextAccessor httpContextAccessor,
    IIdentityAuditService auditService,
    ICrossTenantGrantAuditRecorder grantAudit,
    IGrantTenantGenerationGuard grantTenantGenerationGuard,
    IServiceAccountExchangeGate serviceAccountExchangeGate,
    ILogger<TenantExchangeProcessor> logger)
{
    private readonly CrossTenantBindingVerifier _bindingVerifier =
        new(crossTenantAuthService, shadowUserChainResolver, logger);

    /// <summary>The RFC 8693 token type identifier for an access token.</summary>
    private const string AccessTokenTypeIdentifier = "urn:ietf:params:oauth:token-type:access_token";

    private const string SessionNotFromHomeIdentityReason = "session not established from a home identity";

    /// <summary>The <c>amr</c> value recorded on exchanged tokens for auditability.</summary>
    public const string AuthenticationMethod = CrossTenantSignIn.ExchangeAuthenticationMethod;

    /// <summary>
    ///     Stable, machine-readable prefix of the <c>error_description</c> of the denial that is returned
    ///     (with <c>error=access_denied</c>) when the caller is a valid ancestor-tenant user but holds no
    ///     role in the target tenant. Clients match on this prefix, never on the free text after it.
    /// </summary>
    public const string NotProvisionedMarker = "tenant_not_provisioned";

    /// <summary>
    ///     Stable prefix of the <c>error_description</c> (with <c>error=access_denied</c>) when the target tenant holds a
    ///     grant for a user of a non-ancestor source tenant, but the source tenant does not permit the target (any more,
    ///     AB#8343). Clients match on this prefix.
    /// </summary>
    public const string GrantNotPermittedMarker = "grant_not_permitted";

    /// <summary>
    ///     Stable prefix of the <c>error_description</c> (with <c>error=access_denied</c>) when the subject of a
    ///     service-account exchange is a mirrored client, whose secret is shared with other tenants.
    /// </summary>
    public const string MirroredClientMarker = "mirrored_client";

    /// <summary>
    ///     Stable prefix of the <c>error_description</c> (with <c>error=access_denied</c>) when the subject client of a
    ///     service-account exchange is itself a shadow client or its shadow name is ambiguous.
    /// </summary>
    public const string AmbiguousSubjectMarker = "ambiguous_subject";

    /// <summary>
    ///     Stable prefix of the <c>error_description</c> (with <c>error=access_denied</c>) when the shadow client of a
    ///     service-account exchange can do more than present the exchange.
    /// </summary>
    public const string ShadowClientInvalidMarker = "shadow_client_invalid";

    /// <summary>
    ///     Lifetime of the token a service-account exchange issues: short, never refreshable; the caller exchanges
    ///     again from its still-valid source token.
    /// </summary>
    public static readonly TimeSpan ServiceAccountTokenLifetime = TimeSpan.FromMinutes(5);

    /// <summary>Outcome of a token exchange attempt: either a B-shadow user or an OAuth error.</summary>
    public sealed record ExchangeOutcome
    {
        public RtUser? ShadowUser { get; init; }
        public string? TargetTenantId { get; init; }
        public string? Error { get; init; }
        public string? ErrorDescription { get; init; }

        /// <summary>
        ///     The subject token carried second-factor evidence (<c>amr=mfa</c>); the issued token carries it on, so a
        ///     chained exchange can rely on it (AB#7804).
        /// </summary>
        public bool SecondFactorVerified { get; init; }

        public static ExchangeOutcome Failed(string error, string description) =>
            new() { Error = error, ErrorDescription = description };

        public static ExchangeOutcome Succeeded(RtUser shadowUser, string targetTenantId, bool secondFactorVerified,
            CrossTenantBinding sessionBinding) =>
            new()
            {
                ShadowUser = shadowUser, TargetTenantId = targetTenantId, SecondFactorVerified = secondFactorVerified,
                SessionBinding = sessionBinding
            };

        /// <summary>The verified source and home identity the issued token is bound to.</summary>
        public CrossTenantBinding? SessionBinding { get; init; }

        /// <summary>
        ///     The subject was a service account of the source tenant; the token is issued for this shadow client
        ///     of the target tenant (<c>xt_{source}_{clientId}</c>) with <see cref="ShadowClientRoleNames" />.
        /// </summary>
        public RtClient? ShadowClient { get; init; }

        /// <summary>The effective roles of <see cref="ShadowClient" /> in the target tenant.</summary>
        public IReadOnlySet<string>? ShadowClientRoleNames { get; init; }

        /// <summary>The client id of the subject service account in the source tenant.</summary>
        public string? SourceClientId { get; init; }

        /// <summary>The source tenant of a service-account exchange.</summary>
        public string? SourceTenantId { get; init; }

        /// <summary>
        ///     The subject was an agent token (scope <c>octo_agent</c>) of this client, exchanged by MCP's
        ///     agent-exchange client in the agent's own tenant. The token is issued for this client with scope
        ///     <c>octo_api</c> and <c>act</c> = this client id.
        /// </summary>
        public string? AgentClientId { get; init; }

        public static ExchangeOutcome SucceededForAgent(string agentClientId, string tenantId) =>
            new() { AgentClientId = agentClientId, SourceClientId = agentClientId, SourceTenantId = tenantId,
                TargetTenantId = tenantId };

        /// <summary>
        ///     The subject was a run-scoped delegated agent token (on-behalf-of through the agent client
        ///     <see cref="AgentClientId" /> by the actor <see cref="DelegationActorClientId" />, for the user
        ///     <see cref="DelegatedUserSubjectId" />, run <see cref="RunId" />). The token endpoint checks the directory
        ///     (agent client, MayActAs edge, user) and issues the downstream token on the user with the agent-and-user
        ///     role intersection recomputed at that moment.
        /// </summary>
        public string? DelegatedUserSubjectId { get; init; }

        /// <summary>The actor (<c>client_id</c> of the subject token) that delegated through the agent client.</summary>
        public string? DelegationActorClientId { get; init; }

        /// <summary>The run id (<c>octo_run</c>) of a run-scoped delegated subject; null for a confirm token.</summary>
        public string? RunId { get; init; }

        /// <summary>The proposal binding (<c>octo_proposal</c>) of a confirm token; null for a run-scoped subject.</summary>
        public string? ProposalBinding { get; init; }

        public static ExchangeOutcome SucceededForRunDelegation(string agentClientId, string actorClientId,
            string userSubjectId, string? runId, string tenantId, string? proposalBinding = null) =>
            new()
            {
                AgentClientId = agentClientId, SourceClientId = agentClientId, SourceTenantId = tenantId,
                TargetTenantId = tenantId, DelegatedUserSubjectId = userSubjectId,
                DelegationActorClientId = actorClientId, RunId = runId, ProposalBinding = proposalBinding
            };

        public static ExchangeOutcome SucceededForServiceAccount(RtClient shadowClient, IReadOnlySet<string> roleNames,
            string sourceTenantId, string sourceClientId, string targetTenantId) =>
            new()
            {
                ShadowClient = shadowClient, ShadowClientRoleNames = roleNames, SourceTenantId = sourceTenantId,
                SourceClientId = sourceClientId, TargetTenantId = targetTenantId
            };
    }

    /// <summary>
    ///     Validates the exchange request and resolves the B-shadow user (see class remarks).
    /// </summary>
    /// <param name="subjectToken">The caller's current A access token.</param>
    /// <param name="subjectTokenType">The RFC 8693 subject_token_type, if provided.</param>
    /// <param name="acrValues">The raw acr_values parameter carrying <c>tenant:{B}</c>.</param>
    /// <param name="cancellationToken">Cancels the generation lookup.</param>
    /// <param name="presentingClientId">
    ///     The authenticated client that sends the exchange request. A service-account subject is exchanged only
    ///     by its shadow client of the target tenant.
    /// </param>
    public async Task<ExchangeOutcome> ProcessAsync(
        string? subjectToken, string? subjectTokenType, string? acrValues,
        CancellationToken cancellationToken = default, string? presentingClientId = null)
    {
        // (a) Validate the subject token (signature + issuer + lifetime + typ at+jwt, ValidateAudience=false —
        //     platform-wide convention). Deliberately NOT bound to the request tenant: the request
        //     is wired to the TARGET tenant B while the subject belongs to the SOURCE tenant A.
        if (string.IsNullOrEmpty(subjectToken))
        {
            return ExchangeOutcome.Failed(Errors.InvalidRequest, "subject_token is required");
        }

        if (!string.IsNullOrEmpty(subjectTokenType) &&
            !string.Equals(subjectTokenType, AccessTokenTypeIdentifier, StringComparison.Ordinal))
        {
            return ExchangeOutcome.Failed(Errors.InvalidRequest,
                "subject_token_type must be urn:ietf:params:oauth:token-type:access_token");
        }

        var signingKeys = serverOptions.CurrentValue.SigningCredentials
            .Select(c => c.Key)
            .ToList();
        var handler = new JsonWebTokenHandler();
        // AB#7860: only an access token (typ at+jwt) is a valid subject, never an id_token.
        var validation = await handler.ValidateTokenAsync(subjectToken,
            SubjectTokenValidation.ForAccessToken(octoIdentityOptions.Value.AuthorityUrl, signingKeys));
        if (!validation.IsValid)
        {
            logger.LogWarning("Token exchange rejected: subject_token invalid ({Error})",
                validation.Exception?.Message ?? "validation failed");
            return ExchangeOutcome.Failed(Errors.InvalidGrant, "subject_token is invalid or expired");
        }

        var claims = validation.ClaimsIdentity.Claims.ToList();
        var sourceUserId = claims.FirstOrDefault(c => c.Type == Claims.Subject)?.Value;
        var sourceTenantId = claims.FirstOrDefault(c => c.Type == OctoClaimTypes.TenantId)?.Value;
        // A client_credentials token carries no sub (OctoAccessTokenShapeHandler) but its client_id: a
        // service-account subject, judged by IServiceAccountExchangeGate instead of the user rules.
        var sourceClientId = string.IsNullOrEmpty(sourceUserId)
            ? claims.FirstOrDefault(c => c.Type == Claims.ClientId)?.Value
            : null;
        var isServiceAccountSubject = !string.IsNullOrEmpty(sourceClientId);

        if ((string.IsNullOrEmpty(sourceUserId) && !isServiceAccountSubject) || string.IsNullOrEmpty(sourceTenantId))
        {
            logger.LogWarning(
                "Token exchange rejected: subject_token lacks a subject (sub or client_id) or tenant_id");
            return ExchangeOutcome.Failed(Errors.InvalidGrant,
                "subject_token must carry a user subject (or a service-account client_id) and tenant_id");
        }

        var subjectId = isServiceAccountSubject ? sourceClientId! : sourceUserId!;

        // (b) Target tenant B from acr_values, asserted against the tenant the middleware wired
        //     into the request — otherwise shadow user + roles would resolve against the wrong DB.
        var targetTenantId = ParseTenantFromAcrValues(acrValues);
        if (string.IsNullOrEmpty(targetTenantId))
        {
            return ExchangeOutcome.Failed(Errors.InvalidRequest,
                "acr_values=tenant:{targetTenantId} is required for token exchange");
        }

        var resolvedTenantId = httpContextAccessor.HttpContext?.Items[InfrastructureCommon.TenantIdName] as string;
        if (string.IsNullOrEmpty(resolvedTenantId) ||
            !string.Equals(resolvedTenantId, targetTenantId, StringComparison.OrdinalIgnoreCase))
        {
            logger.LogError(
                "Token exchange rejected: request tenant '{ResolvedTenantId}' does not match requested target '{TargetTenantId}' — refusing to resolve roles against the wrong database",
                resolvedTenantId ?? "(none)", targetTenantId);
            await RaiseFailureAsync(subjectId, sourceTenantId, targetTenantId,
                "target tenant not wired into request");
            return ExchangeOutcome.Failed(Errors.InvalidTarget,
                "target tenant could not be resolved for this request");
        }

        // An impersonated or already exchanged service token (act) is no service account of its own tenant; no
        // chains. Checked once the target tenant is wired, so the refusal is audited like every other one.
        if (isServiceAccountSubject && claims.Any(c => c.Type == DelegationConstants.ActClaimType))
        {
            logger.LogWarning(
                "Token exchange rejected: the service-account subject_token of client '{ClientId}' carries act (impersonated or exchanged)",
                sourceClientId);
            await RaiseExchangeFailureAsync(subjectId, sourceTenantId, targetTenantId,
                "service account: subject token carries act (impersonated or exchanged)");
            return ExchangeOutcome.Failed(Errors.InvalidGrant,
                "a subject_token that carries act (impersonated or exchanged) cannot be exchanged");
        }

        // (b3) AB#9017: the subject token must belong to the current tenant A, not to an earlier tenant with the same
        //      id. Checked against A's generation before any shadow user is looked up or created, so a refused
        //      exchange leaves nothing in B.
        var generationCheck = await grantTenantGenerationGuard.CheckAsync(sourceTenantId,
            TenantGenerationClaim.FromPrincipal(new ClaimsPrincipal(validation.ClaimsIdentity)),
            GrantTenantGenerationGrantTypes.TokenExchange,
            claims.FirstOrDefault(c => c.Type == Claims.ClientId)?.Value, cancellationToken);
        if (generationCheck.IsRefused)
        {
            logger.LogWarning(
                "Token exchange rejected: subject_token of tenant '{SourceTenantId}' failed the tenant generation check ({Outcome})",
                sourceTenantId, generationCheck.Outcome);
            var generationReason = $"subject token tenant generation {generationCheck.Outcome}";
            if (isServiceAccountSubject)
            {
                await RaiseExchangeFailureAsync(subjectId, sourceTenantId, targetTenantId,
                    $"service account: {generationReason}");
            }
            else
            {
                await RaiseFailureAsync(subjectId, sourceTenantId, targetTenantId, generationReason);
            }
            return ExchangeOutcome.Failed(generationCheck.Error!, generationCheck.ErrorDescription!);
        }

        // An agent token (scope octo_agent) is exchanged only by MCP's agent-exchange client, only in its own
        // tenant, and never through the service-account or user rules. The agent-exchange client exchanges
        // nothing else.
        // A token bound to a run (octo_run) is a subject only of the agent exchange, and there only as a
        // run-scoped agent token (scope octo_agent). Every other exchange of it - the downstream token of an agent
        // exchange, a token whose scope was swapped - would be a second hop that outlives the run (I4).
        // The same holds for a confirm token (octo_proposal).
        var isRunSubject = claims.Any(c =>
            c.Type is AgentRunConstants.RunParameter or AgentRunConstants.ProposalParameter);
        if (isRunSubject && !HasScope(claims, AgentExchangeConstants.AgentScope))
        {
            const string runReason = "subject token carries octo_run or octo_proposal but is no agent token (second hop)";
            logger.LogWarning("Token exchange rejected: a subject_token of tenant '{SourceTenantId}': {Reason}",
                sourceTenantId, runReason);
            await RaiseExchangeOrUserFailureAsync(isServiceAccountSubject, subjectId, sourceTenantId, targetTenantId,
                runReason);
            return ExchangeOutcome.Failed(Errors.InvalidGrant,
                "a token bound to an agent run cannot be exchanged again");
        }

        var runDelegation = ReadRunDelegation(claims, isServiceAccountSubject);
        var agentRefusal = await CheckAgentExchangeAsync(claims, isServiceAccountSubject, subjectId, sourceTenantId,
            targetTenantId, presentingClientId, runDelegation);
        if (agentRefusal != null)
        {
            return agentRefusal;
        }

        if (runDelegation is { Refusal: null })
        {
            logger.LogInformation(
                "Token exchange: run-scoped delegated agent token of a user through agent client '{AgentClientId}' (actor '{ActorClientId}', run '{RunId}', proposal '{ProposalBinding}') of tenant '{TenantId}' passed the agent rules; the directory checks follow",
                runDelegation.AgentClientId, runDelegation.ActorClientId, runDelegation.RunId,
                runDelegation.ProposalBinding, sourceTenantId);
            return ExchangeOutcome.SucceededForRunDelegation(runDelegation.AgentClientId!,
                runDelegation.ActorClientId!, sourceUserId!, runDelegation.RunId, sourceTenantId,
                runDelegation.ProposalBinding);
        }

        if (HasScope(claims, AgentExchangeConstants.AgentScope))
        {
            logger.LogInformation(
                "Token exchange: agent client '{ClientId}' of tenant '{TenantId}' passed the agent rules (presented by '{PresentingClientId}'); the directory checks follow",
                sourceClientId, sourceTenantId, presentingClientId);
            return ExchangeOutcome.SucceededForAgent(sourceClientId!, sourceTenantId);
        }

        if (isServiceAccountSubject)
        {
            return await ExchangeServiceAccountAsync(sourceTenantId, sourceClientId!, targetTenantId,
                presentingClientId);
        }

        return await ExchangeAsync(sourceTenantId, sourceUserId!, targetTenantId,
            subjectHasSecondFactor: SecondFactorEvidence.IsPresent(claims),
            subjectClaims: claims);
    }

    /// <summary>
    ///     The authorization half of the exchange, after the subject token and the target tenant were
    ///     validated: B-authorization gate, B-shadow user, and the refusal of a caller without any role
    ///     in B (see class remarks). Separated from <see cref="ProcessAsync" /> so the real exchange path
    ///     can be tested without minting and signing a subject token.
    /// </summary>
    /// <param name="sourceTenantId">Tenant of the subject token.</param>
    /// <param name="sourceUserId">Subject of the subject token.</param>
    /// <param name="targetTenantId">The tenant the token is exchanged into.</param>
    /// <param name="subjectHasSecondFactor">The subject token carries <c>amr=mfa</c> (AB#7804).</param>
    /// <param name="subjectClaims">
    ///     The claims of the subject token. An <c>xt_</c> subject is judged as its home identity only with the
    ///     cross-tenant provenance and a <see cref="CrossTenantBinding" /> its name still matches.
    /// </param>
    internal async Task<ExchangeOutcome> ExchangeAsync(
        string sourceTenantId, string sourceUserId, string targetTenantId, bool subjectHasSecondFactor,
        IEnumerable<Claim>? subjectClaims = null)
    {
        var sourceCandidates = await GetSourceCandidatesAsync(sourceTenantId, sourceUserId, subjectClaims);
        if (sourceCandidates == null)
        {
            await RaiseExchangeFailureAsync(sourceUserId, sourceTenantId, targetTenantId,
                SessionNotFromHomeIdentityReason);
            return ExchangeOutcome.Failed(Errors.AccessDenied,
                "the subject_token does not come from a session established from the user's home identity");
        }

        // (b2)+(c) Pick the source identity and run the B-authorization gate on it.
        var crossTenantResult = await ResolveExchangeSourceAsync(targetTenantId, sourceCandidates);
        if (crossTenantResult == null)
        {
            logger.LogWarning(
                "Token exchange denied: a user from tenant '{SourceTenantId}' may not access target tenant '{TargetTenantId}'",
                sourceTenantId, targetTenantId);
            // AB#8343/AB#8344: a grant T holds (or held) for a sibling user is denied with access_denied, not refused
            // like an unrelated tenant: the source no longer permits T (grant_not_permitted), the grant has no effective
            // role left, or it was removed after the user switched in (tenant_not_provisioned). Nothing is created in T
            // either way (AB#8304). Every candidate the gate judged counts: for an xt_ source the grant may be held by
            // its home identity.
            switch (await FindSiblingGrantRefusalAsync(targetTenantId, sourceCandidates))
            {
                case SiblingGrantRefusal.NotPermitted:
                    await RaiseExchangeFailureAsync(sourceUserId, sourceTenantId, targetTenantId,
                        "source tenant does not permit the target tenant");
                    return ExchangeOutcome.Failed(Errors.AccessDenied,
                        $"{GrantNotPermittedMarker}: the source tenant does not permit access to tenant '{targetTenantId}'");
                case SiblingGrantRefusal.NoEffectiveRole:
                    return await RefuseSiblingGrantGoneAsync(sourceUserId, sourceTenantId, targetTenantId,
                        "grant has no effective role in target tenant");
                case SiblingGrantRefusal.Removed:
                    return await RefuseSiblingGrantGoneAsync(sourceUserId, sourceTenantId, targetTenantId,
                        "grant was removed from target tenant");
            }

            await RaiseExchangeFailureAsync(sourceUserId, sourceTenantId, targetTenantId, "cross-tenant access denied");
            return ExchangeOutcome.Failed(Errors.UnauthorizedClient,
                "cross-tenant access to the target tenant is denied");
        }

        // (c2) AB#7804: a source user with 2FA (itself or anywhere in its xt_ chain) needs second-factor evidence in
        //      the subject token. Without it the exchange would turn a password-only token into a target-tenant token.
        if (crossTenantResult.SourceUserRequiresSecondFactor && !subjectHasSecondFactor)
        {
            logger.LogWarning(
                "Token exchange denied: a user from tenant '{SourceTenantId}' has two-factor authentication enabled, but the subject token carries no second-factor evidence",
                sourceTenantId);
            await RaiseExchangeFailureAsync(sourceUserId, sourceTenantId, targetTenantId,
                "second factor required, subject token has no amr=mfa");
            return ExchangeOutcome.Failed(Errors.AccessDenied,
                $"{SecondFactorEvidence.RequiredMarker}: the user has two-factor authentication enabled; " +
                "sign in again with the second factor and use that token");
        }

        // (d) Decide before creating (AB#8304). An existing B-shadow user is used as it is. For a caller without one,
        //     the roles its ExternalTenantUserMappings in B would grant are resolved first, without writing; no role
        //     means the exchange is refused and B is left untouched — no xt_ user, no mapping, no association. A
        //     refused tenant switch used to leave a role-less xt_ user behind in every tenant it reached.
        var sessionBinding = CrossTenantBinding.ForCrossing(crossTenantResult.SourceTenantId,
            crossTenantResult.SourceUserId, sourceCandidates.SubjectBinding);
        var existingShadowUser = await crossTenantUserProvisioningService.FindCrossTenantUserAsync(crossTenantResult);
        if (existingShadowUser == null &&
            (await crossTenantUserProvisioningService.ResolveRolesOfNewCrossTenantUserAsync(crossTenantResult,
                sessionBinding)).Count == 0)
        {
            return await RefuseNotProvisionedAsync(sourceUserId, sourceTenantId, targetTenantId);
        }

        // (d2) Find or create the B-shadow user; an existing one gets its profile synced as before. No mapping is
        //      stored here (AB#7088): a role-less mapping stored for a refused user used to make
        //      ProvisionCurrentUser report "already provisioned" while the user stayed denied.
        var shadowUser = await crossTenantUserProvisioningService.FindOrCreateCrossTenantUserAsync(
            crossTenantResult, targetTenantId, storeMappingIfMissing: false);
        if (shadowUser == null)
        {
            logger.LogError(
                "Token exchange failed: could not provision the B-shadow user in tenant '{TargetTenantId}'",
                targetTenantId);
            await RaiseExchangeFailureAsync(sourceUserId, sourceTenantId, targetTenantId,
                "shadow user provisioning failed");
            return ExchangeOutcome.Failed(Errors.InvalidGrant, "failed to provision the target-tenant user");
        }

        // (e) Ancestry gives no roles. The same store that stamps the token's role claims decides: a
        //     shadow user without a single effective role in B is not provisioned there (an existing,
        //     role-less shadow user from before AB#8304 is refused here and left as it is).
        var roles = await crossTenantUserProvisioningService.GetRolesOfSessionUserAsync(shadowUser, sessionBinding);
        if (roles.Count == 0)
        {
            return await RefuseNotProvisionedAsync(sourceUserId, sourceTenantId, targetTenantId);
        }

        // (f) AB#8342: the first exchange created the shadow user with roles — recorded in T and S.
        if (existingShadowUser == null)
        {
            await RecordFirstExchangeAsync(targetTenantId, crossTenantResult, shadowUser, roles.ToList());
        }

        logger.LogInformation(
            "Token exchange succeeded: a user from tenant '{SourceTenantId}' exchanged into tenant '{TargetTenantId}' as shadow user '{ShadowUserName}'",
            sourceTenantId, targetTenantId, shadowUser.UserName);

        return ExchangeOutcome.Succeeded(shadowUser, targetTenantId, subjectHasSecondFactor, sessionBinding);
    }

    /// <summary>
    ///     The authorization half of an exchange whose subject is a service account (client-credentials token)
    ///     of <paramref name="sourceTenantId" />: <see cref="IServiceAccountExchangeGate" /> decides on relation, mirror
    ///     state and the provisioning in the target tenant; the request must be sent by the shadow client
    ///     <c>xt_{source}_{clientId}</c> of the target tenant itself. Every refusal raises the same failure audit as a
    ///     refused user exchange.
    /// </summary>
    /// <param name="sourceTenantId">Tenant of the subject token.</param>
    /// <param name="sourceClientId">client_id of the subject token.</param>
    /// <param name="targetTenantId">The tenant the token is exchanged into.</param>
    /// <param name="presentingClientId">The authenticated client that sent the exchange request.</param>
    internal async Task<ExchangeOutcome> ExchangeServiceAccountAsync(string sourceTenantId, string sourceClientId,
        string targetTenantId, string? presentingClientId)
    {
        var decision = await serviceAccountExchangeGate.EvaluateAsync(sourceTenantId, sourceClientId, targetTenantId);
        if (!decision.IsAdmitted)
        {
            logger.LogWarning(
                "Token exchange denied: service account '{SourceClientId}' of tenant '{SourceTenantId}' into tenant '{TargetTenantId}': {Reason}",
                sourceClientId, sourceTenantId, targetTenantId, decision.Reason);
            await RaiseExchangeFailureAsync(sourceClientId, sourceTenantId, targetTenantId,
                $"service account: {decision.Reason}");
            return MapServiceAccountRefusal(decision, targetTenantId);
        }

        var shadowClient = decision.ShadowClient!;
        if (!string.Equals(presentingClientId, shadowClient.ClientId, StringComparison.Ordinal))
        {
            logger.LogWarning(
                "Token exchange denied: the service-account subject '{SourceClientId}' of tenant '{SourceTenantId}' was presented by client '{PresentingClientId}', not by its shadow client '{ShadowClientId}' of tenant '{TargetTenantId}'",
                sourceClientId, sourceTenantId, presentingClientId ?? "(none)", shadowClient.ClientId, targetTenantId);
            await RaiseExchangeFailureAsync(sourceClientId, sourceTenantId, targetTenantId,
                "service account: presented by another client than its shadow client");
            return ExchangeOutcome.Failed(Errors.UnauthorizedClient,
                $"a service-account subject is exchanged only by its shadow client '{shadowClient.ClientId}' of the target tenant");
        }

        logger.LogInformation(
            "Token exchange succeeded: service account '{SourceClientId}' of tenant '{SourceTenantId}' exchanged into tenant '{TargetTenantId}' as shadow client '{ShadowClientId}' ({Relation})",
            sourceClientId, sourceTenantId, targetTenantId, shadowClient.ClientId, decision.Relation);

        return ExchangeOutcome.SucceededForServiceAccount(shadowClient, decision.RoleNames, sourceTenantId,
            sourceClientId, targetTenantId);
    }

    /// <summary>
    ///     The agent rules (fail closed). Returns the refusal, or <c>null</c> when the request may go on: either
    ///     an admitted agent exchange (the subject carries <see cref="AgentExchangeConstants.AgentScope" />) or a request
    ///     that has nothing to do with agents.
    ///     <list type="bullet">
    ///         <item>A subject with <c>octo_agent</c> must be a client token (no <c>sub</c>).</item>
    ///         <item>It must be presented by <see cref="AgentExchangeConstants.ExchangeClientId" /> (exact case): neither the
    ///             public MCP device client, nor a shadow client of the service-account exchange, nor any other client.</item>
    ///         <item>The target tenant must be the subject's own tenant: an agent token never leaves its tenant.</item>
    ///         <item>The agent-exchange client exchanges only agent tokens.</item>
    ///     </list>
    ///     That the presenting client is confidential and exchange-only, and that the agent client is enabled, is checked
    ///     against the tenant's directory by the token endpoint before the token is issued.
    /// </summary>
    private async Task<ExchangeOutcome?> CheckAgentExchangeAsync(IReadOnlyCollection<Claim> claims,
        bool isServiceAccountSubject, string subjectId, string sourceTenantId, string targetTenantId,
        string? presentingClientId, RunDelegationSubject? runDelegation)
    {
        var isAgentSubject = HasScope(claims, AgentExchangeConstants.AgentScope);
        var presentedByExchangeClient = string.Equals(presentingClientId, AgentExchangeConstants.ExchangeClientId,
            StringComparison.Ordinal);
        if (!isAgentSubject && !presentedByExchangeClient)
        {
            return null;
        }

        string? reason = null;
        string error = Errors.UnauthorizedClient;
        string? description = null;
        if (!isAgentSubject)
        {
            reason = "agent exchange: the subject token carries no octo_agent scope";
            error = Errors.InvalidGrant;
            description = $"the client '{AgentExchangeConstants.ExchangeClientId}' exchanges only agent tokens";
        }
        else if (!isServiceAccountSubject && runDelegation == null)
        {
            reason = "agent exchange: an octo_agent subject token carries a user subject";
            error = Errors.InvalidGrant;
            description = "an octo_agent subject_token must be a client token";
        }
        else if (!isServiceAccountSubject && runDelegation!.Refusal != null)
        {
            reason = $"agent exchange: run-scoped delegated subject refused: {runDelegation.Refusal}";
            error = Errors.InvalidGrant;
            description = "an octo_agent subject_token with a user subject must be a run-scoped delegated agent token";
        }
        else if (!presentedByExchangeClient)
        {
            reason = "agent exchange: presented by another client than the agent-exchange client";
            description =
                $"an agent token is exchanged only by the client '{AgentExchangeConstants.ExchangeClientId}'";
        }
        else if (!string.Equals(sourceTenantId, targetTenantId, StringComparison.OrdinalIgnoreCase))
        {
            reason = "agent exchange: the target tenant is not the agent's own tenant";
            description = "an agent token is exchanged only within its own tenant";
        }

        if (reason == null)
        {
            return null;
        }

        logger.LogWarning(
            "Token exchange rejected: a subject_token of tenant '{SourceTenantId}' into tenant '{TargetTenantId}' presented by '{PresentingClientId}': {Reason}",
            sourceTenantId, targetTenantId, presentingClientId ?? "(none)", reason);
        if (isServiceAccountSubject)
        {
            await RaiseExchangeFailureAsync(subjectId, sourceTenantId, targetTenantId, reason);
        }
        else
        {
            await RaiseFailureAsync(subjectId, sourceTenantId, targetTenantId, reason);
        }

        return ExchangeOutcome.Failed(error, description!);
    }

    /// <summary>
    ///     Audits a refusal of an agent exchange that the token endpoint decides against the tenant's directory (presenting
    ///     client not confidential and exchange-only, scope other than octo_api, agent client missing or disabled), like
    ///     every other exchange refusal.
    /// </summary>
    public Task RecordAgentExchangeRefusedAsync(string agentClientId, string tenantId, string reason) =>
        RaiseExchangeFailureAsync(agentClientId, tenantId, tenantId, $"agent exchange: {reason}");

    /// <summary>
    ///     The shape of a run-scoped delegated agent token as a subject of the agent exchange: an on-behalf-of
    ///     token through an agent client (<c>TokenEndpointController.HandleOnBehalfOfAsync</c>) carries <c>sub</c> = the
    ///     user, <c>client_id</c> = the actor, one flat <c>act</c> = the agent client, one well-formed <c>octo_run</c>,
    ///     <c>amr</c> = <see cref="DelegationConstants.AuthenticationMethod" /> and no scope but <c>octo_agent</c>.
    ///     <see cref="Refusal" /> names the first rule a subject breaks; the directory (agent client, MayActAs edge, user,
    ///     roles) is checked by the token endpoint.
    /// </summary>
    /// <remarks>A confirm token has the same shape with one well-formed <c>octo_proposal</c> instead of the
    /// <c>octo_run</c>; a subject carrying both, or neither, is refused.</remarks>
    internal sealed record RunDelegationSubject(string? AgentClientId, string? ActorClientId, string? RunId,
        string? Refusal, string? ProposalBinding = null);

    /// <summary>
    ///     Reads a user-subject agent token as a run-scoped delegated subject; <c>null</c> for a client token or a token
    ///     without <c>octo_agent</c> (the agent rules do not apply or refuse it on their own).
    /// </summary>
    internal static RunDelegationSubject? ReadRunDelegation(IReadOnlyCollection<Claim> claims,
        bool isServiceAccountSubject)
    {
        if (isServiceAccountSubject || !HasScope(claims, AgentExchangeConstants.AgentScope))
        {
            return null;
        }

        var runs = claims.Where(c => c.Type == AgentRunConstants.RunParameter).Select(c => c.Value).ToList();
        var proposals = claims.Where(c => c.Type == AgentRunConstants.ProposalParameter).Select(c => c.Value).ToList();
        var acts = claims.Where(c => c.Type == DelegationConstants.ActClaimType).ToList();
        var actor = claims.FirstOrDefault(c => c.Type == Claims.ClientId)?.Value;
        var amr = claims.Where(c => c.Type == Claims.AuthenticationMethodReference).Select(c => c.Value).ToList();
        var scopes = claims.Where(c => c.Type == Claims.Scope)
            .SelectMany(c => c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries)).Distinct().ToList();

        // The binding (exactly one well-formed octo_run, or exactly one well-formed octo_proposal) first; the shape
        // rules below (act, actor, amr, scope) apply to both kinds of subject.
        string? refusal = null;
        if (runs.Count > 0 && proposals.Count > 0)
        {
            refusal = "both octo_run and octo_proposal";
        }
        else if (proposals.Count > 0
                     ? proposals.Count != 1 || !AgentRunConstants.IsWellFormedProposal(proposals[0])
                     : runs.Count != 1 || !AgentRunConstants.IsWellFormed(runs[0]))
        {
            refusal = proposals.Count > 0 ? "no single well-formed octo_proposal" : "no single well-formed octo_run";
        }
        else if (acts.Count != 1 || IsNestedAct(acts[0]))
        {
            refusal = acts.Count == 0 ? "no act" : "nested or repeated act";
        }
        else if (string.IsNullOrEmpty(actor) || string.Equals(actor, acts[0].Value, StringComparison.Ordinal))
        {
            refusal = "the actor (client_id) is missing or equals the agent in act";
        }
        else if (amr is not [DelegationConstants.AuthenticationMethod])
        {
            refusal = "not issued by the on-behalf-of grant (amr)";
        }
        else if (scopes is not [AgentExchangeConstants.AgentScope])
        {
            refusal = "a scope other than octo_agent";
        }

        return refusal == null
            ? new RunDelegationSubject(acts[0].Value, actor, runs.Count == 1 ? runs[0] : null, null,
                proposals.Count == 1 ? proposals[0] : null)
            : new RunDelegationSubject(null, null, null, refusal);
    }

    /// <summary>An <c>act</c> that is a JSON object (RFC 8693 nested actor) or not a plain client id.</summary>
    private static bool IsNestedAct(Claim act) =>
        act.ValueType == JsonClaimValueTypes.Json || act.Value.TrimStart().StartsWith('{') ||
        string.IsNullOrWhiteSpace(act.Value);

    private Task RaiseExchangeOrUserFailureAsync(bool isServiceAccountSubject, string subjectId, string sourceTenantId,
        string targetTenantId, string reason) =>
        isServiceAccountSubject
            ? RaiseExchangeFailureAsync(subjectId, sourceTenantId, targetTenantId, reason)
            : RaiseFailureAsync(subjectId, sourceTenantId, targetTenantId, reason);

    /// <summary>
    ///     True when the token carries <paramref name="scope" />, in either wire form: one claim per scope (the platform's
    ///     access token shape) or one space-delimited claim.
    /// </summary>
    internal static bool HasScope(IEnumerable<Claim> claims, string scope) =>
        claims.Where(c => c.Type == Claims.Scope)
            .SelectMany(c => c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .Contains(scope, StringComparer.Ordinal);

    private static ExchangeOutcome MapServiceAccountRefusal(ServiceAccountExchangeDecision decision,
        string targetTenantId) => decision.Refusal switch
    {
        ServiceAccountExchangeRefusal.AgentClient => ExchangeOutcome.Failed(Errors.UnauthorizedClient,
            "an agent token is exchanged only by the MCP agent-exchange client within its own tenant"),
        ServiceAccountExchangeRefusal.SourceClientUnknown => ExchangeOutcome.Failed(Errors.InvalidGrant,
            "the subject service account does not exist in its tenant or is disabled"),
        ServiceAccountExchangeRefusal.MirroredClient => ExchangeOutcome.Failed(Errors.AccessDenied,
            $"{MirroredClientMarker}: the subject client is mirrored across tenants and cannot be exchanged"),
        ServiceAccountExchangeRefusal.AmbiguousSubject => ExchangeOutcome.Failed(Errors.AccessDenied,
            $"{AmbiguousSubjectMarker}: {decision.Reason}"),
        ServiceAccountExchangeRefusal.NotProvisioned => ExchangeOutcome.Failed(Errors.AccessDenied,
            $"{NotProvisionedMarker}: the service account holds no role in tenant '{targetTenantId}'; an administrator " +
            "of that tenant must register its shadow client (xt_{sourceTenantId}_{clientId}) with roles there"),
        ServiceAccountExchangeRefusal.ShadowClientNotExchangeOnly => ExchangeOutcome.Failed(Errors.AccessDenied,
            $"{ShadowClientInvalidMarker}: {decision.Reason}"),
        ServiceAccountExchangeRefusal.NotPermitted => ExchangeOutcome.Failed(Errors.AccessDenied,
            $"{GrantNotPermittedMarker}: the source tenant does not permit access to tenant '{targetTenantId}'"),
        // Not a refusal: the gate could not read its own state (registry, allow-list, directory). The token endpoint answers
        // temporarily_unavailable with HTTP 503 (TokenEndpointController), so a caller (the mesh adapter's cross-tenant guard) treats it as an
        // outage and does not drop the target as refused.
        ServiceAccountExchangeRefusal.StateUnreadable => ExchangeOutcome.Failed(Errors.TemporarilyUnavailable,
            "the service-account exchange could not be checked; try again later"),
        _ => ExchangeOutcome.Failed(Errors.UnauthorizedClient, "cross-tenant access to the target tenant is denied")
    };

    /// <summary>
    ///     Picks the source identity to exchange from and runs the B-authorization gate on it —
    ///     identical semantics to the pre-migration validator (incl. the AB#4966
    ///     shadow-user/ancestor dual-candidate rule). Returns <c>null</c> when no candidate may
    ///     reach the target.
    /// </summary>
    internal async Task<CrossTenantAuthResult?> ResolveExchangeSourceAsync(
        string targetTenantId, string sourceTenantId, string sourceUserId, IEnumerable<Claim>? subjectClaims = null)
    {
        var sourceCandidates = await GetSourceCandidatesAsync(sourceTenantId, sourceUserId, subjectClaims);
        return sourceCandidates == null ? null : await ResolveExchangeSourceAsync(targetTenantId, sourceCandidates);
    }

    private async Task<CrossTenantAuthResult?> ResolveExchangeSourceAsync(string targetTenantId,
        SourceCandidates sourceCandidates)
    {
        CrossTenantAuthResult? authorizedWithoutMapping = null;

        foreach (var (candidateTenantId, candidateUserId) in sourceCandidates.Candidates)
        {
            var candidateResult = await crossTenantAuthService.ValidateCrossTenantAccessAsync(
                targetTenantId, candidateTenantId, candidateUserId);
            if (candidateResult == null)
            {
                continue;
            }

            // The candidate list was built from a separate name lookup that fails open on a read error, so the
            // gate's own view of the user decides once more.
            if (!sourceCandidates.SubjectIsShadowUser &&
                CrossTenantShadowUserName.IsShadowUserName(candidateResult.SourceUserName))
            {
                logger.LogWarning(
                    "Token exchange refused: shadow user '{SourceUserId}' in tenant '{SourceTenantId}' has no session from its home identity",
                    candidateUserId, candidateTenantId);
                return null;
            }

            authorizedWithoutMapping ??= candidateResult;

            var mapping = await externalTenantUserMappingStore.FindBySourceUserAsync(
                candidateTenantId, candidateUserId);
            if (mapping != null)
            {
                return candidateResult;
            }
        }

        return authorizedWithoutMapping;
    }

    /// <summary>
    ///     AB#8343, AB#8344: the first sibling-grant refusal of any source candidate of the exchange (the immediate source
    ///     and, for an <c>xt_</c> source, its home identity — the same candidates <see cref="ResolveExchangeSourceAsync" />
    ///     judges), or <see cref="SiblingGrantRefusal.None" />.
    /// </summary>
    private async Task<SiblingGrantRefusal> FindSiblingGrantRefusalAsync(string targetTenantId,
        SourceCandidates sourceCandidates)
    {
        foreach (var (candidateTenantId, candidateUserId) in sourceCandidates.Candidates)
        {
            var refusal = await crossTenantAuthService.GetSiblingGrantRefusalAsync(targetTenantId, candidateTenantId,
                candidateUserId);
            if (refusal != SiblingGrantRefusal.None)
            {
                return refusal;
            }
        }

        return SiblingGrantRefusal.None;
    }

    /// <summary>
    ///     The source identities an exchange is judged for: the immediate source, plus — for an <c>xt_</c> shadow user —
    ///     the bound source of its session (the first tier of its name, read by id). A shadow user whose subject token
    ///     carries no verified binding, or whose name no longer matches it, has no candidate at all (<c>null</c>): its
    ///     name is data of the source tenant's database and proves nothing.
    /// </summary>
    private async Task<SourceCandidates?> GetSourceCandidatesAsync(string sourceTenantId, string sourceUserId,
        IEnumerable<Claim>? subjectClaims)
    {
        var sourceUserName = await crossTenantAuthService.FindUserNameByIdInTenantAsync(sourceTenantId, sourceUserId);
        var subjectBinding = await _bindingVerifier.VerifyAsync(sourceTenantId, sourceUserId, sourceUserName,
            subjectClaims);
        if (subjectBinding == null)
        {
            logger.LogWarning(
                "Token exchange refused: the session of shadow user '{SourceUserId}' in tenant '{SourceTenantId}' was not established from its home identity",
                sourceUserId, sourceTenantId);
            return null;
        }

        var subjectIsShadowUser = CrossTenantShadowUserName.IsShadowUserName(sourceUserName);
        var candidates = new List<(string TenantId, string UserId)> { (sourceTenantId, sourceUserId) };
        if (subjectIsShadowUser)
        {
            candidates.Add((subjectBinding.SourceTenantId, subjectBinding.SourceUserId));
        }

        return new SourceCandidates(candidates, subjectBinding, subjectIsShadowUser);
    }

    private sealed record SourceCandidates(
        IReadOnlyList<(string TenantId, string UserId)> Candidates,
        CrossTenantBinding SubjectBinding,
        bool SubjectIsShadowUser);

    private async Task<ExchangeOutcome> RefuseNotProvisionedAsync(
        string sourceUserId, string sourceTenantId, string targetTenantId,
        string reason = "not provisioned in target tenant (no role)")
    {
        logger.LogWarning(
            "Token exchange denied: a user from tenant '{SourceTenantId}' holds no role in target tenant '{TargetTenantId}' ({Reason})",
            sourceTenantId, targetTenantId, reason);
        await RaiseExchangeFailureAsync(sourceUserId, sourceTenantId, targetTenantId, reason);
        return ExchangeOutcome.Failed(Errors.AccessDenied,
            $"{NotProvisionedMarker}: the user holds no role in tenant '{targetTenantId}'; " +
            "an administrator of that tenant must provision the user there (ProvisionCurrentUser -ttid)");
    }

    /// <summary>
    ///     AB#8344: the grant of a sibling (non-ancestor) source was removed or grants no role any more. Same answer prefix
    ///     as <see cref="RefuseNotProvisionedAsync" />, but the remedy differs: <c>ProvisionCurrentUser -ttid</c> serves
    ///     ancestor sources only, a sibling user needs a new grant (<c>POST ExternalTenantUserMappings</c> with groups) from
    ///     an administrator of T.
    /// </summary>
    private async Task<ExchangeOutcome> RefuseSiblingGrantGoneAsync(
        string sourceUserId, string sourceTenantId, string targetTenantId, string reason)
    {
        logger.LogWarning(
            "Token exchange denied: the grant of a user from tenant '{SourceTenantId}' in target tenant '{TargetTenantId}' no longer admits the user ({Reason})",
            sourceTenantId, targetTenantId, reason);
        await RaiseExchangeFailureAsync(sourceUserId, sourceTenantId, targetTenantId, reason);
        return ExchangeOutcome.Failed(Errors.AccessDenied,
            $"{NotProvisionedMarker}: the user holds no role in tenant '{targetTenantId}' because the grant from tenant " +
            $"'{sourceTenantId}' was removed or grants no role; an administrator of tenant '{targetTenantId}' must grant " +
            "the user access again");
    }

    /// <summary>
    ///     A refused exchange after the subject token and the target tenant were validated: the failure event in T as
    ///     before, plus — for a sibling (non-ancestor) source — <c>CrossTenantExchangeRefused</c> in T and S (AB#8342).
    /// </summary>
    private async Task RaiseExchangeFailureAsync(string sourceUserId, string sourceTenantId, string targetTenantId,
        string reason)
    {
        await RaiseFailureAsync(sourceUserId, sourceTenantId, targetTenantId, reason);
        await grantAudit.RecordExchangeRefusedAsync(targetTenantId, sourceTenantId, sourceUserId, reason);
    }

    private async Task RecordFirstExchangeAsync(string targetTenantId, CrossTenantAuthResult source, RtUser shadowUser,
        IReadOnlyList<string> roles)
    {
        try
        {
            var mapping = await externalTenantUserMappingStore.FindBySourceUserAsync(source.SourceTenantId,
                source.SourceUserId);
            await grantAudit.RecordFirstExchangeAsync(targetTenantId, source, shadowUser.UserName ?? string.Empty,
                mapping, roles);
        }
        catch (Exception ex)
        {
            // Auditing never breaks the exchange.
            logger.LogWarning(ex, "Token exchange: the first-exchange audit event could not be recorded (AB#8342)");
        }
    }

    private Task RaiseFailureAsync(string sourceUserId, string sourceTenantId, string targetTenantId,
        string reason)
        => auditService.StoreFailureAsync("Token Exchange Failure",
            $"Source user '{sourceUserId}' (tenant '{sourceTenantId}') → target tenant '{targetTenantId}': {reason}");

    /// <summary>Parses <c>tenant:{tenantId}</c> from a space-separated <c>acr_values</c> string.</summary>
    internal static string? ParseTenantFromAcrValues(string? acrValues)
    {
        if (string.IsNullOrEmpty(acrValues))
        {
            return null;
        }

        foreach (var value in acrValues.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            if (value.StartsWith("tenant:", StringComparison.OrdinalIgnoreCase))
            {
                var tenantId = value["tenant:".Length..];
                if (!string.IsNullOrEmpty(tenantId))
                {
                    return tenantId;
                }
            }
        }

        return null;
    }
}
