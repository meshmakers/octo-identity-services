using Meshmakers.Octo.Backend.IdentityServices.Services;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Meshmakers.Octo.Backend.IdentityServices.OpenIddict;

/// <summary>
///     Shapes OpenIddict-generated access tokens to the exact pre-migration wire format pinned
///     by the golden baseline (<c>tests/IdentityServices.IntegrationTests/GoldenFiles</c>), so
///     resource services cannot tell the difference (AB#4990/AB#4992):
///     <list type="bullet">
///         <item><c>scope</c>: platform contract is one claim per scope value (JSON array for
///             multiple values); OpenIddict emits a single space-delimited string per RFC 9068.
///             The platform's authorization policies (<c>RequireClaim(scope, …)</c> in every
///             service) compare full claim values, so the space-delimited form would break ALL
///             scope checks.</item>
///         <item><c>sub</c> on <c>client_credentials</c> tokens must be absent: the platform's
///             <c>TenantAuthorizationMiddleware</c> uses the ABSENCE of <c>sub</c> to
///             recognize service-to-service tokens (they bypass the allowed_tenants gate). An
///             OpenIddict-default <c>sub=client_id</c> would lock every adapter out.</item>
///         <item>OpenIddict private claims (<c>oi_*</c>) are stripped — pre-migration tokens
///             never carried them and consumers must not start seeing new claims.</item>
///         <item>Access tokens get no server-side token entry: they are stateless signed JWTs
///             (no reference tokens anywhere on the platform) — persisting an
///             entry per issued token would add a MongoDB write to every token request.</item>
///     </list>
///     Refresh tokens, authorization codes and device/user codes are untouched (they need their
///     entries for redemption/revocation).
/// </summary>
public class OctoAccessTokenShapeHandler : IOpenIddictServerHandler<GenerateTokenContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; }
        = OpenIddictServerHandlerDescriptor.CreateBuilder<GenerateTokenContext>()
            .UseSingletonHandler<OctoAccessTokenShapeHandler>()
            .SetOrder(OpenIddictServerHandlers.Protection.GenerateIdentityModelToken.Descriptor.Order - 1)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public ValueTask HandleAsync(GenerateTokenContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        // GenerateTokenContext reports the RFC 8693 token type identifier (URN form).
        if (context.TokenType is "urn:ietf:params:oauth:token-type:id_token" or "id_token")
        {
            // Pre-migration wire format (pinned by the golden baseline tests): id tokens carry
            // no azp (aud == authorized party for our clients) and no OpenIddict-internal
            // private claims.
            var idTokenDescriptor = context.SecurityTokenDescriptor;
            if (idTokenDescriptor?.Claims != null)
            {
                idTokenDescriptor.Claims.Remove(Claims.AuthorizedParty);
                foreach (var key in idTokenDescriptor.Claims.Keys
                             .Where(k => k.StartsWith("oi_", StringComparison.Ordinal)).ToList())
                {
                    idTokenDescriptor.Claims.Remove(key);
                }
            }

            if (idTokenDescriptor?.Subject != null)
            {
                foreach (var claim in idTokenDescriptor.Subject.Claims
                             .Where(c => c.Type == Claims.AuthorizedParty ||
                                         c.Type.StartsWith("oi_", StringComparison.Ordinal)).ToList())
                {
                    idTokenDescriptor.Subject.TryRemoveClaim(claim);
                }
            }

            // Pre-migration wire format: id tokens carry an nbf claim as well.
            if (idTokenDescriptor != null)
            {
                idTokenDescriptor.NotBefore ??= DateTime.UtcNow;
            }

            return default;
        }

        if (context.TokenType is not (TokenTypeIdentifiers.AccessToken or TokenTypeHints.AccessToken))
        {
            return default;
        }

        // Stateless JWT access tokens — no per-token database entry (a MongoDB write per issued
        // token would be pure overhead; nothing on the platform redeems access tokens by id).
        context.CreateTokenEntry = false;
        context.PersistTokenPayload = false;

        var descriptor = context.SecurityTokenDescriptor;

        // Impersonation (AB#5114): the token must be client-credentials-shaped for the TARGET.
        // OpenIddict stamps client_id from the AUTHENTICATED client — the actor — but the token's
        // identity is the target, whose client id TokenEndpointController parked in sub (the only
        // subject OpenIddict accepts on the sign-in principal). Re-stamp client_id to the target
        // here, then let the sub-stripping below treat the grant exactly like client_credentials:
        // a service token is recognized platform-wide by the ABSENCE of sub, and the actor stays
        // visible solely through the act claim.
        var isImpersonation = string.Equals(context.Request?.GrantType,
            ImpersonationConstants.ImpersonationGrantType, StringComparison.Ordinal);

        // A service-account token exchange issues a service token for the target tenant's shadow client, the
        // same shape as impersonation: client_id = the shadow client parked in sub, no sub, act = the source account. A
        // user exchange never carries act, so act tells the two apart.
        // AB#5550: the agent exchange of a run-scoped delegated token issues a USER token (sub = the user, act = the
        // agent, octo_run); it carries act too, so octo_run tells it apart (no service-account exchange issues it).
        // A confirm token (octo_proposal) is the same shape.
        var isRunDelegationExchange = descriptor != null &&
                                      (descriptor.Subject?.HasClaim(c =>
                                           c.Type is AgentRunConstants.RunParameter
                                               or AgentRunConstants.ProposalParameter) == true ||
                                       descriptor.Claims?.ContainsKey(AgentRunConstants.RunParameter) == true ||
                                       descriptor.Claims?.ContainsKey(AgentRunConstants.ProposalParameter) == true);
        var isServiceAccountExchange = context.Request?.IsTokenExchangeGrantType() == true && descriptor != null &&
                                       !isRunDelegationExchange &&
                                       (descriptor.Subject?.HasClaim(c => c.Type == DelegationConstants.ActClaimType) ==
                                        true ||
                                        descriptor.Claims?.ContainsKey(DelegationConstants.ActClaimType) == true);
        var isServiceToken = isImpersonation || isServiceAccountExchange;
        if (isServiceToken && descriptor != null)
        {
            var targetClientId =
                descriptor.Subject?.FindFirst(Claims.Subject)?.Value ??
                (descriptor.Claims != null &&
                 descriptor.Claims.TryGetValue(Claims.Subject, out var subValue) ? subValue as string : null);
            if (!string.IsNullOrEmpty(targetClientId))
            {
                descriptor.Claims ??= new Dictionary<string, object>();
                descriptor.Claims[Claims.ClientId] = targetClientId;
            }
        }

        if (descriptor?.Claims != null)
        {
            // Platform contract: one scope claim per value (JSON array), not a space-joined
            // string — RequireClaim(scope, …) policies across all services compare full values.
            if (descriptor.Claims.TryGetValue(Claims.Scope, out var scopeValue) &&
                scopeValue is string scopeString && scopeString.Contains(' '))
            {
                descriptor.Claims[Claims.Scope] =
                    scopeString.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
            }

            // client_credentials access tokens must carry no sub claim — the platform's
            // TenantAuthorizationMiddleware identifies service-to-service tokens by its absence.
            // Impersonated tokens (AB#5114) are service tokens for the target and follow suit.
            if (context.Request?.IsClientCredentialsGrantType() == true || isServiceToken)
            {
                descriptor.Claims.Remove(Claims.Subject);
            }

            // Strip OpenIddict-internal private claims — pre-migration tokens never carried them.
            foreach (var key in descriptor.Claims.Keys
                         .Where(k => k.StartsWith("oi_", StringComparison.Ordinal)).ToList())
            {
                descriptor.Claims.Remove(key);
            }
        }

        if (descriptor?.Subject != null)
        {
            if (context.Request?.IsClientCredentialsGrantType() == true || isServiceToken)
            {
                descriptor.Subject.TryRemoveClaim(descriptor.Subject.FindFirst(Claims.Subject));
            }

            foreach (var claim in descriptor.Subject.Claims
                         .Where(c => c.Type.StartsWith("oi_", StringComparison.Ordinal)).ToList())
            {
                descriptor.Subject.TryRemoveClaim(claim);
            }
        }

        // Pre-migration wire format: access tokens carry an nbf claim (OpenIddict omits it by
        // default).
        if (descriptor != null)
        {
            descriptor.NotBefore ??= DateTime.UtcNow;
        }

        return default;
    }
}
