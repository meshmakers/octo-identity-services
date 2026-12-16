using System.Security.Claims;

namespace IdentityServerPersistence.Services;

/// <summary>
///     Provenance of a cross-tenant shadow user's session. The <c>xt_</c> name of a shadow user names its home identity,
///     but the name is data of the tenant database: a restore can write any user under any name. Only a session that
///     identity established from the verified home identity carries one of the <c>amr</c> values below, and only such a
///     session may be judged as its home identity.
/// </summary>
/// <remarks>
///     <c>amr</c> is copied from the session into tokens, kept on refresh and on the security-stamp renewal
///     (<see cref="SessionClaimPreservation" />), so the evidence travels the same way as <c>amr=mfa</c>.
/// </remarks>
public static class CrossTenantSignIn
{
    /// <summary>The <c>amr</c> value of a token issued by the cross-tenant token exchange.</summary>
    public const string ExchangeAuthenticationMethod = "token_exchange";

    /// <summary>
    ///     The <c>amr</c> value of a session signed in after identity verified the home identity in its own tenant
    ///     (cross-tenant login and tenant switch).
    /// </summary>
    public const string AuthenticationMethod = "cross_tenant";

    /// <summary>Whether the claims prove that the session comes from the verified home identity.</summary>
    public static bool IsFromVerifiedHomeIdentity(IEnumerable<Claim>? claims)
        => claims?.Any(IsHomeVerifiedMethod) == true;

    /// <summary>The session claims of a cross-tenant sign-in verified for <paramref name="binding" />.</summary>
    public static IReadOnlyList<Claim> SessionClaims(bool secondFactorVerified, CrossTenantBinding binding)
    {
        ArgumentNullException.ThrowIfNull(binding);
        var sessionClaims = new List<Claim>
        {
            new(SecondFactorEvidence.AuthenticationMethodClaimType, AuthenticationMethod)
        };
        sessionClaims.AddRange(binding.ToClaims());
        if (secondFactorVerified)
        {
            sessionClaims.Add(SecondFactorEvidence.CreateClaim());
        }

        return sessionClaims;
    }

    /// <summary>
    ///     Whether a claim of <paramref name="claimType" /> describes a sign-in (<c>amr</c>, the framework's
    ///     authentication-method claim, the <see cref="CrossTenantBinding" />). Only the sign-in itself sets these, so a
    ///     stored user, role or group claim of such a type never reaches a session.
    /// </summary>
    public static bool IsSignInClaimType(string? claimType)
        => string.Equals(claimType, SecondFactorEvidence.AuthenticationMethodClaimType, StringComparison.OrdinalIgnoreCase) ||
           string.Equals(claimType, ClaimTypes.AuthenticationMethod, StringComparison.OrdinalIgnoreCase) ||
           CrossTenantBinding.IsBindingClaimType(claimType);

    private static bool IsHomeVerifiedMethod(Claim claim)
    {
        var isAuthenticationMethod = claim.Type == SecondFactorEvidence.AuthenticationMethodClaimType;
        var isExchange = string.Equals(claim.Value, ExchangeAuthenticationMethod, StringComparison.Ordinal);
        var isCrossTenantSignIn = string.Equals(claim.Value, AuthenticationMethod, StringComparison.Ordinal);
        return isAuthenticationMethod && (isExchange || isCrossTenantSignIn);
    }
}
