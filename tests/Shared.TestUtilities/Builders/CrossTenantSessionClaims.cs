using System.Security.Claims;
using IdentityServerPersistence.Services;

namespace Shared.TestUtilities.Builders;

/// <summary>The session claims identity stamps at a verified crossing, for tests that start from such a session.</summary>
public static class CrossTenantSessionClaims
{
    /// <summary>
    ///     A session verified at a crossing from <paramref name="sourceTenantId" />/<paramref name="sourceUserId" />, a
    ///     user who is its own home.
    /// </summary>
    public static IReadOnlyList<Claim> VerifiedFrom(string sourceTenantId, string sourceUserId)
        => For(CrossTenantBinding.ForLocalIdentity(sourceTenantId, sourceUserId));

    /// <summary>A session verified at a crossing and bound to <paramref name="binding" />.</summary>
    public static IReadOnlyList<Claim> For(CrossTenantBinding binding)
        => CrossTenantSignIn.SessionClaims(secondFactorVerified: false, binding);

    /// <summary>A session with the cross-tenant <c>amr</c> but without a binding, as issued before the binding existed.</summary>
    public static IReadOnlyList<Claim> ProvenanceWithoutBinding()
        => [new Claim(SecondFactorEvidence.AuthenticationMethodClaimType, CrossTenantSignIn.AuthenticationMethod)];
}
