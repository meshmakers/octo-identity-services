using System.Security.Claims;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace IdentityServerPersistence.Services.Login;

/// <summary>
///     Decides whether the identity provider of an external login verified the e-mail address it sent (AB#10232). The
///     verdict is stored as <c>EmailConfirmed</c> of the new user, and only a confirmed e-mail makes the user join the
///     target group of an e-mail domain rule (<see cref="LoginGroupAssignmentService" />).
/// </summary>
/// <remarks>
///     <para>
///         <b>Invariant.</b> Group membership is never granted on an e-mail address the identity provider did not verify.
///     </para>
///     <para>
///         Verified is: the e-mail came from the provider's <c>email</c> claim (not from the <c>upn</c> or
///         <c>preferred_username</c> fallback) and the provider sent <c>email_verified</c> = <c>true</c>; for Microsoft
///         Entra ID also the optional claim <c>xms_edov</c> = <c>true</c> (the e-mail domain is verified by the domain
///         owner), which must be added to the app registration's token configuration. An LDAP or Active Directory login is
///         verified by configuration: the directory is managed by the administrators who configured the provider. Facebook
///         and Microsoft personal accounts send no verification, so their e-mail counts as unverified. Anything else
///         (missing claim, <c>false</c>, an unreadable value) is unverified: fail closed.
///     </para>
///     <para>
///         <b>Limit.</b> A provider whose identity provider the provider's writer controls can still send
///         <c>email_verified</c> = <c>true</c> for any address; closing that needs rules bound to providers.
///     </para>
/// </remarks>
public static class ExternalEmailVerification
{
    /// <summary>OpenID Connect standard claim: the provider verified the <c>email</c> claim.</summary>
    public const string EmailVerifiedClaimType = "email_verified";

    /// <summary>Microsoft Entra ID optional claim: the domain of the <c>email</c> claim is verified by its owner.</summary>
    public const string EntraEmailDomainOwnerVerifiedClaimType = "xms_edov";

    /// <summary>
    ///     <c>true</c> when the provider verified <paramref name="email" />, the e-mail stored for the new user.
    /// </summary>
    /// <param name="provider">The identity provider of the login (may be <c>null</c> when it is not stored).</param>
    /// <param name="claims">The claims the provider sent.</param>
    /// <param name="email">The e-mail the login stores for the new user.</param>
    /// <param name="directoryManaged">
    ///     <c>true</c> for an LDAP / Active Directory login, whose e-mail is verified by configuration.
    /// </param>
    public static bool IsVerified(RtIdentityProvider? provider, IReadOnlyCollection<Claim> claims, string? email,
        bool directoryManaged = false)
    {
        if (string.IsNullOrWhiteSpace(email))
        {
            return false;
        }

        if (directoryManaged || provider is RtOpenLdapIdentityProvider or RtMicrosoftAdIdentityProvider)
        {
            return true;
        }

        var emailClaim = claims.FirstOrDefault(c => c.Type == ClaimTypes.Email)?.Value
                         ?? claims.FirstOrDefault(c => c.Type == "email")?.Value;
        if (!string.Equals(emailClaim, email, StringComparison.OrdinalIgnoreCase))
        {
            // The e-mail came from a fallback claim (upn, preferred_username); no provider verifies those as an address.
            return false;
        }

        if (IsTrue(claims, EmailVerifiedClaimType))
        {
            return true;
        }

        return provider is RtAzureEntraIdIdentityProvider && IsTrue(claims, EntraEmailDomainOwnerVerifiedClaimType);
    }

    private static bool IsTrue(IReadOnlyCollection<Claim> claims, string claimType)
    {
        var values = claims.Where(c => c.Type == claimType).Select(c => c.Value.Trim()).ToList();
        // One clear "true", nothing that says otherwise: a provider sending the claim twice with different values is not
        // trusted.
        return values.Count > 0 && values.All(v => bool.TryParse(v, out var b) && b);
    }
}
