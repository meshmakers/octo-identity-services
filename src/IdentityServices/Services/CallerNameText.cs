using System.Security.Claims;

namespace Meshmakers.Octo.Backend.IdentityServices.Services;

/// <summary>
///     The caller's name of a REST request for log lines and audit events: the user name, else the client id, else
///     <c>unknown</c>. Never the subject (<c>sub</c>, AB#10636) and never a token.
/// </summary>
public static class CallerNameText
{
    /// <summary>The value when the token carries neither a user name nor a client id.</summary>
    public const string Unknown = "unknown";

    /// <summary>User name (<c>Identity.Name</c>, <c>preferred_username</c>) or client id (<c>client_id</c>) of the caller.</summary>
    public static string From(ClaimsPrincipal? user)
    {
        return NonEmpty(user?.Identity?.Name) ?? NonEmpty(user?.FindFirst("preferred_username")?.Value) ??
            NonEmpty(user?.FindFirst("client_id")?.Value) ?? Unknown;
    }

    private static string? NonEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;
}
