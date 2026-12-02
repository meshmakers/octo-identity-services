namespace IdentityServerPersistence.Services.DynamicClientRegistration;

/// <summary>
///     Loopback redirect URI rules for dynamically registered native clients (RFC 8252 §7.3): a native app
///     listens on an ephemeral port chosen at each launch, so the authorization server must accept any port
///     on a registered loopback redirect URI. Scheme, host, path and query still have to match exactly.
/// </summary>
public static class LoopbackRedirectUri
{
    /// <summary>
    ///     True for an absolute <c>http</c> URI on a loopback host (127.0.0.1, [::1], localhost).
    /// </summary>
    public static bool IsLoopbackHttp(string? uri) => TryParse(uri, out _);

    /// <summary>
    ///     The URI without its port, used to compare loopback redirect URIs port-agnostically. <c>null</c> for
    ///     anything that is not a plain loopback <c>http</c> URI (user info or a fragment also disqualify it).
    /// </summary>
    public static string? PortlessKey(string? uri)
    {
        if (!TryParse(uri, out var parsed) || parsed.UserInfo.Length > 0 || parsed.Fragment.Length > 0)
        {
            return null;
        }

        return string.Concat(parsed.Scheme, "://", parsed.Host.ToLowerInvariant(), parsed.PathAndQuery);
    }

    /// <summary>
    ///     True when <paramref name="presented" /> equals <paramref name="registered" /> except for the port, and
    ///     both are loopback <c>http</c> URIs.
    /// </summary>
    public static bool MatchesIgnoringPort(string? registered, string? presented)
    {
        var registeredKey = PortlessKey(registered);
        return registeredKey != null && string.Equals(registeredKey, PortlessKey(presented), StringComparison.Ordinal);
    }

    private static bool TryParse(string? uri, out Uri parsed)
    {
        if (Uri.TryCreate(uri, UriKind.Absolute, out var candidate) &&
            candidate.Scheme == Uri.UriSchemeHttp &&
            candidate.IsLoopback)
        {
            parsed = candidate;
            return true;
        }

        parsed = null!;
        return false;
    }
}
