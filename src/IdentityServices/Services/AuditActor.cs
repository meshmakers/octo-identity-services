using System.Security.Claims;
using Meshmakers.Octo.Runtime.Contracts;
using OpenIddictAbstractions = global::OpenIddict.Abstractions;

namespace Meshmakers.Octo.Backend.IdentityServices.Services;

/// <summary>
///     The caller of an audited administrative action, read from the access token claims (AB#7958).
/// </summary>
/// <remarks>
///     The identity service's bearer handler keeps the raw JWT claim names (<c>MapInboundClaims = false</c>), so the
///     octo-cli token carries <c>sub</c> and <c>preferred_username</c> but nothing that maps to
///     <see cref="ClaimsIdentity.Name" /> — <c>User.Identity.Name</c> alone logged <c>(unknown)</c>. Only these four
///     values are read; no other claim value, token or cookie ever reaches an audit line.
/// </remarks>
/// <param name="Subject">The <c>sub</c> claim (for a client-credentials token: the client id).</param>
/// <param name="UserName"><c>preferred_username</c>, else <c>name</c>, else the identity name; <c>null</c> for a client.</param>
/// <param name="ClientId">
///     The token's client by the shared rule of every service log line
///     (<see cref="RtLoggableCaller.ClientIdFrom" />: only <c>client_id</c>, never <c>azp</c> or <c>sub</c>; a value
///     outside the allow-list counts as absent).
/// </param>
/// <param name="TenantId">The caller's <c>tenant_id</c> claim.</param>
public sealed record AuditActor(string? Subject, string? UserName, string? ClientId, string? TenantId)
{
    private const string TenantIdClaimType = "tenant_id";
    private const string Unknown = "(unknown)";

    /// <summary>No caller information (e.g. an internal call).</summary>
    public static AuditActor Anonymous { get; } = new(null, null, null, null);

    /// <summary>Reads the caller from <paramref name="principal" />.</summary>
    public static AuditActor FromPrincipal(ClaimsPrincipal? principal)
    {
        if (principal == null)
        {
            return Anonymous;
        }

        return new AuditActor(
            Value(principal, OpenIddictAbstractions.OpenIddictConstants.Claims.Subject),
            Value(principal, OpenIddictAbstractions.OpenIddictConstants.Claims.PreferredUsername)
            ?? Value(principal, OpenIddictAbstractions.OpenIddictConstants.Claims.Name)
            ?? Blank(principal.Identity?.Name),
            RtLoggableCaller.ClientIdFrom(principal),
            Value(principal, TenantIdClaimType));
    }

    /// <summary>
    ///     Who acted, for the audit line: the user name, for a client-credentials caller (no user) the client;
    ///     <c>(unknown)</c> when the token carries neither. Never the subject (<c>sub</c>): a service log line
    ///     does not name it.
    /// </summary>
    public string Actor => UserName
                           ?? (RtLoggableCaller.ClientIdOrNull(ClientId) is { } client ? $"client {client}" : null)
                           ?? Unknown;

    /// <summary>
    ///     The client id for the audit line, with the shared rule of every service log line
    ///     (<see cref="RtLoggableCaller.ClientName" />): <c>none</c> when absent or not loggable.
    /// </summary>
    public string ClientIdOrNone => RtLoggableCaller.ClientName(ClientId);

    /// <summary>The caller's tenant for the audit line (sanitized, <c>none</c> when absent).</summary>
    public string TenantIdOrNone => RtLoggableCaller.Name(TenantId);

    private static string? Value(ClaimsPrincipal principal, string type) => Blank(principal.FindFirst(type)?.Value);

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
