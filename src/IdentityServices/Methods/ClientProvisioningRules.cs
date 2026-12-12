using IdentityServerPersistence;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.Communication.Contracts;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Methods;
using Meshmakers.Octo.Services.Methods;
using Meshmakers.Octo.Services.Methods.Authorization;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace Meshmakers.Octo.Backend.IdentityServices.Methods;

/// <summary>
///     Options of the client provisioning path (section <c>Identity:ClientProvisioning</c>, System.Identity 3.10.0).
///     Environment variable form: <c>OCTO_Identity__ClientProvisioning__AllowedClientIdPrefixes__0=agent-host-</c>.
/// </summary>
public sealed class ClientProvisioningOptions
{
    /// <summary>Configuration section.</summary>
    public const string SectionName = "Identity:ClientProvisioning";

    /// <summary>
    ///     The client id prefixes a holder of <c>ClientProvisioning</c> may create, update and delete clients under (e.g.
    ///     <c>agent-host-</c>). Empty (the default) means the role admits nothing: provisioning is off until an operator
    ///     names a prefix. A prefix shorter than <see cref="ClientProvisioningRules.MinimumPrefixLength" /> characters or one
    ///     that covers a reserved client id family (<c>xt_</c>, <c>octo-</c>) is ignored.
    /// </summary>
    public List<string> AllowedClientIdPrefixes { get; set; } = [];

    /// <summary>
    ///     The role names a holder of <c>ClientProvisioning</c> may assign to a client it provisioned itself with
    ///     <c>Client.AddRole</c> (AB#10818, decision F5a; e.g. <c>AgentSessionReporter</c>). Empty (the default) means the
    ///     provisioner assigns no role at all (fail-closed). A name of a platform role (<c>System.Identity.Bootstrap</c>, e.g.
    ///     <c>TenantManagement</c> or <c>ClientProvisioning</c>) is ignored. Environment variable form:
    ///     <c>OCTO_Identity__ClientProvisioning__AllowedRoleNames__0=AgentSessionReporter</c>.
    /// </summary>
    public List<string> AllowedRoleNames { get; set; } = [];
}

/// <summary>Values of the <c>reason</c> parameter of a refused provisioning call (<c>METHOD_FORBIDDEN</c>).</summary>
internal static class ClientProvisioningReasons
{
    /// <summary>The caller is not a client-credentials token of its own (a user, an act token, no forwarded token).</summary>
    public const string ServiceTokenRequired = "provisioning-service-token-required";

    /// <summary>The client id does not start with a configured prefix (or no prefix is configured).</summary>
    public const string PrefixNotAllowed = "provisioning-prefix-not-allowed";

    /// <summary>The target client was not created by the calling service client.</summary>
    public const string NotOwner = "provisioning-not-owner";

    /// <summary>
    ///     The role is not on the configured allow list (<see cref="ClientProvisioningOptions.AllowedRoleNames" />), the list
    ///     is empty, or the name is carried by more than one role or by a platform role (AB#10818).
    /// </summary>
    public const string RoleNotAllowed = "provisioning-role-not-allowed";
}

/// <summary>
///     The rules of the client provisioning path: a service client holding <c>ClientProvisioning</c> (and none of the
///     tenant administration roles) creates, updates and deletes only clients it created itself, whose client id starts
///     with a configured prefix, as confidential <c>client_credentials</c> clients without URIs, offline access or
///     child-tenant mirrors. Group membership, impersonation edges, the mirror methods, <c>Client.SetRoles</c> and
///     <c>Client.RemoveRole</c> are not admitted for the role.
/// </summary>
/// <remarks>
///     <b>Roles (AB#10818, decision F5a; narrows the AB#10092 rule "a provisioned client never gets a role").</b> The one
///     exception is <c>Client.AddRole</c>: the provisioner may assign a role to a client <b>it provisioned itself</b>, and
///     only a role named on <see cref="ClientProvisioningOptions.AllowedRoleNames" /> (content: <c>AgentSessionReporter</c>
///     only). An empty or missing list assigns nothing (fail-closed); a platform role name on the list is ignored. The name
///     is checked against the list before any role is read: because the provisioner cannot read roles under Enforce, the
///     role entity of an allowed name is looked up without the caller's data permission (<see cref="IProvisioningRoleLookup" />),
///     and only that role is read and assigned. Nothing else is admitted; the grant stays in identity (auditable, deleting
///     the client removes it).
/// </remarks>
internal static class ClientProvisioningRules
{
    /// <summary>The shortest prefix that counts; a shorter one would cover too many client ids.</summary>
    public const int MinimumPrefixLength = 3;

    /// <summary>Client id families a prefix must never cover (cross-tenant shadow clients, platform clients).</summary>
    private static readonly string[] ReservedPrefixes = ["xt_", "octo-"];

    /// <summary>The only grant type a provisioned client may have.</summary>
    public const string ClientCredentialsGrantType = "client_credentials";

    /// <summary>The only scope a provisioned client may request besides the octo default scopes.</summary>
    public static readonly IReadOnlyList<string> AllowedExtraScopes = [CommonConstants.OctoApiFullAccess];

    /// <summary>
    ///     <c>true</c> when the validated principal takes the provisioning path: scope <c>octo_api</c> and role
    ///     <c>ClientProvisioning</c>, but none of the tenant administration roles (an administrator keeps the administrator
    ///     path and its rules).
    /// </summary>
    public static bool IsProvisioner(CkMethodPrincipal? principal) =>
        principal != null &&
        !IdentityMethodCallerRules.IsTenantAdministrator(principal) &&
        principal.Scopes.Contains(CommonConstants.OctoApiFullAccess, StringComparer.Ordinal) &&
        principal.Roles.Contains(IdentityServiceConstants.ClientProvisioningRole, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    ///     The caller rule of the provisioning path: a client-credentials principal (no <c>sub</c>) whose forwarded access
    ///     token carries no <c>act</c> claim (no impersonation, service-account or agent exchange token) and names the same
    ///     <c>client_id</c>. A call without a forwarded token is refused: only the token tells an exchange apart.
    /// </summary>
    public static CkMethodFailure? CheckCaller(IdentityMethodCall call)
    {
        var principal = call.Principal;
        if (!principal.IsServiceToken || !IsOwnServiceToken(call.CallerAccessToken, principal.ClientId!))
        {
            return Forbidden(call, ClientProvisioningReasons.ServiceTokenRequired);
        }

        return null;
    }

    /// <summary>
    ///     <c>true</c> when <paramref name="accessToken" /> is a JWT (already validated by the method host) without an
    ///     <c>act</c> claim whose <c>client_id</c> is <paramref name="clientId" /> and that has no <c>sub</c>.
    /// </summary>
    internal static bool IsOwnServiceToken(string? accessToken, string clientId)
    {
        if (string.IsNullOrWhiteSpace(accessToken))
        {
            return false;
        }

        JsonWebToken token;
        try
        {
            token = new JsonWebToken(accessToken);
        }
        catch (ArgumentException)
        {
            return false;
        }

        return !token.TryGetPayloadValue<object>("act", out _) &&
               !token.TryGetPayloadValue<object>("sub", out _) &&
               token.TryGetPayloadValue<string>("client_id", out var tokenClientId) &&
               string.Equals(tokenClientId, clientId, StringComparison.Ordinal);
    }

    /// <summary>The configured prefixes that count (long enough, not covering a reserved family).</summary>
    public static IReadOnlyList<string> EffectivePrefixes(ClientProvisioningOptions options) =>
        options.AllowedClientIdPrefixes
            .Where(p => !string.IsNullOrWhiteSpace(p) && p.Trim().Length >= MinimumPrefixLength)
            .Select(p => p.Trim())
            .Where(p => !ReservedPrefixes.Any(r =>
                p.StartsWith(r, StringComparison.OrdinalIgnoreCase) || r.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
            .ToList();

    /// <summary><c>true</c> when <paramref name="clientId" /> starts with an effective prefix and is longer than it.</summary>
    public static bool IsAllowedClientId(string? clientId, ClientProvisioningOptions options) =>
        !string.IsNullOrEmpty(clientId) &&
        EffectivePrefixes(options).Any(p => clientId.Length > p.Length && clientId.StartsWith(p, StringComparison.Ordinal));

    /// <summary>
    ///     The role names of <see cref="ClientProvisioningOptions.AllowedRoleNames" /> that count: trimmed, not empty and not
    ///     the name of a platform role (the catalog answers every name as a platform role when it cannot read the seed, so the
    ///     list is then empty: fail-closed).
    /// </summary>
    public static IReadOnlyList<string> EffectiveRoleNames(ClientProvisioningOptions options,
        IPlatformRoleCatalog platformRoles) =>
        options.AllowedRoleNames
            .Where(n => !string.IsNullOrWhiteSpace(n))
            .Select(n => n.Trim())
            .Where(n => !platformRoles.IsPlatformRoleName(n))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    /// <summary>
    ///     The allow-list entry <paramref name="roleName" /> names (case-insensitive, trimmed), or <c>null</c> when the name
    ///     is not on the effective list. Checked before any role is read.
    /// </summary>
    public static string? AllowedRoleName(string? roleName, ClientProvisioningOptions options,
        IPlatformRoleCatalog platformRoles)
    {
        if (string.IsNullOrWhiteSpace(roleName))
        {
            return null;
        }

        var trimmed = roleName.Trim();
        return EffectiveRoleNames(options, platformRoles)
            .FirstOrDefault(n => string.Equals(n, trimmed, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    ///     The rules of <c>Client.AddRole</c> on the provisioning path, before anything about roles is read: the caller is its
    ///     own service token, the client carries an allowed prefix and was provisioned by the caller, and the role name is on
    ///     the allow list. <c>null</c> when the call may go on; the allowed name is returned in
    ///     <paramref name="allowedRoleName" />.
    /// </summary>
    public static CkMethodFailure? CheckRoleAssignment(IdentityMethodCall call, RtClient client, string? roleName,
        out string? allowedRoleName)
    {
        allowedRoleName = null;
        if (CheckCaller(call) is { } callerDenied)
        {
            return callerDenied;
        }

        if (CheckOwnedClient(call, client) is { } notOwned)
        {
            return notOwned;
        }

        var options = call.Services.GetRequiredService<IOptionsMonitor<ClientProvisioningOptions>>().CurrentValue;
        allowedRoleName = AllowedRoleName(roleName, options, call.Services.GetRequiredService<IPlatformRoleCatalog>());
        return allowedRoleName == null ? Forbidden(call, ClientProvisioningReasons.RoleNotAllowed) : null;
    }

    /// <summary>The refusal of a role the provisioner may not assign.</summary>
    public static CkMethodFailure RoleNotAllowed(IdentityMethodCall call) =>
        Forbidden(call, ClientProvisioningReasons.RoleNotAllowed);

    /// <summary>
    ///     The prefix and ownership rule on an existing client: its client id carries an allowed prefix and its owner is the
    ///     caller. <c>null</c> when the caller may change it.
    /// </summary>
    public static CkMethodFailure? CheckOwnedClient(IdentityMethodCall call, RtClient client)
    {
        var options = call.Services.GetRequiredService<IOptionsMonitor<ClientProvisioningOptions>>().CurrentValue;
        if (!IsAllowedClientId(client.ClientId, options))
        {
            return Forbidden(call, ClientProvisioningReasons.PrefixNotAllowed);
        }

        return IsOwnedBy(client, call.Principal) ? null : Forbidden(call, ClientProvisioningReasons.NotOwner);
    }

    /// <summary><c>true</c> when the client records <paramref name="principal" />'s client id as its owner.</summary>
    public static bool IsOwnedBy(RtClient client, CkMethodPrincipal principal) =>
        !string.IsNullOrEmpty(client.ProvisionedByClientId) &&
        string.Equals(client.ProvisionedByClientId, principal.ClientId, StringComparison.Ordinal);

    /// <summary>
    ///     The change a provisioning caller may make: no rename, only <c>client_credentials</c>, only <c>octo_api</c> beside
    ///     the octo default scopes, no URIs, no offline access, no public client, no child-tenant mirrors. <c>null</c> when the
    ///     change is allowed; else <c>METHOD_VALIDATION_FAILED</c> naming the parameter.
    /// </summary>
    public static CkMethodFailure? CheckChange(ClientChange change, string? currentClientId)
    {
        if (currentClientId != null && !string.IsNullOrEmpty(change.ClientId) &&
            !string.Equals(change.ClientId, currentClientId, StringComparison.Ordinal))
        {
            return Invalid("clientId", "rename-not-allowed");
        }

        if (change.AllowedGrantTypes != null &&
            change.AllowedGrantTypes.Any(g => !string.Equals(g, ClientCredentialsGrantType, StringComparison.Ordinal)))
        {
            return Invalid("allowedGrantTypes", "only-client-credentials");
        }

        if (change.AllowedScopes != null && change.AllowedScopes.Any(s =>
                !AllowedExtraScopes.Contains(s, StringComparer.Ordinal) &&
                !CommonConstants.OctoDefaultScopes.Contains(s, StringComparer.Ordinal)))
        {
            return Invalid("allowedScopes", "not-allowed");
        }

        if (change.RedirectUris is { Count: > 0 })
        {
            return Invalid("redirectUris", "not-allowed");
        }

        if (change.PostLogoutRedirectUris is { Count: > 0 })
        {
            return Invalid("postLogoutRedirectUris", "not-allowed");
        }

        if (change.AllowedCorsOrigins is { Count: > 0 })
        {
            return Invalid("allowedCorsOrigins", "not-allowed");
        }

        if (!string.IsNullOrEmpty(change.ClientUri))
        {
            return Invalid("clientUri", "not-allowed");
        }

        if (!string.IsNullOrEmpty(change.FrontChannelLogoutUri) || change.FrontChannelLogoutSessionRequired == true)
        {
            return Invalid("frontChannelLogoutUri", "not-allowed");
        }

        if (!string.IsNullOrEmpty(change.BackChannelLogoutUri) || change.BackChannelLogoutSessionRequired == true)
        {
            return Invalid("backChannelLogoutUri", "not-allowed");
        }

        if (change.AllowOfflineAccess == true)
        {
            return Invalid("allowOfflineAccess", "not-allowed");
        }

        if (change.RequireClientSecret == false)
        {
            return Invalid("requireClientSecret", "must-be-true");
        }

        if (change.AutoProvisionInChildTenants == true)
        {
            return Invalid("autoProvisionInChildTenants", "not-allowed");
        }

        return null;
    }

    /// <summary>
    ///     The shape a client of the provisioning path is created with: confidential <c>client_credentials</c> only, no PKCE,
    ///     no browser tokens, no offline access, no mirrors (URIs are refused by <see cref="CheckChange" />).
    /// </summary>
    public static void ApplyProvisionedShape(RtClient client)
    {
        client.RequireClientSecret = true;
        client.RequirePkce = false;
        client.AllowAccessTokensViaBrowser = false;
        client.AllowOfflineAccess = false;
        client.AutoProvisionInChildTenants = false;
        client.AllowedGrantTypes = new AttributeStringValueList([ClientCredentialsGrantType]);
    }

    private static CkMethodFailure Forbidden(IdentityMethodCall call, string reason)
    {
        call.Details["reason"] = reason;
        return new CkMethodFailure(CkMethodErrorCodes.MethodForbidden,
            new Dictionary<string, string> { ["reason"] = reason });
    }

    private static CkMethodFailure Invalid(string parameter, string reason) =>
        CkMethodOutcome.ValidationFailed(parameter, reason).Failure!;
}
