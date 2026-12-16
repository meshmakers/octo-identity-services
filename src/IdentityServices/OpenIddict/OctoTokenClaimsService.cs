using System.Security.Claims;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Meshmakers.Octo.Backend.IdentityServices.OpenIddict;

/// <summary>
///     Builds the token claims for OpenIddict-issued principals with exact parity to the claims
///     the pre-migration <c>UserProfileService</c> and <c>ClientCredentialsRoleTokenValidator</c>
///     produced (AB#4990). The golden baseline in
///     <c>tests/IdentityServices.IntegrationTests/GoldenFiles</c> pins the resulting token shapes:
///     <list type="bullet">
///         <item>User access tokens: <c>sub</c>, <c>tenant_id</c>, <c>allowed_tenants</c> (multi),
///             <c>home_tenant_id</c> (cross-tenant shadow users), effective <c>role</c> claims.</item>
///         <item><c>client_credentials</c> access tokens: unprefixed effective <c>role</c> claims
///             resolved from the client's AssignedRole associations + group memberships (AB#4183);
///             no tenant/session claims.</item>
///         <item><c>aud</c>: the API resources whose scopes were granted — resource-service
///             JwtBearer validation depends on these exact audience values.</item>
///         <item>Profile claims (name, email, family/given name) are NOT destined into tokens —
///             they are served by the userinfo endpoint.</item>
///     </list>
/// </summary>
public interface IOctoTokenClaimsService
{
    /// <summary>
    ///     Adds the Octo user token claims (subject, roles, tenant claims) to
    ///     <paramref name="identity" />. Session claims (<c>amr</c>, <c>idp</c>, <c>auth_time</c>,
    ///     <c>sid</c>) are the caller's responsibility — they originate from the cookie ticket.
    /// </summary>
    /// <param name="identity">The identity of the token.</param>
    /// <param name="user">The signed-in user.</param>
    /// <param name="loginTenantId">The tenant the token is issued for.</param>
    /// <param name="sessionClaims">
    ///     The claims of the session or subject token. A shadow user gets <c>home_tenant_id</c> and the tenants of its
    ///     name chain in <c>allowed_tenants</c> only when they carry a verified cross-tenant binding.
    /// </param>
    Task PopulateUserClaimsAsync(ClaimsIdentity identity, RtUser user, string loginTenantId,
        IEnumerable<Claim>? sessionClaims);

    /// <summary>
    ///     Adds the effective role claims of a machine-to-machine client to
    ///     <paramref name="identity" /> (unprefixed, same shape as user tokens — AB#4183).
    /// </summary>
    Task PopulateClientClaimsAsync(ClaimsIdentity identity, RtClient client);

    /// <summary>
    ///     Resolves the <c>aud</c> values for the granted scopes: the names of all enabled API
    ///     resources that carry at least one of the scopes.
    /// </summary>
    Task<IReadOnlyCollection<string>> ResolveAudiencesAsync(IEnumerable<string> scopes);
}

internal class OctoTokenClaimsService(
    IAllowedTenantsResolver allowedTenantsResolver,
    ICrossTenantShadowUserChainResolver shadowUserChainResolver,
    IClientRoleStore clientRoleStore,
    IOctoResourceStore resourceStore,
    ICrossTenantBindingVerifier bindingVerifier,
    ICrossTenantUserProvisioningService crossTenantUserProvisioningService) : IOctoTokenClaimsService
{
    public async Task PopulateUserClaimsAsync(ClaimsIdentity identity, RtUser user, string loginTenantId,
        IEnumerable<Claim>? sessionClaims)
    {
        identity.SetClaim(Claims.Subject, user.RtId.ToString());

        // Profile claims. Destinations decide per client whether
        // they reach the id_token (AlwaysIncludeUserClaimsInIdToken) — they never enter access
        // tokens (golden-pinned).
        if (!string.IsNullOrEmpty(user.UserName))
        {
            identity.SetClaim(Claims.Name, user.UserName);
            identity.SetClaim(Claims.PreferredUsername, user.UserName);
        }

        if (!string.IsNullOrEmpty(user.Email))
        {
            identity.SetClaim(Claims.Email, user.Email);
        }

        if (!string.IsNullOrEmpty(user.LastName))
        {
            identity.SetClaim(Claims.FamilyName, user.LastName);
        }

        if (!string.IsNullOrEmpty(user.FirstName))
        {
            identity.SetClaim(Claims.GivenName, user.FirstName);
        }

        var isShadowUser = CrossTenantShadowUserName.IsShadowUserName(user.UserName);
        var verifiedBinding = isShadowUser
            ? await bindingVerifier.VerifyAsync(loginTenantId, user.RtId.ToString(), user.UserName, sessionClaims)
            : null;
        var isVerifiedShadowUser = verifiedBinding != null;

        foreach (var roleName in await crossTenantUserProvisioningService.GetRolesOfSessionUserAsync(user,
                     verifiedBinding))
        {
            identity.AddClaim(new Claim(Claims.Role, roleName));
        }

        if (!string.IsNullOrEmpty(loginTenantId))
        {
            // The SPA detects tenant mismatch via tenant_id; backend middleware authorizes the
            // route tenant against allowed_tenants (octo-common-services).
            identity.SetClaim(OctoClaimTypes.TenantId, loginTenantId);

            // A shadow user signed in without a verified crossing (password, external login, LDAP, delegation of
            // such a session) is no more than a user of the login tenant: its name proves nothing.
            var allowedTenants = isShadowUser && !isVerifiedShadowUser
                ? [loginTenantId]
                : await allowedTenantsResolver.ResolveAsync(loginTenantId, user);
            foreach (var tenantId in allowedTenants)
            {
                identity.AddClaim(new Claim(OctoClaimTypes.AllowedTenants, tenantId));
            }
        }

        // Cross-tenant shadow users (xt_{homeTenant}_{userName}) carry their home tenant (the nearest
        // source tier) so consumers can resolve the originating identity. The name is split against the
        // tenant registry (AB#5708) — tenant ids may contain '_'. When the prefix is ambiguous or names
        // no registered tenant the claim is omitted (fail closed): consumers then fall back to tenant_id,
        // i.e. treat the user as local to the login tenant, never as somebody else's identity.
        if (isVerifiedShadowUser)
        {
            var chain = await shadowUserChainResolver.GetSourceChainAsync(user.UserName);
            if (chain.Count > 0)
            {
                identity.SetClaim(OctoClaimTypes.HomeTenantId, chain[0].TenantId);
            }
        }
    }

    public async Task PopulateClientClaimsAsync(ClaimsIdentity identity, RtClient client)
    {
        foreach (var roleName in await clientRoleStore.GetEffectiveRoleNamesAsync(client.RtId))
        {
            identity.AddClaim(new Claim(Claims.Role, roleName));
        }
    }

    public async Task<IReadOnlyCollection<string>> ResolveAudiencesAsync(IEnumerable<string> scopes)
    {
        var scopeNames = scopes.Where(s => !string.IsNullOrWhiteSpace(s)).Distinct().ToList();
        if (scopeNames.Count == 0)
        {
            return [];
        }

        var apiResources = await resourceStore.FindRtApiResourcesByScopeNameAsync(scopeNames);
        return apiResources
            .Where(r => r.Enabled)
            .Select(r => r.Name)
            .Distinct(StringComparer.Ordinal)
            .ToList();
    }
}

/// <summary>Octo-specific claim type names (wire-contract, do not change).</summary>
public static class OctoClaimTypes
{
    public const string TenantId = "tenant_id";
    public const string AllowedTenants = "allowed_tenants";
    public const string HomeTenantId = "home_tenant_id";

    /// <summary>
    ///     Generation of the tenant in <see cref="TenantId" />: the <c>CreatedUtc</c> of its lifecycle record as Unix
    ///     milliseconds (decimal string). Access tokens only; stamped by <see cref="OctoTenantGenerationClaimHandler" />
    ///     (AB#8997).
    /// </summary>
    public const string TenantGeneration = "tenant_gen";

    /// <summary>
    ///     The generation of the tenant in <see cref="TenantId" /> read when a refresh token, authorization code or device
    ///     code was issued (AB#9017). A <b>private</b> claim of the stored grant principal only: it has no destination, so it
    ///     never reaches an access token, an id token or the userinfo response. Checked on redemption by
    ///     <c>TokenEndpointController</c> through <see cref="IGrantTenantGenerationGuard" />; stamped by
    ///     <see cref="OctoTenantGenerationClaimHandler" />.
    /// </summary>
    public const string GrantTenantGeneration = "octo_grant_tenant_gen";
}
