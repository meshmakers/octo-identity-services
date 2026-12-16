using System.Security.Claims;
using IdentityServerPersistence.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace IdentityServerPersistence.SystemStores;

/// <summary>
///     Keeps every authentication method and the cross-tenant binding of a session when it is signed in again after a change of the user (a removed
///     external login, 2FA turned off). The base implementation keeps only the first <c>amr</c> value, so a session with
///     both <c>amr=cross_tenant</c> and <c>amr=mfa</c> lost one of them.
/// </summary>
public class OctoSignInManager(
    UserManager<RtUser> userManager,
    IHttpContextAccessor contextAccessor,
    IUserClaimsPrincipalFactory<RtUser> claimsFactory,
    IOptions<IdentityOptions> optionsAccessor,
    ILogger<SignInManager<RtUser>> logger,
    IAuthenticationSchemeProvider schemes,
    IUserConfirmation<RtUser> confirmation)
    : SignInManager<RtUser>(userManager, contextAccessor, claimsFactory, optionsAccessor, logger, schemes, confirmation)
{
    public override async Task RefreshSignInAsync(RtUser user)
    {
        ArgumentNullException.ThrowIfNull(user);
        var authentication = await Context.AuthenticateAsync(AuthenticationScheme).ConfigureAwait(false);
        var sessionPrincipal = authentication.Succeeded ? authentication.Principal : null;
        var sessionUserId = sessionPrincipal == null ? null : UserManager.GetUserId(sessionPrincipal);
        var refreshedUserId = await UserManager.GetUserIdAsync(user).ConfigureAwait(false);
        if (sessionPrincipal == null || sessionUserId == null ||
            !string.Equals(sessionUserId, refreshedUserId, StringComparison.Ordinal))
        {
            await base.RefreshSignInAsync(user).ConfigureAwait(false);
            return;
        }

        var sessionAuthenticationMethods = sessionPrincipal.Claims
            .Where(IsAuthenticationMethod)
            .Select(claim => new Claim(claim.Type, claim.Value, claim.ValueType))
            .ToList();
        await SignInWithClaimsAsync(user, authentication.Properties, sessionAuthenticationMethods).ConfigureAwait(false);
    }

    private static bool IsAuthenticationMethod(Claim claim)
        => claim.Type == ClaimTypes.AuthenticationMethod ||
           claim.Type == SecondFactorEvidence.AuthenticationMethodClaimType ||
           CrossTenantBinding.IsBindingClaimType(claim.Type);
}
