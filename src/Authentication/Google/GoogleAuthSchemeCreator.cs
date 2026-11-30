using Meshmakers.Octo.Backend.Authentication.DynamicAuth;
using Meshmakers.Octo.Backend.Authentication.Secrets;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Google;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace Meshmakers.Octo.Backend.Authentication.Google;

internal class GoogleAuthSchemeCreator : IAuthSchemeCreator<RtGoogleIdentityProvider>
{
    private readonly IDynamicAuthOptionsBuilder<GoogleOptions> _googleAuthOptionsBuilder;
    private readonly IIdentityProviderSecretReader _secretReader;

    /// <summary>
    ///     c'tor
    /// </summary>
    /// <param name="googleAuthOptionsBuilder">Authentication builder for Google</param>
    /// <param name="secretReader">Reads the counted plaintext of the provider's client secret (AB#5540)</param>
    public GoogleAuthSchemeCreator(IDynamicAuthOptionsBuilder<GoogleOptions> googleAuthOptionsBuilder,
        IIdentityProviderSecretReader secretReader)
    {
        _secretReader = secretReader;
        _googleAuthOptionsBuilder = googleAuthOptionsBuilder;
    }


    public AuthenticationScheme Create(RtGoogleIdentityProvider identityProvider, string? schemeNameOverride = null,
        string? tenantId = null)
    {
        var schemeName = schemeNameOverride ?? identityProvider.Name;
        var options = _googleAuthOptionsBuilder.CreateOptions(schemeName);
        options.ClientId = identityProvider.ClientId;
        // Secret value type (AB#5540): decrypted on demand, counted, never logged.
        options.ClientSecret = _secretReader.GetClientSecret(identityProvider, tenantId) ?? string.Empty;
        // Sign in to our external cookie scheme (OctoAuthSchemes.ExternalCookieScheme) so ExternalLoginCallback can read it
        options.SignInScheme = OctoAuthSchemes.ExternalCookieScheme;
        // Route remote-login failures (wrong secret, user cancelled) to the SPA error page.
        options.Events.OnRemoteFailure = ExternalAuthFailureHandler.HandleRemoteFailureAsync;
        // AB#10232: Google's userinfo endpoint sends email_verified, which the default claim actions drop. Map it, so the
        // login can tell a verified address (e-mail domain group rules apply) from an unverified one (they do not).
        options.ClaimActions.MapJsonKey("email_verified", "email_verified");

        var displayName = identityProvider.DisplayName ?? identityProvider.Name;
        return new AuthenticationScheme(schemeName, displayName, typeof(GoogleHandler));
    }
}