using Meshmakers.Octo.Runtime.Contracts;
using IdentityServerPersistence.Configuration.Options;
using Meshmakers.Common.Shared;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace Meshmakers.Octo.Backend.IdentityServices.Configuration;

// ReSharper disable once ClassNeverInstantiated.Global
internal class ConfigureJwtBearerOptions : IConfigureNamedOptions<JwtBearerOptions>
{
    private static readonly string[] KnownAuthorizationSchemes =
        ["Bearer", "Basic", "DPoP", "Digest", "Negotiate", "NTLM"];

    private readonly IOptions<OctoIdentityServicesOptions> _octoIdentityOptions;
    private readonly IWebHostEnvironment _environment;

    public ConfigureJwtBearerOptions(IOptions<OctoIdentityServicesOptions> octoIdentityOptions, IWebHostEnvironment environment)
    {
        _octoIdentityOptions = octoIdentityOptions;
        _environment = environment;
    }


    public void Configure(JwtBearerOptions options)
    {
        Configure(Options.DefaultName, options);
    }

    public void Configure(string? name, JwtBearerOptions options)
    {
        var authorityUrl = _octoIdentityOptions.Value.AuthorityUrl.EnsureEndsWith("/");
        options.Authority = authorityUrl;

        // Explicitly set the valid issuer so token validation does not depend on fetching
        // the OIDC discovery document. This prevents IDX10204 errors during startup when
        // the identity service cannot yet reach its own discovery endpoint.
        options.TokenValidationParameters.ValidIssuer = authorityUrl;

        // AB#9017: label the validated identity "Bearer". TenantAuthorizationMiddleware (octo-common-services) only checks
        // a principal whose Identity.AuthenticationType is "Bearer" (that keeps cookie principals out); the JWT handler
        // otherwise leaves the framework default "AuthenticationTypes.Federation", which made the tenant check of
        // identity's own API (route tenant vs. tenant_id, and the tenant_gen check of AB#8999) a silent no-op for every
        // bearer request. Same setting as octo-mcp-service.
        options.TokenValidationParameters.AuthenticationType = JwtBearerDefaults.AuthenticationScheme;

        // Disable inbound claim mapping so JWT claim types (sub, name, preferred_username,
        // tenant_id, etc.) are preserved as-is instead of being remapped to long XML namespaces.
        // This is required for controllers that read IdentityModel JwtClaimTypes from the token.
        options.MapInboundClaims = false;

        // In development, disable HTTPS metadata requirement for self-signed certificates
        if (_environment.IsDevelopment())
        {
            options.RequireHttpsMetadata = false;
            options.BackchannelHttpHandler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
            };
        }

        // Add detailed logging for debugging authentication issues
        options.Events = new JwtBearerEvents
        {
            OnAuthenticationFailed = context =>
            {
                var logger = context.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>()
                    .CreateLogger<ConfigureJwtBearerOptions>();
                logger.LogError(context.Exception, "JWT Authentication failed: {Message}", context.Exception.Message);
                return Task.CompletedTask;
            },
            OnMessageReceived = context =>
            {
                var logger = context.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>()
                    .CreateLogger<ConfigureJwtBearerOptions>();
                var hasAuthorizationHeader = context.Request.Headers.ContainsKey(HeaderNames.Authorization);
                var authorizationScheme = AuthorizationSchemeName(context.Request.Headers.Authorization.ToString());
                logger.LogDebug(
                    "JWT OnMessageReceived - Authorization header present: {HasAuthorizationHeader}, scheme: {AuthorizationScheme}",
                    hasAuthorizationHeader, authorizationScheme);
                return Task.CompletedTask;
            },
            OnTokenValidated = context =>
            {
                var logger = context.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>()
                    .CreateLogger<ConfigureJwtBearerOptions>();
                logger.LogDebug("JWT Token validated successfully for client '{ClientId}'",
                    RtLoggableCaller.ClientName(RtLoggableCaller.ClientIdFrom(context.Principal)));
                return Task.CompletedTask;
            }
        };
    }

    /// <summary>
    ///     The scheme name of an Authorization header value, taken only from a fixed list, so no part of the credential
    ///     can reach a log line: <c>none</c> without a value, <c>unrecognized</c> for any other value.
    /// </summary>
    internal static string AuthorizationSchemeName(string authorizationHeaderValue)
    {
        if (string.IsNullOrWhiteSpace(authorizationHeaderValue))
        {
            return "none";
        }

        var schemeEnd = authorizationHeaderValue.IndexOf(' ');
        if (schemeEnd <= 0)
        {
            return "unrecognized";
        }

        var schemeCandidate = authorizationHeaderValue[..schemeEnd];
        var knownScheme = KnownAuthorizationSchemes.FirstOrDefault(scheme =>
            string.Equals(scheme, schemeCandidate, StringComparison.OrdinalIgnoreCase));
        return knownScheme ?? "unrecognized";
    }
}