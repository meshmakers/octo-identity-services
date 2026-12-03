using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace IdentityServices.IntegrationTests.Infrastructure;

public class TestAuthHandlerOptions : AuthenticationSchemeOptions
{
    public string DefaultUserId { get; set; } = "test-user-id";
    public string DefaultUserName { get; set; } = "Test User";
    public string DefaultEmail { get; set; } = "test@example.com";
    public IEnumerable<string> Scopes { get; set; } = new[] { "octo_api" };
    public IEnumerable<string> Roles { get; set; } = Array.Empty<string>();
}

/// <summary>
/// Roles of the default test caller: a tenant administrator, like a TenantOwners member. The tenant
/// REST API requires them since AB#5859; tests of the role gate pass their own roles per request.
/// </summary>
public static class TestAuthDefaults
{
    public static readonly IReadOnlyList<string> AdministratorRoles =
        ["UserManagement", "TenantManagement", "AdminPanelManagement"];
}

public class TestAuthHandler : AuthenticationHandler<TestAuthHandlerOptions>
{
    public const string SchemeName = "TestScheme";

    // Custom headers that can be used to override default values per-request
    public const string UserIdHeader = "X-Test-UserId";
    public const string UserNameHeader = "X-Test-UserName";
    public const string EmailHeader = "X-Test-Email";
    public const string RoleHeader = "X-Test-Role";
    public const string ScopeHeader = "X-Test-Scope";

    // AB#5859: "true" = a token without any role claim (default roles are not applied).
    public const string NoRolesHeader = "X-Test-NoRoles";

    // AB#5859: simulates a client-credentials token of the given client id (no "sub", "client_id" set).
    public const string ClientCredentialsHeader = "X-Test-ClientCredentials";

    // AB#7958: "true" = the raw claim shape of an octo-cli (device code) user access token: "sub",
    // "preferred_username", "email", "client_id" and a "jti" — nothing that maps to Identity.Name.
    public const string CliUserTokenHeader = "X-Test-CliUserToken";
    public const string CliClientId = "octo-cli";

    // AB#5859: overrides the tenant_id claim (default: the route tenant) to simulate a foreign-tenant token.
    public const string TenantIdHeader = "X-Test-TenantId";

    // AB#7044: one "allowed_tenants" claim per header value (the shape of a real user access token).
    public const string AllowedTenantsHeader = "X-Test-AllowedTenants";

    // AB#7044: "true" = the principal's authentication type is "Bearer", like a validated JWT. The tenant gate
    // (TenantAuthorizationMiddleware) only validates principals of that type, so without this opt-in a test
    // never reaches the gate. Off by default: existing tests keep their behaviour.
    public const string RealBearerPrincipalHeader = "X-Test-RealBearerPrincipal";

    // AB#10505: the value becomes an "act" claim (the actor of an impersonation or token exchange token).
    public const string ActorHeader = "X-Test-Actor";

    public TestAuthHandler(
        IOptionsMonitor<TestAuthHandlerOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder) : base(options, logger, encoder)
    {
    }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        // Check if the request has an Authorization header
        if (!Request.Headers.ContainsKey("Authorization"))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        // Read values from headers or fall back to defaults
        var userId = GetHeaderValue(UserIdHeader, Options.DefaultUserId);
        var userName = GetHeaderValue(UserNameHeader, Options.DefaultUserName);
        var email = GetHeaderValue(EmailHeader, Options.DefaultEmail);

        var clientCredentialsClientId = GetHeaderValue(ClientCredentialsHeader, string.Empty);
        var claims = new List<Claim>();
        var cliUserToken = string.Equals(GetHeaderValue(CliUserTokenHeader, "false"), "true",
            StringComparison.OrdinalIgnoreCase);
        if (cliUserToken)
        {
            claims.Add(new Claim("sub", userId));
            claims.Add(new Claim("preferred_username", userName));
            claims.Add(new Claim("email", email));
            claims.Add(new Claim("client_id", CliClientId));
            claims.Add(new Claim("jti", Guid.NewGuid().ToString("N")));
        }
        else if (string.IsNullOrEmpty(clientCredentialsClientId))
        {
            claims.Add(new Claim(ClaimTypes.NameIdentifier, userId));
            claims.Add(new Claim(ClaimTypes.Name, userName));
            claims.Add(new Claim(ClaimTypes.Email, email));
            // IdentityServer uses "sub" claim for User.GetSubjectId()
            claims.Add(new Claim("sub", userId));
        }
        else
        {
            // A client-credentials token carries no subject — the platform recognizes service tokens
            // by the absence of "sub".
            claims.Add(new Claim("client_id", clientCredentialsClientId));
        }

        var actor = GetHeaderValue(ActorHeader, string.Empty);
        if (!string.IsNullOrEmpty(actor))
        {
            claims.Add(new Claim("act", actor));
        }

        // Add tenant_id claim from the route tenant so TenantAuthorizationMiddleware passes.
        // Extract the tenant ID from the first path segment (e.g., "/octosystem/v1/users" → "octosystem").
        var pathSegments = Request.Path.Value?.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var tenantIdOverride = GetHeaderValue(TenantIdHeader, string.Empty);
        if (!string.IsNullOrEmpty(tenantIdOverride))
        {
            claims.Add(new Claim("tenant_id", tenantIdOverride));
        }
        else if (pathSegments is { Length: > 0 })
        {
            claims.Add(new Claim("tenant_id", pathSegments[0]));
        }

        foreach (var allowedTenant in GetHeaderValues(AllowedTenantsHeader))
        {
            claims.Add(new Claim("allowed_tenants", allowedTenant));
        }

        // Add scopes from headers or defaults
        var scopes = GetHeaderValues(ScopeHeader);
        if (scopes.Any())
        {
            foreach (var scope in scopes)
            {
                claims.Add(new Claim("scope", scope));
            }
        }
        else
        {
            foreach (var scope in Options.Scopes)
            {
                claims.Add(new Claim("scope", scope));
            }
        }

        // Add roles from headers or defaults. Emitted as the raw JWT "role" claim — the shape the
        // identity service's own bearer handler sees (MapInboundClaims = false), so the role gate is
        // tested against real tokens, not against the mapped ClaimTypes.Role (AB#5859).
        var roles = GetHeaderValues(RoleHeader).ToList();
        var noRoles = string.Equals(GetHeaderValue(NoRolesHeader, "false"), "true", StringComparison.OrdinalIgnoreCase);
        if (!noRoles)
        {
            foreach (var role in roles.Count > 0 ? roles : Options.Roles)
            {
                claims.Add(new Claim("role", role));
            }
        }

        var realBearer = string.Equals(GetHeaderValue(RealBearerPrincipalHeader, "false"), "true",
            StringComparison.OrdinalIgnoreCase);
        var identity = new ClaimsIdentity(claims, realBearer ? "Bearer" : SchemeName);
        var principal = new ClaimsPrincipal(identity);
        var ticket = new AuthenticationTicket(principal, SchemeName);

        return Task.FromResult(AuthenticateResult.Success(ticket));
    }

    private string GetHeaderValue(string headerName, string defaultValue)
    {
        if (Request.Headers.TryGetValue(headerName, out var values) && values.Count > 0)
        {
            return values.First() ?? defaultValue;
        }
        return defaultValue;
    }

    private IEnumerable<string> GetHeaderValues(string headerName)
    {
        if (Request.Headers.TryGetValue(headerName, out var values))
        {
            return values.Where(v => !string.IsNullOrEmpty(v)).Cast<string>();
        }
        return Enumerable.Empty<string>();
    }
}
