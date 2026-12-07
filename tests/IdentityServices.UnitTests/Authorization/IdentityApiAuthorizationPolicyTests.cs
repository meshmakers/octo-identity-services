using System.Reflection;
using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence;
using Meshmakers.Octo.Backend.IdentityServices.Authorization;
using Meshmakers.Octo.Backend.IdentityServices.TenantApi.v1.Controllers;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Configuration;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shared.TestUtilities.Fakes;
using Xunit;

namespace IdentityServices.UnitTests.Authorization;

/// <summary>
///     AB#5859: the tenant REST API policies combine the scope with a tenant role. Evaluated through the
///     real <see cref="IAuthorizationService" /> with the production policy registration and handler.
/// </summary>
public class IdentityApiAuthorizationPolicyTests
{
    private const string SystemTenantId = "octosystem";
    private const string CustomerTenantId = "customer";

    private static IAuthorizationService CreateAuthorizationService(
        IdentityApiRoleEnforcementMode mode = IdentityApiRoleEnforcementMode.Enforce,
        IdentityApiRoleEnforcementMode secretMode = IdentityApiRoleEnforcementMode.Enforce,
        ILogger<IdentityApiRoleAuthorizationHandler>? logger = null)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(Options.Create(new OctoSystemConfiguration { SystemTenantId = SystemTenantId }));
        var monitor = Substitute.For<IOptionsMonitor<IdentityApiAuthorizationOptions>>();
        monitor.CurrentValue.Returns(new IdentityApiAuthorizationOptions
            { RoleEnforcement = mode, SecretManagementRoleEnforcement = secretMode });
        services.AddSingleton(monitor);
        if (logger != null)
        {
            services.AddSingleton(logger);
        }

        services.AddSingleton<IAuthorizationHandler, IdentityApiRoleAuthorizationHandler>();
        services.AddSingleton<IAuthorizationHandler, IdentityApiOwnTenantAuthorizationHandler>();
        services.AddAuthorization(options => options.AddIdentityApiPolicies());
        return services.BuildServiceProvider().GetRequiredService<IAuthorizationService>();
    }

    private static ClaimsPrincipal Principal(IEnumerable<string> roles, string roleClaimType = "role",
        string scope = "octo_api", bool authenticated = true)
    {
        var claims = new List<Claim> { new("sub", "user-1"), new("scope", scope) };
        claims.AddRange(roles.Select(r => new Claim(roleClaimType, r)));
        // ClaimsIdentity keeps its default RoleClaimType (ClaimTypes.Role), exactly like the identity
        // service's bearer handler with MapInboundClaims = false — the AB#4969/AB#5539 trap.
        return new ClaimsPrincipal(new ClaimsIdentity(claims, authenticated ? "Bearer" : null));
    }

    private static HttpContext RouteContext(string tenantId)
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Request.RouteValues["tenantId"] = tenantId;
        return httpContext;
    }

    private static async Task<bool> AuthorizeAsync(IAuthorizationService service, ClaimsPrincipal user,
        string policy, string tenantId = CustomerTenantId)
    {
        var result = await service.AuthorizeAsync(user, RouteContext(tenantId), policy);
        return result.Succeeded;
    }

    [Theory]
    [InlineData("role")]
    [InlineData(ClaimTypes.Role)]
    public async Task UserAdministration_WithUserManagement_IsGranted_UnderEitherRoleClaimSpelling(string claimType)
    {
        var service = CreateAuthorizationService();

        (await AuthorizeAsync(service, Principal(["UserManagement"], claimType),
            IdentityServiceConstants.IdentityUserAdministrationWritePolicy)).Should().BeTrue();
    }

    [Theory]
    [InlineData("")]
    [InlineData("DashboardViewer")]
    [InlineData("TenantManagement")]
    [InlineData("CommunicationManagement")]
    public async Task UserAdministration_WithoutUserManagement_IsDenied(string role)
    {
        string[] roles = role.Length == 0 ? [] : [role];
        var service = CreateAuthorizationService();

        (await AuthorizeAsync(service, Principal(roles),
            IdentityServiceConstants.IdentityUserAdministrationWritePolicy)).Should().BeFalse();
        (await AuthorizeAsync(service, Principal(roles),
            IdentityServiceConstants.IdentityUserAdministrationReadPolicy)).Should().BeFalse();
    }

    [Fact]
    public async Task Role_IsCaseSensitive_LikeTheTokenClaims()
    {
        var service = CreateAuthorizationService();

        (await AuthorizeAsync(service, Principal(["usermanagement"]),
            IdentityServiceConstants.IdentityUserAdministrationWritePolicy)).Should().BeFalse();
    }

    [Theory]
    [InlineData("TenantManagement", true)]
    [InlineData("UserManagement", true)]
    [InlineData("AdminPanelManagement", false)]
    [InlineData("DashboardViewer", false)]
    public async Task TenantAdministration_AcceptsTenantOrUserManagement(string role, bool expected)
    {
        var service = CreateAuthorizationService();

        (await AuthorizeAsync(service, Principal([role]),
            IdentityServiceConstants.IdentityTenantAdministrationWritePolicy)).Should().Be(expected);
    }

    [Theory]
    [InlineData("UserManagement", true)]
    [InlineData("TenantManagement", true)]
    [InlineData("AdminPanelManagement", true)]
    [InlineData("CommunicationManagement", true)]
    [InlineData("DashboardViewer", false)]
    public async Task DirectoryRead_AcceptsTheOperationalRoles(string role, bool expected)
    {
        var service = CreateAuthorizationService();

        (await AuthorizeAsync(service, Principal([role]),
            IdentityServiceConstants.IdentityDirectoryReadPolicy)).Should().Be(expected);
    }

    [Fact]
    public async Task ReadOnlyScope_CanRead_ButNeverWrite_EvenWithTheRole()
    {
        var service = CreateAuthorizationService();
        var user = Principal(["UserManagement"], scope: "octo_api.read_only");

        (await AuthorizeAsync(service, user, IdentityServiceConstants.IdentityUserAdministrationReadPolicy))
            .Should().BeTrue();
        (await AuthorizeAsync(service, user, IdentityServiceConstants.IdentityUserAdministrationWritePolicy))
            .Should().BeFalse();
    }

    [Fact]
    public async Task WarnMode_LetsAMissingRoleThrough_ButNotAMissingScope()
    {
        var service = CreateAuthorizationService(IdentityApiRoleEnforcementMode.Warn);

        (await AuthorizeAsync(service, Principal(["DashboardViewer"]),
            IdentityServiceConstants.IdentityUserAdministrationWritePolicy)).Should().BeTrue();
        (await AuthorizeAsync(service, Principal(["UserManagement"], scope: "octo_api.read_only"),
            IdentityServiceConstants.IdentityUserAdministrationWritePolicy)).Should().BeFalse();
    }

    [Fact]
    public async Task WarnMode_DoesNotAuthorizeAnonymous()
    {
        var service = CreateAuthorizationService(IdentityApiRoleEnforcementMode.Warn);

        (await AuthorizeAsync(service, Principal([], authenticated: false),
            IdentityServiceConstants.IdentityUserAdministrationReadPolicy)).Should().BeFalse();
    }

    [Theory]
    [InlineData(SystemTenantId, true)]
    [InlineData("OctoSystem", true)]
    [InlineData(CustomerTenantId, false)]
    public async Task ServiceAdministration_IsSystemTenantOnly(string routeTenantId, bool expected)
    {
        var service = CreateAuthorizationService();

        (await AuthorizeAsync(service, Principal(["TenantManagement"]),
            IdentityServiceConstants.IdentityServiceAdministrationPolicy, routeTenantId)).Should().Be(expected);
    }

    [Fact]
    public async Task ServiceAdministration_FromCustomerTenant_IsDeniedEvenInWarnMode()
    {
        var service = CreateAuthorizationService(IdentityApiRoleEnforcementMode.Warn);

        (await AuthorizeAsync(service, Principal(["TenantManagement"]),
            IdentityServiceConstants.IdentityServiceAdministrationPolicy, CustomerTenantId)).Should().BeFalse();
    }

    // ------------------------------------------------------------------ user directory (no role, own tenant)

    private static ClaimsPrincipal DirectoryCaller(string? tokenTenantId, string scope = "octo_api",
        bool clientCredentials = false, params string[] roles)
    {
        var claims = new List<Claim> { new("scope", scope) };
        claims.Add(clientCredentials ? new Claim("client_id", "svc-1") : new Claim("sub", "user-1"));
        if (tokenTenantId != null)
        {
            claims.Add(new Claim("tenant_id", tokenTenantId));
        }

        claims.AddRange(roles.Select(r => new Claim("role", r)));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
    }

    [Theory]
    [InlineData("octo_api")]
    [InlineData("octo_api.read_only")]
    public async Task UserDirectory_IsOpenToEveryUserOfTheTenant_WithoutRole(string scope)
    {
        var service = CreateAuthorizationService();

        (await AuthorizeAsync(service, DirectoryCaller(CustomerTenantId, scope),
            IdentityServiceConstants.IdentityUserDirectoryReadPolicy)).Should().BeTrue();
    }

    [Fact]
    public async Task UserDirectory_TenantMatch_IsCaseInsensitive()
    {
        var service = CreateAuthorizationService();

        (await AuthorizeAsync(service, DirectoryCaller("Customer"),
            IdentityServiceConstants.IdentityUserDirectoryReadPolicy)).Should().BeTrue();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UserDirectory_ForeignTenantToken_IsDenied_EvenWithAdminRolesAndInWarnMode(bool clientCredentials)
    {
        var service = CreateAuthorizationService(IdentityApiRoleEnforcementMode.Warn);

        (await AuthorizeAsync(service,
            DirectoryCaller("other-tenant", clientCredentials: clientCredentials, roles: "UserManagement"),
            IdentityServiceConstants.IdentityUserDirectoryReadPolicy)).Should().BeFalse();
    }

    [Fact]
    public async Task UserDirectory_TokenWithoutTenant_IsDenied()
    {
        var service = CreateAuthorizationService();

        (await AuthorizeAsync(service, DirectoryCaller(null, clientCredentials: true),
            IdentityServiceConstants.IdentityUserDirectoryReadPolicy)).Should().BeFalse();
    }

    [Fact]
    public async Task UserDirectory_ClientCredentialsOfTheOwnTenant_IsGranted()
    {
        var service = CreateAuthorizationService();

        (await AuthorizeAsync(service, DirectoryCaller(CustomerTenantId, clientCredentials: true),
            IdentityServiceConstants.IdentityUserDirectoryReadPolicy)).Should().BeTrue();
    }

    [Fact]
    public async Task UserDirectory_WithoutApiScope_IsDenied()
    {
        var service = CreateAuthorizationService();

        (await AuthorizeAsync(service, DirectoryCaller(CustomerTenantId, scope: "openid"),
            IdentityServiceConstants.IdentityUserDirectoryReadPolicy)).Should().BeFalse();
    }

    // ------------------------------------------------------------------ AB#8345 cross-tenant grant permissions

    [Theory]
    [InlineData(new[] { "UserManagement", "TenantManagement" }, true)]
    [InlineData(new[] { "UserManagement" }, false)]
    [InlineData(new[] { "TenantManagement" }, false)]
    [InlineData(new[] { "AdminPanelManagement", "TenantManagement" }, false)]
    [InlineData(new string[0], false)]
    public async Task CrossTenantGrantPermissions_RequiresUserAndTenantManagement(string[] roles, bool expected)
    {
        var service = CreateAuthorizationService();

        (await AuthorizeAsync(service, DirectoryCaller(CustomerTenantId, roles: roles),
            IdentityServiceConstants.IdentityCrossTenantGrantPermissionsPolicy)).Should().Be(expected);
    }

    [Theory]
    [InlineData(IdentityApiRoleEnforcementMode.Enforce)]
    [InlineData(IdentityApiRoleEnforcementMode.Warn)]
    public async Task CrossTenantGrantPermissions_AdministratorOfAnotherTenant_IsDenied_EvenInWarnMode(
        IdentityApiRoleEnforcementMode mode)
    {
        var service = CreateAuthorizationService(mode);

        (await AuthorizeAsync(service,
            DirectoryCaller("other-tenant", roles: ["UserManagement", "TenantManagement"]),
            IdentityServiceConstants.IdentityCrossTenantGrantPermissionsPolicy)).Should().BeFalse();
        (await AuthorizeAsync(service,
            DirectoryCaller(null, clientCredentials: true, roles: ["UserManagement", "TenantManagement"]),
            IdentityServiceConstants.IdentityCrossTenantGrantPermissionsPolicy)).Should().BeFalse();
    }

    [Fact]
    public async Task CrossTenantGrantPermissions_ReadOnlyScope_IsDenied()
    {
        var service = CreateAuthorizationService();

        (await AuthorizeAsync(service,
            DirectoryCaller(CustomerTenantId, scope: "octo_api.read_only", roles: ["UserManagement", "TenantManagement"]),
            IdentityServiceConstants.IdentityCrossTenantGrantPermissionsPolicy)).Should().BeFalse();
    }

    [Fact]
    public void CrossTenantGrantPermissionsController_EveryAction_UsesItsOwnPolicy()
    {
        var actions = EnumerateActions()
            .Where(a => a.Name.StartsWith(nameof(CrossTenantGrantPermissionsController) + ".")).ToList();

        actions.Should().HaveCount(2);
        actions.Should().OnlyContain(a => a.Policy == IdentityServiceConstants.IdentityCrossTenantGrantPermissionsPolicy);
    }

    // ------------------------------------------------------------------ AB#5861 secret administration

    [Theory]
    // Enforce: only SecretManagement.
    [InlineData(new[] { "SecretManagement" }, IdentityApiRoleEnforcementMode.Enforce, true)]
    [InlineData(new[] { "SecretManagement", "TenantManagement" }, IdentityApiRoleEnforcementMode.Enforce, true)]
    [InlineData(new[] { "TenantManagement" }, IdentityApiRoleEnforcementMode.Enforce, false)]
    [InlineData(new[] { "UserManagement" }, IdentityApiRoleEnforcementMode.Enforce, false)]
    [InlineData(new[] { "AdminPanelManagement" }, IdentityApiRoleEnforcementMode.Enforce, false)]
    [InlineData(new string[0], IdentityApiRoleEnforcementMode.Enforce, false)]
    // Warn (the shipped default): the previous rule still passes, nothing less than before.
    [InlineData(new[] { "SecretManagement" }, IdentityApiRoleEnforcementMode.Warn, true)]
    [InlineData(new[] { "TenantManagement" }, IdentityApiRoleEnforcementMode.Warn, true)]
    [InlineData(new[] { "UserManagement" }, IdentityApiRoleEnforcementMode.Warn, true)]
    [InlineData(new[] { "AdminPanelManagement" }, IdentityApiRoleEnforcementMode.Warn, false)]
    [InlineData(new string[0], IdentityApiRoleEnforcementMode.Warn, false)]
    public async Task SecretAdministration_RequiresSecretManagement_StagedBySecretManagementRoleEnforcement(
        string[] roles, IdentityApiRoleEnforcementMode secretMode, bool expected)
    {
        var service = CreateAuthorizationService(secretMode: secretMode);

        (await AuthorizeAsync(service, Principal(roles), IdentityServiceConstants.IdentitySecretAdministrationPolicy))
            .Should().Be(expected);
    }

    [Theory]
    [InlineData(IdentityApiRoleEnforcementMode.Enforce)]
    [InlineData(IdentityApiRoleEnforcementMode.Warn)]
    public async Task SecretAdministration_ReadOnlyScope_IsDenied_EvenWithSecretManagement(
        IdentityApiRoleEnforcementMode secretMode)
    {
        var service = CreateAuthorizationService(secretMode: secretMode);

        (await AuthorizeAsync(service, Principal(["SecretManagement"], scope: "octo_api.read_only"),
            IdentityServiceConstants.IdentitySecretAdministrationPolicy)).Should().BeFalse();
    }

    [Fact]
    public async Task SecretAdministration_ClusterWideWarn_StaysTheEmergencyExit()
    {
        // RoleEnforcement=Warn lets every caller through on every role policy (AB#5859), this one included.
        var service = CreateAuthorizationService(mode: IdentityApiRoleEnforcementMode.Warn,
            secretMode: IdentityApiRoleEnforcementMode.Enforce);

        (await AuthorizeAsync(service, Principal(["TenantManagement"]),
            IdentityServiceConstants.IdentitySecretAdministrationPolicy)).Should().BeTrue();
    }

    [Fact]
    public async Task SecretAdministration_Denied_NamesTheMissingRoleInTheFailureReason()
    {
        var service = CreateAuthorizationService(secretMode: IdentityApiRoleEnforcementMode.Enforce);

        var result = await service.AuthorizeAsync(Principal(["TenantManagement", "UserManagement"]),
            RouteContext(CustomerTenantId), IdentityServiceConstants.IdentitySecretAdministrationPolicy);

        result.Succeeded.Should().BeFalse();
        result.Failure!.FailureReasons.Should().ContainSingle(r => r.Handler is IdentityApiRoleAuthorizationHandler)
            .Which.Message.Should().Contain("'SecretManagement'").And.NotContain("TenantManagement");
    }

    [Fact]
    public async Task SecretAdministration_StagedWarn_LogsTheCallerForThePrecheck()
    {
        var logger = new CapturingLogger<IdentityApiRoleAuthorizationHandler>();
        var service = CreateAuthorizationService(secretMode: IdentityApiRoleEnforcementMode.Warn, logger: logger);

        (await AuthorizeAsync(service, Principal(["TenantManagement"]),
            IdentityServiceConstants.IdentitySecretAdministrationPolicy)).Should().BeTrue();

        // The precheck line names the client, never the subject (user-1).
        logger.Messages.Should().ContainSingle(m => m.Contains("SecretManagementRoleEnforcement=Warn") &&
                                                    m.Contains("by client none") && !m.Contains("user-1") &&
                                                    m.Contains(CustomerTenantId));
    }

    [Fact]
    public async Task DeniedLine_MasksAUserRtIdInThePath()
    {
        const string userRtId = "65a0000000000000000000cc";
        var logger = new CapturingLogger<IdentityApiRoleAuthorizationHandler>();
        var service = CreateAuthorizationService(logger: logger);
        var httpContext = RouteContext(CustomerTenantId);
        httpContext.Request.Method = "PUT";
        httpContext.Request.Path = $"/{CustomerTenantId}/v1/Users/{userRtId}/roles";

        var result = await service.AuthorizeAsync(Principal([]), httpContext,
            IdentityServiceConstants.IdentitySecretAdministrationPolicy);

        result.Succeeded.Should().BeFalse();
        logger.Messages.Should().Contain(m => m.Contains("/v1/Users/{id}/roles"));
        logger.Messages.Should().NotContain(m => m.Contains(userRtId));
    }

    [Fact]
    public async Task SecretAdministration_StagedWarn_ClientCredentialsCaller_IsNamedByItsClient()
    {
        var logger = new CapturingLogger<IdentityApiRoleAuthorizationHandler>();
        var service = CreateAuthorizationService(secretMode: IdentityApiRoleEnforcementMode.Warn, logger: logger);
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim("client_id", "billing-service"), new Claim("scope", "octo_api"),
            new Claim("role", "TenantManagement")
        ], "Bearer"));

        await AuthorizeAsync(service, principal, IdentityServiceConstants.IdentitySecretAdministrationPolicy);

        logger.Messages.Should().Contain(m => m.Contains("by client billing-service"));
    }

    [Fact]
    public void ClientMirrorRotateSecret_UsesTheSecretPolicy()
    {
        EnumerateActions().Single(a => a.Name == $"{nameof(ClientMirrorController)}.{nameof(ClientMirrorController.RotateSecret)}")
            .Policy.Should().Be(IdentityServiceConstants.IdentitySecretAdministrationPolicy);
    }

    [Fact]
    public void ApiSecretsController_EveryWrite_UsesTheSecretPolicy_AndEveryReadTheTenantAdministrationReadPolicy()
    {
        var actions = EnumerateActions().Where(a => a.Name.StartsWith(nameof(ApiSecretsController) + ".")).ToList();
        actions.Should().HaveCountGreaterThan(10);

        foreach (var (name, method, policy) in actions)
        {
            var verbs = method.GetCustomAttributes<HttpMethodAttribute>().SelectMany(a => a.HttpMethods).ToList();
            var isRead = verbs.All(v => v == "GET") || ReadOnlyPostAllowList.ContainsKey(name);
            policy.Should().Be(isRead
                    ? IdentityServiceConstants.IdentityTenantAdministrationReadPolicy
                    : IdentityServiceConstants.IdentitySecretAdministrationPolicy,
                $"{name} ({string.Join(",", verbs)})");
        }
    }

    // ------------------------------------------------------------------ guard over every endpoint

    private static readonly string[] ScopeOnlyAllowList =
    [
        // Self-service / harmless: the caller's own claims and the password generator.
        $"{nameof(DiagnosticsController)}.{nameof(DiagnosticsController.Get)}",
        $"{nameof(ToolsController)}.{nameof(ToolsController.Get)}",
        // Only works while the tenant has no user at all (bootstrap); unchanged.
        $"{nameof(SetupController)}.{nameof(SetupController.AddAdminUser)}"
    ];

    // Endpoints without a role on purpose, each pinned to the one policy it must use. The user directory
    // (id + display name) is open to every user of the tenant, gated by the strict own-tenant check.
    private static readonly Dictionary<string, string> NoRoleOwnTenantAllowList = new()
    {
        [$"{nameof(UsersController)}.{nameof(UsersController.GetDirectory)}"] =
            IdentityServiceConstants.IdentityUserDirectoryReadPolicy
    };

    // Read-only actions that are POST only because their key is a credential-equivalent value that must not travel in the
    // URL (AB#8008: the stored secret hash in the body instead of the path), each pinned to its read policy.
    private static readonly Dictionary<string, string> ReadOnlyPostAllowList = new()
    {
        [$"{nameof(ApiSecretsController)}.{nameof(ApiSecretsController.LookupClientSecret)}"] =
            IdentityServiceConstants.IdentityTenantAdministrationReadPolicy,
        [$"{nameof(ApiSecretsController)}.{nameof(ApiSecretsController.LookupApiResourceSecret)}"] =
            IdentityServiceConstants.IdentityTenantAdministrationReadPolicy
    };

    private static readonly string[] RoleBasedPolicies =
    [
        IdentityServiceConstants.IdentityUserAdministrationReadPolicy,
        IdentityServiceConstants.IdentityUserAdministrationWritePolicy,
        IdentityServiceConstants.IdentityTenantAdministrationReadPolicy,
        IdentityServiceConstants.IdentityTenantAdministrationWritePolicy,
        IdentityServiceConstants.IdentityDirectoryReadPolicy,
        IdentityServiceConstants.IdentityServiceAdministrationPolicy,
        IdentityServiceConstants.IdentitySecretAdministrationPolicy,
        IdentityServiceConstants.IdentityCrossTenantGrantPermissionsPolicy
    ];

    private static readonly string[] ReadPolicies =
    [
        IdentityServiceConstants.IdentityUserAdministrationReadPolicy,
        IdentityServiceConstants.IdentityTenantAdministrationReadPolicy,
        IdentityServiceConstants.IdentityDirectoryReadPolicy,
        IdentityServiceConstants.IdentityUserDirectoryReadPolicy,
        IdentityServiceConstants.IdentityApiReadOnlyPolicy
    ];

    public static TheoryData<string> TenantApiActions()
    {
        var data = new TheoryData<string>();
        foreach (var (name, _, _) in EnumerateActions())
        {
            data.Add(name);
        }

        return data;
    }

    private static IEnumerable<(string Name, MethodInfo Method, string? Policy)> EnumerateActions()
    {
        var controllerTypes = typeof(UsersController).Assembly.GetTypes()
            .Where(t => t.Namespace == typeof(UsersController).Namespace &&
                        typeof(ControllerBase).IsAssignableFrom(t) && !t.IsAbstract);

        foreach (var type in controllerTypes)
        {
            foreach (var method in type.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
                         .Where(m => m.GetCustomAttributes<HttpMethodAttribute>().Any()))
            {
                var policy = method.GetCustomAttributes<AuthorizeAttribute>().Select(a => a.Policy)
                                 .FirstOrDefault(p => p != null)
                             ?? type.GetCustomAttributes<AuthorizeAttribute>().Select(a => a.Policy)
                                 .FirstOrDefault(p => p != null);
                yield return ($"{type.Name}.{method.Name}", method, policy);
            }
        }
    }

    [Theory]
    [MemberData(nameof(TenantApiActions))]
    public void EveryTenantApiEndpoint_RequiresARole_UnlessExplicitlyAllowListed(string action)
    {
        var entries = EnumerateActions().Where(a => a.Name == action).ToList();

        foreach (var (_, method, policy) in entries)
        {
            if (ScopeOnlyAllowList.Contains(action))
            {
                continue;
            }

            if (NoRoleOwnTenantAllowList.TryGetValue(action, out var pinnedPolicy))
            {
                policy.Should().Be(pinnedPolicy, $"{action} is allow-listed for exactly this policy");
                method.GetCustomAttributes<HttpMethodAttribute>().SelectMany(a => a.HttpMethods)
                    .Should().OnlyContain(m => m == "GET", $"{action} is a read-only directory");
                continue;
            }

            policy.Should().NotBe(IdentityServiceConstants.IdentityUserDirectoryReadPolicy,
                $"{action} is not allow-listed for the role-less directory policy");

            policy.Should().NotBeNull($"{action} must declare an authorization policy");
            RoleBasedPolicies.Should().Contain(policy!,
                $"{action} must require a tenant role (AB#5859), not only a scope");

            if (ReadOnlyPostAllowList.TryGetValue(action, out var readPolicy))
            {
                policy.Should().Be(readPolicy, $"{action} is allow-listed as a read-only POST for exactly this policy");
                method.GetCustomAttributes<HttpMethodAttribute>().SelectMany(a => a.HttpMethods)
                    .Should().OnlyContain(m => m == "POST", $"{action} is allow-listed as a read-only POST");
                continue;
            }

            var isRead = method.GetCustomAttributes<HttpMethodAttribute>()
                .All(a => a.HttpMethods.All(m => m == "GET"));
            if (!isRead)
            {
                ReadPolicies.Should().NotContain(policy!, $"{action} writes and must not use a read policy");
            }
        }
    }

    [Fact]
    public void Guard_SeesTheWholeApi()
    {
        // A namespace change would turn the guard above into an empty, vacuously green theory.
        EnumerateActions().Count().Should().BeGreaterThan(100);
    }
}
