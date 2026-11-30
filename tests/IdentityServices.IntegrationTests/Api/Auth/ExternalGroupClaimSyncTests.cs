using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using Duende.IdentityModel;
using FluentAssertions;
using IdentityServerPersistence.Services.Login;
using IdentityServerPersistence.SystemStores;
using IdentityServices.IntegrationTests.Infrastructure;
using Meshmakers.Octo.Backend.Authentication;
using Meshmakers.Octo.Backend.Authentication.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Meshmakers.Octo.Backend.IdentityServices.Controllers.Api;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.Auth;

/// <summary>
///     The group sync of an external login: a role claim of the identity provider adds the user only to a group whose
///     effective roles (own and nested member groups) contain no platform role. App roles and custom roles still sync.
///     Abuse cases: a claim naming TenantOwners, a claim naming a group that gets a platform role only through a nested
///     group, a custom role named like a platform role, and the same through the LDAP login endpoint.
/// </summary>
public class ExternalGroupClaimSyncTests : IntegrationTestBase, IAsyncDisposable
{
    private const string TenantOwners = "TenantOwners";

    private readonly List<OctoObjectId> _createdGroups = [];
    private readonly List<RtRole> _createdRoles = [];
    private readonly List<RtUser> _createdUsers = [];

    public ExternalGroupClaimSyncTests(CustomWebApplicationFactory factory) : base(factory)
    {
    }

    [Fact]
    public async Task Claims_NamingTenantOwners_OrANestedPlatformGroup_AreRefused_AppAndCustomRoleGroupsSync()
    {
        var user = await NewUserAsync(NewName("xgc"));
        var groups = await NewGroupSetAsync();
        // RoleManager refuses this name while the seeded TenantManagement exists; a blueprint seed writes past it. The role
        // lives in the shared test tenant, so it is removed again whatever the outcome (case-insensitive role lookups).
        var caseVariantRole = await NewRoleBypassingValidationAsync("TENANTMANAGEMENT", NewName("PIPELINEHELPER"));
        RtGroup? caseVariant = null;
        try
        {
            caseVariant = await NewGroupAsync(caseVariantRole);

            using (var scope = CreateScope())
            {
                await scope.ServiceProvider.GetRequiredService<ILoginGroupAssignmentService>()
                    .SyncExternalGroupClaimsAsync(user, RoleClaims(TenantOwners, groups.Nested, groups.NamedLikePlatform,
                        caseVariant.GroupName!, groups.App, groups.Custom.ToLowerInvariant()));
                // a lower-case claim alone (in one list, case variants of a claim are dropped as duplicates)
                await scope.ServiceProvider.GetRequiredService<ILoginGroupAssignmentService>()
                    .SyncExternalGroupClaimsAsync(user, RoleClaims(TenantOwners.ToLowerInvariant()));
            }

            (await IsMemberAsync(TenantOwners, user)).Should().BeFalse("TenantOwners carries platform roles");
            (await IsMemberAsync(groups.Nested, user)).Should()
                .BeFalse("its nested member group carries a platform role");
            (await IsMemberAsync(groups.NamedLikePlatform, user)).Should()
                .BeFalse("a custom role named like a platform role is a platform role for claims");
            (await IsMemberAsync(caseVariant.GroupName!, user)).Should()
                .BeFalse("a custom role named like a platform role in another case is a platform role for claims");
            (await IsMemberAsync(groups.App, user)).Should().BeTrue("app roles from blueprints keep syncing");
            (await IsMemberAsync(groups.Custom, user)).Should().BeTrue("custom roles keep syncing");
        }
        finally
        {
            if (caseVariant != null)
            {
                await WithGroupStoreAsync(s => s.RemoveAsync(caseVariant.RtId));
                _createdGroups.Remove(caseVariant.RtId);
            }

            using var scope = CreateScope();
            await scope.ServiceProvider.GetRequiredService<IRoleStore<RtRole>>()
                .DeleteAsync(caseVariantRole, CancellationToken.None);
        }

        using (var scope = CreateScope())
        {
            (await scope.ServiceProvider.GetRequiredService<IRoleStore<RtRole>>()
                    .FindByIdAsync(caseVariantRole.RtId.ToString(), CancellationToken.None))
                .Should().BeNull("the copy of a platform role must not outlive the test");
        }
    }

    [Fact]
    public async Task LdapLogin_WithClaimsNamingPlatformGroups_JoinsOnlyTheAppAndCustomRoleGroups()
    {
        var ct = TestContext.Current.CancellationToken;
        var userName = NewName("xgl");
        var user = await NewUserAsync(userName);
        var groups = await NewGroupSetAsync();
        const string scheme = "Ldap:xgc-ldap";
        var providerKey = NewName("key");
        using (var scope = CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>();
            var stored = await users.FindByIdAsync(user.RtId.ToString());
            (await users.AddLoginAsync(stored!, new UserLoginInfo(scheme, providerKey, "xgc-ldap"))).Succeeded.Should()
                .BeTrue();
        }

        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            RoleClaims(TenantOwners, groups.Nested, groups.App, groups.Custom)
                .Append(new Claim(JwtClaimTypes.Subject, providerKey)), "ldap"));
        var ldap = Substitute.For<ILdapAuthenticationService>();
        ldap.IsLdapSchemeAsync(scheme).Returns(true);
        ldap.AuthenticateAsync(scheme, userName, Arg.Any<string>()).Returns(new LdapAuthenticationResult
        {
            Succeeded = true, LoginInfo = new ExternalLoginInfo(principal, scheme, providerKey, "xgc-ldap")
        });
        await using var host = Factory.WithWebHostBuilder(b =>
            b.ConfigureTestServices(services => services.AddSingleton(ldap)));
        using var client = host.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        var response = await client.PostAsJsonAsync(AuthApiUrl("ldap-login", NormalizedSystemTenantId),
            new LdapLoginRequestDto { Scheme = scheme, Username = userName, Password = "not-checked" }, ct);

        var body = await response.Content.ReadAsStringAsync(ct);
        response.StatusCode.Should().Be(HttpStatusCode.OK, body);
        (await response.Content.ReadFromJsonAsync<LdapLoginResultDto>(ct))!.Success.Should().BeTrue(body);
        (await IsMemberAsync(TenantOwners, user)).Should().BeFalse("TenantOwners carries platform roles");
        (await IsMemberAsync(groups.Nested, user)).Should().BeFalse("its nested member group carries a platform role");
        (await IsMemberAsync(groups.App, user)).Should().BeTrue("app roles keep syncing through LDAP");
        (await IsMemberAsync(groups.Custom, user)).Should().BeTrue("custom roles keep syncing through LDAP");
    }

    [Fact]
    public async Task OAuthCallback_WithClaimsNamingPlatformGroups_JoinsOnlyTheAppAndCustomRoleGroups()
    {
        var ct = TestContext.Current.CancellationToken;
        var user = await NewUserAsync(NewName("xgo"));
        var groups = await NewGroupSetAsync();
        const string scheme = "xgc-oidc";
        var subject = NewName("sub");
        using (var scope = CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>();
            var stored = await users.FindByIdAsync(user.RtId.ToString());
            (await users.AddLoginAsync(stored!, new UserLoginInfo(scheme, subject, scheme))).Succeeded.Should().BeTrue();
        }

        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            // the claim in lower case resolves to TenantOwners (group names match case-insensitively) and is refused too
            RoleClaims(TenantOwners.ToLowerInvariant(), groups.Nested, groups.App, groups.Custom)
                .Append(new Claim(ClaimTypes.NameIdentifier, subject)), scheme));
        var external = new ExternalCookieTicket(principal, scheme);
        await using var host = Factory.WithWebHostBuilder(b => b.ConfigureTestServices(services =>
        {
            services.AddSingleton(external);
            services.AddScoped<IAuthenticationService, ExternalCookieAuthenticationService>();
        }));
        using var client = host.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        var response = await client.GetAsync(AuthApiUrl("external-callback", NormalizedSystemTenantId), ct);

        response.Headers.Location?.ToString().Should().NotContain("error", "the callback must reach the group sync");
        (await IsMemberAsync(TenantOwners, user)).Should().BeFalse("TenantOwners carries platform roles");
        (await IsMemberAsync(groups.Nested, user)).Should().BeFalse("its nested member group carries a platform role");
        (await IsMemberAsync(groups.App, user)).Should().BeTrue("app roles keep syncing through OAuth/OIDC");
        (await IsMemberAsync(groups.Custom, user)).Should().BeTrue("custom roles keep syncing through OAuth/OIDC");
    }

    [Fact]
    public void TheIdentityService_UsesThePlatformRoleRule_ForClaims()
    {
        using var scope = CreateScope();

        scope.ServiceProvider.GetRequiredService<IExternalClaimGroupRoleClassifier>().GetType().Name.Should()
            .Be("PlatformRoleExternalClaimClassifier");
    }

    /// <summary>
    ///     Removes the users, groups (with their memberships) and roles the test created, so none outlives it. A test user
    ///     must not stay in the real TenantOwners group (if the fix regresses) nor in the tenant.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        using var scope = CreateScope();
        var groups = scope.ServiceProvider.GetRequiredService<IGroupStore>();
        var owners = await groups.FindByNameAsync(TenantOwners.ToUpperInvariant());
        var users = scope.ServiceProvider.GetRequiredService<UserManager<RtUser>>();
        foreach (var user in _createdUsers)
        {
            if (owners != null &&
                (await groups.GetMemberUserIdsAsync(owners.RtId)).Contains(user.RtId.ToString()))
            {
                await groups.RemoveMemberUserAsync(owners.RtId, user.RtId.ToString());
            }

            if (await users.FindByIdAsync(user.RtId.ToString()) is { } stored)
            {
                await users.DeleteAsync(stored);
            }
        }

        foreach (var groupId in _createdGroups)
        {
            await groups.RemoveAsync(groupId);
        }

        var roles = scope.ServiceProvider.GetRequiredService<IRoleStore<RtRole>>();
        foreach (var role in _createdRoles)
        {
            await roles.DeleteAsync(role, CancellationToken.None);
        }

        GC.SuppressFinalize(this);
    }

    private sealed record GroupSet(string Nested, string NamedLikePlatform, string App, string Custom);

    private async Task<GroupSet> NewGroupSetAsync()
    {
        var platform = await NewRoleAsync(TestPlatformRoles.Prefix + NewName("xgc"), wellKnown: true);
        var app = await NewRoleAsync(NewName("app-xgc"), wellKnown: true);
        var custom = await NewRoleAsync(NewName("custom-xgc"), wellKnown: false);
        var namedLikePlatform = await NewRoleAsync(TestPlatformRoles.Prefix + NewName("copy"), wellKnown: false);

        var inner = await NewGroupAsync(platform);
        var nested = await NewGroupAsync();
        await WithGroupStoreAsync(s => s.AddMemberGroupAsync(nested.RtId, inner.RtId.ToString()));
        return new GroupSet(nested.GroupName!, (await NewGroupAsync(namedLikePlatform)).GroupName!,
            (await NewGroupAsync(app)).GroupName!, (await NewGroupAsync(custom)).GroupName!);
    }

    private async Task<RtRole> NewRoleAsync(string name, bool wellKnown)
    {
        using var scope = CreateScope();
        var role = new RtRoleBuilder().WithName(name).Build();
        if (wellKnown)
        {
            role.RtWellKnownName = name;
        }

        (await scope.ServiceProvider.GetRequiredService<RoleManager<RtRole>>().CreateAsync(role)).Succeeded.Should()
            .BeTrue();
        _createdRoles.Add(role);
        return role;
    }

    private async Task<RtRole> NewRoleBypassingValidationAsync(string name, string normalizedName)
    {
        using var scope = CreateScope();
        var role = new RtRoleBuilder().WithName(name).Build();
        role.NormalizedName = normalizedName;
        (await scope.ServiceProvider.GetRequiredService<IRoleStore<RtRole>>().CreateAsync(role, CancellationToken.None))
            .Succeeded.Should().BeTrue();
        return role;
    }

    private async Task<RtGroup> NewGroupAsync(params RtRole[] roles)
    {
        var name = NewName("xgcg");
        var group = new RtGroup
        {
            RtId = OctoObjectId.GenerateNewId(), GroupName = name, NormalizedGroupName = name.ToUpperInvariant()
        };
        await WithGroupStoreAsync(async s =>
        {
            await s.StoreAsync(group);
            await s.SetRoleIdsAsync(group.RtId, roles.Select(r => r.RtId.ToString()).ToList());
        });
        _createdGroups.Add(group.RtId);
        return group;
    }

    private async Task<RtUser> NewUserAsync(string userName)
    {
        var user = await CreateTestUserAsync(userName);
        _createdUsers.Add(user);
        return user;
    }

    private async Task<bool> IsMemberAsync(string groupName, RtUser user)
    {
        using var scope = CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IGroupStore>();
        var group = await store.FindByNameAsync(groupName.ToUpperInvariant());
        group.Should().NotBeNull(groupName);
        return (await store.GetMemberUserIdsAsync(group!.RtId)).Contains(user.RtId.ToString());
    }

    private async Task WithGroupStoreAsync(Func<IGroupStore, Task> action)
    {
        using var scope = CreateScope();
        await action(scope.ServiceProvider.GetRequiredService<IGroupStore>());
    }

    private static List<Claim> RoleClaims(params string[] names) =>
        names.Select(n => new Claim(JwtClaimTypes.Role, n)).ToList();

    private static string NewName(string prefix) => $"{prefix}_{Guid.NewGuid():N}";

    /// <summary>The external identity the callback reads from the external cookie, as an OAuth/OIDC handler leaves it.</summary>
    private sealed record ExternalCookieTicket(ClaimsPrincipal Principal, string Scheme);

    /// <summary>
    ///     The real authentication service, except that the external cookie scheme answers with
    ///     <see cref="ExternalCookieTicket" />: the state after a completed OAuth/OIDC round trip.
    /// </summary>
    private sealed class ExternalCookieAuthenticationService(
        IAuthenticationSchemeProvider schemes,
        IAuthenticationHandlerProvider handlers,
        IClaimsTransformation transform,
        Microsoft.Extensions.Options.IOptions<AuthenticationOptions> options,
        ExternalCookieTicket ticket) : AuthenticationService(schemes, handlers, transform, options)
    {
        public override Task<AuthenticateResult> AuthenticateAsync(HttpContext context, string? scheme)
        {
            if (!string.Equals(scheme, OctoAuthSchemes.ExternalCookieScheme, StringComparison.Ordinal))
            {
                return base.AuthenticateAsync(context, scheme);
            }

            var properties = new AuthenticationProperties();
            properties.Items["scheme"] = ticket.Scheme;
            properties.Items["returnUrl"] = "~/";
            return Task.FromResult(AuthenticateResult.Success(
                new AuthenticationTicket(ticket.Principal, properties, OctoAuthSchemes.ExternalCookieScheme)));
        }
    }
}
