using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence.Services;
using Meshmakers.Octo.Backend.IdentityServices.Authorization;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Configuration;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.UnitTests.Authorization;

/// <summary>
///     AB#10714: the scope filter lets the mirror removal (and only it) through to its handler for a child outside the
///     caller's subtree, and only while the caller's own tenant tracks the mirror of exactly that client in exactly that
///     child. Invariant: no other tenant, no other child, no other client id and no request without the marker passes;
///     every check runs with <c>RoleEnforcement=Enforce</c>.
/// </summary>
public class AdminProvisioningStaleMirrorRemovalFilterTests
{
    private const string Provider = "provider-a";
    private const string Client = "svc-client";
    private const string StaleChild = "tenant-x";

    private readonly ITenantDiscoveryService _discovery = Substitute.For<ITenantDiscoveryService>();
    private readonly IClientMirrorProvisioningService _mirrors = Substitute.For<IClientMirrorProvisioningService>();

    public AdminProvisioningStaleMirrorRemovalFilterTests()
    {
        // Nobody has a descendant: every child is outside every caller's subtree.
        _discovery.GetScopeDescendantsAsync(Arg.Any<string>())
            .Returns(new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        _mirrors.GetMirrorsAsync(Arg.Any<string>(), Arg.Any<string>()).Returns(Array.Empty<RtClientMirror>());
        Track(Provider, Client, StaleChild);
    }

    private void Track(string parentTenant, string clientId, string childTenant, string? lookupClientId = null)
    {
        _mirrors.GetMirrorsAsync(parentTenant, lookupClientId ?? clientId).Returns(new[]
        {
            new RtClientMirror { ParentTenantId = parentTenant, ParentClientId = clientId, ChildTenantId = childTenant }
        });
    }

    private AdminProvisioningTargetScopeFilter CreateFilter()
    {
        var monitor = Substitute.For<IOptionsMonitor<IdentityApiAuthorizationOptions>>();
        monitor.CurrentValue.Returns(new IdentityApiAuthorizationOptions
            { RoleEnforcement = IdentityApiRoleEnforcementMode.Enforce });
        return new AdminProvisioningTargetScopeFilter(_discovery,
            Options.Create(new OctoSystemConfiguration { SystemTenantId = "octosystem" }), monitor,
            NullLogger<AdminProvisioningTargetScopeFilter>.Instance);
    }

    private async Task<bool> PassesAsync(string callerTenant, string routeTenant, string clientId, string childTenant,
        bool marked = true, string? queryChild = null)
    {
        var httpContext = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim("sub", "admin-1"), new Claim("tenant_id", callerTenant)], "Bearer")),
            RequestServices = new ServiceCollection().AddSingleton(_mirrors).BuildServiceProvider()
        };
        if (queryChild != null)
        {
            httpContext.Request.QueryString = new QueryString("?childTenantId=" + Uri.EscapeDataString(queryChild));
        }

        var routeData = new RouteData();
        routeData.Values["tenantId"] = routeTenant;
        routeData.Values["clientId"] = clientId;
        routeData.Values["childTenantId"] = childTenant;
        var descriptor = new ActionDescriptor { EndpointMetadata = new List<object>() };
        if (marked)
        {
            descriptor.EndpointMetadata.Add(new AllowTrackedStaleMirrorRemovalAttribute());
        }

        var actionContext = new ActionContext(httpContext, routeData, descriptor);
        var context = new ActionExecutingContext(actionContext, new List<IFilterMetadata>(),
            new Dictionary<string, object?>(), controller: new object());
        var nextCalled = false;
        await CreateFilter().OnActionExecutionAsync(context, () =>
        {
            nextCalled = true;
            return Task.FromResult(new ActionExecutedContext(actionContext, new List<IFilterMetadata>(), new object()));
        });

        if (!nextCalled)
        {
            context.Result.Should().BeOfType<ForbidResult>();
        }

        return nextCalled;
    }

    [Fact]
    public async Task TheCallersOwnTrackedPair_PassesToTheHandler()
    {
        (await PassesAsync(Provider, Provider, Client, StaleChild)).Should().BeTrue();
    }

    [Theory]
    [InlineData("TENANT-X")]
    [InlineData(" tenant-x ")]
    [InlineData("Tenant-X")]
    public async Task ASpellingOfTheTrackedChild_PassesToTheHandler(string childSpelling)
    {
        (await PassesAsync(Provider, Provider, Client, childSpelling)).Should().BeTrue();
    }

    [Fact]
    public async Task ARowStoredInUpperCase_StillMatches()
    {
        Track(Provider, Client, "TENANT-X");

        (await PassesAsync(Provider, Provider, Client, "tenant-x")).Should().BeTrue();
    }

    [Fact]
    public async Task ACallerTenantSpelledDifferently_IsTheSameTenant()
    {
        (await PassesAsync("PROVIDER-A", Provider, Client, StaleChild)).Should().BeTrue();
    }

    [Theory]
    [InlineData("tenant-y")]
    [InlineData("tenant-x2")]
    [InlineData("tenant")]
    public async Task AnUntrackedChild_IsForbidden(string child)
    {
        (await PassesAsync(Provider, Provider, Client, child)).Should().BeFalse();
    }

    [Fact]
    public async Task AnotherTenantsTrackedPair_IsForbidden_ForACallerOfAnotherTenant()
    {
        // The victim tenant tracks the pair; a caller of another tenant names the victim in the route.
        Track("victim", Client, StaleChild);

        (await PassesAsync("provider-b", "victim", Client, StaleChild)).Should().BeFalse();
        (await PassesAsync("provider-a2", Provider, Client, StaleChild)).Should().BeFalse();
    }

    [Theory]
    [InlineData("other-client")]
    [InlineData("SVC-CLIENT")]
    [InlineData("svc-client ")]
    public async Task AnotherClientId_IsForbidden_EvenWhenTheStoreAnswersWithTheTrackedRow(string clientId)
    {
        // A store that matched client ids loosely would answer with the tracked row; the filter compares ordinally.
        Track(Provider, Client, StaleChild, lookupClientId: clientId);

        (await PassesAsync(Provider, Provider, clientId, StaleChild)).Should().BeFalse();
    }

    [Fact]
    public async Task AnActionWithoutTheMarker_IsForbidden_EvenForATrackedPair()
    {
        (await PassesAsync(Provider, Provider, Client, StaleChild, marked: false)).Should().BeFalse();
    }

    [Fact]
    public async Task ASecondTargetInTheQuery_IsForbidden()
    {
        (await PassesAsync(Provider, Provider, Client, StaleChild, queryChild: "tenant-y")).Should().BeFalse();
        (await PassesAsync(Provider, Provider, Client, StaleChild, queryChild: StaleChild)).Should().BeFalse();
    }

    [Fact]
    public async Task AFailingLookup_IsForbidden()
    {
        _mirrors.GetMirrorsAsync(Provider, Client).ThrowsAsync(new InvalidOperationException("db down"));

        (await PassesAsync(Provider, Provider, Client, StaleChild)).Should().BeFalse();
    }

    [Fact]
    public void OnlyTheMirrorRemovalCarriesTheMarker()
    {
        var marked = typeof(AdminProvisioningTargetScopeFilter).Assembly.GetTypes()
            .Where(t => typeof(ControllerBase).IsAssignableFrom(t))
            .SelectMany(t => t.GetMethods())
            .Where(m => m.GetCustomAttributes(typeof(AllowTrackedStaleMirrorRemovalAttribute), false).Length > 0)
            .Select(m => $"{m.DeclaringType!.Name}.{m.Name}")
            .ToList();

        marked.Should().BeEquivalentTo(["ClientMirrorController.Delete"]);
    }
}
