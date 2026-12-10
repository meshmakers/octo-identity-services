using IdentityServerPersistence.Services;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Configuration;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.Options;

namespace Meshmakers.Octo.Backend.IdentityServices.Authorization;

/// <summary>
///     Restricts cross-tenant admin provisioning to target tenants the caller administers (AB#5859).
/// </summary>
/// <remarks>
///     <para>
///         <c>AdminProvisioningController</c> reaches the target tenant through the system context, so the
///         route tenant says nothing about the target: before AB#5859 any caller holding a token for its own
///         tenant could read and write the identity of <b>any</b> tenant — including provisioning itself into
///         the target's <c>TenantOwners</c> group and registering its tenant as the target's login parent.
///     </para>
///     <para>
///         The target must be the caller's own tenant (<c>tenant_id</c> of the token) or a direct or
///         indirect child of it in the tenant registry. A caller of the system tenant may address every
///         tenant. The registry walk is the one the email-first discovery scope uses
///         (<see cref="ITenantDiscoveryService.GetScopeDescendantsAsync" />).
///     </para>
///     <para>
///         Also guards the client mirror actions that name a child tenant (<c>childTenantId</c> in the route
///         or the query, AB#6758). One exception (AB#10714): the mirror removal, marked
///         <see cref="AllowTrackedStaleMirrorRemovalAttribute" />, passes to its handler for a child outside the subtree
///         while the caller's tenant tracks the mirror of exactly that client in exactly that child, so a provider can
///         remove a stale mirror.
///     </para>
///     <para>
///         Follows <see cref="IdentityApiAuthorizationOptions.RoleEnforcement" />: <c>Warn</c> logs and
///         lets the call through, <c>Enforce</c> answers <c>403</c>.
///     </para>
/// </remarks>
internal sealed class AdminProvisioningTargetScopeFilter(
    ITenantDiscoveryService tenantDiscoveryService,
    IOptions<OctoSystemConfiguration> systemConfiguration,
    IOptionsMonitor<IdentityApiAuthorizationOptions> options,
    ILogger<AdminProvisioningTargetScopeFilter> logger) : IAsyncActionFilter
{
    internal const string TenantIdClaim = "tenant_id";

    /// <summary>Route and query parameter names that address a target tenant.</summary>
    internal static readonly string[] TargetParameterNames = ["targetTenantId", "childTenantId"];

    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var targets = CollectTargets(context);
        var targetTenantId = string.Join(",", targets);
        var callerTenantId = context.HttpContext.User.FindFirst(TenantIdClaim)?.Value;

        if (await AreAllInCallerScopeAsync(callerTenantId, targets))
        {
            await next();
            return;
        }

        if (await IsTrackedStaleMirrorRemovalAsync(context, callerTenantId, targets))
        {
            logger.LogInformation(
                "Mirror removal outside the caller's tenant subtree passed to the handler: the caller tenant {CallerTenantId} tracks the mirror of client {ClientId} in tenant {TargetTenantId} (AB#10714)",
                callerTenantId, context.RouteData.Values[ClientIdRouteValue], targetTenantId);
            await next();
            return;
        }

        if (options.CurrentValue.RoleEnforcement == IdentityApiRoleEnforcementMode.Warn)
        {
            logger.LogWarning(
                "Admin provisioning outside the caller's tenant subtree allowed by RoleEnforcement=Warn: caller tenant {CallerTenantId}, target tenant {TargetTenantId}, {Method} {Path}. " +
                "This would be denied with RoleEnforcement=Enforce (AB#5859)",
                callerTenantId, targetTenantId, context.HttpContext.Request.Method,
                context.HttpContext.Request.Path.Value);
            await next();
            return;
        }

        logger.LogWarning(
            "Admin provisioning denied, target outside the caller's tenant subtree: caller tenant {CallerTenantId}, target tenant {TargetTenantId}, {Method} {Path} (AB#5859)",
            callerTenantId, targetTenantId, context.HttpContext.Request.Method,
            context.HttpContext.Request.Path.Value);
        context.Result = new ForbidResult();
    }

    /// <summary>
    ///     Every target tenant the request names: the route values and — AB#6758 — the query values
    ///     (<c>provisionInTenant?childTenantId=</c>); a request that names none is out of scope.
    /// </summary>
    private static List<string> CollectTargets(ActionExecutingContext context)
    {
        var targets = new List<string>();
        foreach (var name in TargetParameterNames)
        {
            if (context.RouteData.Values.TryGetValue(name, out var routeValue) && routeValue is string routeTarget)
            {
                targets.Add(routeTarget);
            }

            foreach (var queryValue in context.HttpContext.Request.Query[name])
            {
                if (queryValue != null)
                {
                    targets.Add(queryValue);
                }
            }
        }

        return targets;
    }

    internal const string TenantIdRouteValue = "tenantId";
    internal const string ClientIdRouteValue = "clientId";
    internal const string ChildTenantIdRouteValue = "childTenantId";

    /// <summary>
    ///     AB#10714: the one exception to the subtree rule. An action marked
    ///     <see cref="AllowTrackedStaleMirrorRemovalAttribute" /> (only the mirror removal) passes on to its handler for a
    ///     child outside the caller's subtree when the caller removes a mirror its own tenant still tracks: the caller's
    ///     tenant is the route tenant, the request names exactly one target - the <c>childTenantId</c> of the route, none
    ///     in the query - and the route tenant holds a tracking row for exactly the route's client id (ordinal) and that
    ///     child (tenant ids compared in their normalised form, trimmed and lower-cased). The handler checks again and
    ///     removes only clients carrying the provider's mirror marker. Any other request, and any failing lookup, is
    ///     refused as before.
    /// </summary>
    private async Task<bool> IsTrackedStaleMirrorRemovalAsync(ActionExecutingContext context, string? callerTenantId,
        IReadOnlyList<string> targets)
    {
        if (!context.ActionDescriptor.EndpointMetadata.OfType<AllowTrackedStaleMirrorRemovalAttribute>().Any())
        {
            return false;
        }

        var routeValues = context.RouteData.Values;
        if (targets.Count != 1 ||
            context.HttpContext.Request.Query.ContainsKey(ChildTenantIdRouteValue) ||
            context.HttpContext.Request.Query.ContainsKey("targetTenantId") ||
            routeValues.GetValueOrDefault(ChildTenantIdRouteValue) is not string childTenantId ||
            routeValues.GetValueOrDefault(ClientIdRouteValue) is not string clientId ||
            routeValues.GetValueOrDefault(TenantIdRouteValue) is not string routeTenantId ||
            string.IsNullOrWhiteSpace(callerTenantId) || string.IsNullOrWhiteSpace(childTenantId) ||
            string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(routeTenantId))
        {
            return false;
        }

        if (!string.Equals(Normalize(callerTenantId), Normalize(routeTenantId), StringComparison.Ordinal))
        {
            return false;
        }

        var mirrorService = context.HttpContext.RequestServices?.GetService<IClientMirrorProvisioningService>();
        if (mirrorService == null)
        {
            return false;
        }

        try
        {
            var child = Normalize(childTenantId);
            var rows = await mirrorService.GetMirrorsAsync(Normalize(routeTenantId), clientId);
            return rows.Any(row =>
                string.Equals(row.ParentClientId, clientId, StringComparison.Ordinal) &&
                row.ChildTenantId != null &&
                string.Equals(Normalize(row.ChildTenantId), child, StringComparison.Ordinal));
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            logger.LogWarning(e,
                "Tracking row lookup for a mirror removal outside the caller's tenant subtree failed; refused (AB#10714)");
            return false;
        }
    }

    private static string Normalize(string tenantId) => tenantId.Trim().ToLowerInvariant();

    private async Task<bool> AreAllInCallerScopeAsync(string? callerTenantId, IReadOnlyList<string> targets)
    {
        if (targets.Count == 0)
        {
            return false;
        }

        foreach (var target in targets)
        {
            if (!await AdminProvisioningTargetScope.IsInCallerScopeAsync(tenantDiscoveryService,
                    systemConfiguration.Value.SystemTenantId, callerTenantId, target))
            {
                return false;
            }
        }

        return true;
    }
}

/// <summary>
///     The target-tenant rule of admin provisioning and of the client mirror actions that name a child tenant, shared by the
///     REST filter (<see cref="AdminProvisioningTargetScopeFilter" />) and the method handlers those endpoints are facades of:
///     the target must be the caller's own tenant (the <c>tenant_id</c> its token was issued for) or a direct or indirect
///     child of it in the tenant registry; a caller of the system tenant reaches every tenant. A missing caller tenant or
///     target is out of scope.
/// </summary>
internal static class AdminProvisioningTargetScope
{
    /// <summary><c>true</c> when <paramref name="targetTenantId" /> is in the subtree of <paramref name="callerTenantId" />.</summary>
    public static async Task<bool> IsInCallerScopeAsync(ITenantDiscoveryService tenantDiscoveryService,
        string systemTenantId, string? callerTenantId, string? targetTenantId)
    {
        if (string.IsNullOrWhiteSpace(callerTenantId) || string.IsNullOrWhiteSpace(targetTenantId))
        {
            return false;
        }

        var caller = callerTenantId.Trim();
        var target = targetTenantId.Trim();

        if (string.Equals(caller, systemTenantId.Trim(), StringComparison.OrdinalIgnoreCase) ||
            string.Equals(caller, target, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var descendants = await tenantDiscoveryService.GetScopeDescendantsAsync(caller);
        return descendants != null &&
               descendants.Any(d => string.Equals(d, target, StringComparison.OrdinalIgnoreCase));
    }
}
