using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Methods;
using Meshmakers.Octo.Services.Methods;
using Microsoft.AspNetCore.Mvc;

namespace Meshmakers.Octo.Backend.IdentityServices.TenantApi.v1.Controllers;

/// <summary>
/// RFC 9457 problem responses of refused role changes (AB#7914). The <c>code</c> extension is language-neutral and
/// stable (<see cref="RoleChangeReasons" />); the title is a readable sentence that Studio shows unchanged.
/// </summary>
public static class RoleChangeProblems
{
    /// <summary>Event name of the audit record written for every refused role change.</summary>
    public const string AuditEventName = "Identity.RoleChangeRefused";

    /// <summary>403 for <c>self-grant</c> and <c>role-not-held</c>, 409 for <c>last-administrator</c> and <c>built-in-role</c>.</summary>
    public static ObjectResult ToResult(RoleChangeDecision decision)
    {
        var status = decision.Reason is RoleChangeReasons.LastAdministrator or RoleChangeReasons.BuiltInRole
            ? StatusCodes.Status409Conflict
            : StatusCodes.Status403Forbidden;
        var problem = new ProblemDetails
        {
            Status = status,
            Title = decision.Title,
            Extensions = { ["code"] = decision.Reason }
        };
        if (decision.Reason is RoleChangeReasons.RoleNotHeld or RoleChangeReasons.BuiltInRole && decision.RoleNames.Count > 0)
        {
            problem.Extensions["roleNames"] = decision.RoleNames;
        }

        // AB#10505: why the sole-administrator exception did not apply to a self-grant (other-administrator,
        // not-local-user, platform-role, sole-admin-window) - the standard `detail` member, not an extension, so the
        // answer never carries the key twice.
        problem.Detail = decision.Detail;

        return new ObjectResult(problem)
        {
            StatusCode = status,
            ContentTypes = { "application/problem+json" }
        };
    }

    /// <summary>
    ///     The decision of the role change guard when a REST facade's method refused the call because of it
    ///     (<c>METHOD_FORBIDDEN</c> with a guard <c>reason</c>), else <c>null</c>. Other refusals (<c>role-required</c>,
    ///     <c>data-permission</c>) are not guard decisions. The facade turns the decision back into the REST answer
    ///     (<see cref="ToResult" />, with the WARN log and the <see cref="AuditEventName" /> record).
    /// </summary>
    public static RoleChangeDecision? RefusalOf(CkMethodResponse response)
    {
        if (response.Success || response.Error is not { Code: CkMethodErrorCodes.MethodForbidden } error ||
            !error.Parameters.TryGetValue("reason", out var reason) ||
            reason is not (RoleChangeReasons.SelfGrant or RoleChangeReasons.RoleNotHeld or
                RoleChangeReasons.LastAdministrator or RoleChangeReasons.BuiltInRole))
        {
            return null;
        }

        var roleNames = error.Parameters.TryGetValue("roleNames", out var names)
            ? names.Split(',', StringSplitOptions.RemoveEmptyEntries)
            : [];
        return new RoleChangeDecision(reason, roleNames)
        {
            Detail = error.Parameters.TryGetValue("detail", out var detail) ? detail : null
        };
    }
}
