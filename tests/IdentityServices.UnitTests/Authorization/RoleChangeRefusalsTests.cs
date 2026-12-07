using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Services.Infrastructure;
using Meshmakers.Octo.Services.Notifications.Generated.System.Notification.v2;
using Meshmakers.Octo.Services.Notifications.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Xunit;

namespace IdentityServices.UnitTests.Authorization;

/// <summary>
///     A refusal of the role change guard on a REST endpoint is stored as a warning event named
///     <c>Identity.RoleChangeRefused</c>, never as an error: the guard said no, nothing failed. The tenant rule of the
///     record stays: the request tenant's event log, the system event log when the request has no tenant.
/// </summary>
public class RoleChangeRefusalsTests
{
    private readonly IEventRepository _events = Substitute.For<IEventRepository>();

    public static TheoryData<string, string?> GuardRefusals => new()
    {
        { RoleChangeReasons.SelfGrant, null },
        { RoleChangeReasons.SelfGrant, SoleAdministratorDetails.OtherAdministrator },
        { RoleChangeReasons.RoleNotHeld, null },
        { RoleChangeReasons.LastAdministrator, null }
    };

    private (RoleChangeRefusals Sut, HttpContext Http) Create(string? requestTenant)
    {
        var http = new DefaultHttpContext();
        http.Request.Method = "PUT";
        http.Request.Path = "/tenant-a/v1/users/u1/roles";
        if (requestTenant != null)
        {
            http.Items[InfrastructureCommon.TenantIdName] = requestTenant;
        }

        var accessor = Substitute.For<IHttpContextAccessor>();
        accessor.HttpContext.Returns(http);
        var audit = new IdentityAuditService(_events, accessor, NullLogger<IdentityAuditService>.Instance);
        return (new RoleChangeRefusals(audit, NullLogger<RoleChangeRefusals>.Instance), http);
    }

    [Theory]
    [MemberData(nameof(GuardRefusals))]
    public async Task RestRefusal_IsStoredAsWarningInTheRequestTenant_NeverAsError(string reason, string? detail)
    {
        var (sut, http) = Create("tenant-a");
        var decision = new RoleChangeDecision(reason, ["Development"]) { Detail = detail };

        await sut.RefuseAsync(http, new RoleChangeCaller("subject-1", null, []), decision, "user u1");

        await _events.Received(1).StoreWarningEvent("tenant-a", RtEventSourcesEnum.IdentityService,
            Arg.Is<string>(m => m.StartsWith("[Identity.RoleChangeRefused] ") && m.Contains($"({reason})") &&
                                (detail == null || m.Contains($"detail {detail}"))),
            Arg.Any<RtEntityId?>());
        await _events.DidNotReceiveWithAnyArgs().StoreErrorEvent(default!, default, default!, default);
        await _events.DidNotReceiveWithAnyArgs().StoreSystemErrorEvent(default, default!, default);
    }

    [Fact]
    public async Task RestRefusal_WithoutRequestTenant_IsStoredAsSystemWarning_NeverAsError()
    {
        var (sut, http) = Create(null);
        var decision = new RoleChangeDecision(RoleChangeReasons.LastAdministrator, ["UserManagement"]);

        await sut.RefuseAsync(http, new RoleChangeCaller(null, "client-1", []), decision, "group g1");

        await _events.Received(1).StoreSystemWarningEvent(RtEventSourcesEnum.IdentityService,
            Arg.Is<string>(m => m.StartsWith("[Identity.RoleChangeRefused] ") && m.Contains("(last-administrator)")),
            Arg.Any<RtEntityId?>());
        await _events.DidNotReceiveWithAnyArgs().StoreSystemErrorEvent(default, default!, default);
        await _events.DidNotReceiveWithAnyArgs().StoreErrorEvent(default!, default, default!, default);
    }
}
