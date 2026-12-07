using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence.Services.FileRoles;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.Backend.IdentityServices.Controllers.Api;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Meshmakers.Octo.Backend.IdentityServices.Services;
using Meshmakers.Octo.Backend.IdentityServices.TenantApi.v1.Controllers;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Microsoft.AspNetCore.Http;
using NSubstitute;
using Shared.TestUtilities.Fakes;
using Xunit;

namespace IdentityServices.UnitTests.Logging;

/// <summary>
///     AB#10636: no log line carries a user's subject (<c>sub</c>). In this service a user's rtId is its subject, so a
///     log line names the caller's client and the event, a user at most by name, and counts instead of user id lists.
///     The audit records keep the subject.
/// </summary>
public class NoSubjectInLogTests
{
    private static readonly string Subject = OctoObjectId.GenerateNewId().ToString();
    private static readonly string TargetUserRtId = OctoObjectId.GenerateNewId().ToString();

    [Fact]
    public void CallerText_OfAUserSession_NamesTheClient_NotTheSubject()
    {
        var text = RoleChangeLogText.Caller(new RoleChangeCaller(Subject, "octo-cli", ["UserManagement"]));

        text.Should().NotContain(Subject).And.Contain("client octo-cli").And.Contain("user session");
    }

    [Fact]
    public void CallerText_OfAClientCredentialsCaller_NamesTheClient()
    {
        RoleChangeLogText.Caller(new RoleChangeCaller(null, "agent-client", []))
            .Should().Be("client agent-client");
    }

    [Fact]
    public void TargetText_DropsTheUserRtId_KeepsOtherTargets()
    {
        RoleChangeLogText.Target($"user {TargetUserRtId}, direct UserManagement removed")
            .Should().NotContain(TargetUserRtId).And.Contain("a user").And.Contain("UserManagement");
        RoleChangeLogText.Target("group 0123456789abcdef01234567").Should().Be("group 0123456789abcdef01234567");
        RoleChangeLogText.Target("client my-client").Should().Be("client my-client");
    }

    [Fact]
    public async Task RoleChangeRefusal_LogLine_NamesTheClient_TheAuditEventKeepsTheSubject()
    {
        var audit = Substitute.For<IIdentityAuditService>();
        var logger = new CapturingLogger<RoleChangeRefusals>();
        var sut = new RoleChangeRefusals(audit, logger);
        var http = new DefaultHttpContext();
        http.Request.Method = "PUT";
        http.Request.Path = $"/tenant/v1/Users/{TargetUserRtId}/roles";

        await sut.RefuseAsync(http, new RoleChangeCaller(Subject, "octo-cli", []),
            new RoleChangeDecision(RoleChangeReasons.RoleNotHeld, ["StreamDataAdmin"]), $"user {TargetUserRtId}");

        logger.AllText.Should().NotContain(Subject).And.NotContain(TargetUserRtId)
            .And.Contain("client octo-cli").And.Contain("StreamDataAdmin");
        await audit.Received(1).StoreFailureAsync(RoleChangeProblems.AuditEventName,
            Arg.Is<string>(m => m.Contains(Subject) && m.Contains(TargetUserRtId)));
    }

    [Fact]
    public void ExternalProviderClaims_DebugText_HasTheTypes_NotTheValues()
    {
        var externalUserId = "external-user-4711";
        var text = AuthApiController.ExternalClaimTypesForLog([
            new Claim(ClaimTypes.NameIdentifier, externalUserId),
            new Claim("sub", externalUserId),
            new Claim(ClaimTypes.Email, "someone@example.com")
        ]);

        text.Should().NotContain(externalUserId).And.NotContain("someone@example.com")
            .And.Contain(ClaimTypes.NameIdentifier).And.Contain("sub").And.Contain(ClaimTypes.Email);
    }

    [Fact]
    public void CallerName_WithOnlyASubject_IsUnknown_NeverTheSubject()
    {
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", Subject)], "Bearer"));

        CallerNameText.From(user).Should().Be(CallerNameText.Unknown);
    }

    [Fact]
    public void CallerName_PrefersTheUserName_ThenTheClient()
    {
        var withName = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", Subject), new Claim("preferred_username", "admin"), new Claim("client_id", "octo-cli")],
            "Bearer"));
        var service = new ClaimsPrincipal(new ClaimsIdentity([new Claim("client_id", "agent-client")], "Bearer"));

        CallerNameText.From(withName).Should().Be("admin");
        CallerNameText.From(service).Should().Be("agent-client");
    }

    [Fact]
    public void FileRoleGrant_LogText_OfAUserEdge_HasNoUserId_GroupAndClientEdgesKeepTheirIds()
    {
        var groupId = OctoObjectId.GenerateNewId().ToString();
        var roleId = OctoObjectId.GenerateNewId().ToString();

        FileRoleGrant.LoggableAssignment(
                new FileRoleGrantEdge(FileRoleGrantSubjectKind.User, TargetUserRtId, roleId), "FileViewer")
            .Should().Be("User:FileViewer");
        FileRoleGrant.LoggableAssignment(
                new FileRoleGrantEdge(FileRoleGrantSubjectKind.Group, groupId, roleId), "FileViewer")
            .Should().Be($"Group:{groupId}:FileViewer");
    }
}
