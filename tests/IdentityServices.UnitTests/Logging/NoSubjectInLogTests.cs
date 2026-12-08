using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence.Services.FileRoles;
using IdentityServerPersistence.SystemStores;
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
///     No log line carries a user's subject (<c>sub</c>). In this service a user's rtId is its subject, so a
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
    public void CrossTenantSecondFactorFailure_LogName_NamesTheSourceTenant_NeverTheUserId()
    {
        var name = AuthApiController.CrossTenantUserLogName("source\ntenant");

        name.Should().Be("a cross-tenant user of tenant source_tenant").And.NotContain(Subject);
    }

    [Fact]
    public void UserStoreExceptions_CarryNoUserId()
    {
        var rtId = OctoObjectId.Parse(TargetUserRtId);

        NotExistingException.UserWithIdDoesNotExist(rtId).Message.Should().NotContain(TargetUserRtId);
        NotExistingException.UserTokenDoesNotExist(rtId, "[AspNetUserStore]", "AuthenticatorKey").Message.Should()
            .NotContain(TargetUserRtId).And.Contain("AuthenticatorKey");
    }

    [Fact]
    public void TargetText_DropsTheRtIdOfAUserMember_KeepsAGroupMember()
    {
        var groupId = OctoObjectId.GenerateNewId().ToString();
        var childGroupId = OctoObjectId.GenerateNewId().ToString();

        RoleChangeLogText.Target($"group {groupId}, user member {TargetUserRtId}")
            .Should().Be($"group {groupId}, a user member");
        RoleChangeLogText.Target($"group {groupId}, user member {TargetUserRtId} removed")
            .Should().Be($"group {groupId}, a user member removed");
        RoleChangeLogText.Target($"group {groupId}, group member {childGroupId}")
            .Should().Be($"group {groupId}, group member {childGroupId}");
    }

    [Fact]
    public void TargetAndPathText_KeepOnlyLoggableCharacters()
    {
        RoleChangeLogText.Target("mapping other/\"carol\"\r\nFAKE [x]").Should().Be("mapping other/_carol___FAKE _x_");
        RoleChangeLogText.Path($"/tenant/v1/Users/{TargetUserRtId}/roles\nFAKE")
            .Should().Be("/tenant/v1/Users/{id}/roles_FAKE");
        RoleChangeLogText.Target(new string('a', 1000)).Should().HaveLength(RoleChangeLogText.MaxLength);
    }

    [Fact]
    public void PathText_ReplacesRtIdsNextToReplacedCharactersAndBeyondTheCut()
    {
        RoleChangeLogText.Path($"/tenant/v1/Users/\"{TargetUserRtId}\"/roles").Should()
            .Be("/tenant/v1/Users/_{id}_/roles").And.NotContain(TargetUserRtId);
        RoleChangeLogText.Path($"/x_{TargetUserRtId}").Should().NotContain(TargetUserRtId);

        var longPath = new string('a', RoleChangeLogText.MaxLength - 10) + "/" + TargetUserRtId;
        RoleChangeLogText.Path(longPath).Should().NotContain(TargetUserRtId[..10]);
    }

    [Fact]
    public async Task RoleChangeRefusal_LogLine_SanitizesHostileRoleNames()
    {
        var logger = new CapturingLogger<RoleChangeRefusals>();
        var sut = new RoleChangeRefusals(Substitute.For<IIdentityAuditService>(), logger);
        var http = new DefaultHttpContext();
        http.Request.Method = "POST";
        http.Request.Path = "/tenant/v1/Roles";

        await sut.RefuseAsync(http, new RoleChangeCaller(null, "ops", []),
            new RoleChangeDecision(RoleChangeReasons.RoleNotHeld, ["Evil\r\n[WARN] forged \"x\""]), "role Evil\nx");

        var line = logger.Messages.Should().ContainSingle().Subject;
        line.Should().Contain("Evil___WARN__forged__x_").And.Contain("target role Evil_x")
            .And.NotContain("\r").And.NotContain("\n").And.NotContain("\"");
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
