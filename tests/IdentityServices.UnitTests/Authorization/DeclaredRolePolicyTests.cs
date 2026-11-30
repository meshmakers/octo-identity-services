using FluentAssertions;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.UnitTests.Authorization;

/// <summary>
///     The rule for declared roles on the identity bus path. Platform role names are refused by name (the declared one, and
///     the name and lookup key of every role it resolves to), whichever role entity the store returns first; platform role
///     entities are refused under any name; the pipeline baseline, app roles and custom roles pass; an ambiguous
///     non-platform name grants nothing and blocks removal; an unreadable platform role set refuses and removes nothing.
/// </summary>
public class DeclaredRolePolicyTests
{
    private static readonly HashSet<string> PlatformNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "UserManagement", "TenantManagement", "DataModelManagement", "CommunicationManagement", "StreamDataReader",
        "FileManagement"
    };

    private readonly DeclaredRolePolicy _policy = new(new FakeCatalog());

    [Theory]
    [InlineData("CommunicationManagement")]
    [InlineData("StreamDataReader")]
    [InlineData("FileManagement")]
    public void BaselinePlatformRole_IsAllowed(string name)
    {
        var role = Role(name, name);
        _policy.Evaluate(name, [role]).Role.Should().BeSameAs(role);
    }

    [Fact]
    public void BaselineName_OnACustomRole_IsAllowed_BecauseTheTokenCarriesOnlyTheBaselineName()
    {
        var role = Role("CommunicationManagement", null);
        _policy.Evaluate("CommunicationManagement", [role]).IsAllowed.Should().BeTrue();
    }

    [Fact]
    public void PlatformName_UnderAnotherLookupKey_IsRefused()
    {
        var disguised = Role("UserManagement", null);
        disguised.NormalizedName = "PIPELINEHELPER";

        _policy.Evaluate("PipelineHelper", [disguised]).Reason.Should().Be(DeclaredRoleRefusalReasons.PlatformRole);
    }

    [Fact]
    public void BaselineName_AsLookupKeyOfARoleNamedLikeAPlatformRole_IsRefused()
    {
        var disguised = Role("UserManagement", null);
        disguised.NormalizedName = "STREAMDATAREADER";
        var baseline = Role("StreamDataReader", "StreamDataReader");

        _policy.Evaluate("StreamDataReader", [disguised, baseline]).IsAllowed.Should().BeFalse();
        _policy.Evaluate("StreamDataReader", [baseline, disguised]).IsAllowed.Should().BeFalse();
    }

    [Fact]
    public void HarmlessName_WithAPlatformNamedLookAlike_IsRefused_ButBlocksRemoval()
    {
        var app = Role("AccountingManagement", "AccountingManagement");
        var disguised = Role("UserManagement", null);
        disguised.NormalizedName = "ACCOUNTINGMANAGEMENT";

        var decision = _policy.Evaluate("AccountingManagement", [app, disguised]);

        decision.Reason.Should().Be(DeclaredRoleRefusalReasons.PlatformRole);
        decision.BlocksRemoval.Should().BeTrue("the held AccountingManagement edge must not be taken away");
    }

    [Fact]
    public void BaselineName_WithAnAppRoleOfThatNameNextToIt_GrantsOnlyThePlatformRole()
    {
        var app = Role("FileManagement", "SomeAppRole");
        var platform = Role("FileManagement", "FileManagement");

        _policy.Evaluate("FileManagement", [app, platform]).Role.Should().BeSameAs(platform);
    }

    [Fact]
    public void BaselineName_WithACustomDuplicate_GrantsThePlatformRole()
    {
        var platform = Role("FileManagement", "FileManagement");
        var custom = Role("FileManagement", null);
        _policy.Evaluate("FileManagement", [custom, platform]).Role.Should().BeSameAs(platform);
    }

    [Theory]
    [InlineData("UserManagement")]
    [InlineData("usermanagement")]
    [InlineData("TenantManagement")]
    public void PlatformRole_OutsideTheBaseline_IsRefused(string declared)
    {
        _policy.Evaluate(declared, [Role("UserManagement", "UserManagement")]).Reason.Should()
            .Be(DeclaredRoleRefusalReasons.PlatformRole);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void CustomRoleWithAPlatformName_NextToTheRealOne_IsRefused_WhicheverComesFirst(bool customFirst)
    {
        var custom = Role("UserManagement", null);
        var platform = Role("UserManagement", "UserManagement");
        IReadOnlyList<RtRole> matches = customFirst ? [custom, platform] : [platform, custom];

        var decision = _policy.Evaluate("UserManagement", matches);

        decision.Reason.Should().Be(DeclaredRoleRefusalReasons.PlatformRole);
        decision.Role.Should().BeNull();
        decision.BlocksRemoval.Should().BeFalse("a refused platform name is decided, so the sync may remove its edge");
    }

    [Fact]
    public void CustomRoleWithAPlatformName_Alone_IsRefusedByName()
    {
        _policy.Evaluate("UserManagement", [Role("UserManagement", null)]).Reason.Should()
            .Be(DeclaredRoleRefusalReasons.PlatformRole);
    }

    [Fact]
    public void PlatformRoleEntity_UnderAnotherName_IsRefused()
    {
        _policy.Evaluate("Harmless", [Role("Harmless", "TenantManagement")]).Reason.Should()
            .Be(DeclaredRoleRefusalReasons.PlatformRole);
    }

    [Fact]
    public void BaselineName_OnARenamedPlatformRoleEntity_IsRefused()
    {
        // The UserManagement entity renamed to CommunicationManagement: its data permissions follow the entity.
        _policy.Evaluate("CommunicationManagement", [Role("CommunicationManagement", "UserManagement")]).Reason
            .Should().Be(DeclaredRoleRefusalReasons.PlatformRole);
    }

    [Theory]
    [InlineData("AccountingManagement")]
    [InlineData("AccountingPipelineReader")]
    public void AppRole_IsAllowed(string name)
    {
        _policy.Evaluate(name, [Role(name, name)]).IsAllowed.Should().BeTrue();
    }

    [Fact]
    public void CustomRole_IsAllowed()
    {
        _policy.Evaluate("MyCustomRole", [Role("MyCustomRole", null)]).IsAllowed.Should().BeTrue();
    }

    [Fact]
    public void AmbiguousAppRoleName_GrantsNothing_AndBlocksRemoval()
    {
        var decision = _policy.Evaluate("AccountingManagement",
            [Role("AccountingManagement", "AccountingManagement"), Role("AccountingManagement", null)]);

        decision.Reason.Should().Be(DeclaredRoleRefusalReasons.AmbiguousName);
        decision.BlocksRemoval.Should().BeTrue();
    }

    [Fact]
    public void FailClosedCatalog_RefusesEveryNameOutsideTheBaseline_AndRemovesNothing()
    {
        var policy = new DeclaredRolePolicy(new EmptyCatalog());

        var refused = policy.Evaluate("AccountingManagement", [Role("AccountingManagement", "AccountingManagement")]);

        refused.IsAllowed.Should().BeFalse();
        refused.BlocksRemoval.Should().BeTrue("a broken seed must not take an app role away that the account holds");
        policy.Evaluate("CommunicationManagement", [Role("CommunicationManagement", "CommunicationManagement")])
            .IsAllowed.Should().BeTrue();
    }

    [Fact]
    public void ReadableCatalog_RefusalOfAPlatformRole_AllowsRemoval()
    {
        _policy.Evaluate("UserManagement", [Role("UserManagement", "UserManagement")]).BlocksRemoval.Should().BeFalse();
    }

    [Theory]
    [InlineData("UserManagement", "UserManagement")]
    [InlineData("UserManagement", null)]
    [InlineData("PolicyRenamed", "TenantManagement")]
    public void EdgeTarget_ThatIsAPlatformRoleOutsideTheBaseline_IsARefusedPlatformRole(string name, string? wellKnownName)
    {
        _policy.IsRefusedPlatformRole(Role(name, wellKnownName)).Should().BeTrue();
    }

    [Fact]
    public void EdgeTarget_WithAPlatformNameOnlyAsLookupKey_IsARefusedPlatformRole()
    {
        var disguised = Role("PipelineHelper", null);
        disguised.NormalizedName = "USERMANAGEMENT";

        _policy.IsRefusedPlatformRole(disguised).Should().BeTrue();
    }

    [Theory]
    [InlineData("CommunicationManagement", "CommunicationManagement")]
    [InlineData("FileManagement", "FileManagement")]
    [InlineData("AccountingManagement", "AccountingManagement")]
    [InlineData("MyCustomRole", null)]
    public void EdgeTarget_BaselineAppOrCustomRole_IsNotARefusedPlatformRole(string name, string? wellKnownName)
    {
        _policy.IsRefusedPlatformRole(Role(name, wellKnownName)).Should().BeFalse();
    }

    [Fact]
    public void EdgeTarget_HeldAppRole_WhoseLookupKeyALookAlikeShares_IsNotARefusedPlatformRole()
    {
        // The look-alike (Name UserManagement under the app role's lookup key) is judged on its own entity; the held app
        // role's edge points at the app role itself.
        var app = Role("AccountingManagement", "AccountingManagement");
        var disguised = Role("UserManagement", null);
        disguised.NormalizedName = "ACCOUNTINGMANAGEMENT";

        _policy.IsRefusedPlatformRole(app).Should().BeFalse();
        _policy.IsRefusedPlatformRole(disguised).Should().BeTrue();
    }

    [Fact]
    public void EdgeTarget_WithAnUnreadableCatalog_IsNeverARefusedPlatformRole()
    {
        new DeclaredRolePolicy(new EmptyCatalog())
            .IsRefusedPlatformRole(Role("UserManagement", "UserManagement")).Should().BeFalse(
                "a broken seed must not take anything away");
    }

    private static RtRole Role(string name, string? wellKnownName) => new()
    {
        RtId = OctoObjectId.GenerateNewId(),
        Name = name,
        NormalizedName = name.ToUpperInvariant(),
        RtWellKnownName = wellKnownName
    };

    private sealed class FakeCatalog : IPlatformRoleCatalog
    {
        public bool IsPlatformRole(RtRole role) =>
            role.RtWellKnownName != null && PlatformNames.Contains(role.RtWellKnownName);

        public bool IsPlatformRoleName(string roleName) => PlatformNames.Contains(roleName);

        public bool IsSeedReadable => true;
    }

    /// <summary>The catalog when the Bootstrap seed could not be read: every built-in role and every name is platform.</summary>
    private sealed class EmptyCatalog : IPlatformRoleCatalog
    {
        public bool IsPlatformRole(RtRole role) => !string.IsNullOrEmpty(role.RtWellKnownName);

        public bool IsPlatformRoleName(string roleName) => true;

        public bool IsSeedReadable => false;
    }
}
