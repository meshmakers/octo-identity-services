using FluentAssertions;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.ConstructionKit.Contracts.BlueprintCatalogs;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServices.UnitTests.Authorization;

/// <summary>
///     The rule of the external group claim sync: a role claim never adds a user to a group carrying a platform role. The
///     role is matched by itself, by its <c>Name</c> and <c>NormalizedName</c> and by a seed <c>rtId</c>; app and custom roles
///     pass. Runs against the real catalog of the embedded <c>System.Identity.Bootstrap</c> seed.
/// </summary>
public class PlatformRoleExternalClaimClassifierTests
{
    /// <summary>The seed's rtId of UserManagement (System.Identity.Bootstrap, seed-data/roles.yaml).</summary>
    private const string UserManagementSeedRtId = "660000000000000000000002";

    private static PlatformRoleExternalClaimClassifier Classifier()
    {
        var services = new ServiceCollection();
        services.AddBlueprintSystemIdentityBootstrapV1();
        using var provider = services.BuildServiceProvider();
        var catalog = new BootstrapPlatformRoleCatalog(provider.GetServices<IBlueprintEmbeddedSource>().ToList(),
            NullLogger<BootstrapPlatformRoleCatalog>.Instance);
        return new PlatformRoleExternalClaimClassifier(catalog, catalog);
    }

    private static RtRole Role(string name, string? wellKnownName, string? normalizedName = null, string? rtId = null)
    {
        var role = new RtRoleBuilder().WithName(name).Build();
        role.RtId = rtId == null ? OctoObjectId.GenerateNewId() : new OctoObjectId(rtId);
        role.RtWellKnownName = wellKnownName;
        role.NormalizedName = normalizedName ?? name.ToUpperInvariant();
        return role;
    }

    [Theory]
    [InlineData("TenantManagement")]
    [InlineData("UserManagement")]
    [InlineData("SecretManagement")]
    public void APlatformRole_IsRefused(string name)
    {
        Classifier().IsRefusedForClaims(Role(name, name)).Should().BeTrue();
    }

    [Fact]
    public void AnAppRoleOfABlueprint_Passes()
    {
        Classifier().IsRefusedForClaims(Role("EnergyCommunityManagement", "EnergyCommunityManagement")).Should()
            .BeFalse("app roles keep syncing from identity provider claims");
    }

    [Fact]
    public void ACustomRole_Passes()
    {
        Classifier().IsRefusedForClaims(Role("Plant operators", null)).Should().BeFalse();
    }

    [Fact]
    public void ACustomRole_NamedLikeAPlatformRole_IsRefused()
    {
        Classifier().IsRefusedForClaims(Role("UserManagement", null)).Should()
            .BeTrue("tokens carry the role name, a copy must not carry a platform name past the rule");
    }

    [Theory]
    [InlineData("TENANTMANAGEMENT")]
    [InlineData("tenantManagement")]
    [InlineData("usermanagement")]
    public void ACustomRole_NamedLikeAPlatformRoleInAnotherCase_IsRefused(string name)
    {
        Classifier().IsRefusedForClaims(Role(name, null, normalizedName: "PIPELINEHELPER")).Should()
            .BeTrue("the role change guard compares role claims case-insensitively");
    }

    [Fact]
    public void ARole_WhoseNormalizedNameIsAnUpperCasePlatformName_IsRefused()
    {
        Classifier().IsRefusedForClaims(Role("pipeline-helper", null, normalizedName: "TENANTMANAGEMENT")).Should()
            .BeTrue();
    }

    [Fact]
    public void ARole_WhoseNameIsAPlatformRole_ButWhoseNormalizedNameIsNot_IsRefused()
    {
        Classifier().IsRefusedForClaims(Role("UserManagement", null, normalizedName: "PIPELINEHELPER")).Should()
            .BeTrue("the token carries the Name, not the NormalizedName");
    }

    [Fact]
    public void ARole_WhoseNormalizedNameIsAPlatformRole_IsRefused()
    {
        Classifier().IsRefusedForClaims(Role("pipeline-helper", null, normalizedName: "TenantManagement")).Should()
            .BeTrue();
    }

    [Fact]
    public void ASeedPlatformRole_WhoseWellKnownNameWasCleared_IsRefused_ByItsRtId()
    {
        Classifier().IsRefusedForClaims(Role("Renamed", null, rtId: UserManagementSeedRtId)).Should().BeTrue();
    }
}
