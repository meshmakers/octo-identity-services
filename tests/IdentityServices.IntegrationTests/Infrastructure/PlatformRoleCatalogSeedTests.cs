using FluentAssertions;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Infrastructure;

/// <summary>
///     The real platform role catalog over the embedded <c>System.Identity.Bootstrap</c> seed: names and seed rtIds of the
///     platform roles, also when a role entity's well-known name was cleared.
/// </summary>
public class PlatformRoleCatalogSeedTests
{
    /// <summary>rtId of <c>TenantManagement</c> in the seed.</summary>
    private const string TenantManagementSeedRtId = "660000000000000000000001";

    [Fact]
    public void SeedRtId_WithoutItsWellKnownName_IsStillAPlatformRole()
    {
        var catalog = TestDeclaredRolePolicy.Catalog;
        var role = new RtRole
        {
            RtId = new OctoObjectId(TenantManagementSeedRtId), Name = "Renamed", NormalizedName = "RENAMED",
            RtWellKnownName = null
        };

        catalog.IsPlatformRole(role).Should().BeTrue();
    }

    [Theory]
    [InlineData("UserManagement")]
    [InlineData("usermanagement")]
    [InlineData("TenantManagement")]
    [InlineData("CommunicationManagement")]
    public void PlatformRoleNames_AreKnown_CaseInsensitively(string name)
    {
        TestDeclaredRolePolicy.Catalog.IsPlatformRoleName(name).Should().BeTrue();
    }

    [Theory]
    [InlineData("AccountingManagement")]
    [InlineData("AccountingPipelineReader")]
    [InlineData("MyCustomRole")]
    public void AppAndCustomRoleNames_AreNotPlatformNames(string name)
    {
        TestDeclaredRolePolicy.Catalog.IsPlatformRoleName(name).Should().BeFalse();
    }

    [Fact]
    public void TheSeed_IsReadable()
    {
        TestDeclaredRolePolicy.Catalog.IsSeedReadable.Should().BeTrue();
    }
}
