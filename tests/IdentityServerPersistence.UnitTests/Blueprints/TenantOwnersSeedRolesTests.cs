using IdentityServerPersistence.Services.TenantOwners;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using YamlDotNet.RepresentationModel;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Blueprints;

/// <summary>
///     AB#10572: <see cref="TenantOwnersSeedRoles" /> - the only roles the migration 9→10 grants TenantOwners - equals the
///     <c>AssignedRole</c> edges the System.Identity.Bootstrap seed gives the group, with the names the roles seed gives
///     those rtIds; SecretManagement (own one-time grant) and the two excluded roles are not in it. Pinned against the seed
///     files, so a new seed edge or role fails here.
/// </summary>
public class TenantOwnersSeedRolesTests
{
    private const string TenantOwnersRtId = "660000000000000000000040";
    private const string SecretManagementRtId = "660000000000000000000060";

    private static readonly string BlueprintDirectory = Path.Combine(FindRepositoryRoot(), "src",
        "Persistence.IdentityCkModel", "Blueprints", "System.Identity.Bootstrap");

    [Fact]
    public void TheSet_IsExactlyTheSeedEdgesOfTenantOwners()
    {
        var expected = SeedGroupRoleIds().Select(id => id.ToUpperInvariant()).Order().ToList();
        Assert.DoesNotContain(SecretManagementRtId, expected, StringComparer.OrdinalIgnoreCase);

        Assert.Equal(expected, TenantOwnersSeedRoles.Roles.Keys.Select(k => k.ToUpperInvariant()).Order().ToList());
    }

    [Fact]
    public void TheNames_AreTheWellKnownNamesTheRolesSeedGivesTheRtIds()
    {
        var seedRoles = LoadEntities("seed-data/roles.yaml")
            .ToDictionary(e => Scalar(e, "rtId")!, e => Scalar(e, "rtWellKnownName")!, StringComparer.OrdinalIgnoreCase);

        foreach (var (rtId, name) in TenantOwnersSeedRoles.Roles)
        {
            Assert.Equal(seedRoles[rtId], name);
        }
    }

    [Fact]
    public void TheExcludedRoles_AreNotInTheSeedGroup_NorInTheSet()
    {
        var seedRoles = LoadEntities("seed-data/roles.yaml")
            .ToDictionary(e => Scalar(e, "rtWellKnownName")!, e => Scalar(e, "rtId")!, StringComparer.OrdinalIgnoreCase);
        var groupRoleIds = SeedGroupRoleIds().ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var name in TenantOwnersExcludedRoles.Names)
        {
            Assert.DoesNotContain(seedRoles[name], groupRoleIds);
            Assert.DoesNotContain(name, TenantOwnersSeedRoles.Roles.Values, StringComparer.OrdinalIgnoreCase);
        }
    }

    [Theory]
    [InlineData("660000000000000000000001", "TenantManagement", true)]
    [InlineData("660000000000000000000060", "SecretManagement", false)] // own one-time grant, never the migration
    [InlineData("660000000000000000000063", "AiBudgetAdmin", false)]
    [InlineData("660000000000000000000064", "ClientProvisioning", false)]
    [InlineData("6700000000000000000000aa", "UserManagement", true)] // a tenant from before the blueprint seed
    [InlineData("6700000000000000000000ab", "ClientProvisioning", false)] // excluded by name, whatever its rtId
    [InlineData("6700000000000000000000ac", "SomeFutureRole", false)]
    public void IsSeedRole_ByRtIdOrLegacyName_NeverAnExcludedRole(string rtId, string name, bool expected)
    {
        var role = new RtRole { RtId = new OctoObjectId(rtId), Name = name, NormalizedName = name.ToUpperInvariant() };

        Assert.Equal(expected, TenantOwnersSeedRoles.IsSeedRole(role));
    }

    private static IEnumerable<string> SeedGroupRoleIds()
    {
        var group = Assert.Single(LoadEntities("seed-data/groups.yaml"), e => Scalar(e, "rtId") == TenantOwnersRtId);
        return ((YamlSequenceNode)group.Children[new YamlScalarNode("associations")]).Children
            .OfType<YamlMappingNode>()
            .Where(a => Scalar(a, "roleId") == "System.Identity/AssignedRole")
            .Select(a => Scalar(a, "targetRtId")!)
            .ToList();
    }

    private static List<YamlMappingNode> LoadEntities(string relativePath)
    {
        using var reader = new StreamReader(Path.Combine(BlueprintDirectory, relativePath));
        var stream = new YamlStream();
        stream.Load(reader);
        return ((YamlSequenceNode)((YamlMappingNode)stream.Documents[0].RootNode)
                .Children[new YamlScalarNode("entities")]).Children
            .OfType<YamlMappingNode>()
            .ToList();
    }

    private static string? Scalar(YamlMappingNode node, string key) =>
        node.Children.TryGetValue(new YamlScalarNode(key), out var value) && value is YamlScalarNode scalar
            ? scalar.Value
            : null;

    private static string FindRepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory != null && !File.Exists(Path.Combine(directory.FullName, "Octo.Identity.sln")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ??
               throw new InvalidOperationException("Octo.Identity.sln not found above the test output directory.");
    }
}
