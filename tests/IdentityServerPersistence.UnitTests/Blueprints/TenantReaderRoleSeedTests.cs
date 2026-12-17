using YamlDotNet.RepresentationModel;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Blueprints;

/// <summary>
///     <c>System.Identity.Bootstrap</c> 1.16.0 seeds the read-only role <c>TenantReader</c> (stable rtId 660…66), assigns it
///     to the group TenantOwners and bumps the blueprint version so existing tenants re-import the seed. Invariant: the role
///     carries no data permission, so it grants no write or delete of any protected type; the only seed edge that touches it
///     is the TenantOwners assignment. Pinned against the seed files.
/// </summary>
public class TenantReaderRoleSeedTests
{
    private const string TenantReaderRtId = "660000000000000000000066";
    private const string TenantOwnersRtId = "660000000000000000000040";

    private static readonly string BlueprintDirectory = Path.Combine(FindRepositoryRoot(), "src",
        "Persistence.IdentityCkModel", "Blueprints", "System.Identity.Bootstrap");

    [Fact]
    public void RolesSeed_ContainsTenantReader_WithTheWellKnownNameAndNormalizedName()
    {
        var role = Assert.Single(LoadEntities("seed-data/roles.yaml"),
            e => Scalar(e, "rtWellKnownName") == "TenantReader");

        Assert.Equal(TenantReaderRtId, Scalar(role, "rtId"));
        Assert.Equal("System.Identity/Role", Scalar(role, "ckTypeId"));
        Assert.Equal("TenantReader", Attribute(role, "System/Name"));
        Assert.Equal("TENANTREADER", Attribute(role, "System.Identity/NormalizedName"));
    }

    [Fact]
    public void TenantReaderRtId_IsNotUsedByAnyOtherSeedEntity()
    {
        var all = AllSeedEntities().Where(e => Scalar(e, "rtId") == TenantReaderRtId).ToList();

        Assert.Single(all);
    }

    [Fact]
    public void TheRoleGrantsNoDataPermission()
    {
        // No GrantsPermission edge: no write, delete or read grant of a type protected by a data policy.
        var role = Assert.Single(LoadEntities("seed-data/roles.yaml"), e => Scalar(e, "rtId") == TenantReaderRtId);

        Assert.False(role.Children.ContainsKey(new YamlScalarNode("associations")));
    }

    [Fact]
    public void TheOnlySeedEdgeToTheRole_IsTheTenantOwnersAssignment()
    {
        // Abuse case: a later seed change that wires a data permission or policy to the read-only role (it would turn
        // TenantReader into a writer). Every edge that targets the role must be TenantOwners' AssignedRole edge.
        var edges = AllSeedEntities()
            .SelectMany(e => Associations(e).Select(a => (Origin: Scalar(e, "rtId"), Role: Scalar(a, "roleId"),
                Target: Scalar(a, "targetRtId"))))
            .Where(edge => edge.Target == TenantReaderRtId)
            .ToList();

        var edge = Assert.Single(edges);
        Assert.Equal(TenantOwnersRtId, edge.Origin);
        Assert.Equal("System.Identity/AssignedRole", edge.Role);
    }

    [Fact]
    public void BlueprintVersion_IsAtLeast1_16_0_AndTheHistoryNamesTheReimport()
    {
        var document = LoadDocument("blueprint.yaml");
        var blueprintId = Scalar(document, "blueprintId");

        Assert.NotNull(blueprintId);
        var version = Version.Parse(blueprintId!["System.Identity.Bootstrap-".Length..]);
        Assert.True(version >= new Version(1, 16, 0),
            $"blueprint version {version} must be at least 1.16.0 (TenantReader), or existing tenants never get the role");
        var description = Scalar(document, "description")!;
        Assert.Contains("1.16.0: adds the read-only role `TenantReader`", description);
        Assert.Contains("The version bump makes every existing tenant re-import the seed", description);
    }

    private static IEnumerable<YamlMappingNode> AllSeedEntities() =>
        Directory.EnumerateFiles(Path.Combine(BlueprintDirectory, "seed-data"), "*.yaml", SearchOption.AllDirectories)
            .SelectMany(file => LoadEntities(Path.GetRelativePath(BlueprintDirectory, file)));

    private static IEnumerable<YamlMappingNode> Associations(YamlMappingNode entity) =>
        entity.Children.TryGetValue(new YamlScalarNode("associations"), out var node) && node is YamlSequenceNode list
            ? list.Children.OfType<YamlMappingNode>()
            : [];

    private static List<YamlMappingNode> LoadEntities(string relativePath) =>
        ((YamlSequenceNode)LoadDocument(relativePath).Children[new YamlScalarNode("entities")]).Children
        .OfType<YamlMappingNode>()
        .ToList();

    private static string? Attribute(YamlMappingNode entity, string attributeId)
    {
        if (!entity.Children.TryGetValue(new YamlScalarNode("attributes"), out var node) ||
            node is not YamlSequenceNode attributes)
        {
            return null;
        }

        var attribute = attributes.Children.OfType<YamlMappingNode>().FirstOrDefault(a => Scalar(a, "id") == attributeId);
        return attribute == null ? null : Scalar(attribute, "value");
    }

    private static YamlMappingNode LoadDocument(string relativePath)
    {
        using var reader = new StreamReader(Path.Combine(BlueprintDirectory, relativePath));
        var stream = new YamlStream();
        stream.Load(reader);
        return (YamlMappingNode)stream.Documents[0].RootNode;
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

        return directory?.FullName ?? throw new InvalidOperationException("Octo.Identity.sln not found above the test output directory.");
    }
}
