using YamlDotNet.RepresentationModel;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Blueprints;

/// <summary>
///     <c>System.Identity.Bootstrap</c> 1.14.0 seeds the narrow CD role <c>WorkloadDeployment</c>
///     (stable rtId 660…65), assigns it to the group TenantOwners and bumps the blueprint version so existing tenants
///     re-import the seed. The name matches <c>CommonConstants.WorkloadDeploymentRole</c> (octo-sdk) and the role
///     System.Communication 4.25.0 declares on DeployableWorkload.SetChartVersion-1 and Deploy-1. Pinned against the seed
///     files.
/// </summary>
public class WorkloadDeploymentRoleSeedTests
{
    private const string WorkloadDeploymentRtId = "660000000000000000000065";
    private const string TenantOwnersRtId = "660000000000000000000040";

    private static readonly string BlueprintDirectory = Path.Combine(FindRepositoryRoot(), "src",
        "Persistence.IdentityCkModel", "Blueprints", "System.Identity.Bootstrap");

    [Fact]
    public void RolesSeed_ContainsWorkloadDeployment_WithTheWellKnownNameAndNormalizedName()
    {
        var role = Assert.Single(LoadEntities("seed-data/roles.yaml"),
            e => Scalar(e, "rtWellKnownName") == "WorkloadDeployment");

        Assert.Equal(WorkloadDeploymentRtId, Scalar(role, "rtId"));
        Assert.Equal("System.Identity/Role", Scalar(role, "ckTypeId"));
        Assert.Equal("WorkloadDeployment", Attribute(role, "System/Name"));
        Assert.Equal("WORKLOADDEPLOYMENT", Attribute(role, "System.Identity/NormalizedName"));
        Assert.Equal(Meshmakers.Octo.Communication.Contracts.CommonConstants.WorkloadDeploymentRole,
            Attribute(role, "System/Name"));
    }

    [Fact]
    public void WorkloadDeploymentRtId_IsNotUsedByAnyOtherSeedEntity()
    {
        var all = Directory.EnumerateFiles(Path.Combine(BlueprintDirectory, "seed-data"), "*.yaml",
                SearchOption.AllDirectories)
            .SelectMany(file => LoadEntities(Path.GetRelativePath(BlueprintDirectory, file)))
            .Where(e => Scalar(e, "rtId") == WorkloadDeploymentRtId)
            .ToList();

        Assert.Single(all);
    }

    [Fact]
    public void TenantOwnersGroup_HoldsWorkloadDeployment()
    {
        // The administrators hold the role through TenantOwners, which the role change guard requires before
        // Client.SetMirrorRoles-1 accepts it on a mirror list.
        var group = Assert.Single(LoadEntities("seed-data/groups.yaml"), e => Scalar(e, "rtId") == TenantOwnersRtId);

        var targets = ((YamlSequenceNode)group.Children[new YamlScalarNode("associations")]).Children
            .OfType<YamlMappingNode>()
            .Where(a => Scalar(a, "roleId") == "System.Identity/AssignedRole")
            .Select(a => Scalar(a, "targetRtId"))
            .ToList();

        Assert.Single(targets, t => t == WorkloadDeploymentRtId);
    }

    [Fact]
    public void TheRoleGrantsNoDataPermission()
    {
        // The role opens two CK methods and their REST endpoints; it carries no data permission of its own.
        var role = Assert.Single(LoadEntities("seed-data/roles.yaml"), e => Scalar(e, "rtId") == WorkloadDeploymentRtId);

        Assert.False(role.Children.ContainsKey(new YamlScalarNode("associations")));
    }

    [Fact]
    public void BlueprintVersion_IsAtLeast1_14_0_AndTheHistoryNamesTheReimport()
    {
        var document = LoadDocument("blueprint.yaml");
        var blueprintId = Scalar(document, "blueprintId");

        Assert.NotNull(blueprintId);
        var version = Version.Parse(blueprintId!["System.Identity.Bootstrap-".Length..]);
        Assert.True(version >= new Version(1, 14, 0),
            $"blueprint version {version} must be at least 1.14.0 (WorkloadDeployment), or existing tenants never get the role");
        var description = Scalar(document, "description")!;
        Assert.Contains("1.14.0: adds the role `WorkloadDeployment`", description);
        Assert.Contains("The version bump makes every existing tenant re-import the seed", description);
    }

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
