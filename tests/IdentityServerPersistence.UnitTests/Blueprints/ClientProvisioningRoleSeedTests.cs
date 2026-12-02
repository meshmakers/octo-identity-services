using YamlDotNet.RepresentationModel;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Blueprints;

/// <summary>
///     The <c>System.Identity.Bootstrap</c> blueprint seeds the platform role <c>ClientProvisioning</c> (stable rtId
///     660…64) with the data permission <c>identity.clientProvisioning</c> (660…56) and the policy 660…57 on the clients,
///     keeps the role off the TenantOwners group (clients and provisioned parent administrators are members) and bumps the
///     blueprint version to 1.13.0 so existing tenants re-import the seed. Pinned against the seed files.
/// </summary>
public class ClientProvisioningRoleSeedTests
{
    private const string RoleRtId = "660000000000000000000064";
    private const string PermissionRtId = "660000000000000000000056";
    private const string PolicyRtId = "660000000000000000000057";
    private const string TenantOwnersRtId = "660000000000000000000040";

    private static readonly string BlueprintDirectory = Path.Combine(FindRepositoryRoot(), "src",
        "Persistence.IdentityCkModel", "Blueprints", "System.Identity.Bootstrap");

    [Fact]
    public void RolesSeed_ContainsClientProvisioning_GrantingOnlyItsOwnPermission()
    {
        var role = Assert.Single(LoadEntities("seed-data/roles.yaml"),
            e => Scalar(e, "rtWellKnownName") == "ClientProvisioning");

        Assert.Equal(RoleRtId, Scalar(role, "rtId"));
        Assert.Equal("System.Identity/Role", Scalar(role, "ckTypeId"));
        Assert.Equal("ClientProvisioning", Attribute(role, "System/Name"));
        Assert.Equal("CLIENTPROVISIONING", Attribute(role, "System.Identity/NormalizedName"));
        Assert.Equal([PermissionRtId], AssociationTargets(role, "System.Identity/GrantsPermission"));
    }

    [Fact]
    public void PolicySeed_TargetsOnlyTheClients_InAuditOnly_WithTheProvisioningPermission()
    {
        var entities = LoadEntities("seed-data/data-permissions.yaml");
        var permission = Assert.Single(entities, e => Scalar(e, "rtId") == PermissionRtId);
        Assert.Equal("identity.clientProvisioning", Attribute(permission, "System.Identity/PermissionId"));

        var policy = Assert.Single(entities, e => Scalar(e, "rtId") == PolicyRtId);
        Assert.Equal("System.Identity/DataPolicy", Scalar(policy, "ckTypeId"));
        Assert.Equal(["System.Identity/Client"], AttributeList(policy, "System.Identity/TargetCkTypeIds"));
        // 1 = AuditOnly, as IdentityAdministrationPolicy: an enforcing policy on the clients would lock out every caller
        // without one of the two permissions in tenants that still audit the identity policy.
        Assert.Equal("1", Attribute(policy, "System.Identity/PolicyEnforcementMode"));
        Assert.Equal([PermissionRtId], AssociationTargets(policy, "System.Identity/PolicyPermission"));
    }

    [Fact]
    public void TheNewRtIds_AreNotUsedByAnyOtherSeedEntity()
    {
        var all = Directory.EnumerateFiles(Path.Combine(BlueprintDirectory, "seed-data"), "*.yaml",
                SearchOption.AllDirectories)
            .SelectMany(file => LoadEntities(Path.GetRelativePath(BlueprintDirectory, file)))
            .Select(e => Scalar(e, "rtId"))
            .ToList();

        Assert.Single(all, id => id == RoleRtId);
        Assert.Single(all, id => id == PermissionRtId);
        Assert.Single(all, id => id == PolicyRtId);
    }

    [Fact]
    public void TenantOwnersGroup_IsNotAssignedClientProvisioning()
    {
        var group = Assert.Single(LoadEntities("seed-data/groups.yaml"), e => Scalar(e, "rtId") == TenantOwnersRtId);

        Assert.DoesNotContain(RoleRtId, AssociationTargets(group, "System.Identity/AssignedRole"));
    }

    [Fact]
    public void BlueprintVersion_IsAtLeast1_13_0()
    {
        var blueprintId = Scalar(LoadDocument("blueprint.yaml"), "blueprintId");

        Assert.NotNull(blueprintId);
        var version = Version.Parse(blueprintId!["System.Identity.Bootstrap-".Length..]);
        Assert.True(version >= new Version(1, 13, 0),
            $"blueprint version {version} must be at least 1.13.0 (ClientProvisioning), or existing tenants never get the role");
    }

    private static List<string?> AssociationTargets(YamlMappingNode entity, string roleId) =>
        !entity.Children.TryGetValue(new YamlScalarNode("associations"), out var node) || node is not YamlSequenceNode list
            ? []
            : list.Children.OfType<YamlMappingNode>()
                .Where(a => Scalar(a, "roleId") == roleId)
                .Select(a => Scalar(a, "targetRtId"))
                .ToList();

    private static List<string?> AttributeList(YamlMappingNode entity, string attributeId)
    {
        var attributes = (YamlSequenceNode)entity.Children[new YamlScalarNode("attributes")];
        var attribute = attributes.Children.OfType<YamlMappingNode>().Single(a => Scalar(a, "id") == attributeId);
        return ((YamlSequenceNode)attribute.Children[new YamlScalarNode("value")]).Children
            .OfType<YamlScalarNode>().Select(s => s.Value).ToList();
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
