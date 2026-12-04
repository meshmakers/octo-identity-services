using YamlDotNet.RepresentationModel;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Blueprints;

/// <summary>
///     <c>IdentityAdministrationPolicy</c> (660…51) targets every identity type that is not covered through a
///     base type, including <c>OAuthToken</c>, <c>OAuthAuthorization</c> and <c>VerifiedExternalIdentifier</c> (they derive
///     from System/Entity), the blueprint version is at least 1.15.0 so existing tenants re-import the extended target
///     list, and the seeded enforcement mode of 660…51 and 660…57 stays AuditOnly (the switch to Enforce stays per tenant).
///     Pinned against the seed files.
/// </summary>
public class IdentityAdministrationPolicyTargetsSeedTests
{
    private const string AdministrationPolicyRtId = "660000000000000000000051";
    private const string ClientProvisioningPolicyRtId = "660000000000000000000057";

    private static readonly string BlueprintDirectory = Path.Combine(FindRepositoryRoot(), "src",
        "Persistence.IdentityCkModel", "Blueprints", "System.Identity.Bootstrap");

    private static readonly string TypesDirectory = Path.Combine(FindRepositoryRoot(), "src",
        "Persistence.IdentityCkModel", "ConstructionKit", "types");

    [Theory]
    [InlineData("System.Identity/OAuthToken")]
    [InlineData("System.Identity/OAuthAuthorization")]
    [InlineData("System.Identity/VerifiedExternalIdentifier")]
    public void AdministrationPolicy_TargetsTheEntityDerivedIdentityTypes(string ckTypeId)
    {
        Assert.Contains(ckTypeId, Targets());
    }

    /// <summary>
    ///     Every type of the System.Identity model is covered: a target itself or derived (transitively) from a target.
    ///     A new identity type that derives from System/Entity fails this test until it is added to the policy.
    /// </summary>
    [Fact]
    public void AdministrationPolicy_CoversEveryIdentityType()
    {
        var types = LoadTypes();
        var targets = Targets().Select(t => t!["System.Identity/".Length..]).ToHashSet(StringComparer.Ordinal);

        var uncovered = types.Keys.Where(t => !IsCovered(t, types, targets, [])).Order().ToList();

        Assert.Empty(uncovered);
    }

    [Theory]
    [InlineData(AdministrationPolicyRtId)]
    [InlineData(ClientProvisioningPolicyRtId)]
    public void SeededEnforcementMode_StaysAuditOnly(string policyRtId)
    {
        var policy = Assert.Single(LoadEntities("seed-data/data-permissions.yaml"), e => Scalar(e, "rtId") == policyRtId);

        // 1 = AuditOnly. Enforce for new tenants is a separate decision; the mode is tenant-owned, so
        // the seed only initialises a new tenant.
        Assert.Equal("1", Attribute(policy, "System.Identity/PolicyEnforcementMode"));
    }

    [Fact]
    public void BlueprintVersion_IsAtLeast1_15_0_AndDescribesTheNewTargets()
    {
        var blueprint = LoadDocument("blueprint.yaml");
        var blueprintId = Scalar(blueprint, "blueprintId");

        Assert.NotNull(blueprintId);
        var version = Version.Parse(blueprintId!["System.Identity.Bootstrap-".Length..]);
        Assert.True(version >= new Version(1, 15, 0),
            $"blueprint version {version} must be at least 1.15.0, or existing tenants never get the extended target list");
        Assert.Contains("1.15.0: `IdentityAdministrationPolicy`", Scalar(blueprint, "description"));
    }

    private static bool IsCovered(string typeId, IReadOnlyDictionary<string, string?> types, HashSet<string> targets,
        HashSet<string> visiting)
    {
        if (targets.Contains(typeId))
        {
            return true;
        }

        if (!visiting.Add(typeId) || !types.TryGetValue(typeId, out var baseType) || baseType == null ||
            !baseType.StartsWith("${this}/", StringComparison.Ordinal))
        {
            return false;
        }

        return IsCovered(baseType["${this}/".Length..], types, targets, visiting);
    }

    /// <summary>typeId -> derivedFromCkTypeId, for every type file of the identity CK model.</summary>
    private static Dictionary<string, string?> LoadTypes()
    {
        var result = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var file in Directory.EnumerateFiles(TypesDirectory, "*.yaml"))
        {
            using var reader = new StreamReader(file);
            var stream = new YamlStream();
            stream.Load(reader);
            var root = (YamlMappingNode)stream.Documents[0].RootNode;
            foreach (var type in ((YamlSequenceNode)root.Children[new YamlScalarNode("types")]).Children
                     .OfType<YamlMappingNode>())
            {
                result[Scalar(type, "typeId")!] = Scalar(type, "derivedFromCkTypeId");
            }
        }

        Assert.NotEmpty(result);
        return result;
    }

    private static List<string?> Targets()
    {
        var policy = Assert.Single(LoadEntities("seed-data/data-permissions.yaml"),
            e => Scalar(e, "rtId") == AdministrationPolicyRtId);
        var attributes = (YamlSequenceNode)policy.Children[new YamlScalarNode("attributes")];
        var targets = attributes.Children.OfType<YamlMappingNode>()
            .Single(a => Scalar(a, "id") == "System.Identity/TargetCkTypeIds");
        return ((YamlSequenceNode)targets.Children[new YamlScalarNode("value")]).Children
            .OfType<YamlScalarNode>().Select(s => s.Value).ToList();
    }

    private static List<YamlMappingNode> LoadEntities(string relativePath) =>
        ((YamlSequenceNode)LoadDocument(relativePath).Children[new YamlScalarNode("entities")]).Children
        .OfType<YamlMappingNode>()
        .ToList();

    private static string? Attribute(YamlMappingNode entity, string attributeId)
    {
        var attributes = (YamlSequenceNode)entity.Children[new YamlScalarNode("attributes")];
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
