using FluentAssertions;
using IdentityServerPersistence.SystemStores.OpenIddict;
using Shared.TestUtilities.Builders;
using Xunit;
using YamlDotNet.RepresentationModel;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServerPersistence.UnitTests.Blueprints;

/// <summary>
///     <c>System.Identity.Bootstrap</c> 1.17.0 registers the agent host workload scope <c>octo_agent_host</c>. The
///     Communication Controller gives it to the agent host workload clients instead of <c>octo_api</c>, and only the
///     host channel routes of the AI service accept it. It is attached to the audience the AI service validates
///     (<c>octoAPI</c>) only, never to the MCP resource indicator (MCP validates no audience), and no client of the
///     blueprint allows it, so neither a user login nor an interactive client can obtain it. Pinned against the seed
///     files themselves, because the HTTP integration fixtures do not apply the blueprint.
/// </summary>
public class AgentHostScopeSeedTests
{
    private const string Scope = "octo_agent_host";
    private const string ScopeRtId = "660000000000000000000019";

    private static readonly string BlueprintDirectory = Path.Combine(FindRepositoryRoot(), "src",
        "Persistence.IdentityCkModel", "Blueprints", "System.Identity.Bootstrap");

    [Fact]
    public void ScopeSeed_IsEnabledUnderItsStableRtId_AndNotAdvertised()
    {
        var scope = Entities("seed-data/api-scopes.yaml").Single(e => Scalar(e, "rtId") == ScopeRtId);

        Scalar(scope, "ckTypeId").Should().Be("System.Identity/ApiScope");
        Scalar(scope, "rtWellKnownName").Should().Be(Scope);
        AttributeScalar(scope, "System/Name").Should().Be(Scope);
        AttributeScalar(scope, "System/Enabled").Should().Be("true");
        AttributeScalar(scope, "System.Identity/ShowInDiscoveryDocument").Should().Be("false",
            "a machine-only scope is not offered to interactive clients through the discovery document");
    }

    [Fact]
    public void ScopeSeed_RtIdIsUsedByNoOtherSeedEntity()
    {
        AllSeedEntities().Count(e => Scalar(e, "rtId") == ScopeRtId).Should().Be(1);
    }

    [Fact]
    public void OnlyTheOctoApiResource_CarriesTheScope()
    {
        var carriers = Entities("seed-data/api-resources.yaml")
            .Where(e => AttributeList(e, "System.Identity/Scopes").Contains(Scope))
            .Select(e => Scalar(e, "rtWellKnownName"))
            .ToList();

        carriers.Should().BeEquivalentTo(["octoAPI"],
            "the AI service validates the audience octoAPI; MCP validates no audience, so mcpApi must never carry it");
    }

    [Fact]
    public void NoClientOfTheBlueprint_AllowsTheScope()
    {
        var clients = ClientEntities();
        clients.Should().NotBeEmpty();

        foreach (var client in clients)
        {
            AttributeList(client, "System.Identity/AllowedScopes").Should().NotContain(Scope,
                "only the host workload clients the Communication Controller provisions get the host scope ({0})",
                AttributeScalar(client, "System.Identity/ClientId"));
        }
    }

    [Fact]
    public void NoClientOfTheBlueprint_GetsTheScopePermission()
    {
        foreach (var client in ClientEntities())
        {
            var rtClient = new RtClientBuilder()
                .WithClientId(AttributeScalar(client, "System.Identity/ClientId")!)
                .WithGrantTypes(AttributeList(client, "System.Identity/AllowedGrantTypes").ToArray())
                .WithScopes(AttributeList(client, "System.Identity/AllowedScopes").ToArray())
                .Build();

            ClientPermissionsMapper.MapPermissions(rtClient).Should().NotContain(Permissions.Prefixes.Scope + Scope);
        }
    }

    [Fact]
    public void BlueprintVersion_IsBumpedSoExistingTenantsReimportTheSeed()
    {
        var blueprint = LoadDocument("blueprint.yaml");
        var blueprintId = Scalar(blueprint, "blueprintId");

        blueprintId.Should().NotBeNull();
        var version = Version.Parse(blueprintId!["System.Identity.Bootstrap-".Length..]);
        version.Should().BeGreaterThanOrEqualTo(new Version(1, 17, 0),
            "1.17.0 added octo_agent_host; an unchanged version means existing tenants never re-import");
        Scalar(blueprint, "description").Should().Contain("1.17.0: adds the API scope `octo_agent_host`");
    }

    private static List<YamlMappingNode> ClientEntities() =>
        SeedDataPaths()
            .Where(p => p.StartsWith("seed-data/clients/", StringComparison.Ordinal))
            .SelectMany(Entities)
            .Where(e => Scalar(e, "ckTypeId") == "System.Identity/Client")
            .ToList();

    private static IEnumerable<YamlMappingNode> AllSeedEntities() => SeedDataPaths().SelectMany(Entities);

    private static List<string> SeedDataPaths() =>
        ((YamlSequenceNode)LoadDocument("blueprint.yaml").Children[new YamlScalarNode("seedDataPaths")]).Children
        .OfType<YamlScalarNode>()
        .Select(n => n.Value!)
        .ToList();

    private static IEnumerable<YamlMappingNode> Entities(string relativePath) =>
        ((YamlSequenceNode)LoadDocument(relativePath).Children[new YamlScalarNode("entities")]).Children
        .OfType<YamlMappingNode>();

    private static YamlNode? Attribute(YamlMappingNode entity, string attributeId)
    {
        var attributes = (YamlSequenceNode)entity.Children[new YamlScalarNode("attributes")];
        return attributes.Children.OfType<YamlMappingNode>()
            .Where(a => Scalar(a, "id") == attributeId)
            .Select(a => a.Children[new YamlScalarNode("value")])
            .SingleOrDefault();
    }

    private static string? AttributeScalar(YamlMappingNode entity, string attributeId) =>
        (Attribute(entity, attributeId) as YamlScalarNode)?.Value;

    private static List<string> AttributeList(YamlMappingNode entity, string attributeId) =>
        Attribute(entity, attributeId) is YamlSequenceNode sequence
            ? sequence.Children.OfType<YamlScalarNode>().Select(n => n.Value!).ToList()
            : [];

    private static YamlMappingNode LoadDocument(string relativePath)
    {
        using var reader = new StreamReader(Path.Combine(BlueprintDirectory, relativePath));
        var stream = new YamlStream();
        stream.Load(reader);
        return (YamlMappingNode)stream.Documents[0].RootNode;
    }

    private static string? Scalar(YamlMappingNode node, string key) =>
        node.Children.TryGetValue(new YamlScalarNode(key), out var value) ? (value as YamlScalarNode)?.Value : null;

    private static string FindRepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory != null && !File.Exists(Path.Combine(directory.FullName, "Octo.Identity.sln")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ??
               throw new DirectoryNotFoundException("Octo.Identity.sln not found above " + AppContext.BaseDirectory);
    }
}
