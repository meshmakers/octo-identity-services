using FluentAssertions;
using Xunit;

namespace IdentityServices.IntegrationTests.Infrastructure;

/// <summary>AB#9629: order of the test collections (<see cref="HeaviestFirstTestCollectionOrderer" />).</summary>
public class HeaviestFirstTestCollectionOrdererTests
{
    private static readonly Dictionary<string, double> Weights = new(StringComparer.Ordinal)
    {
        ["Ns.Light"] = 90,
        ["Ns.Heavy"] = 400,
        ["Ns.TieB"] = 120,
        ["Ns.TieA"] = 120
    };

    [Fact]
    public void Order_WeightedClassesFirst_HeaviestFirst_TiesByName_RestInTheOrderOfTheFallback()
    {
        var items = new[] { "Ns.Unknown1", "Ns.Light", "Ns.TieB", "Ns.Unknown2", "Ns.Heavy", "Ns.TieA" };

        var ordered = HeaviestFirstTestCollectionOrderer.Order(items, n => n, Weights, rest => rest.Reverse().ToList());

        ordered.Should().Equal("Ns.Heavy", "Ns.TieA", "Ns.TieB", "Ns.Light", "Ns.Unknown2", "Ns.Unknown1");
    }

    [Fact]
    public void Order_KeepsEveryCollection_WhenNoneIsWeighted()
    {
        var items = new[] { "Ns.A", "Ns.B", "Ns.C" };

        var ordered = HeaviestFirstTestCollectionOrderer.Order(items, n => n,
            new Dictionary<string, double>(), rest => rest);

        ordered.Should().Equal(items);
    }

    [Theory]
    [InlineData("Test collection for Ns.Sub.ClassTests", "Ns.Sub.ClassTests")]
    [InlineData("Test collection for Ns.Sub.ClassTests (id: 0123abcd)", "Ns.Sub.ClassTests")]
    [InlineData("Shared collection", "Shared collection")]
    public void ClassNameOf_ReadsTheClassOfADefaultCollection(string displayName, string expected)
    {
        HeaviestFirstTestCollectionOrderer.ClassNameOf(displayName).Should().Be(expected);
    }

    [Theory]
    [InlineData(null, null, true)]
    [InlineData("heaviestFirst", null, true)]
    [InlineData("random", null, false)]
    [InlineData("heaviestFirst", "random", false)]
    [InlineData("random", "heaviestFirst", true)]
    public void Settings_CollectionOrderAndVariable_SwitchTheOrder(string? fileOrder, string? variable, bool heaviestFirst)
    {
        var path = Path.Combine(Path.GetTempPath(), $"ab9629-order-{Guid.NewGuid():N}.json");
        var orderProperty = fileOrder == null ? string.Empty : $"\"collectionOrder\": \"{fileOrder}\", ";
        File.WriteAllText(path, "{ " + orderProperty + "\"classWeights\": { \"Ns.Heavy\": 400 } }");
        try
        {
            var settings = CollectionOrderSettings.Load(path, variable);

            settings.HeaviestFirst.Should().Be(heaviestFirst);
            settings.Weights.Should().ContainKey("Ns.Heavy").WhoseValue.Should().Be(400);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Settings_WithoutFile_FallBackToTheRandomOrder()
    {
        var settings = CollectionOrderSettings.Load(Path.Combine(Path.GetTempPath(), $"ab9629-missing-{Guid.NewGuid():N}.json"),
            null);

        settings.HeaviestFirst.Should().BeFalse();
        settings.Weights.Should().BeEmpty();
    }

    [Fact]
    public void ShippedWeights_NameOnlyTestClassesOfThisAssembly()
    {
        var settings = CollectionOrderSettings.Load(
            Path.Combine(AppContext.BaseDirectory, HeaviestFirstTestCollectionOrderer.WeightsFileName), null);
        var assembly = typeof(HeaviestFirstTestCollectionOrdererTests).Assembly;

        settings.Weights.Should().NotBeEmpty("test-shards.json is copied next to the test assembly");
        settings.Weights.Keys.Where(name => assembly.GetType(name) == null).Should()
            .BeEmpty("a weight of a renamed or split class orders nothing and must be updated");
    }
}
