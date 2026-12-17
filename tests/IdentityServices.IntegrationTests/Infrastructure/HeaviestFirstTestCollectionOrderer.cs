using System.Text.Json;
using System.Text.RegularExpressions;
using Xunit;
using Xunit.Sdk;
using Xunit.v3;

[assembly: TestCollectionOrderer(typeof(IdentityServices.IntegrationTests.Infrastructure.HeaviestFirstTestCollectionOrderer))]

namespace IdentityServices.IntegrationTests.Infrastructure;

/// <summary>
///     AB#9629: starts the test collections with a weight in <c>test-shards.json</c> (<c>classWeights</c>, about their
///     measured seconds) first, heaviest first, and every other collection after them in xUnit's own random order of the
///     run's seed.
/// </summary>
/// <remarks>
///     <para>
///         The suite runs four collections at a time (<c>xunit.runner.json</c>, <c>maxParallelThreads</c>), one per test
///         class. xUnit's default order is random, so a class that runs for several minutes may start last and run alone at
///         the end of the run while the other threads are idle. Starting the long classes first (longest-processing-time
///         rule, the rule of the CI shard plan) lets the short classes fill the threads at the end.
///     </para>
///     <para>
///         Switch back to the fully random order of the seed with <c>"collectionOrder": "random"</c> in
///         <c>test-shards.json</c> or the environment variable <see cref="OrderVariable" /> = <c>random</c> (the variable
///         wins). The test cases inside a class keep xUnit's default order.
///     </para>
/// </remarks>
public sealed partial class HeaviestFirstTestCollectionOrderer : ITestCollectionOrderer
{
    /// <summary>Environment variable that overrides <c>collectionOrder</c> of <c>test-shards.json</c>.</summary>
    public const string OrderVariable = "OCTO_TEST_COLLECTION_ORDER";

    /// <summary>File name of the weights, copied next to the test assembly.</summary>
    public const string WeightsFileName = "test-shards.json";

    private readonly Lazy<CollectionOrderSettings> _settings = new(() =>
        CollectionOrderSettings.Load(Path.Combine(AppContext.BaseDirectory, WeightsFileName),
            Environment.GetEnvironmentVariable(OrderVariable)));

    /// <inheritdoc />
    public IReadOnlyCollection<TTestCollection> OrderTestCollections<TTestCollection>(
        IReadOnlyCollection<TTestCollection> testCollections)
        where TTestCollection : notnull, ITestCollection
    {
        var settings = _settings.Value;
        if (!settings.HeaviestFirst)
        {
            return DefaultTestCollectionOrderer.Instance.OrderTestCollections(testCollections);
        }

        return Order(testCollections, c => ClassNameOf(c.TestCollectionDisplayName), settings.Weights,
            rest => DefaultTestCollectionOrderer.Instance.OrderTestCollections(rest));
    }

    /// <summary>
    ///     The weighted items first, heaviest first (ties by name), then the others in the order <paramref name="orderRest" />
    ///     gives them.
    /// </summary>
    internal static IReadOnlyCollection<T> Order<T>(IReadOnlyCollection<T> items, Func<T, string?> nameOf,
        IReadOnlyDictionary<string, double> weights,
        Func<IReadOnlyCollection<T>, IReadOnlyCollection<T>> orderRest)
    {
        var weighted = new List<(T Item, string Name, double Weight)>();
        var rest = new List<T>();
        foreach (var item in items)
        {
            var name = nameOf(item);
            if (name != null && weights.TryGetValue(name, out var weight))
            {
                weighted.Add((item, name, weight));
            }
            else
            {
                rest.Add(item);
            }
        }

        var ordered = weighted
            .OrderByDescending(w => w.Weight)
            .ThenBy(w => w.Name, StringComparer.Ordinal)
            .Select(w => w.Item)
            .ToList();
        ordered.AddRange(rest.Count == 0 ? rest : orderRest(rest));
        return ordered;
    }

    /// <summary>
    ///     Class name of a default collection (one per class): xUnit names it <c>Test collection for &lt;class&gt;</c>,
    ///     possibly followed by <c> (id: …)</c>. Other display names are returned as they are.
    /// </summary>
    internal static string? ClassNameOf(string? displayName)
    {
        if (displayName == null)
        {
            return null;
        }

        var match = DefaultCollectionName().Match(displayName);
        return match.Success ? match.Groups["cls"].Value : displayName;
    }

    [GeneratedRegex(@"^Test collection for (?<cls>[^\s(]+)")]
    private static partial Regex DefaultCollectionName();
}

/// <summary>Order switch and class weights of <c>test-shards.json</c>.</summary>
internal sealed record CollectionOrderSettings(bool HeaviestFirst, IReadOnlyDictionary<string, double> Weights)
{
    internal static CollectionOrderSettings Load(string path, string? overrideOrder)
    {
        var weights = new Dictionary<string, double>(StringComparer.Ordinal);
        string? order = null;
        if (File.Exists(path))
        {
            using var document = JsonDocument.Parse(File.ReadAllText(path));
            if (document.RootElement.TryGetProperty("collectionOrder", out var orderElement))
            {
                order = orderElement.GetString();
            }

            if (document.RootElement.TryGetProperty("classWeights", out var weightsElement))
            {
                foreach (var property in weightsElement.EnumerateObject())
                {
                    weights[property.Name] = property.Value.GetDouble();
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(overrideOrder))
        {
            order = overrideOrder;
        }

        var heaviestFirst = !string.Equals(order?.Trim(), "random", StringComparison.OrdinalIgnoreCase);
        return new CollectionOrderSettings(heaviestFirst && weights.Count > 0, weights);
    }
}
