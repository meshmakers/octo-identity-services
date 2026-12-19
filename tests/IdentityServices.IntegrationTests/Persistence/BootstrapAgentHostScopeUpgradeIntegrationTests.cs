using FluentAssertions;
using IdentityServerPersistence;
using IdentityServices.IntegrationTests.Fixtures;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.Exchange;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Persistence;

/// <summary>
///     Upgrade of <c>System.Identity.Bootstrap</c> from 1.16.0 to 1.17.0, which registers the agent host workload scope
///     <c>octo_agent_host</c> (AB#11225), against a real MongoDB (Testcontainers). A child tenant on 1.16.0 is built from
///     FROZEN copies of that version's API scope and API resource seeds (<c>BootstrapSnapshots/1.16.0/</c>, taken from
///     git), then upgraded the way the blueprint apply does it: the shipped seed files are imported with the Upsert
///     strategy. A fresh tenant gets the same seed directly. The blueprint applies the seed to the system tenant and
///     every child tenant.
/// </summary>
public class BootstrapAgentHostScopeUpgradeIntegrationTests : IClassFixture<IdentityServicesFixture>
{
    private const string HostScope = "octo_agent_host";
    private static readonly OctoObjectId HostScopeRtId = new("660000000000000000000019");
    private static readonly OctoObjectId OctoApiRtId = new("660000000000000000000020");
    private static readonly OctoObjectId McpApiRtId = new("660000000000000000000021");

    private static readonly string[] SeedFiles = ["api-scopes.yaml", "api-resources.yaml"];

    private readonly IdentityServicesFixture _fixture;

    public BootstrapAgentHostScopeUpgradeIntegrationTests(IdentityServicesFixture fixture,
        ITestOutputHelper outputHelper)
    {
        _fixture = fixture;
        _fixture.OutputHelper = outputHelper;
    }

    [Fact]
    public async Task UpgradeFrom1160_AddsTheEnabledScope_AndAttachesItToOctoApiOnly()
    {
        // AB#9629: own tenant - built from the frozen 1.16.0 seed and upgraded; asserts that no scope of the tenant
        // changes beside the new one.
        var repo = await CreateChildTenantAsync();
        await ImportSeedsAsync(repo, SnapshotPath("1.16.0"));
        var before = await CaptureAsync(repo);
        before.Scopes.Should().NotContainKey(HostScopeRtId, "1.16.0 did not register the host scope");

        await ImportSeedsAsync(repo, SeedPath());

        var after = await CaptureAsync(repo);
        after.Scopes.Should().ContainKey(HostScopeRtId);
        after.Scopes[HostScopeRtId].Should().Be($"{HostScope}|enabled");
        after.ResourceScopes[OctoApiRtId].Should().BeEquivalentTo([..before.ResourceScopes[OctoApiRtId], HostScope],
            "1.17.0 adds the host scope to octoAPI and keeps every scope it had");
        after.ResourceScopes[McpApiRtId].Should().BeEquivalentTo(before.ResourceScopes[McpApiRtId],
            "the MCP resource indicator never carries the host scope");
        after.Scopes.Where(s => s.Key != HostScopeRtId).Should().BeEquivalentTo(before.Scopes,
            "the scopes of 1.16.0 are unchanged");
    }

    [Fact]
    public async Task FreshTenant_HoldsTheScopeOnOctoApiOnly()
    {
        // AB#9629: own tenant - a fresh tenant: the seed import into a new tenant is the subject.
        var repo = await CreateChildTenantAsync();

        await ImportSeedsAsync(repo, SeedPath());

        var state = await CaptureAsync(repo);
        state.Scopes[HostScopeRtId].Should().Be($"{HostScope}|enabled");
        state.ResourceScopes[OctoApiRtId].Should().Contain(HostScope);
        state.ResourceScopes[McpApiRtId].Should().NotContain(HostScope);
    }

    [Fact]
    public async Task ReapplyingTheShippedSeed_IsIdempotent()
    {
        // AB#9629: own tenant - built from the frozen 1.16.0 seed; compares the whole tenant's scopes across re-runs.
        var repo = await CreateChildTenantAsync();
        await ImportSeedsAsync(repo, SnapshotPath("1.16.0"));
        await ImportSeedsAsync(repo, SeedPath());
        var first = await CaptureAsync(repo);

        await ImportSeedsAsync(repo, SeedPath());

        var second = await CaptureAsync(repo);
        second.Scopes.Should().BeEquivalentTo(first.Scopes);
        second.ResourceScopes.Should().BeEquivalentTo(first.ResourceScopes);
        second.Scopes.Values.Count(v => v.StartsWith(HostScope + "|", StringComparison.Ordinal)).Should().Be(1,
            "a re-run must not create a second scope of the same name");
    }

    private async Task ImportSeedsAsync(ITenantRepository repo, string directory)
    {
        var import = _fixture.GetService<IImportRtModelCommand>();
        foreach (var file in SeedFiles)
        {
            var yaml = await File.ReadAllTextAsync(Path.Combine(directory, file), TestContext.Current.CancellationToken);
            await import.ImportTextAsync(repo, yaml, ImportStrategy.Upsert);
        }
    }

    /// <summary>Scopes by rtId (<c>name|enabled</c>) and the scope list of each API resource by rtId.</summary>
    private sealed record TenantState(
        Dictionary<OctoObjectId, string> Scopes,
        Dictionary<OctoObjectId, List<string>> ResourceScopes);

    private static async Task<TenantState> CaptureAsync(ITenantRepository repo)
    {
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        var scopes = await repo.GetRtEntitiesByTypeAsync<RtApiScope>(session, RtEntityQueryOptions.Create());
        var resources = await repo.GetRtEntitiesByTypeAsync<RtApiResource>(session, RtEntityQueryOptions.Create());
        await session.CommitTransactionAsync();

        return new TenantState(
            scopes.Items.ToDictionary(s => s.RtId, s => $"{s.Name}|{(s.Enabled ? "enabled" : "disabled")}"),
            resources.Items.ToDictionary(r => r.RtId, r => r.Scopes?.ToList() ?? []));
    }

    private async Task<ITenantRepository> CreateChildTenantAsync()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();
        var setup = _fixture.GetService<IDefaultConfigurationCreatorService>();
        await setup.SetupAsync(systemContext.TenantId);

        var tenantId = $"ahsc-{Guid.NewGuid():N}"[..24];
        using (var session = await systemContext.GetAdminSessionAsync())
        {
            session.StartTransaction();
            await systemContext.CreateChildTenantAsync(session, tenantId, tenantId);
            await session.CommitTransactionAsync();
        }

        // Imports the Identity CK model; no blueprint catalog is registered, so no seed scope exists yet.
        await setup.SetupAsync(tenantId);

        var tenantContext = await systemContext.GetChildTenantContextAsync(tenantId);
        return tenantContext.GetTenantRepositoryAsAdmin();
    }

    private static string SnapshotPath(string version) =>
        FindRepoFile($"tests/IdentityServices.IntegrationTests/BootstrapSnapshots/{version}");

    private static string SeedPath() =>
        FindRepoFile("src/Persistence.IdentityCkModel/Blueprints/System.Identity.Bootstrap/seed-data");

    private static string FindRepoFile(string relativePath)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "Octo.Identity.sln")))
        {
            dir = dir.Parent;
        }

        return dir == null
            ? throw new FileNotFoundException("Octo.Identity.sln not found above the test binaries.")
            : Path.Combine(dir.FullName, relativePath);
    }
}
