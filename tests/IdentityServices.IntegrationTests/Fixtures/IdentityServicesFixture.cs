using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Services.Infrastructure.Services;

namespace IdentityServices.IntegrationTests.Fixtures;

/// <summary>
/// Main fixture for Identity Services integration tests.
/// Initializes MongoDB, system tenant, and test tenant.
/// </summary>
public class IdentityServicesFixture : DatabaseFixture
{
    /// <summary>
    /// Id — and therefore database name — of this fixture's test tenant. Unique per fixture instance
    /// (AB#5117): a tenant database name is a server-wide namespace, so the former fixed
    /// <c>test-tenant</c> collides as soon as a second fixture creates it on the shared
    /// <see cref="SharedMongoDbContainer" />. Every test reaches the tenant through this property,
    /// never through the literal.
    /// </summary>
    public string TestTenantId { get; }

    /// <summary>Maximum length of a tenant id, and therefore of a tenant database name.</summary>
    private const int TenantIdMaxLength = 24;

    /// <summary>
    ///     Random characters guaranteed to survive the truncation to <see cref="TenantIdMaxLength" />.
    ///     The configured prefix is cut to make room for them: a configured
    ///     <c>integrationTest:tenantId</c> of 23 characters or more would otherwise leave no random
    ///     part at all, and every fixture would be back to sharing one id.
    /// </summary>
    private const int RandomSuffixLength = 12;

    public IdentityServicesFixture()
    {
        // -1 for the separator between prefix and random suffix.
        const int maxPrefixLength = TenantIdMaxLength - RandomSuffixLength - 1;

        var prefix = _options.TenantId;
        if (prefix.Length > maxPrefixLength)
        {
            prefix = prefix[..maxPrefixLength];
        }

        // The guid contributes 32 characters, so the interpolated value is always longer than
        // TenantIdMaxLength and the slice keeps exactly RandomSuffixLength random characters or more.
        TestTenantId = $"{prefix}-{Guid.NewGuid():N}"[..TenantIdMaxLength];
    }

    /// <summary>
    ///     Whether the system tenant gets System.Identity and System.Notification right after it is created
    ///     (<see cref="InstalledSystemTenantModels" />). Only a test of the state before that import turns it off
    ///     (<see cref="BareSystemTenantFixture" />).
    /// </summary>
    protected virtual bool ImportsInstalledSystemModels => true;

    protected override async Task InitializeServicesAsync()
    {
        await base.InitializeServicesAsync();

        // Initialize system tenant
        var systemContext = GetSystemContext();

        // Ensure clean state - delete if exists
        for (int i = 0; i < 10; i++)
        {
            try
            {
                if (i == 0 && await systemContext.IsSystemTenantExistingAsync())
                {
                    await systemContext.DeleteSystemTenantAsync();
                }

                if (await systemContext.IsSystemTenantExistingAsync())
                {
                    await Task.Delay(1000);
                    continue;
                }

                break;
            }
            catch (TenantException)
            {
                // Ignore tenant exceptions during cleanup
            }
        }

        // Create system tenant
        await systemContext.CreateSystemTenantAsync();

        // AB#10878: as an installed system, the system tenant holds System.Identity before any child tenant's setup
        // provisions its client mirrors (a CkCacheException "Client mirror provisioning failed" per child setup without
        // it) or anything reads the key ring.
        if (ImportsInstalledSystemModels)
        {
            await InstalledSystemTenantModels.ImportAsync(systemContext);
        }

        // Create test tenant
        using var session = await systemContext.GetAdminSessionAsync();
        session.StartTransaction();

        try
        {
            await systemContext.CreateChildTenantAsync(session, TestTenantId, TestTenantId);
            await session.CommitTransactionAsync();
        }
        catch
        {
            await session.AbortTransactionAsync();
            throw;
        }
    }

    /// <summary>
    ///     AB#9629: runs the default configuration of the system tenant
    ///     (<see cref="IDefaultConfigurationCreatorService.SetupAsync" />) once per fixture, that is once per test class.
    ///     The setup is idempotent, and the tests of a class that call it work with users, clients and child tenants of
    ///     their own, so a setup before every test only repeated the seed import. A test of the setup itself calls the
    ///     service.
    /// </summary>
    public Task EnsureSystemTenantSetUpAsync() => GetOrCreateSharedAsync("system-tenant-setup", async () =>
    {
        await GetService<IDefaultConfigurationCreatorService>().SetupAsync(GetSystemContext().TenantId);
        return true;
    });

    /// <summary>
    /// Gets a tenant context for the test tenant.
    /// </summary>
    public async Task<ITenantContext> GetTestTenantContextAsync()
    {
        EnsureInitialized();

        var systemContext = GetSystemContext();
        using var session = await systemContext.GetAdminSessionAsync();
        session.StartTransaction();

        try
        {
            var tenantContext = await systemContext.GetChildTenantContextAsync(session, TestTenantId);
            await session.CommitTransactionAsync();
            return tenantContext;
        }
        catch
        {
            await session.AbortTransactionAsync();
            throw;
        }
    }
}
