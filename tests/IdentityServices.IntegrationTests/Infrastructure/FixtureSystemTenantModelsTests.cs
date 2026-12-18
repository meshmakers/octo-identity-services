using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServices.IntegrationTests.Fixtures;
using Microsoft.Extensions.DependencyInjection;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Infrastructure;

/// <summary>
///     AB#10878: the system tenant of <see cref="IdentityServicesFixture" /> holds System.Identity from the start, as an
///     installed system does, so a child tenant's setup provisions the client mirrors without an error.
/// </summary>
/// <remarks>
///     It used to hold only the System model: every child-tenant setup before the system tenant's own setup logged
///     "Client mirror provisioning failed for child tenant" with a <c>CkCacheException</c> for System.Identity (caught and
///     logged by <c>DefaultConfigurationCreatorService</c>, so the tests stayed green and the error showed up only in the
///     host log of the suite).
/// </remarks>
public class FixtureSystemTenantModelsTests : IClassFixture<IdentityServicesFixture>
{
    private readonly IdentityServicesFixture _fixture;

    public FixtureSystemTenantModelsTests(IdentityServicesFixture fixture, ITestOutputHelper outputHelper)
    {
        _fixture = fixture;
        _fixture.OutputHelper = outputHelper;
    }

    [Fact]
    public async Task TheSystemTenant_HoldsSystemIdentity_AndProvisionsAChildsMirrorsBeforeItsOwnSetup()
    {
        await _fixture.InitializeAsync();
        var systemContext = _fixture.GetSystemContext();

        (await systemContext.IsCkModelExistingAsync(SystemIdentityCkIds.CkModelId)).Should().BeTrue(
            "the fixture imports System.Identity right after it creates the system tenant");

        var provision = () => _fixture.GetService<IClientMirrorProvisioningService>()
            .ProvisionForChildTenantAsync(systemContext.TenantId, _fixture.TestTenantId);

        await provision.Should().NotThrowAsync(
            "the system tenant's clients are readable before the system tenant's own setup ran");
    }

    [Fact]
    public async Task TheBareFixture_LeavesTheSystemTenantWithoutSystemIdentity()
    {
        await using var bare = new BareSystemTenantFixture();
        await bare.InitializeAsync();

        (await bare.GetSystemContext().IsCkModelExistingAsync(SystemIdentityCkIds.CkModelId)).Should().BeFalse(
            "the tests of the state before the import need a system tenant as CreateSystemTenantAsync leaves it");
    }
}
