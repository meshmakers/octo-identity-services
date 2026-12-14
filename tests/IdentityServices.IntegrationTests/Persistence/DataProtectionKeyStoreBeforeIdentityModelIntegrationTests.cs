using System.Xml.Linq;
using FluentAssertions;
using IdentityServerPersistence.Configuration.Options;
using IdentityServerPersistence.SystemStores;
using IdentityServices.IntegrationTests.Fixtures;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shared.TestUtilities.Fakes;
using Xunit;

namespace IdentityServices.IntegrationTests.Persistence;

/// <summary>
///     AB#10878: a key-ring read in a system tenant that has no System.Identity CK model yet fails closed with a clear
///     cause - never an empty key ring (ASP.NET would create a new key) and never a write.
/// </summary>
/// <remarks>
///     Own fixture: the system tenant of <see cref="IdentityServicesFixture" /> holds only the System model until a test
///     runs the setup, which this class does only after the read before it.
/// </remarks>
public class DataProtectionKeyStoreBeforeIdentityModelIntegrationTests : IClassFixture<IdentityServicesFixture>
{
    private static readonly PlatformKeyRing KeyRing = PlatformKeyRing.CreateK1();

    private readonly IdentityServicesFixture _fixture;

    public DataProtectionKeyStoreBeforeIdentityModelIntegrationTests(IdentityServicesFixture fixture,
        ITestOutputHelper outputHelper)
    {
        _fixture = fixture;
        _fixture.OutputHelper = outputHelper;
    }

    private DataProtectionKeyStore CreateStore() =>
        new(_fixture.Provider!.GetRequiredService<IServiceScopeFactory>(),
            Options.Create(new OctoIdentityServicesOptions()), KeyRing.Protector);

    [Fact]
    public async Task ReadBeforeTheIdentityModelIsImported_FailsWithTheCause_AndReadsAfterTheImport()
    {
        await _fixture.InitializeAsync();
        var store = CreateStore();

        var read = () => store.GetAllElements();

        var thrown = read.Should().Throw<InvalidOperationException>().Which;
        thrown.Message.Should().Contain("System.Identity").And.Contain(_fixture.GetSystemContext().TenantId);
        thrown.InnerException.Should().BeOfType<CkCacheException>(
            "the original miss stays attached for diagnostics");

        await _fixture.GetService<IDefaultConfigurationCreatorService>()
            .SetupAsync(_fixture.GetSystemContext().TenantId);

        var element = XElement.Parse($"<key id=\"before-model-{Guid.NewGuid():N}\"><data>x</data></key>");
        store.StoreElement(element, $"key-before-model-{Guid.NewGuid():N}");

        store.GetAllElements().Should().ContainSingle(
            e => e.ToString(SaveOptions.DisableFormatting) == element.ToString(SaveOptions.DisableFormatting),
            "the failed read wrote nothing and the store works once the model is imported");
    }
}
