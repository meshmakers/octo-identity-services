namespace IdentityServices.IntegrationTests.Fixtures;

/// <summary>
///     The identity fixture whose system tenant holds only the System model, as <c>CreateSystemTenantAsync</c> leaves it,
///     until a test runs the setup: for tests of what happens before System.Identity is imported (AB#10878).
/// </summary>
public class BareSystemTenantFixture : IdentityServicesFixture
{
    protected override bool ImportsInstalledSystemModels => false;
}
