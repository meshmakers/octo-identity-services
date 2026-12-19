using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Services.Notifications.Generated.System.Notification.v2;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace IdentityServices.IntegrationTests.Fixtures;

/// <summary>
///     AB#10878: brings a freshly created test system tenant to the state of an installed system, which always holds
///     System.Identity and System.Notification before a host reads its Data Protection key ring or a child tenant's setup
///     provisions the client mirrors of the system tenant. <c>CreateSystemTenantAsync</c> imports only the System model;
///     without these imports every key-ring read logged KeyRingProvider[48] and every child-tenant setup logged
///     "Client mirror provisioning failed" with a <c>CkCacheException</c> for System.Identity. A later
///     <c>SetupAsync</c> of the system tenant finds the models in place and skips the import.
/// </summary>
internal static class InstalledSystemTenantModels
{
    public static async Task ImportAsync(ISystemContext systemContext)
    {
        await ImportAsync(systemContext, SystemIdentityCkIds.CkModelId);
        await ImportAsync(systemContext, SystemNotificationCkIds.CkModelId);
    }

    private static async Task ImportAsync(ISystemContext systemContext, CkModelId ckModelId)
    {
        var operationResult = new OperationResult();
        await systemContext.ImportCkModelAsync(ckModelId, operationResult);
        if (operationResult.HasErrors || operationResult.HasFatalErrors)
        {
            throw new InvalidOperationException(
                $"Import of CK model '{ckModelId}' into the test system tenant failed: " +
                string.Join("; ", operationResult.GetMessages()));
        }
    }
}
