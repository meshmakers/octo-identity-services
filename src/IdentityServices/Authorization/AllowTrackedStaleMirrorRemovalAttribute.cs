namespace Meshmakers.Octo.Backend.IdentityServices.Authorization;

/// <summary>
///     Marks the one action - the client mirror removal, <c>DELETE {tenant}/v1/clients/{clientId}/mirrors/{childTenantId}</c> -
///     on which <see cref="AdminProvisioningTargetScopeFilter" /> lets a child outside the caller's subtree through to the
///     handler, and only while the caller's tenant tracks the mirror of exactly that client in exactly that child
///     (AB#10714: the provider removes a stale mirror). The filter stays on the action; this attribute alone opens nothing.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false, Inherited = false)]
internal sealed class AllowTrackedStaleMirrorRemovalAttribute : Attribute;
