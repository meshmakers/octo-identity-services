using System.Security.Claims;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace IdentityServerPersistence.Services.Login;

/// <summary>
/// Assigns groups to a newly created user based on provider configuration and email domain rules,
/// and synchronizes external identity group claims (e.g., AD group memberships) on every login.
/// </summary>
public interface ILoginGroupAssignmentService
{
    /// <summary>
    /// Assigns groups to a newly created user based on:
    /// 1. The provider's DefaultGroupRtId (if set)
    /// 2. Email domain group rules matching the user's email, only when <c>EmailConfirmed</c> is set (the provider
    ///    verified the address, AB#10232)
    /// </summary>
    Task AssignGroupsAsync(RtUser user, RtIdentityProvider? provider);

    /// <summary>
    /// Synchronizes external identity role claims (e.g., AD group names) with OctoMesh group memberships.
    /// Matches role claims against existing OctoMesh groups by name and adds the user as a member, but never to a group
    /// whose effective roles (own and nested member groups) contain a role <see cref="IExternalClaimGroupRoleClassifier" />
    /// refuses (in the identity service: a platform role). It only adds; it removes no membership.
    /// Called on every login to keep group memberships in sync with the external identity provider.
    /// </summary>
    Task SyncExternalGroupClaimsAsync(RtUser user, IReadOnlyList<Claim> externalClaims);
}
