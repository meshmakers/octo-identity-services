using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace IdentityServerPersistence.Services.Login;

/// <summary>
///     Decides which roles an external role or group claim may never hand out. The group sync of an external login
///     (<see cref="ILoginGroupAssignmentService.SyncExternalGroupClaimsAsync" />) adds a user only to a group whose effective
///     roles contain none of them: the claims come from an identity provider an administrator configured, and the provider
///     records nobody whose roles the role change guard could judge, so such a group is refused outright (fail closed).
/// </summary>
public interface IExternalClaimGroupRoleClassifier
{
    /// <summary><c>true</c> when a group carrying <paramref name="role" /> (directly or through a nested group) must not be joined by a claim.</summary>
    bool IsRefusedForClaims(RtRole role);
}

/// <summary>
///     The default when the host registers no other classifier: every built-in role (a role with an
///     <c>rtWellKnownName</c>) is refused. The identity service replaces it with the platform-role rule, which lets app roles
///     and custom roles pass.
/// </summary>
internal sealed class BuiltInRoleExternalClaimClassifier : IExternalClaimGroupRoleClassifier
{
    public bool IsRefusedForClaims(RtRole role) => !string.IsNullOrEmpty(role.RtWellKnownName);
}
