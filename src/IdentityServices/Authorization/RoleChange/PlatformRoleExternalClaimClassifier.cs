using IdentityServerPersistence.Services.Login;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;

/// <summary>
///     The rule of the external group claim sync: a claim never makes a user a member of a group that carries a
///     <b>platform role</b> (<see cref="IPlatformRoleCatalog" />), directly or through a nested group. App roles that
///     installed blueprints seed and custom roles pass, so identity provider mappings onto app groups keep working.
/// </summary>
/// <remarks>
///     A role is refused when any of these is a platform role of the catalog: the role itself; its <c>Name</c> or its
///     <c>NormalizedName</c> taken as a well-known name (a custom copy named like a platform role; tokens carry the
///     <c>Name</c>); its <c>rtId</c> when its <c>rtWellKnownName</c> was cleared (a seeded platform role that lost its
///     well-known name). Names are compared as the catalog does (ordinal, like role claims in a token). The catalog fails
///     closed: when its seed cannot be read every probe counts as a platform role.
/// </remarks>
internal sealed class PlatformRoleExternalClaimClassifier(IPlatformRoleCatalog catalog) : IExternalClaimGroupRoleClassifier
{
    /// <summary>A well-known name no seed uses: a probe with it matches on the <c>rtId</c> alone.</summary>
    private const string RtIdProbeName = "\u0000rtid-probe";

    public bool IsRefusedForClaims(RtRole role) =>
        catalog.IsPlatformRole(role) ||
        IsPlatformName(role, role.Name) ||
        IsPlatformName(role, role.NormalizedName) ||
        catalog.IsPlatformRole(Probe(role, RtIdProbeName));

    private bool IsPlatformName(RtRole role, string? name) =>
        !string.IsNullOrEmpty(name) && catalog.IsPlatformRole(Probe(role, name, keepRtId: false));

    private static RtRole Probe(RtRole role, string wellKnownName, bool keepRtId = true) => new()
    {
        RtId = keepRtId ? role.RtId : default, Name = role.Name, RtWellKnownName = wellKnownName
    };
}
