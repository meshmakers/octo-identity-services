using IdentityServerPersistence.Services.Login;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;

/// <summary>
///     The rule of the external group claim sync: a claim never makes a user a member of a group that carries a
///     <b>platform role</b> (<see cref="IPlatformRoleCatalog" />), directly or through a nested group. App roles that
///     installed blueprints seed and custom roles pass, so identity provider mappings onto app groups keep working.
/// </summary>
/// <remarks>
///     A role is refused when any of these holds: the catalog calls the role a platform role; its <c>Name</c> or its
///     <c>NormalizedName</c> equals a platform role name in any case (a custom copy named like a platform role: tokens carry
///     the <c>Name</c>, and the role change guard compares role claims case-insensitively); the catalog calls the name or
///     the <c>rtId</c> a platform role (a seeded platform role whose well-known name was cleared). The catalog fails closed:
///     when its seed cannot be read every probe counts as a platform role.
/// </remarks>
internal sealed class PlatformRoleExternalClaimClassifier(
    IPlatformRoleCatalog catalog,
    BootstrapPlatformRoleCatalog seed) : IExternalClaimGroupRoleClassifier
{
    /// <summary>A well-known name no seed uses: a probe with it matches on the <c>rtId</c> alone.</summary>
    private const string RtIdProbeName = "\u0000rtid-probe";

    public bool IsRefusedForClaims(RtRole role) =>
        catalog.IsPlatformRole(role) ||
        IsPlatformName(role, role.Name) ||
        IsPlatformName(role, role.NormalizedName) ||
        catalog.IsPlatformRole(Probe(role, RtIdProbeName));

    private bool IsPlatformName(RtRole role, string? name) =>
        !string.IsNullOrEmpty(name) &&
        (seed.WellKnownNames.Any(n => string.Equals(n, name, StringComparison.OrdinalIgnoreCase)) ||
         catalog.IsPlatformRole(Probe(role, name, keepRtId: false)));

    private static RtRole Probe(RtRole role, string wellKnownName, bool keepRtId = true) => new()
    {
        RtId = keepRtId ? role.RtId : default, Name = role.Name, RtWellKnownName = wellKnownName
    };
}
