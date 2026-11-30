using System.Diagnostics.Metrics;
using IdentityServerPersistence;
using IdentityServerPersistence.Services;
using Meshmakers.Octo.Communication.Contracts;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;

/// <summary>Why a declared role of a client is refused on the bus path. Stable metric and log codes.</summary>
public static class DeclaredRoleRefusalReasons
{
    /// <summary>
    ///     The declared name, or the name of a role it resolves to, is a platform role's name, or a role it resolves to is a
    ///     platform role (<see cref="IPlatformRoleCatalog" />), outside the pipeline baseline.
    /// </summary>
    public const string PlatformRole = "platform-role";

    /// <summary>
    ///     The declared name (not a platform name) resolves to more than one role entity, so which one to grant is not
    ///     decidable. Nothing is granted and, as for an unknown name, the declarative sync removes in this pass only the
    ///     edges to refused platform roles (<see cref="DeclaredRolePolicy.IsRefusedPlatformRole" />).
    /// </summary>
    public const string AmbiguousName = "ambiguous-name";
}

/// <summary>The verdict on one declared role.</summary>
/// <param name="Reason"><c>null</c> when <paramref name="Role" /> may be materialised, otherwise a <see cref="DeclaredRoleRefusalReasons" /> code.</param>
/// <param name="Role">The role entity to grant when allowed.</param>
/// <param name="BlocksRemoval">
///     <c>true</c> when the declaration could not be judged completely (an ambiguous name, or the platform role set could not
///     be read): the declarative sync must not remove edges in this pass, as for an unknown role name, except the edges to
///     refused platform roles (<see cref="DeclaredRolePolicy.IsRefusedPlatformRole" />).
/// </param>
public sealed record DeclaredRoleDecision(string? Reason, RtRole? Role, bool BlocksRemoval = false)
{
    /// <summary><c>true</c> when <see cref="Role" /> may be materialised.</summary>
    public bool IsAllowed => Reason == null;
}

/// <summary>
///     What a declaration (<c>DistClientDto.AssignedRoleNames</c>, sent over the bus by the Communication Controller for
///     pipeline service accounts from a blueprint apply, a tenant load, a workload deploy or a user-initiated reconcile)
///     may materialise, and which baseline role entities the bus path grants. The bus message names no initiating
///     principal, so the rule is the one of <see cref="IRoleChangeGuard" /> for a caller who holds <c>UserManagement</c> but
///     no platform role, and it fails closed: custom roles and app roles pass; platform roles pass only for the pipeline
///     baseline <see cref="BaselineRoleNames" />.
/// </summary>
/// <remarks>
///     Order of the checks:
///     <list type="number">
///         <item>by <b>name</b>: the declared name and the <c>Name</c> and <c>NormalizedName</c> of every role it resolves to
///         are refused when one of them is a platform role's name outside the baseline, whatever role entity carries it and
///         whichever of several same-named roles the store returns first (tokens carry <c>Name</c>; nothing keeps
///         <c>NormalizedName</c> equal to the upper-case <c>Name</c>, and System.Identity has no unique index on
///         <c>NormalizedName</c>);</item>
///         <item>by <b>entity</b>: a role the name resolves to that is a platform role (<see cref="IPlatformRoleCatalog.IsPlatformRole" />)
///         is refused, unless it is the baseline platform role of its own name;</item>
///         <item>a baseline name grants the baseline platform role of exactly that name when one is among the roles;</item>
///         <item>any other name grants its single role; several roles of that name are ambiguous: nothing is granted and
///         nothing is removed in this pass.</item>
///     </list>
///     When the platform role set could not be read, every name outside the baseline is refused and the refusal blocks the
///     removal of existing edges, so a broken seed takes nothing away. A refusal over several roles of a name that is not
///     itself a refused platform name blocks the removal too, so a role that only shares the lookup key cannot take a
///     legitimately held edge away. Such a blocked pass still removes the account's edges to refused platform roles,
///     judged on the edge's own target role (<see cref="IsRefusedPlatformRole" />), so an escalation from before this rule
///     does not survive a declaration with an unknown or ambiguous name.
///     Extension point: an initiator field on <c>DistClientDto</c> (octo-common-services and the controller) would allow
///     the guard's "the caller holds it" exception; until then there is none.
/// </remarks>
public sealed class DeclaredRolePolicy(IPlatformRoleCatalog platformRoles)
{
    /// <summary>Meter name, shared with the other identity metrics.</summary>
    public const string MeterName = ClientMirrorReconciliationMetrics.MeterName;

    /// <summary>
    ///     The platform roles every pipeline service account may hold: <c>CommunicationManagement</c> (the controller's
    ///     default declaration), <c>StreamDataReader</c> and <c>FileManagement</c> (the baseline of
    ///     <c>PipelineServiceAccountBaselineRoles</c>).
    /// </summary>
    public static IReadOnlyList<string> BaselineRoleNames { get; } =
    [
        CommonConstants.CommunicationManagementRole,
        IdentityServiceConstants.StreamDataReaderRole,
        IdentityServiceConstants.FileManagementRole
    ];

    private static readonly Meter Meter = new(MeterName);

    /// <summary>
    ///     <c>identity.service_account.declared_role.refused</c>: declared or baseline roles the bus path did not
    ///     materialise, by <c>reason</c> (<see cref="DeclaredRoleRefusalReasons" />). Never a tenant, client id or role name.
    /// </summary>
    internal static readonly Counter<long> Refused = Meter.CreateCounter<long>(
        "identity.service_account.declared_role.refused", "{role}",
        "Declared client roles the identity bus path refused to materialise");

    /// <summary>
    ///     Judges a declared role: <paramref name="declaredName" /> as the declaration spells it and every role entity its
    ///     normalized name resolves to (<paramref name="matches" />, at least one).
    /// </summary>
    public DeclaredRoleDecision Evaluate(string declaredName, IReadOnlyList<RtRole> matches)
    {
        ArgumentNullException.ThrowIfNull(declaredName);
        ArgumentNullException.ThrowIfNull(matches);
        if (matches.Count == 0)
        {
            throw new ArgumentException("At least one role is required.", nameof(matches));
        }

        // A refusal removes the account's existing edges of this name only when it is decided by the declared name or by
        // the single role it names. With several roles of the name and a harmless declared name, another role sharing the
        // lookup key must not take a legitimately held edge away; an unreadable seed decides nothing at all.
        var declaredIsRefusedName = !IsBaselineName(declaredName) && platformRoles.IsPlatformRoleName(declaredName);
        var blocksRemoval = !platformRoles.IsSeedReadable || (matches.Count > 1 && !declaredIsRefusedName);

        // 1. By name: the declared spelling and every name a token or a lookup could use.
        var names = matches.SelectMany(role => new[] { role.Name, role.NormalizedName }).Append(declaredName);
        if (names.Any(name => !string.IsNullOrEmpty(name) && !IsBaselineName(name) &&
                              platformRoles.IsPlatformRoleName(name)))
        {
            return new DeclaredRoleDecision(DeclaredRoleRefusalReasons.PlatformRole, null, blocksRemoval);
        }

        // 2. By entity: a platform role (renamed, or under a platform rtId) is never granted unless it is a baseline role.
        if (matches.Any(role => platformRoles.IsPlatformRole(role) && !IsBaselinePlatformRole(role)))
        {
            return new DeclaredRoleDecision(DeclaredRoleRefusalReasons.PlatformRole, null, blocksRemoval);
        }

        // 3. Baseline: the baseline platform role of exactly this name.
        if (IsBaselineName(declaredName))
        {
            var platform = matches.FirstOrDefault(role =>
                IsBaselinePlatformRole(role) && string.Equals(role.Name, declaredName, StringComparison.OrdinalIgnoreCase));
            if (platform != null)
            {
                return new DeclaredRoleDecision(null, platform);
            }
        }

        // 4. Every other role: exactly one.
        return matches.Count == 1
            ? new DeclaredRoleDecision(null, matches[0])
            : new DeclaredRoleDecision(DeclaredRoleRefusalReasons.AmbiguousName, null, BlocksRemoval: true);
    }

    /// <summary>
    ///     <c>true</c> when an existing edge to <paramref name="role" /> must go on the declarative sync of a pipeline service
    ///     account even in a pass that removes nothing else (an unknown, ambiguous or look-alike name in the declaration):
    ///     the role entity itself carries a platform role's name outside the baseline as its <c>Name</c> or
    ///     <c>NormalizedName</c>, or it is a platform role entity that is not the baseline platform role of its own name.
    ///     The edge's own target is judged, not a name lookup, so a role that only shares the lookup key of a held role
    ///     never takes that held edge away. Always <c>false</c> when the platform role set could not be read.
    /// </summary>
    public bool IsRefusedPlatformRole(RtRole role)
    {
        ArgumentNullException.ThrowIfNull(role);
        if (!platformRoles.IsSeedReadable)
        {
            return false;
        }

        var byName = new[] { role.Name, role.NormalizedName }.Any(name =>
            !string.IsNullOrEmpty(name) && !IsBaselineName(name) && platformRoles.IsPlatformRoleName(name));
        return byName || (platformRoles.IsPlatformRole(role) && !IsBaselinePlatformRole(role));
    }

    /// <summary>Counts one refusal.</summary>
    internal static void RecordRefusal(string reason) =>
        Refused.Add(1, new KeyValuePair<string, object?>("reason", reason));

    private static bool IsBaselineName(string name) =>
        BaselineRoleNames.Contains(name, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    ///     The baseline platform role itself: a platform role whose name and <c>rtWellKnownName</c> are the same baseline name.
    /// </summary>
    private bool IsBaselinePlatformRole(RtRole role) =>
        role.Name != null &&
        IsBaselineName(role.Name) &&
        string.Equals(role.Name, role.RtWellKnownName, StringComparison.OrdinalIgnoreCase) &&
        platformRoles.IsPlatformRole(role);
}
