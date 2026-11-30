using System.Diagnostics.Metrics;
using IdentityServerPersistence;
using IdentityServerPersistence.Services;
using Meshmakers.Octo.Communication.Contracts;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;

/// <summary>Why a declared role of a client is refused on the bus path (AB#10127). Stable metric and log codes.</summary>
public static class DeclaredRoleRefusalReasons
{
    /// <summary>
    ///     The declared name is a platform role's name, or a role it resolves to is a platform role
    ///     (<see cref="IPlatformRoleCatalog" />), outside the pipeline baseline.
    /// </summary>
    public const string PlatformRole = "platform-role";

    /// <summary>
    ///     The declared name (not a platform name) resolves to more than one role entity, so which one to grant is not
    ///     decidable. Nothing is granted and, as for an unknown name, the declarative sync removes nothing in this pass.
    /// </summary>
    public const string AmbiguousName = "ambiguous-name";
}

/// <summary>The verdict on one declared role.</summary>
/// <param name="Reason"><c>null</c> when <paramref name="Role" /> may be materialised, otherwise a <see cref="DeclaredRoleRefusalReasons" /> code.</param>
/// <param name="Role">The role entity to grant when allowed.</param>
public sealed record DeclaredRoleDecision(string? Reason, RtRole? Role)
{
    /// <summary><c>true</c> when <see cref="Role" /> may be materialised.</summary>
    public bool IsAllowed => Reason == null;

    /// <summary>
    ///     <c>true</c> when the declaration cannot be judged completely (an ambiguous name): the declarative sync must not
    ///     remove edges in this pass, as for an unknown role name.
    /// </summary>
    public bool BlocksRemoval => Reason == DeclaredRoleRefusalReasons.AmbiguousName;
}

/// <summary>
///     AB#10127: what a declaration (<c>DistClientDto.AssignedRoleNames</c>, sent over the bus by the Communication
///     Controller for pipeline service accounts from a blueprint apply, a tenant load, a workload deploy or a user-initiated
///     reconcile) may materialise. The bus message names no initiating principal, so the rule is the one of
///     <see cref="IRoleChangeGuard" /> for a caller who holds <c>UserManagement</c> but no platform role (AB#8564), and it
///     fails closed: custom roles and app roles pass; platform roles pass only for the pipeline baseline
///     <see cref="BaselineRoleNames" />.
/// </summary>
/// <remarks>
///     Order of the checks:
///     <list type="number">
///         <item>a declared <b>name</b> that is a platform role's name (outside the baseline) is refused, whatever role entity
///         carries it and whichever of several same-named roles the store returns first (tokens carry role names; System.Identity
///         has no unique index on <c>NormalizedName</c>, so a blueprint can seed a custom role named like a platform role);</item>
///         <item>a role <b>entity</b> the name resolves to that is a platform role (<c>rtWellKnownName</c> or rtId of the
///         Bootstrap seed, <see cref="IPlatformRoleCatalog.IsPlatformRole" />) is refused, unless it is the baseline role of
///         that name;</item>
///         <item>a baseline name grants the platform role of that name (or the single role without a well-known name);</item>
///         <item>any other name grants its single role; several roles of that name are ambiguous: nothing is granted and
///         nothing is removed in this pass.</item>
///     </list>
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
    ///     <c>identity.service_account.declared_role.refused</c>: declared roles the bus path did not materialise, by
    ///     <c>reason</c> (<see cref="DeclaredRoleRefusalReasons" />). Never a tenant, client id or role name.
    /// </summary>
    internal static readonly Counter<long> Refused = Meter.CreateCounter<long>(
        "identity.service_account.declared_role.refused", "{role}",
        "Declared client roles the identity bus path refused to materialise (AB#10127)");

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

        var isBaselineName = BaselineRoleNames.Contains(declaredName, StringComparer.OrdinalIgnoreCase);

        // 1. By name, whatever entity carries it.
        if (!isBaselineName && platformRoles.IsPlatformRoleName(declaredName))
        {
            return new DeclaredRoleDecision(DeclaredRoleRefusalReasons.PlatformRole, null);
        }

        // 2. By entity: a platform role under this name (renamed, or a platform rtId) is never granted.
        if (matches.Any(role => platformRoles.IsPlatformRole(role) && !IsBaselineRole(role)))
        {
            return new DeclaredRoleDecision(DeclaredRoleRefusalReasons.PlatformRole, null);
        }

        // 3. Baseline: the platform role itself, else a single role of that name.
        if (isBaselineName)
        {
            var platform = matches.FirstOrDefault(role => !string.IsNullOrEmpty(role.RtWellKnownName));
            if (platform != null)
            {
                return new DeclaredRoleDecision(null, platform);
            }
        }

        // 4. Every other role: exactly one.
        return matches.Count == 1
            ? new DeclaredRoleDecision(null, matches[0])
            : new DeclaredRoleDecision(DeclaredRoleRefusalReasons.AmbiguousName, null);
    }

    /// <summary>Counts one refusal.</summary>
    internal static void RecordRefusal(string reason) =>
        Refused.Add(1, new KeyValuePair<string, object?>("reason", reason));

    /// <summary>
    ///     A role named like a baseline role that is either that platform role (its <c>rtWellKnownName</c> is the same name) or
    ///     a role without a well-known name: both only put the baseline name into the token. A role that carries a baseline
    ///     name but another role's well-known name is not baseline.
    /// </summary>
    private static bool IsBaselineRole(RtRole role) =>
        role.Name != null &&
        BaselineRoleNames.Contains(role.Name, StringComparer.OrdinalIgnoreCase) &&
        (string.IsNullOrEmpty(role.RtWellKnownName) ||
         string.Equals(role.Name, role.RtWellKnownName, StringComparison.OrdinalIgnoreCase));
}
