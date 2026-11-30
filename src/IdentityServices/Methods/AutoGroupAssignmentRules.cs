using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.DataPermissions;
using Meshmakers.Octo.Services.Methods;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace Meshmakers.Octo.Backend.IdentityServices.Methods;

/// <summary>
///     The rules for a configuration that adds users to a group automatically at their first login: the default group of an
///     identity provider and the target group of an e-mail domain rule (<c>LoginGroupAssignmentService</c>). Configuring one is
///     a deferred <c>Group.AddMember</c>, so it needs what a direct member change needs.
/// </summary>
/// <remarks>
///     <para>
///         <b>Invariant.</b> A caller may make new users join group G automatically only when the caller could add a member to
///         G directly: write data permission on G and the role change guard for a member added to G (no built-in role the
///         caller does not hold, <see cref="RoleGraphChange.GroupAutoAssignment" />). Taking an assignment away from G (moving
///         it to another group, clearing it, deleting the provider or rule) needs write on G.
///     </para>
///     <para>
///         <b>Answers.</b> A new group the caller cannot read is <c>METHOD_VALIDATION_FAILED</c> on the parameter ("not
///         found": its existence is not told), a read-only one <c>METHOD_FORBIDDEN</c> (<c>reason</c> =
///         <c>data-permission</c>). The group an assignment leaves is visible through the provider or rule, so it is always
///         <c>METHOD_FORBIDDEN</c>. A guard refusal is <c>METHOD_FORBIDDEN</c> with the guard's reason (<c>role-not-held</c>).
///         Without an enforcing data policy every group is writable; the guard applies always.
///     </para>
///     <para>
///         The write check and the guard run on every write that names G, also when G stays the same: the other fields of the
///         provider or rule decide who joins G (the e-mail domain pattern; self-registration, authority, tenant or client of
///         a provider), so an update that keeps G can still let new people in. G must exist: an assignment to a group the
///         guard cannot judge would add users to whatever group later gets that rtId. The assignment applies to first logins
///         only, so the caller (an existing user) is never one of the members it adds: no self-grant case.
///     </para>
///     <para>
///         <b>Limit.</b> A provider write judges the rule targets that exist at that time (<see cref="CheckRuleTargetsAsync" />);
///         a rule written later is judged only for its own writer. A rule applies only to an e-mail the identity provider
///         verified (AB#10232, <c>ExternalEmailVerification</c>), so a self-registering provider created before a rule
///         feeds that rule's group only with addresses its identity provider reports as verified; a provider whose
///         identity provider its writer controls can still assert any address. Closing that needs rules bound to
///         providers; until then operators review self-registering providers when they add a rule.
///     </para>
///     <para>
///         <b>Explicit mappings (AB#10233).</b> An explicit cross-tenant user mapping admits its person even through an
///         Octo tenant provider with self-registration off, and the first login adds the new shadow user to that provider's
///         default group and to every matching e-mail domain rule target. The mapping writes of the tenant's own
///         administrators (<c>CreateMapping</c>, <c>UpdateMapping</c> and their REST facades) therefore judge those groups
///         like a provider write (<see cref="CheckMappingFirstLoginGroupsAsync" />). Admin provisioning
///         (<c>ProvisionAdmin</c>, <c>ProvisionAdminWithGroups</c>, <c>ProvisionCurrentUser</c>) is not judged here: it is
///         unguarded on purpose (<c>docs/role-guards.md</c>), its caller can put the mapping into any group of the target or
///         give it <c>TenantManagement</c> directly, so a check of the first-login groups would refuse nothing the caller
///         cannot grant anyway; and its target is often another tenant, whose groups the role graph and data policy of the
///         call's tenant cannot judge.
///     </para>
/// </remarks>
internal static class AutoGroupAssignmentRules
{
    /// <summary>
    ///     Checks a write that sets the automatic assignment to <paramref name="newGroupRtId" /> (empty: none) where
    ///     <paramref name="storedGroupRtId" /> was stored before (<c>null</c> for a create). <c>null</c> when allowed.
    /// </summary>
    public static async Task<CkMethodFailure?> CheckAssignmentAsync(IdentityMethodCall call, string parameterName,
        string? newGroupRtId, string? storedGroupRtId, CancellationToken cancellationToken)
    {
        var next = Normalize(newGroupRtId);
        var stored = Normalize(storedGroupRtId);
        var changed = !string.Equals(next, stored, StringComparison.OrdinalIgnoreCase);

        if (stored != null && changed &&
            await CheckLeftGroupWritableAsync(call, stored, cancellationToken).ConfigureAwait(false) is { } leaving)
        {
            return leaving;
        }

        if (next == null)
        {
            return null;
        }

        if (await CheckNewGroupWritableAsync(call, parameterName, next, cancellationToken).ConfigureAwait(false) is
            { } denied)
        {
            return denied;
        }

        if (await CheckGroupExistsAsync(call, parameterName, next).ConfigureAwait(false) is { } missing)
        {
            return missing;
        }

        var decision = await call.Services.GetRequiredService<IRoleChangeGuard>()
            .EvaluateAsync(call.Caller, new RoleGraphChange.GroupAutoAssignment(CanonicalId(next)), cancellationToken)
            .ConfigureAwait(false);
        return decision.IsAllowed ? null : call.Refuse(decision).Failure;
    }

    /// <summary>
    ///     Checks the write of an identity provider that admits new users (<paramref name="admitsNewUsers" />: enabled with
    ///     self-registration). Every new user of the provider also joins the target group of each e-mail domain rule whose
    ///     domain matches the e-mail the provider sends, unverified, so a provider the caller points at an identity provider
    ///     they control is a deferred member change of every rule target: each existing target group needs write data
    ///     permission and the role change guard, like the provider's own default group. <c>null</c> when allowed.
    /// </summary>
    /// <remarks>
    ///     A target group is not named by the caller, so a refusal is always <c>METHOD_FORBIDDEN</c> (data permission) or
    ///     the guard's reason; it does not tell which rule refused. A target group that does not exist grants nothing.
    /// </remarks>
    public static async Task<CkMethodFailure?> CheckRuleTargetsAsync(IdentityMethodCall call, bool admitsNewUsers,
        CancellationToken cancellationToken)
    {
        if (!admitsNewUsers)
        {
            return null;
        }

        return await CheckExistingGroupsAsync(call, await RuleTargetsAsync(call).ConfigureAwait(false),
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    ///     Checks the write (create or update) of an explicit cross-tenant user mapping for a user of
    ///     <paramref name="sourceTenantId" /> (AB#10233). The first login of the mapped person creates a shadow user and adds
    ///     it to the default group of the enabled Octo tenant provider for that source tenant and to the target group of every
    ///     e-mail domain rule whose domain matches the e-mail the source tenant sends at that login; the mapping admits the
    ///     person even when the provider has self-registration off. A mapping is therefore a deferred member change of each of
    ///     these groups: every existing one needs write data permission and the role change guard. <c>null</c> when allowed.
    /// </summary>
    /// <remarks>
    ///     Fail closed: every rule target is judged, not only those matching the source user's e-mail today, because the
    ///     login reads the e-mail the source tenant sends at the first login, which can change after the mapping was
    ///     written; and the default group of every enabled Octo tenant provider for the source tenant, not only the one the
    ///     login picks. The groups are not named by the caller, so a refusal is <c>METHOD_FORBIDDEN</c> (data permission) or
    ///     the guard's reason and does not tell which group refused. A group that does not exist grants nothing.
    /// </remarks>
    public static async Task<CkMethodFailure?> CheckMappingFirstLoginGroupsAsync(IdentityMethodCall call,
        string? sourceTenantId, CancellationToken cancellationToken)
    {
        var source = sourceTenantId?.Trim() ?? string.Empty;
        var providers = await call.Services.GetRequiredService<IOctoIdentityProviderStore>().GetAllAsync()
            .ConfigureAwait(false);
        var defaultGroups = providers.OfType<RtOctoTenantIdentityProvider>()
            .Where(p => p.IsEnabled && string.Equals(p.ParentTenantId?.Trim(), source, StringComparison.OrdinalIgnoreCase))
            .Select(p => Normalize(p.DefaultGroupRtId)).OfType<string>().Select(CanonicalId);
        var groups = defaultGroups.Concat(await RuleTargetsAsync(call).ConfigureAwait(false))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return await CheckExistingGroupsAsync(call, groups, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The target group of every e-mail domain rule, canonical and distinct.</summary>
    private static async Task<IReadOnlyList<string>> RuleTargetsAsync(IdentityMethodCall call)
    {
        var rules = await call.Services.GetRequiredService<IEmailDomainGroupRuleStore>().GetAllAsync()
            .ConfigureAwait(false);
        return rules.Select(r => Normalize(r.TargetGroupRtId)).OfType<string>().Select(CanonicalId)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    ///     Write data permission and the role change guard for each group of <paramref name="groupRtIds" /> that exists (one
    ///     that does not exist grants nothing and is skipped). <c>null</c> when all are allowed.
    /// </summary>
    private static async Task<CkMethodFailure?> CheckExistingGroupsAsync(IdentityMethodCall call,
        IEnumerable<string> groupRtIds, CancellationToken cancellationToken)
    {
        foreach (var target in groupRtIds)
        {
            if (!await GroupExistsAsync(call, target).ConfigureAwait(false))
            {
                continue;
            }

            if ((await EvaluateWriteAsync(call, target, cancellationToken).ConfigureAwait(false)).Decision !=
                RtDataPermissionDecision.Allowed)
            {
                return call.NotPermitted().Failure;
            }

            var decision = await call.Services.GetRequiredService<IRoleChangeGuard>()
                .EvaluateAsync(call.Caller, new RoleGraphChange.GroupAutoAssignment(target), cancellationToken)
                .ConfigureAwait(false);
            if (!decision.IsAllowed)
            {
                return call.Refuse(decision).Failure;
            }
        }

        return null;
    }

    /// <summary>
    ///     Checks the removal of an automatic assignment to <paramref name="storedGroupRtId" /> (delete of the provider or rule).
    ///     <c>null</c> when allowed or when nothing was assigned.
    /// </summary>
    public static async Task<CkMethodFailure?> CheckRemovalAsync(IdentityMethodCall call, string? storedGroupRtId,
        CancellationToken cancellationToken)
    {
        var stored = Normalize(storedGroupRtId);
        return stored == null
            ? null
            : await CheckLeftGroupWritableAsync(call, stored, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<CkMethodFailure?> CheckNewGroupWritableAsync(IdentityMethodCall call, string parameterName,
        string groupRtId, CancellationToken cancellationToken)
    {
        var verdict = await EvaluateWriteAsync(call, groupRtId, cancellationToken).ConfigureAwait(false);
        switch (verdict.Decision)
        {
            case RtDataPermissionDecision.Allowed:
                return null;
            case RtDataPermissionDecision.NotVisible:
                call.Details["reason"] = "data-permission";
                return CkMethodOutcome.ValidationFailed(parameterName, "not found").Failure;
            default:
                // Anything else, also a value a later engine adds, refuses.
                return call.NotPermitted().Failure;
        }
    }

    /// <summary>A group that does not exist is "not found", like one the caller cannot read.</summary>
    private static async Task<CkMethodFailure?> CheckGroupExistsAsync(IdentityMethodCall call, string parameterName,
        string groupRtId) =>
        await GroupExistsAsync(call, groupRtId).ConfigureAwait(false)
            ? null
            : CkMethodOutcome.ValidationFailed(parameterName, "not found").Failure;

    private static async Task<bool> GroupExistsAsync(IdentityMethodCall call, string groupRtId) =>
        OctoObjectId.TryParse(groupRtId, out var groupId) &&
        await call.Services.GetRequiredService<IGroupStore>().FindByIdAsync(groupId).ConfigureAwait(false) != null;

    /// <summary>
    ///     Leaving a group takes its future members away, so it needs write on it. A group that no longer exists has no
    ///     members to lose: leaving it is always allowed, so a provider or rule that names a deleted group can be cleared or
    ///     deleted also under a policy that hides missing entities.
    /// </summary>
    private static async Task<CkMethodFailure?> CheckLeftGroupWritableAsync(IdentityMethodCall call, string groupRtId,
        CancellationToken cancellationToken)
    {
        if (!await GroupExistsAsync(call, groupRtId).ConfigureAwait(false))
        {
            return null;
        }

        var verdict = await EvaluateWriteAsync(call, groupRtId, cancellationToken).ConfigureAwait(false);
        return verdict.Decision == RtDataPermissionDecision.Allowed ? null : call.NotPermitted().Failure;
    }

    /// <summary>A value that is no object id names no group; it is judged on the group type alone (an id that cannot exist).</summary>
    private static Task<RtDataPermissionVerdict> EvaluateWriteAsync(IdentityMethodCall call, string groupRtId,
        CancellationToken cancellationToken)
    {
        var groupId = OctoObjectId.TryParse(groupRtId, out var parsed) ? parsed : OctoObjectId.Empty;
        return call.EvaluateAsync(new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), groupId), RtDataAction.Write,
            cancellationToken);
    }

    /// <summary>The role graph keys groups by the canonical rtId string; an id in another spelling must not miss its group.</summary>
    private static string CanonicalId(string groupRtId) =>
        OctoObjectId.TryParse(groupRtId, out var parsed) ? parsed.ToString() : groupRtId;

    /// <summary>
    ///     The group id as it is stored: trimmed and in the canonical rtId spelling the checks used (the login parses the
    ///     stored id, so an id with blanks would be skipped silently). <c>null</c> for none.
    /// </summary>
    public static string? StoredGroupId(string? groupRtId) =>
        Normalize(groupRtId) is { } id ? CanonicalId(id) : null;

    private static string? Normalize(string? groupRtId) =>
        string.IsNullOrWhiteSpace(groupRtId) ? null : groupRtId.Trim();
}
