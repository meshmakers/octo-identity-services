using System.Security.Claims;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.Communication.Contracts;
using Microsoft.AspNetCore.Identity;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;

/// <summary>Why a role change is refused (AB#7914). The strings are the stable codes of both transports.</summary>
public static class RoleChangeReasons
{
    /// <summary>
    ///     The caller tried to give roles to itself: a user to its own user, or (AB#8569) a client-credentials caller to its own
    ///     client, directly or through a group it is in.
    /// </summary>
    public const string SelfGrant = "self-grant";

    /// <summary>
    ///     The caller tried to grant a built-in role they do not hold themselves. Since AB#8564 a caller holding
    ///     <c>UserManagement</c> is refused only for platform roles (<see cref="IPlatformRoleCatalog" />); app roles are free
    ///     for them.
    /// </summary>
    public const string RoleNotHeld = "role-not-held";

    /// <summary>The change would leave the tenant without a user that effectively holds <c>UserManagement</c>.</summary>
    public const string LastAdministrator = "last-administrator";

    /// <summary>A built-in role (a role with an <c>rtWellKnownName</c>) cannot be renamed or deleted (AB#7927).</summary>
    public const string BuiltInRole = "built-in-role";
}

/// <summary>
///     Why the sole-administrator exception did not apply to a self-grant. Sent as <c>detail</c> next to the
///     reason <see cref="RoleChangeReasons.SelfGrant" /> (the standard <c>detail</c> member of the REST problem, method failure parameter, audit record).
/// </summary>
public static class SoleAdministratorDetails
{
    /// <summary>Another user (or not only the caller) effectively holds <c>UserManagement</c>.</summary>
    public const string OtherAdministrator = "other-administrator";

    /// <summary>
    ///     The caller is no local interactive user: a client, an <c>xt_</c> shadow user, a token with <c>act</c>
    ///     (impersonation, token exchange), a subject that is no user of the tenant, an unknown token, or a mapping path.
    /// </summary>
    public const string NotLocalUser = "not-local-user";

    /// <summary>The change reaches a platform role, or a role that carries a platform role's name.</summary>
    public const string PlatformRole = "platform-role";

    /// <summary>The user administrator set was reduced less than 24 h ago, or the reduction record cannot be read.</summary>
    public const string SoleAdminWindow = "sole-admin-window";
}

/// <summary>
///     The caller of a role change, from the validated token (REST) or the validated principal of the method host.
///     A user session is "self" for its own user (<see cref="Subject" />). A client-credentials caller has no subject; since
///     AB#8569 it is "self" for its own client (<see cref="SelfClientId" />, the OAuth client id of the token).
/// </summary>
/// <param name="Subject">User id (<c>sub</c>), <c>null</c> for a client-credentials token.</param>
/// <param name="ClientId">Client id of the token, if any.</param>
/// <param name="Roles">The effective role names of the token (<c>role</c> claims).</param>
public sealed record RoleChangeCaller(string? Subject, string? ClientId, IReadOnlyCollection<string> Roles)
{
    /// <summary>
    ///     AB#8569: the OAuth client id the caller acts as when it is a client-credentials caller (no subject), otherwise
    ///     <c>null</c>. A user session also carries a <c>client_id</c> (the application the user signed in with); that client is
    ///     not the user's identity and its roles do not reach the user's token, so it is never "self". An impersonated token
    ///     (AB#5114) carries the target's client id and the target's roles, so the target is "self".
    /// </summary>
    public string? SelfClientId => Subject == null && !string.IsNullOrEmpty(ClientId) ? ClientId : null;

    /// <summary>
    ///     <c>true</c> only when the caller's token is known to carry no <c>act</c> claim (no impersonation, token
    ///     exchange or agent exchange). <c>false</c> when it carries one and when it is not known (a method call without a
    ///     forwarded token): the sole-administrator exception then never applies (fail closed).
    /// </summary>
    public bool HasNoActor { get; init; }

    /// <summary>
    ///     The source and home identities (tenant id, user id) the token binds a cross-tenant shadow session to (the
    ///     <c>xt_src_*</c> / <c>xt_home_*</c> claims); empty when the token carries no complete binding or is not known.
    ///     Used only to recognise a self-grant, so a value here can refuse a change but never allow one.
    /// </summary>
    public IReadOnlyCollection<(string TenantId, string UserId)> BoundIdentities { get; init; } = [];

    /// <summary>The caller of a REST request: the <c>sub</c>, <c>client_id</c> and role claims of the bearer token.</summary>
    public static RoleChangeCaller FromPrincipal(ClaimsPrincipal principal) => new(
        principal.FindFirst("sub")?.Value,
        principal.FindFirst("client_id")?.Value,
        principal.Claims.Where(c => c.Type == "role" || c.Type == ClaimTypes.Role).Select(c => c.Value)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList())
    {
        HasNoActor = !principal.HasClaim(c => c.Type == Services.DelegationConstants.ActClaimType),
        BoundIdentities = BoundIdentitiesOf(principal.Claims)
    };

    /// <summary>The source and home identities of the complete binding <paramref name="claims" /> carry, else none.</summary>
    public static IReadOnlyCollection<(string TenantId, string UserId)> BoundIdentitiesOf(IEnumerable<Claim>? claims)
    {
        var binding = CrossTenantBinding.Read(claims);
        if (binding == null)
        {
            return [];
        }

        return new[] { (binding.SourceTenantId, binding.SourceUserId), (binding.HomeTenantId, binding.HomeUserId) }
            .Distinct().ToList();
    }
}

/// <summary>The direct roles of a user before and after a change, together with the caller.</summary>
/// <param name="Caller">Who changes the roles.</param>
/// <param name="Target">The user whose direct roles change.</param>
/// <param name="DirectRolesBefore">Names of the direct roles before the change.</param>
/// <param name="DirectRolesAfter">Names of the direct roles after the change; <c>null</c> when the user is deleted.</param>
public sealed record RoleChangeRequest(
    RoleChangeCaller Caller,
    RtUser Target,
    IReadOnlyCollection<string> DirectRolesBefore,
    IReadOnlyCollection<string>? DirectRolesAfter);

/// <summary>Kind of a member of a group (AB#7927).</summary>
public enum GroupMemberKind
{
    /// <summary>A user.</summary>
    User,

    /// <summary>A client (machine identity).</summary>
    Client,

    /// <summary>A nested (child) group.</summary>
    Group
}

/// <summary>
///     A change of the group / mapping graph that can give roles to somebody or take the last administrator away (AB#7927).
///     Ids are rtId strings.
/// </summary>
public abstract record RoleGraphChange
{
    /// <summary>The roles of a group are replaced.</summary>
    public sealed record GroupRoles(string GroupId, IReadOnlyCollection<string> NewRoleIds) : RoleGraphChange;

    /// <summary>A user, client or nested group becomes a member of a group.</summary>
    public sealed record MemberAdded(string GroupId, GroupMemberKind Kind, string MemberId) : RoleGraphChange;

    /// <summary>A user, client or nested group is removed from a group.</summary>
    public sealed record MemberRemoved(string GroupId, GroupMemberKind Kind, string MemberId) : RoleGraphChange;

    /// <summary>A group is deleted.</summary>
    public sealed record GroupDeleted(string GroupId) : RoleGraphChange;

    /// <summary>
    ///     The mapped roles of an external tenant user mapping are set: <paramref name="MappingId" /> of an existing mapping, or
    ///     for a new one the source identity (<paramref name="SourceTenantId" />, <paramref name="SourceUserName" />).
    ///     <paramref name="GroupIds" /> are the groups a new mapping joins (AB#8343): their effective roles count as granted
    ///     like the direct roles. <paramref name="SourceUserId" /> is the source user's id of a new mapping.
    /// </summary>
    public sealed record MappingRoles(string? MappingId, string? SourceTenantId, string? SourceUserName,
        IReadOnlyCollection<string> NewRoleIds, IReadOnlyCollection<string>? GroupIds = null,
        string? SourceUserId = null) : RoleGraphChange;

    /// <summary>An external tenant user mapping is deleted.</summary>
    public sealed record MappingDeleted(string MappingId) : RoleGraphChange;

    /// <summary>
    ///     Users join the group automatically at their first login (the default group of an identity provider, the
    ///     target group of an e-mail domain rule). It grants the group's effective roles to members nobody knows yet, like a
    ///     <see cref="MemberAdded" /> of a user who is not the caller; it changes no existing member.
    /// </summary>
    public sealed record GroupAutoAssignment(string GroupId) : RoleGraphChange;
}

/// <summary>Answer of the guard: allowed, or the reason (and the refused role names).</summary>
public sealed record RoleChangeDecision(string? Reason, IReadOnlyList<string> RoleNames)
{
    /// <summary>The change may be applied.</summary>
    public static RoleChangeDecision Allowed { get; } = new(null, []);

    /// <summary>
    ///     AB#8564: the app roles an allowed change grants although the caller does not hold them (the caller holds
    ///     <c>UserManagement</c>). Empty for a refusal and for a change that grants only held, custom or no roles.
    /// </summary>
    public IReadOnlyList<string> AppRolesNotHeld { get; init; } = [];

    /// <summary>
    ///     For a <see cref="RoleChangeReasons.SelfGrant" /> refusal, why the sole-administrator exception did not
    ///     apply (<see cref="SoleAdministratorDetails" />); <c>null</c> otherwise.
    /// </summary>
    public string? Detail { get; init; }

    /// <summary><c>true</c> when the change may be applied.</summary>
    public bool IsAllowed => Reason == null;

    /// <summary>
    ///     A readable sentence for the refusal (Studio shows the <c>title</c> of the REST problem as it is). The self-grant
    ///     sentence says "yourself" so that it reads correctly for a user session and for a client-credentials caller (AB#8583).
    /// </summary>
    public string Title => Reason switch
    {
        RoleChangeReasons.SelfGrant => "You cannot grant additional roles to yourself.",
        RoleChangeReasons.RoleNotHeld =>
            $"You cannot grant built-in roles you do not hold yourself: {string.Join(", ", RoleNames)}.",
        RoleChangeReasons.LastAdministrator =>
            "This change would leave the tenant without a user administrator (a user who holds UserManagement).",
        RoleChangeReasons.BuiltInRole =>
            $"Built-in roles cannot be renamed or deleted: {string.Join(", ", RoleNames)}.",
        _ => "The role change is allowed."
    };
}

/// <summary>
///     The one rule set for changes of the direct roles of a user (AB#7914), shared by the REST endpoints
///     (<c>UsersController</c>) and the methods <c>User.SetRoles</c> / <c>AddRole</c> / <c>RemoveRole</c>; group, mapping,
///     role-definition and client paths call the same guard (AB#7927, AB#7928).
/// </summary>
/// <remarks>
///     Lives in the API layer only. Setup, blueprint seeds, one-time grants, cross-tenant provisioning and the login group rules
///     assign roles through the user store and never call it.
/// </remarks>
public interface IRoleChangeGuard
{
    /// <summary>
    ///     Checks a change of the direct roles (or the deletion) of a user, in this order: self-grant, built-in roles
    ///     the caller does not hold, last user administrator. Only the difference of before and after is judged.
    /// </summary>
    Task<RoleChangeDecision> EvaluateAsync(RoleChangeRequest request, CancellationToken cancellationToken = default);

    /// <summary>
    ///     Checks only that the caller may grant <paramref name="addedRoleNames" />: every built-in role (a role with an
    ///     <c>rtWellKnownName</c>) must be one the caller holds; custom roles are free. AB#8564: a caller holding
    ///     <c>UserManagement</c> may also grant app roles it does not hold; only platform roles (seeded by
    ///     <c>System.Identity.Bootstrap</c>) must be held. A role that carries a platform role's name counts as a
    ///     platform role whatever its <c>rtWellKnownName</c>, and a name that more than one role of the tenant carries is
    ///     refused (<c>role-not-held</c> with that name). <paramref name="target" /> names what is changed, e.g.
    ///     <c>client my-client</c>, for the info log of such a grant.
    /// </summary>
    Task<RoleChangeDecision> EvaluateGrantAsync(RoleChangeCaller caller, IEnumerable<string> addedRoleNames,
        CancellationToken cancellationToken = default, string? target = null);

    /// <summary>
    ///     The grant rule of <see cref="EvaluateGrantAsync" /> for role entities the caller already resolved, e.g. in
    ///     another tenant than the call's (cross-tenant admin provisioning): the roles are judged as given, by their
    ///     <c>rtWellKnownName</c> and the platform role catalog, and never looked up again in the call's tenant, so a role
    ///     the call's tenant does not know is still judged. The name rule applies (a role named like a platform role
    ///     must be held). The ambiguity check runs over <paramref name="rolesOfTheirTenant" />, every role of the tenant the
    ///     roles belong to (never the call's tenant, which is not the roles' tenant): a role whose name another role there
    ///     carries is refused (<c>role-not-held</c> with that name), because the token carries only the name. Without
    ///     <paramref name="rolesOfTheirTenant" /> no ambiguity check runs.
    /// </summary>
    Task<RoleChangeDecision> EvaluateGrantOfRolesAsync(RoleChangeCaller caller, IEnumerable<RtRole> addedRoles,
        CancellationToken cancellationToken = default, string? target = null,
        IReadOnlyCollection<RtRole>? rolesOfTheirTenant = null);

    /// <summary>
    ///     Checks a change of the direct roles of a client (AB#8569), in the order of the user path: self-grant (a
    ///     client-credentials caller adds a role to its own client), then the grant rule of
    ///     <see cref="EvaluateGrantAsync" />. Removals are never judged.
    /// </summary>
    Task<RoleChangeDecision> EvaluateClientGrantAsync(RoleChangeCaller caller, RtClient target,
        IReadOnlyCollection<string> addedRoleNames, CancellationToken cancellationToken = default);

    /// <summary>
    ///     Checks a change of a group or of an external tenant user mapping (AB#7927), in this order: self-grant (the change
    ///     gives the caller a role), built-in roles the caller does not hold, last user administrator (nobody effectively holds
    ///     <c>UserManagement</c> afterwards: the change takes the last user holding it directly or through a group, or the
    ///     last route at all, mappings included; a shadow user's mapping roles do not count as a holder).
    /// </summary>
    Task<RoleChangeDecision> EvaluateAsync(RoleChangeCaller caller, RoleGraphChange change,
        CancellationToken cancellationToken = default);

    /// <summary>
    ///     Checks the change of a role definition (AB#7927): a built-in role (with an <c>rtWellKnownName</c>) can be neither
    ///     renamed (<paramref name="newName" /> differs) nor deleted (<paramref name="newName" /> is <c>null</c>).
    /// </summary>
    RoleChangeDecision EvaluateRoleDefinition(RtRole role, string? newName);
}

internal sealed class RoleChangeGuard(
    UserManager<RtUser> userManager,
    RoleManager<RtRole> roleManager,
    IGroupStore groupStore,
    IGroupRoleResolver groupRoleResolver,
    IUserStore<RtUser> userStore,
    IExternalTenantUserMappingStore mappingStore,
    ICrossTenantShadowUserChainResolver chainResolver,
    ICrossTenantAuthenticationService crossTenantAuthService,
    IPlatformRoleCatalog platformRoles,
    IOctoClientStore clientStore,
    ISoleAdministratorRecords soleAdministratorRecords,
    ILogger<RoleChangeGuard> logger) : IRoleChangeGuard
{
    private const int MaxGroupDepth = 10;

    /// <summary>
    ///     How long after a reduction of the user administrator set the sole-administrator exception stays closed
    ///     for the whole tenant. A constant on purpose, no option.
    /// </summary>
    public static readonly TimeSpan SoleAdministratorWindow = TimeSpan.FromHours(24);

    public async Task<RoleChangeDecision> EvaluateAsync(RoleChangeRequest request,
        CancellationToken cancellationToken = default)
    {
        var before = ToSet(request.DirectRolesBefore);
        var after = request.DirectRolesAfter == null ? null : ToSet(request.DirectRolesAfter);
        var added = after == null ? [] : after.Except(before, StringComparer.OrdinalIgnoreCase).ToList();

        var target = $"user {request.Target.RtId}";
        var soleAdministratorGrant = false;
        if (added.Count > 0 && request.Caller.Subject != null &&
            string.Equals(request.Caller.Subject, request.Target.RtId.ToString(), StringComparison.Ordinal))
        {
            // The graph is loaded before the reduction record is read (see EvaluateSoleAdministratorAsync).
            var graph = await LoadGraphAsync().ConfigureAwait(false);
            var addedRoles = await RolesByNameAsync(added).ConfigureAwait(false);
            if (await EvaluateSoleAdministratorAsync(request.Caller, graph, addedRoles, added, viaMapping: false)
                    .ConfigureAwait(false) is { } refusal)
            {
                return refusal;
            }

            soleAdministratorGrant = true;
        }

        var grant = await EvaluateGrantCoreAsync(request.Caller, added, cancellationToken).ConfigureAwait(false);
        if (!grant.IsAllowed)
        {
            return grant;
        }

        var userManagement = CommonConstants.UserManagementRole;
        var removesUserManagement = after == null
            ? before.Contains(userManagement)
            : before.Contains(userManagement) && !after.Contains(userManagement);
        // A deletion always has to be checked: the target may hold UserManagement only through a group or mapping.
        if ((after == null || removesUserManagement) && await WouldLeaveNoAdministratorAsync(request.Target,
                before.Contains(userManagement), after?.Contains(userManagement) ?? false, deleted: after == null)
                .ConfigureAwait(false))
        {
            return new RoleChangeDecision(RoleChangeReasons.LastAdministrator, [userManagement]);
        }

        if (after == null || removesUserManagement)
        {
            await RecordDirectReductionAsync(request, after == null, target).ConfigureAwait(false);
        }

        if (soleAdministratorGrant)
        {
            await RecordSoleAdministratorGrantAsync(request.Caller, added, "direct", target, null).ConfigureAwait(false);
        }

        return LogAppRoleGrant(request.Caller, grant, target);
    }

    /// <summary>
    ///     The direct change (deletion, or removal of the direct <c>UserManagement</c>) applied to the role graph;
    ///     when the set of effective holders shrinks, the reduction is persisted before the change is written. The lock-out
    ///     itself is judged by <see cref="WouldLeaveNoAdministratorAsync" /> before this runs.
    /// </summary>
    private async Task RecordDirectReductionAsync(RoleChangeRequest request, bool deleted, string target)
    {
        var graph = await LoadGraphAsync().ConfigureAwait(false);
        var before = graph.PossibleAdministrationPaths();
        if (before.Count == 0)
        {
            return;
        }

        var after = graph.Clone();
        var targetId = request.Target.RtId.ToString();
        after.DirectHolders.Remove(targetId);
        if (deleted)
        {
            after.UserIds.Remove(targetId);
        }

        await RecordReductionAsync(request.Caller, before, after.PossibleAdministrationPaths(),
            deleted ? $"{target} deleted" : $"{target}, direct {CommonConstants.UserManagementRole} removed")
            .ConfigureAwait(false);
    }

    /// <summary>Persists the reduction when <paramref name="after" /> lacks holders of <paramref name="before" />.</summary>
    /// <remarks>
    ///     <paramref name="path" /> is persisted as it is; the WARN line carries <paramref name="logPath" /> (default
    ///     <paramref name="path" />) through <see cref="RoleChangeLogText.Target" />, so it never names a user by its rtId.
    /// </remarks>
    private async Task RecordReductionAsync(RoleChangeCaller caller, HashSet<string> before, HashSet<string> after,
        string path, string? logPath = null)
    {
        var removed = before.Where(h => !after.Contains(h)).ToList();
        if (removed.Count == 0)
        {
            return;
        }

        // Fail closed: when the record cannot be written, the exception propagates and the change is not applied.
        await soleAdministratorRecords.RecordReductionAsync(caller, removed, path).ConfigureAwait(false);
        logger.LogWarning(
            "User administrator set reduced: caller {Caller}, {RemovedCount} holders removed, {Path}",
            CallerText(caller), removed.Count, RoleChangeLogText.Target(logPath ?? path));
    }

    /// <summary>
    ///     The sole-administrator exception of a self-grant: <c>null</c> when it applies (every other rule of the
    ///     guard still runs afterwards), else the self-grant refusal with the <see cref="RoleChangeDecision.Detail" />.
    ///     Applies only when the caller is a local interactive user, the only effective holder of <c>UserManagement</c>
    ///     (direct, groups, nested groups; disabled and locked users count), no mapping grants <c>UserManagement</c>, no role
    ///     of the change is or is named like a platform role, and the newest reduction of the administration paths is
    ///     older than <see cref="SoleAdministratorWindow" />.
    /// </summary>
    /// <remarks>
    ///     Order matters: <paramref name="graph" /> is loaded before the reduction record is read. A parallel removal of
    ///     another administrator writes the record before its change; so either the graph still shows that administrator, or
    ///     the record already shows the reduction. Both refuse.
    /// </remarks>
    private async Task<RoleChangeDecision?> EvaluateSoleAdministratorAsync(RoleChangeCaller caller, RoleGraph graph,
        IReadOnlyCollection<RtRole> changeRoles, IReadOnlyCollection<string> grantedNames, bool viaMapping)
    {
        var detail = await SoleAdministratorRefusalAsync(caller, graph, changeRoles, viaMapping).ConfigureAwait(false);
        return detail == null
            ? null
            : new RoleChangeDecision(RoleChangeReasons.SelfGrant,
                grantedNames.Order(StringComparer.OrdinalIgnoreCase).ToList()) { Detail = detail };
    }

    private async Task<string?> SoleAdministratorRefusalAsync(RoleChangeCaller caller, RoleGraph graph,
        IReadOnlyCollection<RtRole> changeRoles, bool viaMapping)
    {
        var subject = caller.Subject;
        if (viaMapping || subject == null || caller.SelfClientId != null || !caller.HasNoActor ||
            !graph.UserIds.Contains(subject) || graph.ShadowUserIds.Contains(subject) ||
            graph.ShadowUserMappings.ContainsKey(subject))
        {
            return SoleAdministratorDetails.NotLocalUser;
        }

        var holders = graph.Holders();
        if (holders.Count != 1 || !holders.Contains(subject) || graph.AdministratorMappings().Count > 0)
        {
            return SoleAdministratorDetails.OtherAdministrator;
        }

        if (changeRoles.Any(IsPlatformOrPlatformNamed))
        {
            return SoleAdministratorDetails.PlatformRole;
        }

        DateTime? newest;
        try
        {
            newest = await soleAdministratorRecords.GetNewestReductionAsync().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // Fail closed: an unreadable record never opens the exception.
            logger.LogWarning(ex, "The user administrator reduction record cannot be read; the sole-administrator " +
                                  "exception is refused for caller {Caller}", CallerText(caller));
            return SoleAdministratorDetails.SoleAdminWindow;
        }

        return newest != null && soleAdministratorRecords.UtcNow - newest.Value < SoleAdministratorWindow
            ? SoleAdministratorDetails.SoleAdminWindow
            : null;
    }

    /// <summary>A platform role (Bootstrap seed, fail closed in the catalog) or any role that carries a platform role's name.</summary>
    private bool IsPlatformOrPlatformNamed(RtRole role) =>
        platformRoles.IsPlatformRole(role) ||
        new[] { role.Name, role.NormalizedName }.Any(n => !string.IsNullOrEmpty(n) && platformRoles.IsPlatformRoleName(n));

    /// <summary>The audit event and WARN line of a grant through the sole-administrator exception.</summary>
    private async Task RecordSoleAdministratorGrantAsync(RoleChangeCaller caller, IReadOnlyCollection<string> roleNames,
        string path, string target, string? groupOrMappingId)
    {
        logger.LogWarning(
            "Role change allowed (sole-administrator self-grant): caller {Caller}, target {Target}, path {Path}, roles [{Roles}]",
            CallerText(caller), RoleChangeLogText.Target(target), RoleChangeLogText.Target(path),
            RoleChangeLogText.Roles(roleNames));
        await soleAdministratorRecords.RecordSelfGrantAsync(caller, roleNames, path, groupOrMappingId)
            .ConfigureAwait(false);
    }

    private Task<RoleGraph> LoadGraphAsync() =>
        RoleGraph.LoadAsync(userManager, roleManager, userStore, groupStore, mappingStore, chainResolver,
            SourceUserStateAsync);

    /// <summary>
    ///     What the source tenant says about the source user of a mapping. A lookup that cannot answer is
    ///     <see cref="MappingSourceUser.Unknown" />: such a mapping still protects itself, but keeps no other change alive.
    /// </summary>
    private async Task<MappingSourceUser> SourceUserStateAsync(string sourceTenantId, string sourceUserId)
    {
        try
        {
            var exists = await crossTenantAuthService.UserExistsInTenantAsync(sourceTenantId, sourceUserId)
                .ConfigureAwait(false);
            return exists switch
            {
                true => MappingSourceUser.Exists,
                false => MappingSourceUser.Missing,
                null => MappingSourceUser.Unknown
            };
        }
        catch (Exception lookupFailure)
        {
            logger.LogWarning(lookupFailure,
                "Source user of a mapping in tenant {SourceTenantId} could not be read; the mapping counts as unknown",
                sourceTenantId);
            return MappingSourceUser.Unknown;
        }
    }

    /// <summary>Every role that carries one of the names (all of a name, so an ambiguous name is judged in full).</summary>
    private async Task<IReadOnlyList<RtRole>> RolesByNameAsync(IEnumerable<string> names)
    {
        var tenantRoles = TenantRoles();
        var roles = new List<RtRole>();
        foreach (var name in names)
        {
            if (tenantRoles != null)
            {
                roles.AddRange(tenantRoles.Where(r => CarriesName(r, name)));
            }
            else if (await roleManager.FindByNameAsync(name).ConfigureAwait(false) is { } found)
            {
                roles.Add(found);
            }
        }

        return roles;
    }

    /// <summary>The caller for a log line: its client, never its subject.</summary>
    private static string CallerText(RoleChangeCaller caller) => RoleChangeLogText.Caller(caller);

    public async Task<RoleChangeDecision> EvaluateGrantAsync(RoleChangeCaller caller,
        IEnumerable<string> addedRoleNames, CancellationToken cancellationToken = default, string? target = null)
    {
        var decision = await EvaluateGrantCoreAsync(caller, addedRoleNames, cancellationToken).ConfigureAwait(false);
        return decision.IsAllowed ? LogAppRoleGrant(caller, decision, target ?? "unspecified") : decision;
    }

    public Task<RoleChangeDecision> EvaluateGrantOfRolesAsync(RoleChangeCaller caller, IEnumerable<RtRole> addedRoles,
        CancellationToken cancellationToken = default, string? target = null,
        IReadOnlyCollection<RtRole>? rolesOfTheirTenant = null)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var roles = addedRoles.ToList();
        var decision = rolesOfTheirTenant != null && AmbiguousNames(roles, rolesOfTheirTenant) is { Count: > 0 } ambiguous
            ? RefuseAmbiguous(ambiguous)
            : JudgeGrant(caller, roles.Select(r => (r, r.Name ?? r.RtWellKnownName ?? r.RtId.ToString())));
        return Task.FromResult(decision.IsAllowed ? LogAppRoleGrant(caller, decision, target ?? "unspecified") : decision);
    }

    public async Task<RoleChangeDecision> EvaluateClientGrantAsync(RoleChangeCaller caller, RtClient target,
        IReadOnlyCollection<string> addedRoleNames, CancellationToken cancellationToken = default)
    {
        if (addedRoleNames.Count > 0 && caller.SelfClientId != null &&
            string.Equals(caller.SelfClientId, target.ClientId, StringComparison.Ordinal))
        {
            // A client never uses the sole-administrator exception (T2); say so like the graph path does.
            return new RoleChangeDecision(RoleChangeReasons.SelfGrant,
                addedRoleNames.Order(StringComparer.OrdinalIgnoreCase).ToList())
            {
                Detail = SoleAdministratorDetails.NotLocalUser
            };
        }

        return await EvaluateGrantAsync(caller, addedRoleNames, cancellationToken, $"client {target.ClientId}")
            .ConfigureAwait(false);
    }

    /// <summary>
    ///     The grant rule: a built-in role the caller does not hold is refused, unless it is an app role and the caller holds
    ///     <c>UserManagement</c> (AB#8564). A group or mapping that carries platform and app roles therefore needs only the
    ///     platform roles held. Writes no log; the caller of this method logs once the whole change is allowed.
    /// </summary>
    private async Task<RoleChangeDecision> EvaluateGrantCoreAsync(RoleChangeCaller caller,
        IEnumerable<string> addedRoleNames, CancellationToken cancellationToken)
    {
        var tenantRoles = TenantRoles();
        var roles = new List<(RtRole Role, string Name)>();
        var ambiguous = new List<string>();
        foreach (var name in addedRoleNames)
        {
            cancellationToken.ThrowIfCancellationRequested();
            // Every role of the name is read, so the guard never judges whichever one the store returns first.
            IReadOnlyList<RtRole> matches = tenantRoles != null
                ? tenantRoles.Where(r => CarriesName(r, name)).ToList()
                : await roleManager.FindByNameAsync(name).ConfigureAwait(false) is { } found ? [found] : [];
            // A role that does not exist is the caller's 404/ROLE_NOT_FOUND.
            if (matches.Count > 1)
            {
                ambiguous.Add(name);
            }
            else if (matches.Count == 1)
            {
                roles.Add((matches[0], name));
            }
        }

        return ambiguous.Count > 0 ? RefuseAmbiguous(ambiguous) : JudgeGrant(caller, roles);
    }

    /// <summary>
    ///     The grant rule over role entities resolved by rtId (group roles, membership, mappings): each role is
    ///     judged as it is, and refused when another role of the tenant carries its name, because the token carries only the
    ///     name and the subject would hold whatever that name grants.
    /// </summary>
    private RoleChangeDecision JudgeGrantOfTenantRoles(RoleChangeCaller caller, IReadOnlyCollection<RtRole> roles)
    {
        var tenantRoles = TenantRoles();
        if (tenantRoles != null && AmbiguousNames(roles, tenantRoles) is { Count: > 0 } ambiguous)
        {
            return RefuseAmbiguous(ambiguous);
        }

        return JudgeGrant(caller, roles.Select(r => (r, r.Name ?? r.RtWellKnownName ?? r.RtId.ToString())));
    }

    /// <summary>
    ///     The names of the <paramref name="roles" /> that another role of <paramref name="tenantRoles" /> (the roles' own
    ///     tenant) carries as well.
    /// </summary>
    private static List<string> AmbiguousNames(IEnumerable<RtRole> roles, IReadOnlyCollection<RtRole> tenantRoles) =>
        roles
            .Where(role => role.Name != null &&
                           tenantRoles.Any(other => other.RtId != role.RtId && CarriesName(other, role.Name)))
            .Select(role => role.Name!)
            .ToList();

    /// <summary>
    ///     Every role of the tenant, when the role store can list them (the production store can); <c>null</c> otherwise, and
    ///     the name lookup then sees one role per name.
    /// </summary>
    private List<RtRole>? TenantRoles() =>
        roleManager.SupportsQueryableRoles ? roleManager.Roles.AsEnumerable().ToList() : null;

    /// <summary>Whether a role carries the name as its <c>Name</c> or its <c>NormalizedName</c> (case-insensitive).</summary>
    private static bool CarriesName(RtRole role, string name) =>
        string.Equals(role.Name, name, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(role.NormalizedName, name, StringComparison.OrdinalIgnoreCase);

    /// <summary>A role name more than one role of the tenant carries is refused, with the names.</summary>
    private static RoleChangeDecision RefuseAmbiguous(IEnumerable<string> names) =>
        new(RoleChangeReasons.RoleNotHeld,
            names.Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList());

    /// <summary>
    ///     The grant rule over resolved roles (<paramref name="roles" />: the role and the name to fall back on when it has
    ///     none): a held role is free; a role that carries a platform role's name or is a platform role must be
    ///     held; a custom role (no <c>rtWellKnownName</c>) is free; an app role is free for a holder of
    ///     <c>UserManagement</c>; every other built-in role is refused.
    /// </summary>
    /// <remarks>
    ///     Tokens carry role names, so a custom or app role named like a platform role (for example a blueprint
    ///     seed that adds a second <c>UserManagement</c> without an <c>rtWellKnownName</c>) grants what the platform role
    ///     grants and is judged as one. With an unreadable platform role seed every name counts as a platform name (fail
    ///     closed), so then every role the caller does not hold is refused.
    /// </remarks>
    private RoleChangeDecision JudgeGrant(RoleChangeCaller caller, IEnumerable<(RtRole Role, string Name)> roles)
    {
        var administersUsers = caller.Roles.Contains(CommonConstants.UserManagementRole, StringComparer.OrdinalIgnoreCase);
        var refused = new List<string>();
        var appRoles = new List<string>();
        foreach (var (role, name) in roles)
        {
            var roleName = role.Name ?? name;
            if (caller.Roles.Contains(roleName, StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            var platformName = new[] { roleName, role.NormalizedName }.Any(n =>
                !string.IsNullOrEmpty(n) && platformRoles.IsPlatformRoleName(n));
            if (platformName || platformRoles.IsPlatformRole(role))
            {
                refused.Add(roleName);
                continue;
            }

            if (string.IsNullOrEmpty(role.RtWellKnownName))
            {
                continue;
            }

            if (administersUsers)
            {
                appRoles.Add(roleName);
                continue;
            }

            refused.Add(roleName);
        }

        if (refused.Count > 0)
        {
            return new RoleChangeDecision(RoleChangeReasons.RoleNotHeld, refused);
        }

        return appRoles.Count == 0
            ? RoleChangeDecision.Allowed
            : RoleChangeDecision.Allowed with { AppRolesNotHeld = appRoles };
    }

    /// <summary>Writes the info log of an allowed grant of app roles the caller does not hold (AB#8564) and returns the decision.</summary>
    private RoleChangeDecision LogAppRoleGrant(RoleChangeCaller caller, RoleChangeDecision decision, string target)
    {
        if (decision.AppRolesNotHeld.Count > 0)
        {
            logger.LogInformation(
                "Role change allowed (app-role-grant): caller {Caller}, target {Target}, app roles [{Roles}]",
                CallerText(caller), RoleChangeLogText.Target(target), RoleChangeLogText.Roles(decision.AppRolesNotHeld));
        }

        return decision;
    }

    public async Task<RoleChangeDecision> EvaluateAsync(RoleChangeCaller caller, RoleGraphChange change,
        CancellationToken cancellationToken = default)
    {
        var graph = await LoadGraphAsync().ConfigureAwait(false);
        var selfClientRtId = await SelfClientRtIdAsync(caller).ConfigureAwait(false);

        var granted = new HashSet<string>(StringComparer.Ordinal);
        var self = false;
        var allowed = RoleChangeDecision.Allowed;
        switch (change)
        {
            case RoleGraphChange.GroupRoles roles when graph.Groups.TryGetValue(roles.GroupId, out var group):
                granted.UnionWith(roles.NewRoleIds.Where(r => !group.Roles.Contains(r)));
                self = CallerIsServedByGroup(caller, selfClientRtId, graph, roles.GroupId);
                break;
            case RoleGraphChange.MemberAdded add when graph.Groups.TryGetValue(add.GroupId, out var target) &&
                                                      !Members(target, add.Kind).Contains(add.MemberId):
                if (add.Kind == GroupMemberKind.Group)
                {
                    granted.UnionWith(graph.EffectiveRoles(add.MemberId));
                    self = CallerIsServedByGroup(caller, selfClientRtId, graph, add.GroupId);
                }
                else
                {
                    granted.UnionWith(graph.EffectiveRoles(add.GroupId));
                    self = add.Kind == GroupMemberKind.User
                        ? caller.Subject != null && string.Equals(add.MemberId, caller.Subject, StringComparison.Ordinal)
                        : IsSelfClient(caller, selfClientRtId, add.MemberId);
                }

                break;
            case RoleGraphChange.GroupAutoAssignment unknown when !graph.Groups.ContainsKey(unknown.GroupId):
                // Fail closed: a group the guard cannot see (deleted after the caller's existence check) could carry any
                // role, and a group that later gets this rtId would receive users nobody judged.
                return new RoleChangeDecision(RoleChangeReasons.RoleNotHeld, []);
            case RoleGraphChange.GroupAutoAssignment auto:
                // First logins only: the caller, an existing user or client, is never one of the users it adds.
                granted.UnionWith(graph.EffectiveRoles(auto.GroupId));
                break;
            case RoleGraphChange.MappingRoles mapping:
                var old = mapping.MappingId != null && graph.Mappings.TryGetValue(mapping.MappingId, out var node)
                    ? node.Roles
                    : [];
                granted.UnionWith(mapping.NewRoleIds.Where(r => !old.Contains(r)));
                foreach (var groupId in mapping.GroupIds ?? [])
                {
                    granted.UnionWith(graph.EffectiveRoles(groupId));
                }

                self = await CallerIsServedByMappingAsync(caller, graph, mapping).ConfigureAwait(false);
                break;
        }

        var soleAdministratorGrant = false;
        IReadOnlyList<RtRole> grantedRoles = [];
        if (granted.Count > 0)
        {
            grantedRoles = await RolesByIdAsync(granted).ConfigureAwait(false);
            if (self)
            {
                // The sole-administrator exception judges every role the change reaches, not only the new ones.
                var changeRoles = await RolesByIdAsync(RolesReachedBy(graph, change)).ConfigureAwait(false);
                var names = grantedRoles.Select(r => r.Name).OfType<string>().ToList();
                if (await EvaluateSoleAdministratorAsync(caller, graph, changeRoles, names,
                        viaMapping: change is RoleGraphChange.MappingRoles).ConfigureAwait(false) is { } refusal)
                {
                    return refusal;
                }

                soleAdministratorGrant = true;
            }

            cancellationToken.ThrowIfCancellationRequested();
            // Judged by rtId, never by a name lookup that may return another role of the same name.
            var grant = JudgeGrantOfTenantRoles(caller, grantedRoles);
            if (!grant.IsAllowed)
            {
                return grant;
            }

            allowed = grant;
        }

        var pathsBefore = graph.PossibleAdministrationPaths();
        if (pathsBefore.Count > 0)
        {
            var after = graph.Clone();
            Apply(after, change);
            var pathsAfter = after.PossibleAdministrationPaths();
            var removesLastHolder = graph.Holders().Count > 0 && after.Holders().Count == 0;
            var takesAPath = pathsBefore.Except(pathsAfter).Any();
            if (removesLastHolder || (takesAPath && after.ConfirmedAdministrationPaths().Count == 0))
            {
                return new RoleChangeDecision(RoleChangeReasons.LastAdministrator, [CommonConstants.UserManagementRole]);
            }

            // Every allowed change that shrinks the administration paths is recorded before it is written, whatever path.
            await RecordReductionAsync(caller, pathsBefore, pathsAfter, Describe(change), DescribeForLog(change))
                .ConfigureAwait(false);
        }

        if (soleAdministratorGrant)
        {
            await RecordSoleAdministratorGrantAsync(caller,
                grantedRoles.Select(r => r.Name).OfType<string>().ToList(), PathOf(change), DescribeForLog(change),
                TargetIdOf(change)).ConfigureAwait(false);
        }

        return LogAppRoleGrant(caller, allowed, DescribeForLog(change));
    }

    /// <summary>
    ///     Every role id a self-grant change reaches, for the platform role rule of the exception: the joined
    ///     group's effective roles (with nested groups), the new role set of a group together with its nested groups' roles,
    ///     the effective roles of an added child group.
    /// </summary>
    private static HashSet<string> RolesReachedBy(RoleGraph graph, RoleGraphChange change)
    {
        var roles = new HashSet<string>(StringComparer.Ordinal);
        switch (change)
        {
            case RoleGraphChange.GroupRoles groupRoles:
                roles.UnionWith(groupRoles.NewRoleIds);
                if (graph.Groups.TryGetValue(groupRoles.GroupId, out var group))
                {
                    foreach (var child in group.Children)
                    {
                        roles.UnionWith(graph.EffectiveRoles(child));
                    }
                }

                break;
            case RoleGraphChange.MemberAdded { Kind: GroupMemberKind.Group } child:
                roles.UnionWith(graph.EffectiveRoles(child.MemberId));
                break;
            case RoleGraphChange.MemberAdded member:
                roles.UnionWith(graph.EffectiveRoles(member.GroupId));
                break;
            case RoleGraphChange.MappingRoles mapping:
                roles.UnionWith(mapping.NewRoleIds);
                break;
        }

        return roles;
    }

    /// <summary>The path name of a self-grant for the audit event.</summary>
    private static string PathOf(RoleGraphChange change) => change switch
    {
        RoleGraphChange.GroupRoles => "group-roles",
        RoleGraphChange.MemberAdded { Kind: GroupMemberKind.Group } => "child-group",
        RoleGraphChange.MemberAdded => "group-member",
        RoleGraphChange.MappingRoles => "mapping",
        _ => change.GetType().Name
    };

    /// <summary>The group or mapping a change is about, for the audit event.</summary>
    private static string? TargetIdOf(RoleGraphChange change) => change switch
    {
        RoleGraphChange.GroupRoles roles => roles.GroupId,
        RoleGraphChange.MemberAdded add => add.GroupId,
        RoleGraphChange.MemberRemoved remove => remove.GroupId,
        RoleGraphChange.GroupDeleted deleted => deleted.GroupId,
        RoleGraphChange.MappingRoles mapping => mapping.MappingId,
        RoleGraphChange.MappingDeleted deleted => deleted.MappingId,
        _ => null
    };

    /// <summary>The target of a graph change for the log, in the words of the refusal log (<c>group 1234</c>).</summary>
    private static string Describe(RoleGraphChange change) => change switch
    {
        RoleGraphChange.GroupRoles roles => $"group {roles.GroupId}",
        RoleGraphChange.MemberAdded add => $"group {add.GroupId}, {add.Kind.ToString().ToLowerInvariant()} member {add.MemberId}",
        RoleGraphChange.GroupAutoAssignment auto => $"group {auto.GroupId}, automatic assignment at first login",
        RoleGraphChange.MappingRoles { MappingId: not null } mapping => $"mapping {mapping.MappingId}",
        RoleGraphChange.MappingRoles mapping => $"new mapping {mapping.SourceTenantId}/{mapping.SourceUserName}",
        RoleGraphChange.MemberRemoved remove =>
            $"group {remove.GroupId}, {remove.Kind.ToString().ToLowerInvariant()} member {remove.MemberId} removed",
        RoleGraphChange.GroupDeleted deleted => $"group {deleted.GroupId} deleted",
        RoleGraphChange.MappingDeleted deleted => $"mapping {deleted.MappingId} deleted",
        _ => change.GetType().Name
    };

    /// <summary>
    ///     The target of a graph change for a log line: as <see cref="Describe" />, but a user member is named
    ///     <c>a user member</c>, never by its rtId (a user's rtId is its subject).
    /// </summary>
    internal static string DescribeForLog(RoleGraphChange change) => change switch
    {
        RoleGraphChange.MemberAdded { Kind: GroupMemberKind.User } add => $"group {add.GroupId}, a user member",
        RoleGraphChange.MemberRemoved { Kind: GroupMemberKind.User } remove =>
            $"group {remove.GroupId}, a user member removed",
        _ => Describe(change)
    };

    public RoleChangeDecision EvaluateRoleDefinition(RtRole role, string? newName)
    {
        if (string.IsNullOrEmpty(role.RtWellKnownName))
        {
            return RoleChangeDecision.Allowed;
        }

        return newName == null || !string.Equals(newName, role.Name, StringComparison.Ordinal)
            ? new RoleChangeDecision(RoleChangeReasons.BuiltInRole, [role.Name ?? role.RtWellKnownName])
            : RoleChangeDecision.Allowed;
    }

    /// <summary>The role entities of the rtIds; an rtId that names no role is left out.</summary>
    private async Task<IReadOnlyList<RtRole>> RolesByIdAsync(IEnumerable<string> roleIds)
    {
        var roles = new List<RtRole>();
        foreach (var id in roleIds)
        {
            if (await roleManager.FindByIdAsync(id).ConfigureAwait(false) is { } role)
            {
                roles.Add(role);
            }
        }

        return roles.OrderBy(r => r.Name ?? string.Empty, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    ///     Whether roles of the group reach the caller: the caller (or a mapping serving it) is in the group or a parent group.
    ///     AB#8569: for a client-credentials caller the same holds for its own client.
    /// </summary>
    private static bool CallerIsServedByGroup(RoleChangeCaller caller, string? selfClientRtId, RoleGraph graph,
        string groupId)
    {
        if (caller.Subject != null)
        {
            return graph.GroupsReachingSubject(caller.Subject, MappingsServingCaller(caller, graph)).Contains(groupId);
        }

        return selfClientRtId != null && graph.GroupsReachingClient(selfClientRtId).Contains(groupId);
    }

    /// <summary>
    ///     AB#8569: the rtId of the client a client-credentials caller acts as, <c>null</c> for a user session or a client that
    ///     does not exist in this tenant.
    /// </summary>
    private async Task<string?> SelfClientRtIdAsync(RoleChangeCaller caller)
    {
        if (caller.SelfClientId == null)
        {
            return null;
        }

        var client = await clientStore.FindRtClientByIdAsync(caller.SelfClientId).ConfigureAwait(false);
        return client?.RtId.ToString();
    }

    /// <summary>
    ///     Whether a client member id names the caller's own client. Group routes take the rtId of the client; the OAuth
    ///     client id is compared too, so neither spelling escapes the rule.
    /// </summary>
    private static bool IsSelfClient(RoleChangeCaller caller, string? selfClientRtId, string memberId) =>
        caller.SelfClientId != null &&
        ((selfClientRtId != null && string.Equals(memberId, selfClientRtId, StringComparison.OrdinalIgnoreCase)) ||
         string.Equals(memberId, caller.SelfClientId, StringComparison.Ordinal));

    private async Task<bool> CallerIsServedByMappingAsync(RoleChangeCaller caller, RoleGraph graph,
        RoleGraphChange.MappingRoles mapping)
    {
        if (caller.Subject == null)
        {
            return false;
        }

        if (mapping.MappingId != null)
        {
            return MappingsServingCaller(caller, graph).Contains(mapping.MappingId);
        }

        if (mapping.SourceTenantId != null && mapping.SourceUserId != null &&
            caller.BoundIdentities.Any(bound => IsSameIdentity(bound, mapping.SourceTenantId, mapping.SourceUserId)))
        {
            return true;
        }

        // a new mapping: does its source identity belong to the caller's xt_ chain?
        var user = await userManager.FindByIdAsync(caller.Subject).ConfigureAwait(false);
        if (user == null || mapping.SourceTenantId == null || mapping.SourceUserName == null)
        {
            return false;
        }

        var chain = await chainResolver.GetSourceChainAsync(user.UserName).ConfigureAwait(false);
        return chain.Any(c => string.Equals(c.TenantId, mapping.SourceTenantId, StringComparison.OrdinalIgnoreCase) &&
                              string.Equals(c.UserName, mapping.SourceUserName, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    ///     The mappings that serve the caller: those its current <c>xt_</c> name selects and those of the identities its
    ///     token binds. The union only widens a self-grant refusal; a renamed shadow user is still judged as its bound person.
    /// </summary>
    private static HashSet<string> MappingsServingCaller(RoleChangeCaller caller, RoleGraph graph)
    {
        var servingMappings = new HashSet<string>(graph.MappingsServing(caller.Subject), StringComparer.Ordinal);
        servingMappings.UnionWith(graph.MappingsBoundTo(caller.BoundIdentities));
        return servingMappings;
    }

    private static bool IsSameIdentity((string TenantId, string UserId) bound, string tenantId, string userId) =>
        string.Equals(bound.TenantId, tenantId, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(bound.UserId, userId, StringComparison.Ordinal);

    private static void Apply(RoleGraph graph, RoleGraphChange change)
    {
        switch (change)
        {
            case RoleGraphChange.GroupRoles roles when graph.Groups.TryGetValue(roles.GroupId, out var group):
                group.Roles.Clear();
                group.Roles.UnionWith(roles.NewRoleIds);
                break;
            case RoleGraphChange.MemberAdded add when graph.Groups.TryGetValue(add.GroupId, out var addTarget):
                Members(addTarget, add.Kind).Add(add.MemberId);
                break;
            case RoleGraphChange.MemberRemoved remove when graph.Groups.TryGetValue(remove.GroupId, out var from):
                Members(from, remove.Kind).Remove(remove.MemberId);
                break;
            case RoleGraphChange.GroupDeleted deleted:
                graph.RemoveGroup(deleted.GroupId);
                break;
            case RoleGraphChange.MappingRoles mapping when mapping.MappingId != null &&
                                                          graph.Mappings.TryGetValue(mapping.MappingId, out var node):
                node.Roles.Clear();
                node.Roles.UnionWith(mapping.NewRoleIds);
                break;
            case RoleGraphChange.MappingDeleted removed:
                graph.RemoveMapping(removed.MappingId);
                break;
        }
    }

    private static HashSet<string> Members(GroupNode group, GroupMemberKind kind) => kind switch
    {
        GroupMemberKind.User => group.Users,
        GroupMemberKind.Client => group.Clients,
        _ => group.Children
    };

    /// <summary>
    ///     <c>true</c> when the target effectively holds <c>UserManagement</c> now, does not after the change and no other
    ///     user holds it. A tenant that has no holder at all is not blocked (the change creates no lockout).
    ///     <paramref name="deleted" />: the target is deleted (DELETE user, source of <c>User.Merge</c>), so it
    ///     holds nothing afterwards - neither directly nor through a group, nested group or mapping. Before this fix a user
    ///     who held <c>UserManagement</c> only through a group or mapping counted as still holding it after the deletion.
    /// </summary>
    private async Task<bool> WouldLeaveNoAdministratorAsync(RtUser target, bool directBefore, bool directAfter,
        bool deleted)
    {
        var role = await roleManager.FindByNameAsync(CommonConstants.UserManagementRole).ConfigureAwait(false);
        if (role == null)
        {
            return false;
        }

        var roleId = role.RtId.ToString();
        var targetId = target.RtId.ToString();
        var inherited = (await groupRoleResolver.ResolveEffectiveUserRoleIdsAsync(targetId, target.UserName, verifiedBinding: null)
            .ConfigureAwait(false)).Contains(roleId);
        var holdsBefore = directBefore || inherited;
        var holdsAfter = !deleted && (directAfter || inherited);
        if (!holdsBefore || holdsAfter)
        {
            return false;
        }

        return !await AnotherUserHoldsAsync(role, roleId, targetId).ConfigureAwait(false);
    }

    private async Task<bool> AnotherUserHoldsAsync(RtRole role, string roleId, string excludedUserId)
    {
        // 1. direct holders
        var normalized = role.NormalizedName ?? role.Name?.ToUpperInvariant() ?? string.Empty;
        foreach (var holder in await ((IUserRoleStore<RtUser>)userStore).GetUsersInRoleAsync(normalized,
                     CancellationToken.None).ConfigureAwait(false))
        {
            if (holder.RtId.ToString() != excludedUserId)
            {
                return true;
            }
        }

        // 2. members of a group that grants the role directly or through a nested group
        foreach (var group in await groupStore.GetAllAsync().ConfigureAwait(false))
        {
            if (!await GroupGrantsAsync(group.RtId, roleId, [], 0).ConfigureAwait(false))
            {
                continue;
            }

            foreach (var memberId in await groupStore.GetMemberUserIdsAsync(group.RtId).ConfigureAwait(false))
            {
                if (memberId != excludedUserId && await userManager.FindByIdAsync(memberId).ConfigureAwait(false) != null)
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>Whether membership of the group carries the role: the group itself or one of its nested groups holds it.</summary>
    private async Task<bool> GroupGrantsAsync(Meshmakers.Octo.ConstructionKit.Contracts.OctoObjectId groupId,
        string roleId, HashSet<string> visited, int depth)
    {
        if (depth >= MaxGroupDepth || !visited.Add(groupId.ToString()))
        {
            return false;
        }

        if ((await groupStore.GetRoleIdsAsync(groupId).ConfigureAwait(false)).Contains(roleId))
        {
            return true;
        }

        foreach (var child in await groupStore.GetMemberGroupIdsAsync(groupId).ConfigureAwait(false))
        {
            if (await GroupGrantsAsync(new Meshmakers.Octo.ConstructionKit.Contracts.OctoObjectId(child), roleId,
                    visited, depth + 1).ConfigureAwait(false))
            {
                return true;
            }
        }

        return false;
    }

    private static HashSet<string> ToSet(IEnumerable<string> names) =>
        names.ToHashSet(StringComparer.OrdinalIgnoreCase);
}
