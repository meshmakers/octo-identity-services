using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace IdentityServerPersistence.Services;

/// <summary>
/// Mirrors <c>ClientCredentials</c> clients with <c>AutoProvisionInChildTenants=true</c>
/// from a parent tenant into one or more child tenants and keeps the mirrors in sync.
/// </summary>
/// <remarks>
/// Used by:
/// <list type="bullet">
/// <item>The tenant lifecycle hook in <see cref="DefaultConfigurationCreatorService"/>
/// — every new child tenant gets mirrored on first setup, and also re-checked on each
/// startup (idempotent).</item>
/// <item>The <c>ClientStore</c> upkeep hooks — updates and deletes on a flagged client
/// fan out to every mirror.</item>
/// <item>The <c>PreDeleteTenant</c> consumer — drops tracking rows for a deleted tenant.</item>
/// <item>The backfill REST endpoint (issue #4045) — a one-shot provisioning into
/// every existing child of the parent.</item>
/// <item>The periodic mirror reconciliation job (AB#8019) — repairs mirrors a failed
/// best-effort sync left behind.</item>
/// </list>
/// All operations are idempotent.
/// </remarks>
public interface IClientMirrorProvisioningService
{
    /// <summary>
    /// Walks every <c>Client</c> in <paramref name="parentTenantId"/> that has
    /// <c>AutoProvisionInChildTenants=true</c>, ensures a mirror exists in
    /// <paramref name="childTenantId"/>, and writes a <c>ClientMirror</c> tracking
    /// row in the parent tenant's DB.
    /// </summary>
    Task<ClientMirrorProvisioningResult> ProvisionForChildTenantAsync(
        string parentTenantId, string childTenantId);

    /// <summary>
    /// Propagates a parent-client mutation (secret rotation, scope / grant type / lifetime
    /// change, …) onto every mirror that exists for this client, then bumps each mirror's
    /// <c>SecretHashVersion</c>. No-op when the client has no mirrors.
    /// </summary>
    /// <remarks>
    /// Idempotent: replaying it produces the same end state, only with a higher version
    /// counter on each mirror. Failures on individual child tenants do not abort the loop —
    /// each failure is recorded in the result. A mirror whose child is outside the parent's
    /// subtree (or whose subtree cannot be read) gets no widening write — no insert, no added
    /// secret, role, scope, grant type, URI or CORS origin, no longer lifetime — only the
    /// narrowing changes of the parent (disabled, flags towards less access, removed entries,
    /// shorter lifetimes, removed secrets, managed roles the list no longer names); it is counted
    /// as skipped.
    /// </remarks>
    Task<ClientMirrorSyncResult> SyncMirrorsForClientAsync(
        string parentTenantId, RtClient parentClient);

    /// <summary>
    /// Compensation for a failed <see cref="SyncMirrorsForClientAsync" /> (AB#8019): compares every mirror tracked in
    /// <paramref name="parentTenantId"/> with its parent client and repairs the ones that differ (secrets incl. expiry,
    /// enabled state, grant types, scopes, URIs, every other client attribute). A tracked mirror whose parent client is
    /// missing in two consecutive passes is removed; a missing mirror is re-created while its tracking row exists.
    /// A mirror whose child is outside the parent's subtree is never re-created or widened: it is reported
    /// (<see cref="ClientMirrorReconciliationResult.MirrorsOutOfSubtree" />) and only narrowed (every narrowing change of the
    /// parent client, never a widening one); its tracking row is dropped once the mirror is gone in the child.
    /// Called periodically by the mirror reconciliation job.
    /// </summary>
    /// <remarks>
    /// Idempotent and safe to run on several replicas at once: a mirror in sync is not written; every mirror writer
    /// (sync, provisioning, rotation, this method) reads the mirror before the parent client and writes with the
    /// version it read, so a concurrent writer wins and a stale pass never restores a removed secret (see the implementation remarks). Logs names only, never a secret
    /// or hash.
    /// </remarks>
    Task<ClientMirrorReconciliationResult> ReconcileMirrorsAsync(
        string parentTenantId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Removes every mirror (both the child-tenant client record and the parent's tracking
    /// row) for the given parent <c>ClientId</c>.
    /// </summary>
    Task<ClientMirrorCleanupResult> RemoveMirrorsForClientAsync(
        string parentTenantId, string parentClientId);

    /// <summary>
    /// Drops every tracking row in the parent that points at the deleted child tenant.
    /// The mirror clients themselves are gone with the tenant database, so no per-child
    /// cleanup is needed.
    /// </summary>
    /// <returns>The number of tracking rows that were removed.</returns>
    Task<int> RemoveMirrorsForChildTenantAsync(
        string parentTenantId, string childTenantId);

    /// <summary>
    /// Backfill: walks every child tenant of <paramref name="parentTenantId"/> and
    /// ensures a mirror of <paramref name="parentClientId"/> exists in each. The
    /// per-child work is delegated to <see cref="ProvisionForChildTenantAsync"/>, so
    /// other clients in the parent that are also flagged get backfilled at the same
    /// time — this is intentional (the operator's intent is "make every flagged
    /// client present everywhere it should be"), but it does mean the client-id
    /// argument is only used for the up-front "is this client flagged?" guard.
    /// Returns <c>null</c> if the named client either doesn't exist or isn't flagged.
    /// </summary>
    Task<ClientMirrorBackfillResult?> ProvisionForAllChildTenantsAsync(
        string parentTenantId, string parentClientId);

    /// <summary>
    /// Provisions only the named flagged client across its eligible tenants, including nested tenants
    /// for the system tenant. Failures are logged per tenant so the other tenants can still be provisioned.
    /// </summary>
    Task ProvisionSingleClientAcrossTenantsAsync(
        string parentTenantId, string parentClientId, CancellationToken cancellationToken);

    /// <summary>
    /// stores <paramref name="roleNames" /> as <c>MirrorRoleNames</c> of the client (version-checked; trimmed,
    /// distinct) and brings the roles of every tracked mirror in line with it: listed roles are added, listed roles a
    /// mirror already holds are adopted, only managed roles the list no longer names are removed, hand-set roles stay and a
    /// role the child tenant declined is not assigned again. A mirror whose child is outside the parent's subtree (or whose
    /// subtree cannot be read) gets no role and adopts none: only the managed roles the list no longer names are removed
    /// (outcome <c>Applied</c>, or <c>Planned</c> in a dry run), otherwise it is reported as <c>Skipped</c>.
    /// <paramref name="dryRun" /> writes nothing anywhere and returns
    /// the same plan. A failed mirror is reported as <c>Failed</c> and retried by the next reconciliation pass. Returns
    /// <c>null</c> when the parent tenant or the client does not exist. The caller checks who may call it and which roles
    /// may be listed (<see cref="ClientMirrorRoleRules" />); this method only drops denied names when it assigns.
    /// </summary>
    /// <param name="expectedStoredRoleNames">
    ///     When given, the list the caller judged the new list against: the write is refused with
    ///     <see cref="ClientMirrorRolesChangedException" /> when the stored list differs (another writer was in between).
    /// </param>
    Task<ClientMirrorRolesResult?> SetMirrorRolesAsync(string parentTenantId, string parentClientId,
        IReadOnlyList<string> roleNames, bool dryRun, CancellationToken cancellationToken = default,
        IReadOnlyList<string>? expectedStoredRoleNames = null);

    /// <summary>
    /// Lists the tracking rows recorded in the parent's DB for a given client.
    /// Returns an empty list when the client has no mirrors.
    /// </summary>
    Task<IReadOnlyList<RtClientMirror>> GetMirrorsAsync(
        string parentTenantId, string parentClientId);

    /// <summary>
    /// Provisions a single (parentClientId × childTenantId) mirror. No-op if the
    /// mirror already exists (still returns success).
    /// </summary>
    Task<ClientMirrorProvisioningResult> ProvisionInTenantAsync(
        string parentTenantId, string parentClientId, string childTenantId);

    /// <summary>
    /// Removes a single mirror (drops the child-side <c>RtClient</c> and the
    /// parent's tracking row). Returns false if no mirror was tracked for that pair. A child outside the
    /// parent's subtree is removable only while the parent tracks exactly that pair; otherwise
    /// <see cref="ClientMirrorScopeException" />.
    /// </summary>
    Task<bool> RemoveMirrorAsync(
        string parentTenantId, string parentClientId, string childTenantId);

    /// <summary>
    /// Removes the mirror of a pair the parent tracks, whatever the subtree says: the clients of the child that carry the
    /// parent's mirror marker and the tracking row. For a child outside the caller's or the parent's subtree (a stale
    /// mirror). Returns false, and touches nothing, when the parent tracks no mirror of that client in that tenant.
    /// </summary>
    Task<bool> RemoveStaleMirrorAsync(
        string parentTenantId, string parentClientId, string childTenantId);

    /// <summary>
    ///     Issues a fresh <b>own</b> secret for one mirror and returns it in plaintext — the only
    ///     path on which a mirror secret is ever revealed (AB#5061).
    /// </summary>
    /// <remarks>
    ///     <para>
    ///         This is the <i>distribution</i> half of per-tenant mirror secrets. Stored secrets are
    ///         SHA-256 hashes and unrecoverable, so the value cannot be read back later — the caller
    ///         must capture it from this one response. Calling again issues a new secret and
    ///         invalidates the previous one, which is also how rotation works.
    ///     </para>
    ///     <para>
    ///         The caller authenticates against the <b>parent</b> tenant with management rights.
    ///         Parent → child is legitimate delegation; the escalation being removed is the
    ///         opposite direction, where a child credential reaches the parent.
    ///     </para>
    ///     <para>
    ///         Returns <c>null</c> when no mirror is tracked for the pair, and
    ///         <see cref="MirrorSecretRotationResult.NotApplicable" /> when the parent client is
    ///         public — a public client has no secret to scope per tenant, and minting one would
    ///         turn it confidential in the child tenant only.
    ///     </para>
    /// </remarks>
    Task<MirrorSecretRotationResult?> RotateMirrorSecretAsync(
        string parentTenantId, string parentClientId, string childTenantId);
}

/// <summary>
///     Outcome of <see cref="IClientMirrorProvisioningService.RotateMirrorSecretAsync" />.
/// </summary>
/// <param name="Secret">
///     The new secret in <b>plaintext</b>, or <c>null</c> when <paramref name="NotApplicable" /> is
///     true. 🔴 Never log this value — it is returned once and is unrecoverable afterwards.
/// </param>
/// <param name="NotApplicable">
///     True when the parent client is public, so there is no per-tenant secret to issue.
/// </param>
public sealed record MirrorSecretRotationResult(string? Secret, bool NotApplicable)
{
    /// <summary>Successful rotation carrying the one-time plaintext.</summary>
    public static MirrorSecretRotationResult Issued(string secret) => new(secret, false);

    /// <summary>The parent client is public — nothing to issue.</summary>
    public static MirrorSecretRotationResult PublicClient() => new(null, true);

    /// <summary>
    ///     Keeps the plaintext out of any accidental interpolation, log line or exception message.
    /// </summary>
    public override string ToString() => $"{nameof(MirrorSecretRotationResult)} {{ NotApplicable = {NotApplicable} }}";
}

/// <summary>Summary of one provisioning run for telemetry / API responses.</summary>
public sealed record ClientMirrorProvisioningResult(
    int FlaggedClientsConsidered,
    int NewlyProvisioned,
    int AlreadyPresent);

/// <summary>Summary of one sync run.</summary>
/// <param name="MirrorsSynced">Mirrors written from the parent client.</param>
/// <param name="MirrorsFailed">Mirrors whose sync failed; the reconciliation repairs them.</param>
/// <param name="MirrorsSkipped">Mirrors outside the parent's subtree (or with an unknown subtree): only narrowed.</param>
public sealed record ClientMirrorSyncResult(
    int MirrorsSynced,
    int MirrorsFailed,
    int MirrorsSkipped = 0);

/// <summary>Summary of one reconciliation pass over the mirrors tracked in one parent tenant (AB#8019).</summary>
/// <param name="MirrorsChecked">Tracking rows looked at.</param>
/// <param name="MirrorsInSync">Mirrors that matched their parent client (nothing written).</param>
/// <param name="MirrorsRepaired">Mirrors rewritten (or re-created) from their parent client.</param>
/// <param name="MirrorsRemoved">Mirrors removed because their parent client no longer exists.</param>
/// <param name="MirrorsSkipped">Child tenant not reachable, or the mirror changed concurrently; the next pass retries.</param>
/// <param name="MirrorsFailed">Mirrors whose reconciliation threw; logged, the next pass retries.</param>
/// <param name="MirrorsOutOfSubtree">
///     Mirrors whose child is outside the parent's subtree: not reconciled (only narrowed), reported with a Warning.
/// </param>
public sealed record ClientMirrorReconciliationResult(
    int MirrorsChecked,
    int MirrorsInSync,
    int MirrorsRepaired,
    int MirrorsRemoved,
    int MirrorsSkipped,
    int MirrorsFailed,
    int MirrorsOutOfSubtree = 0)
{
    /// <summary>Nothing tracked.</summary>
    public static ClientMirrorReconciliationResult Empty { get; } = new(0, 0, 0, 0, 0, 0);

    /// <summary>Sum of two results.</summary>
    public ClientMirrorReconciliationResult Add(ClientMirrorReconciliationResult other) => new(
        MirrorsChecked + other.MirrorsChecked, MirrorsInSync + other.MirrorsInSync,
        MirrorsRepaired + other.MirrorsRepaired, MirrorsRemoved + other.MirrorsRemoved,
        MirrorsSkipped + other.MirrorsSkipped, MirrorsFailed + other.MirrorsFailed,
        MirrorsOutOfSubtree + other.MirrorsOutOfSubtree);
}

/// <summary>Summary of one cleanup run.</summary>
public sealed record ClientMirrorCleanupResult(
    int MirrorsRemoved,
    int MirrorsFailed);

/// <summary>Summary of a backfill across all child tenants.</summary>
public sealed record ClientMirrorBackfillResult(
    int ChildTenantsConsidered,
    int NewlyProvisioned,
    int AlreadyPresent);

/// <summary>
///     The child tenant of a client mirror operation is not in the subtree of the parent tenant (AB#6758).
/// </summary>
public sealed class ClientMirrorScopeException(string parentTenantId, string childTenantId)
    : UnauthorizedAccessException(
        $"Child tenant '{childTenantId}' is outside the subtree of tenant '{parentTenantId}'.")
{
    /// <summary>The tenant that owns the mirrored client.</summary>
    public string ParentTenantId { get; } = parentTenantId;

    /// <summary>The requested child tenant.</summary>
    public string ChildTenantId { get; } = childTenantId;
}
