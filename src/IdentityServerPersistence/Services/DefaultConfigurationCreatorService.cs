using IdentityServerPersistence;
using IdentityServerPersistence.Configuration.Options;
using IdentityServerPersistence.Services.FileRoles;
using IdentityServerPersistence.Services.PipelineServiceAccounts;
using IdentityServerPersistence.Services.ClientGrants;
using IdentityServerPersistence.Services.Migrations;
using IdentityServerPersistence.Services.ScratchTenants;
using IdentityServerPersistence.Services.AdminRoleMigration;
using IdentityServerPersistence.Services.RoleGrants;
using IdentityServerPersistence.Services.SecretManagement;
using IdentityServerPersistence.Services.TenantOwners;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.Backend.IdentityServices.Resources;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.ConstructionKit.Contracts.BlueprintCatalogs;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.Blueprints;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.TenantLifecycle;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Infrastructure;
using Meshmakers.Octo.Services.Infrastructure.Migrations;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Meshmakers.Octo.ConstructionKit.Models.System.Generated.System.v2;
using Meshmakers.Octo.Runtime.Contracts.CkModelMigrations;
using Meshmakers.Octo.Services.Notifications.Generated.System.Notification.v2;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace IdentityServerPersistence.Services;

// ReSharper disable once ClassNeverInstantiated.Global
internal class DefaultConfigurationCreatorService(
    ILogger<DefaultConfigurationCreatorService> logger,
    ISystemContext systemContext,
    IDiagnosticsService diagnosticsService,
    IOptions<OctoIdentityServicesOptions> octoIdentityOptions,
    MigrationService? migrationService,
    IClientMirrorProvisioningService? clientMirrorProvisioningService = null,
    ICkModelUpgradeService? ckModelUpgradeService = null,
    IRuntimeRepositoryProvider? runtimeRepositoryProvider = null,
    IBlueprintService? blueprintService = null,
    IEnumerable<IBlueprintEmbeddedSource>? embeddedBlueprintSources = null,
    // AB#4690 — Identity owns the roles/groups seed (System.Identity.Bootstrap). A setup that throws once
    // used to be lost, leaving the tenant without roles until the pod restarted, so a failure is now
    // recorded durably and retried by FailedTenantRetryBackgroundService.
    ITenantSetupRetryStore? tenantSetupRetryStore = null,
    // AB#4829 — the base's Deleting gate: while a tenant delete's durable tombstone exists, setup is
    // skipped so a late PosUpdateTenant echo can neither re-seed a retry row nor resurrect the dropped
    // database via Identity's CK import.
    ITenantLifecycleStore? tenantLifecycleStore = null,
    // AB#5540 — post-setup hooks (e.g. auth scheme registration in the Authentication assembly) for
    // tenants that become usable after cold start, most importantly via the background setup retry.
    IEnumerable<ITenantSetupCompletedHandler>? tenantSetupCompletedHandlers = null,
    // AB#6467 — the pipeline-service-account File role grant only runs for tenants that have System.Files in
    // their CK model; unknown (null) is treated as "has it" so a service without the probe still grants.
    IFilesModelProbe? filesModelProbe = null,
    // AB#7192 — the creator of a scratch tenant becomes administrator of it; re-applied on every setup.
    IScratchTenantGrantService? scratchTenantGrantService = null,
    // AB#8165 — migration of the existing admins to TenantOwners (IdentityApiAuthorization:AdminRoleMigration);
    // unregistered means Off.
    IOptions<AdminRoleMigrationOptions>? adminRoleMigrationOptions = null)
    : DefaultConfigurationCreatorServiceBase(logger, blueprintService, embeddedBlueprintSources,
          tenantSetupRetryStore, tenantLifecycleStore),
      IConfigurationService
{
    /// <summary>
    ///     Identity owns two blueprint namespaces: <c>System.Identity.</c> (its own bootstrap)
    ///     and <c>System.Notification.</c> (the Notification bootstrap, which Identity drives
    ///     because the templates are an Identity-side concern even though the CK types belong
    ///     to <c>System.Notification</c>). The base class's single <see cref="ServiceManagedBlueprintPrefix"/>
    ///     can only carry one prefix, so we override <see cref="IsServiceManagedBlueprint"/>
    ///     instead and short-circuit to the two-prefix match. Auto-applied by
    ///     <see cref="SetupTenantAsync"/> on cold init and by <see cref="RefreshTenantStateAsync"/>
    ///     on every tenant lifecycle event.
    /// </summary>
    protected override bool IsServiceManagedBlueprint(BlueprintId blueprintId)
    {
        return blueprintId.Name.StartsWith("System.Identity.", StringComparison.Ordinal)
               || blueprintId.Name.StartsWith("System.Notification.", StringComparison.Ordinal);
    }

    /// <summary>
    ///     Re-applies the <c>System.Identity.Bootstrap-1.0.0</c> blueprint on every tenant
    ///     lifecycle event (Enable / Restore / DeferTenantStart=false). Together with the
    ///     unconditional apply in <see cref="SetupTenantAsync"/> this guarantees the seed
    ///     entities stay aligned with the embedded blueprint version. Operators still drive
    ///     blueprint version bumps via image deploys; the engine then picks up the new
    ///     version on the next pod restart or lifecycle event without further intervention.
    /// </summary>
    /// <remarks>
    ///     <para>
    ///         <c>throwOnFailure: false</c> so a transient blueprint failure (e.g. catalog
    ///         lookup hiccup) does not knock a tenant offline. Failures are logged + surfaced
    ///         via <see cref="DefaultConfigurationCreatorServiceBase.OnServiceManagedBlueprintApplyFailedAsync"/>.
    ///     </para>
    ///     <para>
    ///         AB#4209 Step 2a/2b: the apply is wrapped via
    ///         <see cref="ApplyServiceManagedBlueprintsWithUriPreservationAsync"/> so the
    ///         lifecycle-event path on existing tenants (RefreshTenantStateAsync, the
    ///         dominant path on long-lived clusters where every tenant has CK schemas
    ///         already) sees the same URI source-preservation + family-reconciliation as
    ///         the cold-init path in <see cref="SetupTenantAsync"/>. Without this wrap,
    ///         test-2 / staging / prod runs would silently bypass Step 2a + Step 2b on
    ///         every restart — confirmed by the test-2 smoke after PR #99's merge.
    ///     </para>
    /// </remarks>
    protected override async Task RefreshTenantStateAsync(string tenantId)
    {
        var tenantContext = tenantId == systemContext.TenantId
            ? systemContext
            : await systemContext.GetChildTenantContextAsync(tenantId);

        await ApplyServiceManagedBlueprintsWithUriPreservationAsync(
            tenantContext, tenantId, throwOnFailure: false).ConfigureAwait(false);

        // AB#5540: the base only calls this hook after SetupTenantAsync succeeded and only outside the
        // cold-start loop (DeferTenantStart=false) — i.e. on the background setup retry and on tenant
        // lifecycle events. That is exactly where a tenant skipped by the startup initializers (because
        // its setup had failed) becomes usable, so the post-setup handlers run here.
        await NotifyTenantSetupCompletedAsync(tenantId).ConfigureAwait(false);
    }

    /// <summary>
    ///     Runs every registered <see cref="ITenantSetupCompletedHandler"/> for the tenant (AB#5540).
    ///     Best-effort per handler: a failing handler is logged and neither fails the (already
    ///     completed) setup nor stops the remaining handlers. The handlers are idempotent and run again
    ///     on the next tenant event or service restart.
    /// </summary>
    internal async Task NotifyTenantSetupCompletedAsync(string tenantId)
    {
        if (tenantSetupCompletedHandlers is null)
        {
            return;
        }

        foreach (var handler in tenantSetupCompletedHandlers)
        {
            try
            {
                await handler.OnTenantSetupCompletedAsync(tenantId).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                logger.LogError(
                    "Post-setup handler {Handler} failed for tenant '{TenantId}' with {ExceptionType}: " +
                    "{ExceptionMessage}. The tenant setup itself completed; the handler runs again on the " +
                    "next tenant event or service restart",
                    handler.GetType().Name, tenantId, ex.GetType().Name, ex.Message);
            }
        }
    }

    public override async Task InitializeAsync()
    {
        // Reconfigure the log level based on the configuration.
        //
        // Best-effort on purpose (AB#5440). IDiagnosticsService reads the PROCESS-GLOBAL static
        // NLog.LogManager.Configuration and throws when it is null — which is the right contract for
        // its other caller, the operator-facing DiagnosticsController, where a silent no-op would
        // leave an operator believing the log level changed. Here it is not: a missing logging
        // configuration must never abort tenant provisioning, because this method runs inside
        // HostedInitializer.StartAsync, where a throw fails the whole host start and takes the
        // roles/groups seed with it.
        //
        // It is reachable. Program.cs loads that global configuration at the entry point and clears
        // it again in its finally block (LogManager.Shutdown(), there to avoid a segfault at exit on
        // Linux). Under WebApplicationFactory<Program> the entry point runs per factory instance and
        // app.Run() is short-circuited, so the finally executes right after the host is built — while
        // xunit.runner.json runs up to four collections concurrently (parallelizeTestCollections,
        // AB#5117). One factory therefore nulls the global configuration while another is reading it.
        // That is the same class of process-wide shared state AB#5117 already had to fix twice (the
        // test tenant id and the system tenant id behind the static TenantsInHandling); this is the
        // third instance of it, and the only one that is not ours to make per-fixture unique.
        try
        {
            await diagnosticsService.ReconfigureLogLevelAsync(octoIdentityOptions.Value.MinLogLevel);
        }
        catch (ConfigurationException e)
        {
            logger.LogWarning(e,
                "Could not apply the configured minimum log level {MinLogLevel}; the service keeps the log " +
                "configuration it already has. This is not fatal to tenant provisioning",
                octoIdentityOptions.Value.MinLogLevel);
        }

        await base.InitializeAsync();
    }

    protected override async Task SetupTenantAsync(string tenantId)
    {
        // AB#10863 TEMPORARY spike instrumentation
        await Ab10863Timing.TimeAsync("setup.total", () => SetupTenantCoreAsync(tenantId),
            tenantId == systemContext.TenantId ? "system" : "child");
    }

    private async Task SetupTenantCoreAsync(string tenantId)
    {
        var ab10863Sw = System.Diagnostics.Stopwatch.StartNew();
        // Capture schema versions BEFORE any CK model updates
        // This must happen FIRST so we can detect version changes for migration
        IReadOnlyDictionary<string, string>? previousSchemaVersions = null;
        if (runtimeRepositoryProvider != null && ckModelUpgradeService != null)
        {
            previousSchemaVersions = await runtimeRepositoryProvider
                .GetSchemaVersionsAsync(tenantId, CancellationToken.None);

            if (previousSchemaVersions.Count > 0)
            {
                logger.LogDebug(
                    "Captured {Count} schema versions before import for tenant '{TenantId}'",
                    previousSchemaVersions.Count, tenantId);
            }
        }

        // 1st, we ensure that the system tenant and its ck model exists
        if (tenantId == systemContext.TenantId)
        {
            // Ensure that the system ck model is available with the current version,
            // This method ensures that the system repository database is already existing, but not
            // up-to-date.
            await systemContext.EnsureSystemCkModelAsync();

            // So upgrades are done now. If it still does not exist -> create it from scratch.
            //
            // "Does not exist" here means the System CK model is missing or not at the expected version.
            // CK v2 Phase 1 G-H2: with the engine's downgrade guard (AB#5900) the system database may keep a
            // NEWER System than this service embeds; IsSystemTenantExistingAsync (engine-mongodb) therefore
            // accepts "embedded or newer" by name (any major, IsCkModelSatisfiedAsync), so an older identity
            // (rollback, old replica during a rolling update) does not reach the throw below.
            // It is also true for a fully populated system database whose model import was
            // skipped (EnsureSystemCkModelAsync swallows a ModelValidationException, e.g. while a
            // dependency still lags during a version-bump rollout). Bootstrapping over such a database
            // used to drop it in the create path's rollback, wiping the whole platform at service
            // startup (AB#4762). Only bootstrap when the database is genuinely absent — or exists only
            // as an infrastructure shell materialized by the engine's own plumbing (lifecycle probe,
            // setup-retry record) before this bootstrap ran; refusing over such a shell wedged every
            // fresh install because the datasource user was never created (AB#4854). Otherwise report
            // the real cause and let startup fail, because the CK model is what needs repairing.
            if (!await systemContext.IsSystemTenantExistingAsync())
            {
                if (!await systemContext.IsSystemDatabaseBootstrappableAsync())
                {
                    throw new InvalidOperationException(
                        $"System database '{systemContext.DatabaseName}' exists but carries no usable System CK " +
                        "model, so the system tenant cannot be bootstrapped over it. This usually means the " +
                        "System CK model import was skipped or failed validation. Repair the System CK model of " +
                        "that database; re-creating the system tenant is refused because it would drop the " +
                        "database.");
                }

                await systemContext.CreateSystemTenantAsync();
            }
        }

        var tenantContext = tenantId == systemContext.TenantId
            ? systemContext
            : await systemContext.GetChildTenantContextAsync(tenantId);

        // Ensure that the identity ck model and notification ck model is imported
        Ab10863Timing.Record("setup.pre", ab10863Sw.Elapsed.TotalMilliseconds); ab10863Sw.Restart();
        await ImportCkModel(tenantContext);
        Ab10863Timing.Record("setup.importCk", ab10863Sw.Elapsed.TotalMilliseconds); ab10863Sw.Restart();

        // Run CK model data migrations (transforms existing runtime entities).
        //
        // CK v2 D8 (AB#5902): the engine already runs the migration of every model it imports/updates in this
        // setup (TenantContext.RunCkModelMigrationsForImportAsync) and records MigrationHistory at the new
        // version. Handing the PRE-import schema versions to the upgrade service afterwards made it see
        // "schema <old> older than MigrationHistory <new>", treat that as a manual downgrade and run the
        // same migration a second time. A model whose schema version changed during this setup contributes
        // its POST-import version, but only once MigrationHistory confirms that version (N2): if the
        // engine's import-time migration failed (it only logs), the pre-import version stays so the
        // migration is retried instead of being recorded as done. An import the engine skipped (e.g. its
        // downgrade guard, tenant already has a newer version) leaves the schema version unchanged, so the
        // model keeps its pre-import version.
        if (previousSchemaVersions is { Count: > 0 } && runtimeRepositoryProvider != null &&
            ckModelUpgradeService != null)
        {
            var postImportSchemaVersions = await runtimeRepositoryProvider
                .GetSchemaVersionsAsync(tenantId, CancellationToken.None);
            var migrationHistoryVersions = await ckModelUpgradeService
                .GetInstalledVersionsAsync(tenantId, CancellationToken.None);
            previousSchemaVersions = MergeSchemaVersionsAfterImport(previousSchemaVersions,
                postImportSchemaVersions, migrationHistoryVersions);
        }

        await RunCkModelMigrationsAsync(tenantContext, previousSchemaVersions);
        Ab10863Timing.Record("setup.ckMigrations", ab10863Sw.Elapsed.TotalMilliseconds); ab10863Sw.Restart();

        // we run the infrastructure migrations for each tenant context
        if (migrationService != null)
        {
            using var adminSession = await tenantContext.GetAdminSessionAsync();
            await migrationService.ExecuteMigrationsAsync(adminSession, tenantContext);
        }

        // Phase 3 PR #4: declarative seed via System.Identity.Bootstrap-1.0.0 blueprint —
        // replaces the previous ~800 LOC of CreateUsersAndRoles / CreateDefaultGroupsAsync /
        // CreateApiScopes / CreateApiResources / CreateIdentityResources / CreateIdentityProvider /
        // CreateClients / EnsureRefineryStudioClientAsync and the per-child
        // EnsureIdentityDataInChildTenantAsync write-through. The blueprint upserts every
        // seed entity by stable rtId (660…01..40 range), so the same call services system tenant
        // and child tenants identically. The Phase 2 isRuntimeState contract protects volatile
        // attributes; static attributes (DisplayName, Claims, redirect URIs) are overwritten on
        // every version bump — which is exactly how operator-driven drift recovery works after
        // Phase 3 ships. RefineryStudioUrl / AuthorityUrl flow through IdentityBlueprintVariableProvider
        // (PR #3) so URL changes propagate without code edits.
        //
        // throwOnFailure: true — a failed Identity seed cannot leave a tenant in a half-provisioned
        // state. Treat as a fatal startup error; the tenant fails to come up and the failure surfaces
        // in pod logs immediately instead of silently breaking OIDC.
        //
        // AB#4209 Step 2a/2b — source-aware URI preservation + late-binding family expansion
        // wrapped around the blueprint apply. The helper is shared with
        // RefreshTenantStateAsync so both the cold-init path (here) and the lifecycle-event
        // path (refresh on existing tenants) get the same URI-lifecycle behaviour. See
        // ApplyServiceManagedBlueprintsWithUriPreservationAsync below for the contract.
        Ab10863Timing.Record("setup.migrationService", ab10863Sw.Elapsed.TotalMilliseconds); ab10863Sw.Restart();
        await ApplyServiceManagedBlueprintsWithUriPreservationAsync(
            tenantContext, tenantId, throwOnFailure: true);
        Ab10863Timing.Record("setup.blueprints", ab10863Sw.Elapsed.TotalMilliseconds); ab10863Sw.Restart();

        // Phase 3 PR #4 post-blueprint restore: PreBlueprintCleanupMigration captures every
        // User → Role and ExternalTenantUserMapping → Role assignment by role NAME into
        // SystemConfiguration[PendingPostBlueprintRoleAssignmentsKey] before deleting the OLD
        // entities. Now that the blueprint has installed the NEW roles with stable rtIds
        // (660…01..0E), look the names up and re-attach the assignments via fresh AssignedRole
        // edges. The pending row is deleted on success — if Identity crashes mid-restore the
        // next startup retries with the same data.
        await RestorePendingRoleAssignmentsAsync(tenantContext);

        // AB#6180 (epic AB#6171, D5): one-time grant of FileManagement / FileViewer (blueprint 1.5.0,
        // 660…61/62) to every direct holder of ReportingManagement / ReportingViewer — users, groups, clients
        // and external tenant user mappings — so nobody loses file-system access when the Studio and the file
        // APIs switch roles. Must run after the blueprint apply above (the roles have to exist); guarded by the
        // FileRoleGrant tenant-configuration marker so it runs once per tenant. Additive only. A failure is
        // logged, not fatal: the tenant keeps working and the next setup retries (no marker).
        try
        {
            await FileRoleGrant.EnsureAsync(tenantContext, logger);
        }
        catch (Exception ex)
        {
            logger.LogError(ex,
                "One-time File role grant to the Reporting role holders failed for tenant '{TenantId}'; " +
                "retried on the next tenant setup", tenantId);
        }

        // AB#6578: one-time grant of FileManagement to the human tenant administrators (users holding
        // AdminPanelManagement AND TenantManagement). The Reporting-based grant above only reaches Reporting role
        // holders, so administrators of tenants without Reporting saw an empty file system. Own marker, so tenants
        // that already ran the grant above are still covered. Additive only; a failure is logged, not fatal.
        try
        {
            await TenantAdministratorFileRoleGrant.EnsureAsync(tenantContext, logger);
        }
        catch (Exception ex)
        {
            logger.LogError(ex,
                "One-time File role grant to the tenant administrators failed for tenant '{TenantId}'; " +
                "retried on the next tenant setup", tenantId);
        }

        // AB#6467 / AB#6457 / AB#8581: the pipeline service accounts (octo-pipeline-sa-*) hold the baseline roles of
        // PipelineServiceAccountBaselineRoles — FileManagement (their file nodes run in the adapter engine where the
        // System.Files data policies apply; only with System.Files) and StreamDataReader (the asset repository's
        // stream-data gate, AB#8559; covers legacy accounts without AssignedRoleNames the controller cannot touch).
        // Unlike the grants above this is NOT run-once: it runs on every setup so accounts the Communication
        // Controller created later are picked up (additive, idempotent). A failure is logged, not fatal.
        try
        {
            await PipelineServiceAccountRoleGrant.EnsureAsync(tenantContext, () => TenantHasFilesModel(tenantId), logger);
        }
        catch (Exception ex)
        {
            logger.LogError(ex,
                "Granting the baseline roles to the pipeline service accounts failed for tenant '{TenantId}'; retried on " +
                "the next tenant setup", tenantId);
        }

        // AB#5544: one-time grant of SecretManagement (blueprint 1.7.0, 660…60) to the tenant's existing
        // administrators — local human users holding both AdminPanelManagement and TenantManagement (direct edges;
        // no group, client or cross-tenant shadow user). Must run after the blueprint apply above (the role has
        // to exist); guarded by the
        // SecretManagementAdminGrant tenant-configuration marker so it runs once per tenant. Additive only.
        // A failure is logged, not fatal: the tenant keeps working and the next setup retries (no marker).
        try
        {
            await SecretManagementAdminGrant.EnsureAsync(tenantContext, logger);
        }
        catch (Exception ex)
        {
            logger.LogError(ex,
                "One-time SecretManagement grant to existing administrators failed for tenant '{TenantId}'; " +
                "retried on the next tenant setup", tenantId);
        }

        // AB#8161: SecretManagement for the TenantOwners group and for octosystem admin mappings carrying
        // TenantManagement, once per tenant (own marker). Additive only; a failure is logged and retried.
        try
        {
            await TenantOwnersSecretManagementGrant.EnsureAsync(tenantContext, systemContext.TenantId, logger);
        }
        catch (Exception ex)
        {
            logger.LogError(ex,
                "SecretManagement grant to TenantOwners failed for tenant '{TenantId}'; retried on the next " +
                "tenant setup", tenantId);
        }

        // TenantOwners never carries AiBudgetAdmin or ClientProvisioning. An older migration 9→10 run by
        // another identity replica after the blueprint apply could have added them, which made every provisioning of a
        // parent administrator fail (role-not-held). Every setup of a child tenant removes such edges (no marker: cheap,
        // idempotent, removes only these two roles of this one group). The system tenant, where AiBudgetAdmin is in use,
        // is only reported. Not fatal: retried on the next setup.
        try
        {
            await TenantOwnersExcludedRoles.RepairAsync(tenantContext, logger,
                reportOnly: string.Equals(tenantId, systemContext.TenantId, StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception ex)
        {
            logger.LogError(ex,
                "Removing the excluded roles from TenantOwners failed for tenant '{TenantId}'; retried on the next " +
                "tenant setup", tenantId);
        }

        // One-time grant of the platform role AiBudgetAdmin (blueprint 1.11.0, 660…63) to the human
        // administrators of the SYSTEM tenant only (same rule and mechanism as SecretManagement, own marker). Without it
        // nobody could hold the role: the role-change guard lets only a holder grant a platform role. Not fatal.
        try
        {
            await AiBudgetAdminGrant.EnsureAsync(tenantContext, systemContext.TenantId, logger);
        }
        catch (Exception ex)
        {
            logger.LogError(ex,
                "One-time AiBudgetAdmin grant to the system administrators failed for tenant '{TenantId}'; retried on " +
                "the next tenant setup", tenantId);
        }

        // AB#8165: move the existing admins from direct roles to TenantOwners (Off by default, DryRun logs only).
        // Runs after the SecretManagement grants so the group already carries SecretManagement. Not fatal.
        var adminRoleMigrationMode = adminRoleMigrationOptions?.Value.AdminRoleMigration ?? AdminRoleMigrationMode.Off;
        if (adminRoleMigrationMode != AdminRoleMigrationMode.Off)
        {
            try
            {
                await TenantAdminRoleMigration.EnsureAsync(tenantContext, adminRoleMigrationMode, logger);
            }
            catch (Exception ex)
            {
                logger.LogError(ex,
                    "Admin role migration ({Mode}) failed for tenant '{TenantId}'; retried on the next tenant setup",
                    adminRoleMigrationMode, tenantId);
            }
        }

        // Child-tenant client mirror provisioning runs AFTER the blueprint apply has guaranteed
        // the parent tenant's RtClient entities exist. Idempotent — runs on every startup so
        // backfill happens naturally for tenants that pre-date the AutoProvisionInChildTenants
        // flag being set on a parent-tenant client. Hard-wired parent = system tenant; nested
        // customer sub-tenants tracked in
        // octo-communication-controller-services/docs/concepts/cicd-workload-deployment.md.
        if (tenantId != systemContext.TenantId && clientMirrorProvisioningService != null)
        {
            try
            {
                var result = await clientMirrorProvisioningService
                    .ProvisionForChildTenantAsync(systemContext.TenantId, tenantId);
                if (result.NewlyProvisioned > 0 || result.AlreadyPresent > 0)
                {
                    logger.LogInformation(
                        "Client mirror provisioning for '{TenantId}': considered={Considered}, " +
                        "newly provisioned={New}, already present={Existing}",
                        tenantId,
                        result.FlaggedClientsConsidered,
                        result.NewlyProvisioned,
                        result.AlreadyPresent);
                }
            }
            catch (Exception ex)
            {
                // Provisioning failure must not break tenant setup. Surface it loudly,
                // operator can re-trigger via the backfill endpoint (#4045).
                logger.LogError(ex,
                    "Client mirror provisioning failed for child tenant '{TenantId}'", tenantId);
            }
        }

        // AB#7192: a scratch tenant (created with the scratch flag by a client-credentials client of its
        // parent) gives that client's mirror the TenantOwners group, so an agent can work in the tenant and clean it up
        // without a human login. Runs AFTER the blueprint apply (the group has to exist) and after the mirror
        // provisioning above. The mirror is only provisioned automatically for the system tenant as parent; a scratch
        // tenant of another parent gets it provisioned here first. The marker is read from the system tenant, so this is
        // a cheap no-op for every other tenant. A failure is logged, not fatal: the next setup retries it.
        if (tenantId != systemContext.TenantId && scratchTenantGrantService != null)
        {
            try
            {
                var scratchMarker = await scratchTenantGrantService.GetMarkerAsync(tenantId);
                if (scratchMarker != null)
                {
                    if (clientMirrorProvisioningService != null &&
                        !string.Equals(scratchMarker.ParentTenantId, systemContext.TenantId,
                            StringComparison.OrdinalIgnoreCase))
                    {
                        await clientMirrorProvisioningService
                            .ProvisionForChildTenantAsync(scratchMarker.ParentTenantId, tenantId);
                    }

                    await scratchTenantGrantService.EnsureGrantAsync(tenantId);
                }
            }
            catch (Exception ex)
            {
                logger.LogError(ex,
                    "Granting TenantOwners to the creator of scratch tenant '{TenantId}' failed; retried on the next " +
                    "tenant setup", tenantId);
            }
        }

        // AB#6839: AllowedGrantTypes is tenant-owned, so the blueprint apply never changes it on an existing client.
        // One-time, additive step that gives the octo-cli client of THIS tenant the RFC 8693 token-exchange grant.
        // Deliberately after the mirror provisioning above: the mirror copies the parent's grants over a mirrored
        // octo-cli, and this step must have the last word in a child tenant whose parent is not fixed yet. A failure
        // is logged, not fatal: the next setup retries (no marker).
        try
        {
            await OctoCliTokenExchangeGrant.EnsureAsync(tenantContext, logger);
        }
        catch (Exception ex)
        {
            logger.LogError(ex,
                "Adding the token-exchange grant to the octo-cli client failed for tenant '{TenantId}'; " +
                "retried on the next tenant setup", tenantId);
        }

        Ab10863Timing.Record("setup.grants", ab10863Sw.Elapsed.TotalMilliseconds);
    }

    /// <summary>
    ///     Single source of truth for the AB#4209 Step 2a (preservation) + Step 2b
    ///     (family reconciliation) URI lifecycle around an Identity blueprint apply.
    ///     Called from BOTH <see cref="SetupTenantAsync"/> (cold-init per tenant) and
    ///     <see cref="RefreshTenantStateAsync"/> (lifecycle-event refresh, the dominant
    ///     path on long-lived clusters where every tenant already has CK schemas).
    /// </summary>
    /// <remarks>
    ///     <para>
    ///         Order: Capture non-base + non-family entries → apply blueprint (seed rewrites
    ///         <c>base</c>-sourced entries) → reconcile family entries against current env
    ///         config (placeholders dropped, family:* entries materialised / removed to
    ///         match <see cref="OctoIdentityServicesOptions.UriFamilies"/>) → restore
    ///         captured non-base entries (api / overlay:*) on top.
    ///     </para>
    ///     <para>
    ///         <paramref name="throwOnFailure"/> is forwarded verbatim to
    ///         <see cref="DefaultConfigurationCreatorServiceBase.ApplyServiceManagedBlueprintsAsync"/>:
    ///         the cold-init path passes <c>true</c> (a failed seed leaves a half-provisioned
    ///         tenant — fatal), the lifecycle-event path passes <c>false</c> (transient
    ///         catalog hiccup must not knock an existing tenant offline). The Capture /
    ///         Reconcile / Restore wraps run on both paths regardless — they are safe
    ///         on either a fresh tenant or a long-lived one.
    ///     </para>
    ///     <para>
    ///         Regression history: PR #98 (Step 2a) and PR #99 (Step 2b) originally inlined
    ///         this wrap in <see cref="SetupTenantAsync"/> only. The test-2 smoke surfaced
    ///         that production clusters bypass <see cref="SetupTenantAsync"/> on every
    ///         restart (tenants already have schemas), routing through
    ///         <see cref="RefreshTenantStateAsync"/> instead — which left both passes
    ///         silently un-fired. Extracting the helper closes that gap.
    ///     </para>
    /// </remarks>
    private async Task ApplyServiceManagedBlueprintsWithUriPreservationAsync(
        ITenantContext tenantContext,
        string tenantId,
        bool throwOnFailure)
    {
        var capturedNonBaseUris = await CaptureBlueprintClientNonBaseUrisAsync(tenantContext);
        await ApplyServiceManagedBlueprintsAsync(tenantId, throwOnFailure);
        await ExpandBlueprintClientUriFamiliesAsync(tenantContext);
        await RestoreBlueprintClientNonBaseUrisAsync(tenantContext, capturedNonBaseUris);
    }

    /// <summary>
    ///     AB#4209 Step 2 pre-blueprint pass: snapshot every <c>Source != "base"</c> URI entry
    ///     on each blueprint-managed <see cref="RtClient"/> so the subsequent
    ///     <see cref="DefaultConfigurationCreatorServiceBase.ApplyServiceManagedBlueprintsAsync"/>
    ///     call can rewrite the URI lists from the seed without destroying operator-added URIs
    ///     (REST-API <c>"api"</c> source) and overlay-cmdlet URIs (<c>"overlay:&lt;name&gt;"</c>
    ///     source). The capture is restricted to the blueprint-stable rtId range (660…00..FF) —
    ///     operator-created clients outside that range are left alone because the blueprint apply
    ///     doesn't touch them anyway.
    /// </summary>
    /// <returns>
    ///     A dictionary of per-client captures (empty when no preservation is needed). The caller
    ///     hands this verbatim to <see cref="RestoreBlueprintClientNonBaseUrisAsync"/> after the
    ///     apply.
    /// </returns>
    private async Task<IReadOnlyDictionary<OctoObjectId, NonBaseUriCapture>>
        CaptureBlueprintClientNonBaseUrisAsync(ITenantContext tenantContext)
    {
        var tenantRepository = tenantContext.GetTenantRepositoryAsAdmin();
        using var session = await tenantRepository.GetSessionAsync();
        session.StartTransaction();

        // Push the blueprint-stable-rtId filter down to the query so we don't transfer every
        // operator-created client only to discard it in BlueprintClientUriPreservation.Capture.
        // BlueprintClientUriPreservation.IsBlueprintStableRtId still gates the in-memory side as
        // defense-in-depth so the helper stays correct if a future caller hands it pre-loaded
        // entities that include operator-created clients.
        var clients = await tenantRepository.GetRtEntitiesByTypeAsync<RtClient>(
            session,
            RtEntityQueryOptions.Create()
                .FieldGreaterEqualThan("rtId", BlueprintClientUriPreservation.StableRtIdRangeStart)
                .FieldLessThan("rtId", BlueprintClientUriPreservation.StableRtIdRangeEndExclusive));

        await session.CommitTransactionAsync();

        var captures = BlueprintClientUriPreservation.Capture(clients.Items);

        if (captures.Count > 0)
        {
            logger.LogDebug(
                "Captured non-base URI entries on {Count} blueprint-managed client(s) " +
                "for tenant '{TenantId}' before blueprint apply",
                captures.Count, tenantContext.TenantId);
        }

        return captures;
    }

    /// <summary>
    ///     AB#4209 Step 2 post-blueprint pass: re-applies captured non-base URI entries on each
    ///     blueprint-managed <see cref="RtClient"/> that the apply just rewrote. Each captured
    ///     entry is appended only when its URI is not already present in the post-apply list — the
    ///     seed wins on URI collisions, the captured copy wins on novel entries. Clients whose
    ///     merge yields no append are not written back.
    /// </summary>
    private async Task RestoreBlueprintClientNonBaseUrisAsync(
        ITenantContext tenantContext,
        IReadOnlyDictionary<OctoObjectId, NonBaseUriCapture> captured)
    {
        if (captured.Count == 0)
        {
            return;
        }

        var tenantRepository = tenantContext.GetTenantRepositoryAsAdmin();
        using var session = await tenantRepository.GetSessionAsync();
        session.StartTransaction();

        var restoredClients = 0;
        var restoredEntries = 0;
        foreach (var (clientRtId, capture) in captured)
        {
            var postApplyClient = await tenantRepository
                .GetRtEntityByRtIdAsync<RtClient>(session, clientRtId);
            if (postApplyClient == null)
            {
                // The apply removed the client entirely (e.g. blueprint version dropped one of the
                // 660…30..34 entries). Don't recreate it from a stale mirror — that would resurrect
                // a client the seed deliberately retired. Just drop the captured non-base entries.
                logger.LogWarning(
                    "Skipping non-base URI restore for clientId='{ClientId}' rtId='{RtId}' on " +
                    "tenant '{TenantId}': client no longer exists after blueprint apply",
                    capture.ClientId, clientRtId, tenantContext.TenantId);
                continue;
            }

            var mutated = BlueprintClientUriPreservation.Merge(postApplyClient, capture);
            if (!mutated)
            {
                // Every captured non-base entry collided with a seed URI — the merge is a no-op.
                continue;
            }

            // AB#8054: written with the version read in this transaction (the write advances rtVersion, see
            // ClientMirrorProvisioningService.ReconcileMirrorAsync).
            await tenantRepository.ReplaceOneRtEntityByIdAsync(session, clientRtId, postApplyClient,
                postApplyClient.RtVersion);
            restoredClients++;
            restoredEntries += capture.RedirectUris.Count
                               + capture.PostLogoutRedirectUris.Count
                               + capture.AllowedCorsOrigins.Count;
        }

        await session.CommitTransactionAsync();

        if (restoredClients > 0)
        {
            logger.LogInformation(
                "Restored non-base URI entries on {Clients} blueprint-managed client(s) for " +
                "tenant '{TenantId}' (up to {Entries} entries merged, post-apply seed collisions skipped)",
                restoredClients, tenantContext.TenantId, restoredEntries);
        }
    }

    /// <summary>
    ///     AB#4209 Step 2b post-blueprint pass: reconciles every <c>family:*</c> entry in the
    ///     three URI list attributes of each blueprint-managed <see cref="RtClient"/> against
    ///     the current <see cref="OctoIdentityServicesOptions.UriFamilies"/> configuration. A
    ///     family is associated with a (client, list) pair when either a <c>{{family.NAME}}</c>
    ///     placeholder is present in that list (fresh seed apply) OR an existing
    ///     <c>Source = "family:NAME"</c> entry is present (carried over from a previous run).
    ///     For every such signal the existing family entries are dropped and replaced with one
    ///     entry per current configured member.
    /// </summary>
    /// <remarks>
    ///     Unconfigured / empty families produce zero entries — placeholders vanish and any
    ///     stale entries from a previous expansion are removed. Production clusters that never
    ///     set <c>UriFamilies</c> stay clean even across restart loops. CORS origins are
    ///     normalised by <see cref="BlueprintClientUriFamilyResolver.NormaliseForList"/> so a
    ///     family member that includes a trailing slash doesn't cause IdentityServer's
    ///     <c>ValidatingClientStore</c> to reject the entire client config.
    /// </remarks>
    private async Task ExpandBlueprintClientUriFamiliesAsync(ITenantContext tenantContext)
    {
        var families = SnapshotFamilies();

        var tenantRepository = tenantContext.GetTenantRepositoryAsAdmin();
        using var session = await tenantRepository.GetSessionAsync();
        session.StartTransaction();

        // Same rtId-range filter as the Capture pass — only blueprint-stable clients are in scope.
        var clients = await tenantRepository.GetRtEntitiesByTypeAsync<RtClient>(
            session,
            RtEntityQueryOptions.Create()
                .FieldGreaterEqualThan("rtId", BlueprintClientUriFamilyResolver.StableRtIdRangeStart)
                .FieldLessThan("rtId", BlueprintClientUriFamilyResolver.StableRtIdRangeEndExclusive));

        var expansions = BlueprintClientUriFamilyResolver.Reconcile(clients.Items, families);
        if (expansions.Count == 0)
        {
            await session.CommitTransactionAsync();
            return;
        }

        var expandedClients = 0;
        var expandedEntries = 0;
        foreach (var (clientRtId, expansion) in expansions)
        {
            // Re-load to mutate against the freshest entity revision — the Expand pass walked the
            // list snapshot from the bulk query above; the write-back uses the same load/mutate/save
            // idiom as the Restore pass for symmetry.
            var postApplyClient = await tenantRepository
                .GetRtEntityByRtIdAsync<RtClient>(session, clientRtId);
            if (postApplyClient == null)
            {
                logger.LogWarning(
                    "Skipping URI family expansion for clientId='{ClientId}' rtId='{RtId}' on " +
                    "tenant '{TenantId}': client no longer exists after blueprint apply",
                    expansion.ClientId, clientRtId, tenantContext.TenantId);
                continue;
            }

            BlueprintClientUriFamilyResolver.ApplyToClient(postApplyClient, expansion);

            // AB#8054: written with the version read in this transaction, as the restore pass above.
            await tenantRepository.ReplaceOneRtEntityByIdAsync(session, clientRtId, postApplyClient,
                postApplyClient.RtVersion);
            expandedClients++;
            expandedEntries += expansion.RedirectUris.Count
                               + expansion.PostLogoutRedirectUris.Count
                               + expansion.AllowedCorsOrigins.Count;
        }

        await session.CommitTransactionAsync();

        logger.LogInformation(
            "Reconciled URI family entries on {Clients} blueprint-managed client(s) for " +
            "tenant '{TenantId}' ({TotalEntries} list entries written)",
            expandedClients, tenantContext.TenantId, expandedEntries);
    }

    /// <summary>
    ///     Materialises the current <see cref="OctoIdentityServicesOptions.UriFamilies"/> snapshot
    ///     into the read-only shape the resolver expects. Bare-options is sufficient — the apply
    ///     happens during the synchronous tenant-setup phase, well before IOptionsMonitor change
    ///     listeners matter; a config reload after startup is out of scope for the boot-time
    ///     expansion.
    /// </summary>
    private IReadOnlyDictionary<string, IReadOnlyList<string>> SnapshotFamilies()
    {
        var configured = octoIdentityOptions.Value.UriFamilies;
        if (configured.Count == 0)
        {
            return new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        }

        var snapshot = new Dictionary<string, IReadOnlyList<string>>(
            configured.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var (name, members) in configured)
        {
            snapshot[name] = members.ToArray();
        }
        return snapshot;
    }

    /// <summary>
    /// Reads the PendingPostBlueprintRoleAssignments TenantConfiguration row written by
    /// <c>PreBlueprintCleanupMigration</c>, looks up each captured role name against the blueprint's
    /// stable-rtId Role entities, and replays an AssignedRole edge from every captured origin to
    /// the matching new Role. Idempotent: a successful run deletes the row so the next startup
    /// is a fast read-and-skip. If Identity crashes mid-restore the row stays and the next
    /// startup retries with the same data — the restore is safe to run twice because the engine
    /// silently no-ops when the same association already exists.
    /// </summary>
    private async Task RestorePendingRoleAssignmentsAsync(ITenantContext tenantContext)
    {
        using var session = await tenantContext.GetAdminSessionAsync();
        var pending = await tenantContext.GetConfigurationAsync<PendingPostBlueprintRoleAssignments>(
            session, IdentityServiceConstants.PendingPostBlueprintRoleAssignmentsKey,
            defaultValue: null);
        if (pending == null
            || (pending.UserRoles.Count == 0 && pending.ExternalMappingRoles.Count == 0))
        {
            return;
        }

        var tenantRepository = tenantContext.GetTenantRepositoryAsAdmin();
        using var writeSession = await tenantRepository.GetSessionAsync();
        writeSession.StartTransaction();

        // Build a name → new-Role-rtId index once from the blueprint-seeded entities. This used
        // to be a straight `.ToDictionary(r => r.Name)` which crashed Identity startup on test-2
        // 2026-06-15 when the broken pre-blueprint cleanup migration left a pair of
        // <name="AdminPanelManagement", rtId=686a…> + <name="AdminPanelManagement", rtId=660…05>
        // for every imperative-seed role. `An item with the same key has already been added`
        // took the host down.
        //
        // Defensive build: tolerate duplicates by preferring the blueprint-range entity (660…
        // first byte = 0x66, see PreBlueprintCleanupMigration.IsBlueprintRtId), log a structured
        // warning so the duplicates are still visible and chasable, and continue. The companion
        // PR #94 fix to the cleanup migration prevents the duplicates from forming in the first
        // place; this safety net catches any future variant of the same trap (e.g. an operator
        // who manually creates a duplicate Role.Name, or a blueprint-version bump that lands a
        // new well-known name colliding with an operator role).
        var roles = await tenantRepository.GetRtEntitiesByTypeAsync<RtRole>(
            writeSession, RtEntityQueryOptions.Create());
        var rolesByName = BuildRoleNameIndex(roles.Items, tenantContext.TenantId, logger);

        var restored = 0;
        var userCkTypeId = RtEntityExtensions.GetRtCkTypeId<RtUser>();
        var roleCkTypeId = RtEntityExtensions.GetRtCkTypeId<RtRole>();

        // Users: re-emit AssignedRole associations (the schema-defined edge type for User → Role).
        restored += await ReattachAsync(pending.UserRoles, userCkTypeId);

        // ExternalTenantUserMapping: roles live in the MappedRoleIds attribute (per the
        // System.Identity CK schema; no AssignedRole edges are allowed). Resolve each captured
        // role name to the new stable rtId and rewrite the attribute in place.
        restored += await RewriteMappedRoleIdsAsync(pending.ExternalMappingRoles);

        await writeSession.CommitTransactionAsync();

        // Pending row is cleared in a separate session so we don't tangle the configuration
        // collection write with the AssignedRole edge writes above.
        using (var clearSession = await tenantContext.GetAdminSessionAsync())
        {
            await tenantContext.SetConfigurationAsync(
                clearSession,
                IdentityServiceConstants.PendingPostBlueprintRoleAssignmentsKey,
                new PendingPostBlueprintRoleAssignments());
        }

        logger.LogInformation(
            "Post-blueprint role restore for tenant '{TenantId}': re-attached {Count} AssignedRole edges " +
            "across {UserCount} users and {MappingCount} external mappings",
            tenantContext.TenantId, restored,
            pending.UserRoles.Count, pending.ExternalMappingRoles.Count);

        return;

        async Task<int> ReattachAsync(
            Dictionary<string, List<string>> originGroup,
            RtCkId<CkTypeId> originCkTypeId)
        {
            var count = 0;
            foreach (var (originRtIdHex, roleNames) in originGroup)
            {
                var originRtId = new OctoObjectId(originRtIdHex);
                foreach (var roleName in roleNames)
                {
                    if (!rolesByName.TryGetValue(roleName, out var newRoleRtId))
                    {
                        logger.LogWarning(
                            "Post-blueprint role restore: role '{RoleName}' captured for origin " +
                            "{OriginRtId} not found among the blueprint-seeded roles in tenant " +
                            "'{TenantId}'. Edge skipped.",
                            roleName, originRtIdHex, tenantContext.TenantId);
                        continue;
                    }

                    var update = AssociationUpdateInfo.CreateInsert(
                        new RtEntityId(originCkTypeId, originRtId),
                        new RtEntityId(roleCkTypeId, newRoleRtId),
                        IdentityAssociationConstants.AssignedRoleId);
                    var opResult = new OperationResult();
                    await tenantRepository.ApplyChangesAsync(writeSession, new[] { update }, opResult);
                    count++;
                }
            }

            return count;
        }

        async Task<int> RewriteMappedRoleIdsAsync(Dictionary<string, List<string>> mappingRoles)
        {
            var count = 0;
            foreach (var (mappingRtIdHex, roleNames) in mappingRoles)
            {
                var mappingRtId = new OctoObjectId(mappingRtIdHex);
                var mapping = await tenantRepository
                    .GetRtEntityByRtIdAsync<RtExternalTenantUserMapping>(writeSession, mappingRtId);
                if (mapping == null)
                {
                    continue;
                }

                var resolved = new List<string>();
                foreach (var roleName in roleNames)
                {
                    if (rolesByName.TryGetValue(roleName, out var newRoleRtId))
                    {
                        resolved.Add(newRoleRtId.ToString());
                    }
                    else
                    {
                        logger.LogWarning(
                            "Post-blueprint role restore: role '{RoleName}' captured for mapping " +
                            "{MappingRtId} not found among the blueprint-seeded roles in tenant " +
                            "'{TenantId}'. Entry dropped from MappedRoleIds.",
                            roleName, mappingRtIdHex, tenantContext.TenantId);
                    }
                }

                mapping.MappedRoleIds = new AttributeStringValueList(resolved);
                var update = EntityUpdateInfo<RtExternalTenantUserMapping>.CreateUpdate(
                    mapping.ToRtEntityId(), mapping);
                var opResult = new OperationResult();
                await tenantRepository.ApplyChangesAsync(
                    writeSession, new[] { update }, opResult);
                count += resolved.Count;
            }

            return count;
        }
    }

    private async Task ImportCkModel(ITenantContext tenantContext)
    {
        // Install the Identity CK model in all tenants (needed for cross-tenant authentication
        // and role mapping). The model is required for ExternalTenantUserMapping and
        // OctoTenantIdentityProvider entities.
        await EnsureEmbeddedCkModelAsync(tenantContext, SystemIdentityCkIds.CkModelId);

        // We ensure that at least the system tenant contains a valid ck model. Other tenants
        // need to be enabled manually by an admin.
        await EnsureEmbeddedCkModelAsync(tenantContext, SystemNotificationCkIds.CkModelId);
    }

    /// <summary>
    ///     Imports an embedded CK model unless the tenant already has it — by NAME, "embedded version or newer"
    ///     (CK v2 Phase 1 G-H2). With the engine's downgrade guard (AB#5900) a tenant may keep a newer version than
    ///     this service embeds; the former exact-version check then re-ran a (skipped) import on every setup.
    ///     A higher installed major means this service is too old for the tenant. Platform rule R-L4: skip the
    ///     import, log WARN and keep running — neither the tenant setup nor (for the system tenant) the host
    ///     startup fails.
    /// </summary>
    private async Task EnsureEmbeddedCkModelAsync(ITenantContext tenantContext, CkModelId embedded)
    {
        var compatibility = await CkModelCompatibility.GetAsync(tenantContext, embedded);
        switch (compatibility.State)
        {
            case CkModelCompatibilityState.Same:
                return;
            case CkModelCompatibilityState.NewerSameMajor:
                logger.LogInformation(
                    "Tenant '{TenantId}' has CK model '{InstalledModelId}', newer than the embedded '{EmbeddedModelId}'; " +
                    "keeping it (no import)", tenantContext.TenantId, compatibility.Installed, embedded);
                return;
            case CkModelCompatibilityState.NewerMajor:
                logger.LogWarning("Embedded CK model import skipped: {Reason}",
                    CkModelCompatibility.TooOldMessage(tenantContext.TenantId, compatibility));
                return;
        }

        OperationResult operationResult = new();
        await tenantContext.ImportCkModelAsync(embedded, operationResult);
        if (operationResult.HasErrors || operationResult.HasFatalErrors)
        {
            throw InitializationException.ImportCkModelFailed(tenantContext.TenantId,
                operationResult.GetMessages());
        }
    }


    public Task EnableAsync(string tenantId)
    {
        return Task.CompletedTask;
    }

    public Task DisableAsync(string tenantId)
    {
        return Task.CompletedTask;
    }

    public Task<bool> IsEnabledAsync(string tenantId)
    {
        return Task.FromResult(true);
    }

    public bool CanBeEnabled()
    {
        return false;
    }


    private bool TenantHasFilesModel(string tenantId) => filesModelProbe == null || filesModelProbe.HasFilesModel(tenantId);

    /// <summary>
    ///     Builds the "installed schema versions" handed to the post-import data-migration run (CK v2 D8/N2, AB#5902).
    /// </summary>
    /// <remarks>
    ///     A model's post-import version is used only when the import changed the schema version AND the
    ///     latest successful MigrationHistory entry (<paramref name="migrationHistory" />, as returned by
    ///     <see cref="ICkModelUpgradeService.GetInstalledVersionsAsync" />) is exactly that version, i.e. the
    ///     engine's import-time migration demonstrably succeeded. The upgrade service then finds the model at
    ///     its target and skips it (no second run, no false "downgrade" warning).
    ///     In every other case the pre-import version is kept, so a failed import-time migration is retried —
    ///     including when the model has no MigrationHistory row at all, where the post-import version would
    ///     make the upgrade service record "already at target" and skip the data migration (N2).
    ///     Models the import did not touch — including imports skipped by the engine's downgrade guard — keep
    ///     their pre-import version.
    /// </remarks>
    internal static IReadOnlyDictionary<string, string> MergeSchemaVersionsAfterImport(
        IReadOnlyDictionary<string, string> preImport,
        IReadOnlyDictionary<string, string> postImport,
        IReadOnlyDictionary<string, string> migrationHistory)
    {
        var merged = new Dictionary<string, string>(preImport.Count);
        foreach (var (modelName, preVersion) in preImport)
        {
            var migratedByImport = postImport.TryGetValue(modelName, out var postVersion)
                                   && postVersion != preVersion
                                   && migrationHistory.TryGetValue(modelName, out var historyVersion)
                                   && historyVersion == postVersion;
            merged[modelName] = migratedByImport ? postVersion! : preVersion;
        }

        return merged;
    }

    /// <summary>The range <c>[embedded, nextMajor)</c>; the upgrade service uses its floor as the target.</summary>
    internal static CkModelIdVersionRange EmbeddedOrNewerSameMajor(CkModelId embedded) =>
        new(embedded.Name, $"[{embedded.Version},{embedded.Version.Major + 1}.0)");

    private async Task RunCkModelMigrationsAsync(
        ITenantContext tenantContext,
        IReadOnlyDictionary<string, string>? previousSchemaVersions = null)
    {
        if (ckModelUpgradeService == null)
        {
            return;
        }

        var ckModelIds = new List<CkModelIdVersionRange>
        {
            // System CK model (base model, updated via EnsureSystemCkModelAsync).
            // G-H2: "embedded or newer within the same major", not the exact version: with the engine's
            // downgrade guard a tenant may keep a newer model, which the upgrade service then keeps (INFO)
            // instead of warning on every setup that it is outside an exact [x.y.z] range. A higher installed
            // major stays outside the range on purpose: the upgrade service keeps it (never downgrades) and logs
            // a WARN, which matches the R-L4 rule (service too old: WARN, keep running).
            EmbeddedOrNewerSameMajor(SystemCkIds.CkModelId),
            // Identity and Notification CK models
            EmbeddedOrNewerSameMajor(SystemIdentityCkIds.CkModelId),
            EmbeddedOrNewerSameMajor(SystemNotificationCkIds.CkModelId)
        };

        logger.LogInformation(
            "Running CK model data migrations for tenant '{TenantId}' with {ModelCount} models",
            tenantContext.TenantId, ckModelIds.Count);

        var result = await ckModelUpgradeService.UpgradeModelsAsync(
            tenantContext.TenantId,
            ckModelIds,
            new CkMigrationOptions { ContinueOnError = false },
            previousSchemaVersions,
            CancellationToken.None);

        if (!result.Success)
        {
            var errorMessage = $"CK model migration failed for tenant '{tenantContext.TenantId}': {string.Join("; ", result.Errors)}";
            logger.LogError("{ErrorMessage}", errorMessage);
            throw new InvalidOperationException(errorMessage);
        }

        if (result.TotalEntitiesAffected > 0)
        {
            logger.LogInformation(
                "CK model data migrations completed for tenant '{TenantId}': {EntitiesAffected} entities affected",
                tenantContext.TenantId, result.TotalEntitiesAffected);
        }
    }

    /// <summary>
    ///     Inclusive lower bound of the blueprint stable-rtId range
    ///     (<c>System.Identity.Bootstrap-1.0.0</c> seed). First byte 0x66. Mirrors the constant
    ///     in <c>PreBlueprintCleanupMigration</c>; duplicated here so the defensive role-index
    ///     build does not take a dependency on the migration class purely for one comparison.
    /// </summary>
    internal static readonly OctoObjectId BlueprintRangeStart =
        new("660000000000000000000000");

    /// <summary>
    ///     Exclusive upper bound of the blueprint stable-rtId range. ObjectId comparison is
    ///     byte-by-byte.
    /// </summary>
    internal static readonly OctoObjectId BlueprintRangeEndExclusive =
        new("670000000000000000000000");

    internal static bool IsBlueprintRtId(OctoObjectId rtId)
        => rtId.CompareTo(BlueprintRangeStart) >= 0
           && rtId.CompareTo(BlueprintRangeEndExclusive) < 0;

    /// <summary>
    ///     Build a <c>name → rtId</c> dictionary that is tolerant of duplicate Role names.
    /// </summary>
    /// <remarks>
    ///     <para>
    ///         The unguarded <c>.ToDictionary(r =&gt; r.Name)</c> this replaces would crash with
    ///         <see cref="ArgumentException"/> on any duplicate, taking the entire host down
    ///         (test-2 2026-06-15 — pre-blueprint cleanup left <c>686a…cd</c> and
    ///         <c>660…05</c> both named <c>AdminPanelManagement</c>). Identity refused to start
    ///         and recovery required a backup restore.
    ///     </para>
    ///     <para>
    ///         Defensive build: group by name, prefer the blueprint-range rtId (the only one the
    ///         seed authored), and log a warning carrying every conflicting rtId so the data
    ///         drift stays visible. PR #94 fixes the upstream migration so duplicates don't form
    ///         in the first place; this safety net catches any future variant — operator-created
    ///         duplicates, blueprint-version bumps that collide with operator names, half-applied
    ///         restores.
    ///     </para>
    /// </remarks>
    internal static Dictionary<string, OctoObjectId> BuildRoleNameIndex(
        IEnumerable<RtRole> roles, string tenantId, ILogger logger)
    {
        var grouped = roles
            .Where(r => r.Name is { Length: > 0 })
            .GroupBy(r => r.Name!, StringComparer.Ordinal);

        var index = new Dictionary<string, OctoObjectId>(StringComparer.Ordinal);
        foreach (var group in grouped)
        {
            var entries = group.ToList();
            // Prefer the blueprint-range entry; fall back to the first by rtId for stable
            // selection across restarts when no blueprint entry exists yet.
            var blueprintEntries = entries.Where(r => IsBlueprintRtId(r.RtId)).ToList();
            var winner = blueprintEntries.Count > 0
                ? blueprintEntries.OrderBy(r => r.RtId).First()
                : entries.OrderBy(r => r.RtId).First();

            if (entries.Count > 1)
            {
                logger.LogWarning(
                    "Duplicate Role name '{RoleName}' in tenant '{TenantId}' — {Count} entries " +
                    "(rtIds: {RtIds}). Using rtId '{WinnerRtId}' for post-blueprint role restore; " +
                    "review whether the pre-blueprint cleanup left orphans.",
                    group.Key, tenantId, entries.Count,
                    string.Join(", ", entries.Select(r => r.RtId.ToString())),
                    winner.RtId);
            }

            index[group.Key] = winner.RtId;
        }

        return index;
    }
}