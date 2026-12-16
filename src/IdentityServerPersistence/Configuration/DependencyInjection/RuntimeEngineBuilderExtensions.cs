using Microsoft.Extensions.Configuration;
using IdentityServerPersistence.Configuration.DependencyInjection;
using IdentityServerPersistence.Configuration.Options;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.Services.ServiceAccountExchange;
using IdentityServerPersistence.Services.SourceTenantGrants;
using IdentityServerPersistence.Services.ScratchTenants;
using IdentityServerPersistence.Services.Admin;
using IdentityServerPersistence.Services.Login;
using IdentityServerPersistence.Services.SelfService;
using IdentityServerPersistence.SystemStores;
using IdentityServerPersistence.SystemStores.OpenIddict;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Meshmakers.Octo.Common.DistributionEventHub.Configuration;
using Meshmakers.Octo.Runtime.Contracts.Blueprints;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Configuration;
using Meshmakers.Octo.Runtime.Engine.Configuration.DependencyInjection;
using Meshmakers.Octo.Services.Infrastructure;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Microsoft.Extensions.Logging;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

// ReSharper disable once CheckNamespace
namespace Microsoft.Extensions.DependencyInjection;

public static class RuntimeEngineBuilderExtensions
{
    public static IRuntimeEngineBuilder AddOctoIdentityPersistence(
        this IRuntimeEngineBuilder builder,
        Action<OctoSystemConfiguration>? setupSystemConfigurationAction = null,
        Action<IdentityOptions>? setupAction = null, Action<IDistributionEventHubConfiguration>? configureDistributionEventHub = null)
    {
        if (setupSystemConfigurationAction != null)
        {
            builder.Services.Configure(setupSystemConfigurationAction);
        }

        // Adding dependent octo modules
        builder.Services.AddOctoServiceInfrastructure("IdentityService", configureDistributionEventHub);
        builder.AddMongoDbRuntimeRepository();

        // Persist blueprint installation + history rows in MongoDB (RtEntity_SystemBlueprintInstallation
        // and RtEntity_SystemBlueprintHistory). Without this the engine defaults to
        // InMemoryTenantBlueprintInstallations, which silently drops the rows on every restart —
        // engine logs still report "1 blueprints installed" but no MongoDB row lands, breaking
        // Studio's blueprint listing and idempotent re-apply detection. Mirrors what
        // CommunicationController / AiServices / AssetRepo / PlatformServices already register
        // in their respective Program.cs; Identity was the outlier.
        builder.AddMongoBlueprintSupport();

        // Add the construction kits as embedded repository
        builder.Services.AddCkModelSystemIdentityV3();

        // Phase 3 PR #3: Identity-specific blueprint variable provider. Replaces the engine's
        // default IBlueprintVariableProvider (which is TryAdded inside AddRuntimeEngine) with
        // a richer one that exposes octo.identity.authorityUrl and octo.identity.refineryStudioUrl
        // in addition to the standard octo.* variables. Must be a plain AddTransient (not Try*) so
        // it wins over the engine default; BlueprintService consumes the SINGULAR registration
        // and the last add wins.
        builder.Services.AddTransient<IBlueprintVariableProvider, IdentityBlueprintVariableProvider>();

        // Add services of Identity module
        builder.Services
            .AddScopedMultipleInterfaces<DefaultConfigurationCreatorService, IDefaultConfigurationCreatorService,
                IConfigurationService>();

        builder.Services.TryAddSingleton<IdentityServerPersistence.Services.FileRoles.IFilesModelProbe,
            IdentityServerPersistence.Services.FileRoles.CkCacheFilesModelProbe>();

        builder.Services.AddScoped<IOctoClientStore, ClientStore>();
        builder.Services.AddScoped<IOctoResourceStore, ResourceStore>();
        // AB#5193: resource-indicator (RFC 8707) lookup for the OpenIddict server handlers. The
        // other four OpenIddict stores are registered by OpenIddict itself via Replace*Store();
        // this one has no 7.x counterpart to replace, so it is wired here with its siblings.
        builder.Services.AddScoped<IOpenIddictResourceStore<RtApiResource>, OpenIddictResourceStore>();
        builder.Services.AddScoped<IOctoPersistentGrantStore, PersistentGrantStore>();
        builder.Services.AddScoped<IOctoIdentityProviderStore, IdentityProviderStore>();
        builder.Services.AddScoped<IExternalTenantUserMappingStore, ExternalTenantUserMappingStore>();
        builder.Services.AddScoped<IGroupStore, GroupStore>();
        builder.Services.AddScoped<IDataPermissionStore, DataPermissionStore>();
        builder.Services.AddScoped<ICrossTenantShadowUserChainResolver, CrossTenantShadowUserChainResolver>();
        builder.Services.AddScoped<ICrossTenantBindingVerifier, CrossTenantBindingVerifier>();
        builder.Services.AddScoped<IGroupRoleResolver, GroupRoleResolver>();
        builder.Services.AddScoped<IClientRoleStore, ClientRoleStore>();
        // AB#8339: the tenant registry, not a tenant's own OctoTenant identity providers, decides cross-tenant ancestry.
        // Staged by IdentityApiAuthorization:CrossTenantAncestry (Warn default / Enforce); hosts without configuration
        // (integration tests) get the default.
        builder.Services.AddOptions<CrossTenantAncestryOptions>().Configure<IServiceProvider>((options, sp) =>
            sp.GetService<IConfiguration>()?.GetSection(CrossTenantAncestryOptions.SectionName).Bind(options));
        builder.Services.AddScoped<ICrossTenantAncestryGuard, CrossTenantAncestryGuard>();
        // AB#8367: the login page offers only the OctoTenant providers the ancestry check lets through.
        builder.Services.AddScoped<IOctoTenantLoginProviders, OctoTenantLoginProviders>();
        builder.Services.AddScoped<ICrossTenantAuthenticationService, CrossTenantAuthenticationService>();
        // RFC 8693 exchange of a service-account token of T into a parent, sibling or child tenant U.
        builder.Services.AddScoped<IServiceAccountExchangeGate, ServiceAccountExchangeGate>();
        // AB#8341: exact source user lookup for sibling-tenant grants. The policy is the allow-list each source tenant
        // keeps (AB#8345, empty = nobody). The audit sink is a no-op here; the identity host registers the AB#8342 sink
        // that writes into the event logs of T and S. TryAdd so hosts (tests, the later stories) can register their own
        // implementation first.
        builder.Services.TryAddScoped<ISourceTenantGrantPolicy, AllowListSourceTenantGrantPolicy>();
        builder.Services.TryAddSingleton<ICrossTenantGrantPermissionStore, CrossTenantGrantPermissionStore>();
        // The persisted record of reductions of the user administrator set (sole-administrator exception).
        builder.Services.TryAddSingleton<IdentityServerPersistence.Services.AdministratorSetReductions.IAdministratorSetReductionStore,
            IdentityServerPersistence.Services.AdministratorSetReductions.AdministratorSetReductionStore>();
        builder.Services.TryAddSingleton<ISourceUserLookupAuditSink, NoOpSourceUserLookupAuditSink>();
        builder.Services.TryAddSingleton<ISourceUserLookupRateLimiter, SourceUserLookupRateLimiter>();
        builder.Services.AddScoped<ISourceUserLookupService, SourceUserLookupService>();
        // AB#8343: the gate of mapping create — registry ancestor or permitted by S, and the user exists in S.
        builder.Services.AddScoped<ISourceTenantGrantAdmission, SourceTenantGrantAdmission>();
        // AB#7804: verifies the second factor of a cross-tenant user against the SOURCE tenant (lockout included).
        builder.Services.AddScoped<ICrossTenantSecondFactorVerifier, CrossTenantSecondFactorVerifier>();
        builder.Services.AddScoped<ICrossTenantUserProvisioningService, CrossTenantUserProvisioningService>();
        // AB#6307: AllowedTenantsResolver caches the tenant registry and mapping lookups process-wide.
        builder.Services.AddMemoryCache();
        // AB#6393: the cached tenant registry (id -> registry entry) is shared by AllowedTenantsResolver and
        // CrossTenantAuthenticationService for lightweight repository access.
        builder.Services.AddScoped<ITenantRegistry, TenantRegistry>();
        // AB#8177: one broken tenant database (e.g. its MongoDB user is missing) must not slow every token request:
        // the per-request probes of other tenants' databases are bounded and circuit-broken per tenant, process-wide.
        // Configuration is optional (hosts of the integration tests register none): defaults apply without it.
        builder.Services.AddOptions<TenantProbeGuardOptions>().Configure<IServiceProvider>((options, sp) =>
            sp.GetService<IConfiguration>()?.GetSection(TenantProbeGuardOptions.SectionName).Bind(options));
        builder.Services.AddSingleton<ITenantProbeGuard, TenantProbeGuard>();
        builder.Services.AddScoped<IAllowedTenantsResolver, AllowedTenantsResolver>();
        builder.Services.AddScoped<IEmailDomainGroupRuleStore, EmailDomainGroupRuleStore>();
        builder.Services.AddScoped<ILoginGroupAssignmentService, LoginGroupAssignmentService>();
        // External role claims never add a user to a group with a refused role; the identity service registers the
        // platform-role rule, this fail-closed default refuses every built-in role.
        builder.Services
            .TryAddSingleton<IExternalClaimGroupRoleClassifier, BuiltInRoleExternalClaimClassifier>();
        // AB#5124: auto-provision the (EntraIdObjectId, oid) → user verified-identifier binding on
        // EntraID login, so the mesh adapter can resolve a Teams sender's AAD object id to this user.
        builder.Services
            .AddScoped<IEntraIdVerifiedIdentifierEnrollmentService, EntraIdVerifiedIdentifierEnrollmentService>();
        builder.Services.AddScoped<ITenantDiscoveryService, TenantDiscoveryService>();
        // AB#7044: tenant-topology endpoint; the per-scope snapshot lives in the shared IMemoryCache.
        builder.Services.AddScoped<ITenantTopologyService, TenantTopologyService>();
        // AB#7192: the creator grant of scratch tenants (TenantOwners for the creator's mirror), re-applied by the tenant
        // setup and by every mirror provisioning, and revoked for good when the group membership is removed.
        builder.Services.AddScoped<IScratchTenantGrantService, ScratchTenantGrantService>();
        builder.Services.AddScoped<IClientMirrorProvisioningService, ClientMirrorProvisioningService>();
        // AB#8019: one pass of the periodic mirror reconciliation (compensation for a failed best-effort mirror sync).
        builder.Services.AddScoped<IClientMirrorReconciliationJob, ClientMirrorReconciliationJob>();
        // AB#5026 delegation ("on-behalf-of"): the protocol-free policy behind OnBehalfOfProcessor.
        builder.Services.AddScoped<IDelegatedIdentityResolver, DelegatedIdentityResolver>();
        // AB#5114 impersonation: the MayActAs edge store and the protocol-free policy behind
        // ImpersonationProcessor (and the on-behalf-of requested_client_id extension).
        builder.Services.AddScoped<IClientImpersonationStore, ClientImpersonationStore>();
        builder.Services.AddScoped<IImpersonatedIdentityResolver, ImpersonatedIdentityResolver>();
        // AB#5122 verified external identifier directory: resolves a verified external identifier
        // (phone / e-mail / EntraID oid / cert fingerprint) to a user with two-dimension trust
        // (effective = min(enrollment, message)). The write side is the seam the sibling enrollment
        // WIs (AB#5123–5126) call.
        builder.Services.AddScoped<IVerifiedIdentifierResolver, VerifiedIdentifierResolver>();

        // AB#5125 admin-managed e-mail verified whitelist: a tenant admin binds an e-mail address to a
        // user (Source = Admin, EnrollmentTrust = Strong) through the AB#5122 directory. The
        // per-message DKIM/DMARC trust is evaluated on the mesh-adapter ingest side and capped by
        // min() at the verified-caller directory, so a whitelisted address never authorizes an
        // elevated operation on a spoofable (no-DKIM) mail.
        builder.Services.AddScoped<IAdminEmailBindingService, AdminEmailBindingService>();

        // AB#5123 self-service "My identities": the signed-in user manages their OWN strong channel
        // identifiers (phone via OTP, client certificate) with no admin in the loop, writing into the
        // AB#5122 directory with Source = SelfService. The OTP challenge is persisted (hashed, with an
        // expiry + attempt budget) in the existing per-user token store; delivery is abstracted behind
        // IOtpDeliveryChannel.
        builder.Services.TryAddSingleton(TimeProvider.System);
        builder.Services.AddScoped<IOtpChallengeStore, UserTokenOtpChallengeStore>();

        // AB#5134/AB#5154 Signal OTP delivery: SignalRestOtpDeliveryChannel delivers the phone OTP
        // over the same signal-cli-rest-api bridge the mesh adapter's SignalSender node uses, and
        // resolves the SENDER per tenant at send time (the number is tenant state, AB#5143/5145):
        // registered tenant SignalChannel entity → env-bound SignalBridgeOptions fallback → fail closed
        // with OtpDeliveryUnavailableException (AB#10683; the code never goes to a log line). Only in the
        // Development environment with the explicit SignalBridge:DevelopmentOtpOutboxPath opt-in the
        // DevelopmentOtpOutbox writes the code to a local file instead. Exactly ONE IOtpDeliveryChannel of
        // Kind=Signal is registered (the OTP service dispatches by Kind). SignalBridgeOptions is bound from the
        // "SignalBridge" config section in Program.cs (this engine-builder extension has no
        // IConfiguration; IOptions<> resolves to defaults — ApiUrl empty → tenant channel or fail closed —
        // when the section is absent). ISystemContext behind the resolver is a singleton, so the
        // whole chain is singleton-safe.
        builder.Services.AddHttpClient(SignalRestOtpDeliveryChannel.HttpClientName);
        builder.Services.AddSingleton<ITenantSignalChannelResolver, TenantSignalChannelResolver>();
        builder.Services.AddSingleton<DevelopmentOtpOutbox>();
        builder.Services.AddSingleton<IOtpDeliveryChannel, SignalRestOtpDeliveryChannel>();

        // AB#5135 e-mail OTP delivery: the Email-kind channel reuses identity's existing e-mail
        // transport (the distribution-event-hub seam the notification / password-reset e-mails publish
        // onto) — no new SMTP client. Exactly ONE IOtpDeliveryChannel of Kind=Email is registered so
        // the OTP service's Kind-dispatch resolves it unambiguously.
        builder.Services.AddSingleton<IOtpDeliveryChannel, NotificationEmailOtpDeliveryChannel>();

        builder.Services.AddScoped<ISelfServiceIdentifierService, SelfServiceIdentifierService>();

        // AB#5149 per-user outbound channel preference (binding-specific): self-service picks the
        // concrete verified binding the platform messages for system-initiated contact; the channel
        // kind is derived from the binding (PhoneNumber -> SIGNAL, EntraIdObjectId -> TEAMS).
        // Stored on RtUser.PreferredChannelBindingId and read by the mesh adapter's verified-caller
        // lookups.
        builder.Services.AddScoped<IPreferredChannelService, PreferredChannelService>();

        AddIdentity(builder.Services, setupAction);

        return builder;
    }

    private static void AddIdentity(IServiceCollection services, Action<IdentityOptions>? setupAction)
    {
        var builder = services
            .AddIdentity<RtUser, RtRole>(setupAction ?? null!)
            .AddRoleStore<OctoRoleStore>()
            .AddUserStore<OctoUserStore>()
            // AB#7854: atomic failure counting and reset (OctoUserManager overrides AccessFailedAsync).
            .AddUserManager<OctoUserManager>()
            .AddSignInManager<OctoSignInManager>()
            .AddRoleManager<RoleManager<RtRole>>()
            .AddDefaultTokenProviders()
            .AddErrorDescriber<OctoErrorDescriber>()
            // AB#5708: xt_ shadow users never get a local password, whichever endpoint tries to set one.
            .AddPasswordValidator<ShadowUserPasswordValidator>();

        // AB#7859: the periodic security-stamp revalidation rebuilds the session principal from the user; keep the
        // claims that describe the sign-in (amr=mfa, idp, sid), or 2FA users lose their evidence after 30 minutes.
        builder.Services.Configure<SecurityStampValidatorOptions>(options =>
            options.OnRefreshingPrincipal = SessionClaimPreservation.OnRefreshingPrincipalAsync);

        if (builder.RoleType != null)
        {
            builder.Services.AddScoped(
                typeof(IRoleStore<>).MakeGenericType(builder.RoleType), typeof(OctoRoleStore));
        }

        builder.Services.AddScoped(
            typeof(IUserStore<>).MakeGenericType(builder.UserType), typeof(OctoUserStore));

        // AB#5026: expose the user store's role facet as its own DI service. UserManager casts the
        // IUserStore<TUser> internally and never resolves IUserRoleStore<TUser> from DI, so this is
        // purely additive — it lets protocol-free services (IDelegatedIdentityResolver) read a user's
        // effective roles through the very store that stamps a login token's role claims, without
        // depending on the concrete OctoUserStore or on UserManager. The forwarding lambda keeps the
        // single scoped instance, so both facets share one tenant repository/session.
        builder.Services.AddScoped<IUserRoleStore<RtUser>>(
            sp => (IUserRoleStore<RtUser>)sp.GetRequiredService<IUserStore<RtUser>>());
    }
}