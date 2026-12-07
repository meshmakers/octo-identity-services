using IdentityServerPersistence;
using IdentityServerPersistence.Configuration.Options;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.Services.DynamicClientRegistration;
using IdentityServerPersistence.SystemStores.DataProtection;
using Meshmakers.Octo.Backend.Authentication.Consumers;
using Meshmakers.Octo.Backend.Authentication.DynamicAuth;
using Meshmakers.Octo.Backend.IdentityServices.Authorization;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.Backend.IdentityServices.Configuration;
using Meshmakers.Octo.Backend.IdentityServices.Mapping;
using Meshmakers.Octo.Backend.IdentityServices.Consumers;
using Meshmakers.Octo.Backend.IdentityServices.Cookies;
using Meshmakers.Octo.Backend.IdentityServices.Resources;
using Meshmakers.Octo.Backend.IdentityServices.Methods;
using Meshmakers.Octo.Backend.IdentityServices.Middleware;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict.Interaction;
using Meshmakers.Octo.Backend.IdentityServices.Services;
using OpenTelemetry.Metrics;
using IQrCodeService = Meshmakers.Octo.Backend.IdentityServices.Services.IQrCodeService;
using QrCodeService = Meshmakers.Octo.Backend.IdentityServices.Services.QrCodeService;
using Meshmakers.Octo.Communication.Contracts;
using Meshmakers.Octo.Communication.Contracts.DataTransferObjects;
using Meshmakers.Octo.Runtime.Contracts.Blueprints;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Configuration;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Extensions;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Commands;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Messages;
using Meshmakers.Octo.Services.Infrastructure;
using Meshmakers.Octo.Services.Infrastructure.Configuration;
using Meshmakers.Octo.Services.Infrastructure.CredentialGenerator;
using Meshmakers.Octo.Services.Infrastructure.Migrations;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Meshmakers.Octo.Services.Notifications.Generated.System.Notification.v2;
using Meshmakers.Octo.Services.Notifications.Services;
using Meshmakers.Octo.Services.Observability;
using Meshmakers.Octo.Services.Swagger.Configuration;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Logging;
using System.Threading.RateLimiting;
using Meshmakers.Octo.Backend.IdentityServices.Logging;
using NLog;
using NLog.Web;
using LogLevel = Microsoft.Extensions.Logging.LogLevel;

// NLog: Setup the logger first to catch all errors.
// RegisterSecretRedaction must come before the configuration is loaded: the JSON layout serializes
// message-template arguments by reflection (includeEventProperties), which would otherwise write the
// tokens and client secrets of OpenIddict messages in clear text (AB#5792).
var nLogFactory = LogManager.Setup().RegisterNLogWeb().RegisterSecretRedaction().LoadConfigurationFromFile("nlog.config").LogFactory;
var logger = nLogFactory.GetCurrentClassLogger();

try
{
    logger.Debug("init main");

    var builder = WebApplication.CreateBuilder(new WebApplicationOptions
    {
        Args = args,
        ContentRootPath = Directory.GetCurrentDirectory(),
        WebRootPath = "wwwroot",
    });

    // AB#8949: a host started with DisableUserSecrets (the integration test host) reads no user secrets. Removed here, before
    // anything is read while the services are registered; CreateBuilder added them in the Development environment.
    var userSecretsDisabled = UserSecretsConfiguration.IsDisabled(builder.Configuration);
    if (userSecretsDisabled)
    {
        UserSecretsConfiguration.RemoveFrom(builder.Configuration);
    }

    builder.AddObservability()
        .AddSystemContextHealthCheck();
    // AB#8019: the identity service's own meter (client mirror reconciliation). An unregistered meter drops every
    // measurement silently, so it is registered here, next to the platform-wide list of AddObservability.
    builder.Services.ConfigureOpenTelemetryMeterProvider(metrics =>
        metrics.AddMeter(IdentityServerPersistence.Services.ClientMirrorReconciliationMetrics.MeterName));

    // NLog: Setup NLog for Dependency injection
    builder.Logging.ClearProviders();
    builder.Logging.SetMinimumLevel(LogLevel.Trace);
    builder.Host.UseNLog();
    // AB#8008: masks credentials that outdated clients still send in request URLs (reset password query parameter,
    // stored secret value in the deprecated apiSecrets path) in every log line, including the ASP.NET request log.
    builder.Services.AddCredentialLogRedaction();

    // additional providers here needed.
    // allow environment variables to override values from other providers.
    builder.Configuration.AddEnvironmentVariables("OCTO_").AddCommandLine(args);
    if (!userSecretsDisabled)
    {
        builder.Configuration.AddUserSecrets(typeof(Program).Assembly, true);
    }


    builder.Services.AddOemServices(builder.Configuration);
    builder.Services.AddOctoNotification();
    builder.Services.AddScoped<IUserEmailInteractionService, UserEmailInteractionService>();
    builder.Services.AddScoped<IUserManagementService, UserManagementService>();
    builder.Services.AddScoped<IUserCredentialChangeService, UserCredentialChangeService>();
    // AB#8018: OctoUserManager revokes the user's tokens before every password write (and the helper above after it).
    builder.Services.AddScoped<IUserTokenRevocation, UserTokenRevocation>();
    builder.Services.AddScoped<IUserTwoFactorAdministrationService, UserTwoFactorAdministrationService>();
    builder.Services.AddScoped<IUserCreationService, UserCreationService>();
    // AB#7778: the one merge of a duplicate user, shared by REST and User.Merge-1.
    builder.Services.AddScoped<IUserMergeService, UserMergeService>();
    // AB#7899: administrator revokes all sessions and tokens of a user / of the shadow users of a tenant.
    builder.Services.AddScoped<IUserSessionRevocationService, UserSessionRevocationService>();
    builder.Services.AddScoped<IRoleChangeGuard, RoleChangeGuard>(); // AB#7914
    // Reduction record and audit of the sole-administrator self-grant exception.
    builder.Services.AddScoped<ISoleAdministratorRecords, SoleAdministratorRecords>();
    // AB#8564: platform roles = the roles of the embedded System.Identity.Bootstrap seed; other built-in roles are app roles.
    builder.Services.AddSingleton<BootstrapPlatformRoleCatalog>();
    builder.Services.AddSingleton<IPlatformRoleCatalog>(sp => sp.GetRequiredService<BootstrapPlatformRoleCatalog>());
    // External role claims never add a user to a group carrying a platform role (app and custom roles pass).
    builder.Services.Replace(ServiceDescriptor
        .Singleton<IdentityServerPersistence.Services.Login.IExternalClaimGroupRoleClassifier,
            PlatformRoleExternalClaimClassifier>());
    builder.Services.AddSingleton<DeclaredRolePolicy>(); // declared roles of the bus path
    builder.Services.AddScoped<IRoleChangeRefusals, RoleChangeRefusals>(); // AB#7927
    builder.Services.AddSingleton<IQrCodeService, QrCodeService>();
    builder.Services
        .AddSingletonMultipleInterfaces<IdentityConfigurationService, IIdentityConfigurationService,
            ITenantConfigurationService>();

    builder.Services.Configure<OctoIdentityServicesOptions>(options =>
        builder.Configuration.GetSection("Identity").Bind(options));
    builder.Services.Configure<OctoSystemConfiguration>(options =>
        builder.Configuration.GetSection("System").Bind(options));
    // AB#5134/AB#5154 signal-cli-rest-api bridge for the AB#5123 self-service phone OTP — the
    // LOCAL-DEV FALLBACK. Production tenants send from their Studio-activated SignalChannel entity
    // (resolved per tenant at send time, see AddOctoIdentityPersistence); these options are only
    // consulted when the tenant has no Registered channel, and when they are empty too the
    // send fails closed (AB#10683; SignalBridge:DevelopmentOtpOutboxPath is the Development-only opt-in
    // that writes the code to a local file, never to a log line). Configure local dev via
    // OCTO_SIGNALBRIDGE__APIURL / OCTO_SIGNALBRIDGE__NUMBER; cluster deployments no longer need
    // them.
    builder.Services.Configure<SignalBridgeOptions>(options =>
        builder.Configuration.GetSection(SignalBridgeOptions.SectionName).Bind(options));
    // Blueprint variable inputs (${octo.scheme}/${octo.domain}/${octo.environment}/...).
    // AddRuntimeEngine only registers the options — it does NOT bind them; without this
    // binding OCTO_BLUEPRINTS__* env vars are silently ignored, ${octo.mcp.publicUrl}
    // composes to an empty string, and the blueprint seeds a broken mcpApi ApiResource
    // Name ("/") plus relative MCP client URIs (seen live on test-2, AB#4338).
    builder.Services.Configure<OctoBlueprintVariablesOptions>(options =>
        builder.Configuration.GetSection(OctoBlueprintVariablesOptions.SectionName).Bind(options));

    // ASP.NET Data Protection: the key ring is persisted in MongoDB (system tenant) — ALWAYS ON,
    // shared by all pods. Identity:DataProtectionKeysPath is no longer a persistence target; if it
    // is set and contains legacy key-*.xml files (old chart still mounts the PVC), they are
    // imported ONCE by DataProtectionKeyStore so existing sessions survive the migration.
    // AB#5530: keys are encrypted at rest with the platform key ring (SecretEncryption), see
    // Identity:DataProtection:EncryptExistingKeys and docs/rollout-identity-dataprotection-encryption.md.
    builder.Services.AddOctoDataProtectionKeyRing();
    builder.Services.AddOctoTenantIdRouteConstraint();

    builder.Services.Configure<CookiePolicyOptions>(options =>
    {
        // This lambda determines whether user consent for non-essential cookies is needed for a given request.
        options.CheckConsentNeeded = _ => true;
        options.MinimumSameSitePolicy = SameSiteMode.None;
    });

    builder.Services.ConfigureOptions<ConfigureDistributionEventHubOptions>();

    builder.Services.AddRateLimiter(options =>
    {
        options.AddPolicy("tenant-discovery", httpContext =>
            RateLimitPartition.GetSlidingWindowLimiter(
                httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new SlidingWindowRateLimiterOptions
                {
                    PermitLimit = 5,
                    Window = TimeSpan.FromMinutes(1),
                    SegmentsPerWindow = 2,
                    QueueLimit = 0
                }));
        // RFC 7591 Dynamic Client Registration (AB#4338): per-IP throttle on /connect/register.
        options.AddPolicy("dcr", httpContext =>
        {
            var permit = httpContext.RequestServices
                .GetRequiredService<IOptions<OctoIdentityServicesOptions>>()
                .Value.DynamicClientRegistration.RateLimitPermitsPerMinute;
            return RateLimitPartition.GetSlidingWindowLimiter(
                httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new SlidingWindowRateLimiterOptions
                {
                    PermitLimit = permit,
                    Window = TimeSpan.FromMinutes(1),
                    SegmentsPerWindow = 2,
                    QueueLimit = 0
                });
        });
        options.OnRejected = async (context, _) =>
        {
            context.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
            await context.HttpContext.Response.WriteAsync("Too many requests. Please try again later.");
        };
    });


    // RFC 7591 Dynamic Client Registration for interactive MCP clients (AB#4338).
    builder.Services.AddScoped<IDynamicClientRegistrationService, DynamicClientRegistrationService>();
    builder.Services.AddTransient<ICredentialGenerator, CredentialGenerator>();

    builder.Services.AddDynamicAuthentication()
        .AddGoogle()
        .AddFacebook()
        .AddMicrosoft()
        .AddAzureEntraId()
        .AddOpenLdapAuthentication()
        .AddMicrosoftAdAuthentication();

    builder.Services.AddCors();

    // AB#7044: per-subject throttle of GET /api/tenant-topology (asked by the controller after authentication).
    builder.Services.AddSingleton<ITenantTopologyRateLimiter, TenantTopologyRateLimiter>();
    // AB#7861: single use of the cross-tenant two-factor challenge cookie.
    builder.Services.AddSingleton<ICrossTenantChallengeReplayGuard, CrossTenantChallengeReplayGuard>();

    // AB#7854: per-account / per-client limits of the sign-in endpoints (asked by AuthApiController, which knows the account).
    builder.Services.AddSingleton<ISignInRateLimiter, SignInRateLimiter>();

    // AB#5032: lets an operator narrow the client-credentials exemption of
    // UseOctoTenantAuthorization() per environment (OCTO_TENANTAUTHORIZATION__…). The defaults
    // reproduce the previous behaviour and only add the audit log.
    // AB#9017: since identity labels validated bearer identities "Bearer" (ConfigureJwtBearerOptions), this middleware
    // really runs on identity's own API, with the library defaults (Enforce for user and service tokens). An operator can
    // fall back to OCTO_TENANTAUTHORIZATION__USERTOKENENFORCEMENT / __SERVICETOKENENFORCEMENT=LogOnly per environment.
    builder.Services.AddOctoTenantAuthorization(builder.Configuration);

    // Service-managed Identity tenant seed: the single source of truth for Roles, OIDC
    // Identity Resources, API Scopes / Resources, OAuth Clients and the TenantOwners group.
    // Auto-applied by DefaultConfigurationCreatorService on every tenant setup and lifecycle
    // refresh — operators bump the embedded blueprint version to roll forward.
    builder.Services.AddBlueprintSystemIdentityBootstrapV1();

    // CK methods hosted by the identity service (AB#5672). Handlers of methods with a password or secret are only offered on
    // the bus with Methods:Identity:EnablePasswordMethods=true (default false, production gate of 2026-10-23). With the switch
    // off, the ones a REST facade calls (User.CreateUser, User.ResetPassword) are registered local only (AB#8413).
    var identityMethodOptions = IdentityMethodHost.ReadOptions(builder.Configuration);
    var identityMethodHandlers = IdentityMethodHost.SelectHandlers(identityMethodOptions);
    var identityLocalOnlyHandlers = IdentityMethodHost.SelectLocalOnlyHandlers(identityMethodOptions);
    logger.Info("CK method handlers: {0} of {1} on the bus, {2} local only (EnablePasswordMethods={3})",
        identityMethodHandlers.Count, IdentityMethodHost.Handlers.Count, identityLocalOnlyHandlers.Count,
        identityMethodOptions.EnablePasswordMethods);

    builder.Services.AddRuntimeEngine()
        .AddOctoIdentityPersistence(configureDistributionEventHub: c =>
        {
            if (identityMethodHandlers.Count > 0)
            {
                c.AddCkMethodHandlerDiscovery();
            }

            // AB#8412: the dispatcher of the REST facades (registered by AddIdentityCkMethodHost) keeps its registry here.
            c.AddCkMethodHandlerRegistryFeed();

            c.AddBroadcastEventConsumer<IdentityProviderUpdateConsumer, IdentityProviderUpdate>();
            c.AddBroadcastEventConsumer<IdentityCorsClientsUpdateConsumer, CorsClientsUpdate>();
            c.AddBroadcastEventConsumer<IdentityTenantManagementConsumer, PreDeleteTenant>();

            // AB#6910: shared over all replicas (each command processed once); see IdentityCommandConsumers for
            // why the consumer is safe under competing consumers and why MigratesLegacyCommand is set.
            c.AddIdentityCommandConsumers();
        });

    // After AddOctoIdentityPersistence: replaces the tenant resolver that AddOctoServiceInfrastructure registers.
    builder.Services.AddIdentityCkMethodHost(identityMethodHandlers, identityLocalOnlyHandlers);

    // Register Identity-specific CORS policy provider AFTER AddOctoIdentityPersistence,
    // which internally calls AddOctoServiceInfrastructure and registers its own ICorsPolicyProvider.
    // The last registration wins in DI, so this must come after.
    builder.Services.AddSingleton<IdentityCorsPolicyProvider>();
    builder.Services.AddSingleton<ICorsPolicyProvider>(sp => sp.GetRequiredService<IdentityCorsPolicyProvider>());

    // OpenIddict OAuth2/OIDC server (AB#4989/AB#4990). Protocol configuration, custom
    // CK/MongoDB stores and the token shaping that preserves the pre-migration wire format live
    // in OpenIddictConfiguration; principals are built by the passthrough controllers under
    // Controllers/Protocol.
    builder.AddOctoOpenIddict();

    // Claims parity layer for OpenIddict-issued tokens (tenant claims, effective client roles,
    // audience resolution) + interaction facade for the SPA API controllers.
    builder.Services.AddScoped<IOctoTokenClaimsService, OctoTokenClaimsService>();
    builder.Services.AddScoped<TenantExchangeProcessor>();
    builder.Services.AddScoped<OnBehalfOfProcessor>();
    // AB#9017: token exchange, on-behalf-of and the redemption of refresh tokens, codes and device codes refuse a
    // subject token or grant of an earlier tenant with the same id. The check, its cached reader, the option
    // TenantAuthorization:TenantGenerationEnforcement and the metric come from octo-common-services (AB#8999);
    // AddOctoTenantGenerationCheck is idempotent (AddOctoServiceInfrastructure registers it too).
    builder.Services.AddOctoTenantGenerationCheck();
    builder.Services.AddSingleton<IGrantTenantGenerationGuard, GrantTenantGenerationGuard>();
    builder.Services.AddScoped<ImpersonationProcessor>();
    builder.Services.AddScoped<ClientCredentialsTenantProcessor>();
    builder.Services.AddScoped<IIdentityAuditService, IdentityAuditService>();
    // AB#8342: cross-tenant grant audit events in T and S; replaces the no-op lookup audit hook of AB#8341.
    builder.Services.AddScoped<Meshmakers.Octo.Backend.IdentityServices.CrossTenantAudit.ICrossTenantGrantAuditRecorder,
        Meshmakers.Octo.Backend.IdentityServices.CrossTenantAudit.CrossTenantGrantAuditRecorder>();
    builder.Services.AddScoped<IdentityServerPersistence.Services.SourceTenantGrants.ISourceUserLookupAuditSink,
        Meshmakers.Octo.Backend.IdentityServices.CrossTenantAudit.SourceUserLookupAuditSink>();

    // Mirror secret telemetry (AB#5065): records WHICH secret a mirrored client authenticated with —
    // the copy inherited from its parent tenant, or the one that belongs to that mirror alone. The
    // inherited copy cannot be removed (step 4 of docs/CONCEPT-PER-TENANT-MIRROR-SECRETS.md) before
    // it is known that nobody uses it. Consumed by OctoApplicationManager, which is the only place
    // that knows which stored record a presented credential matched.
    builder.Services.AddScoped<IMirrorSecretUsageTelemetry, MirrorSecretUsageTelemetry>();
    builder.Services.AddScoped<IOctoInteractionService, OctoInteractionService>();

    // Server-side sessions (AB#4994): the application cookie carries only a session key, the
    // data-protected ticket lives per tenant in MongoDB (OctoTicketStore).
    builder.Services.AddSingleton<OctoTicketStore>();

    // Scope auth cookies per tenant to prevent cross-tenant session leakage:
    // the Identity.Application cookie gets a .{tenantId} suffix.
    var tenantCookieManager = new TenantCookieManager();
    builder.Services.ConfigureApplicationCookie(o =>
    {
        o.CookieManager = tenantCookieManager;
        // AB#7959: explicit, not the framework default. The device verification POST carries
        // [IgnoreAntiforgeryToken] and relies on this cookie not being sent on cross-site POSTs; the
        // CookiePolicy's MinimumSameSitePolicy = None would not lower it, but nothing may depend on that.
        // Only the session-check cookie (SessionCheckCookie) stays SameSite=None for the OIDC iframe.
        o.Cookie.SameSite = SameSiteMode.Lax;
        o.SlidingExpiration = true;
        // With server-side sessions this bounds BOTH the cookie and the session record.
        // Explicit (was: 14-day framework default) — sliding, so active users stay signed in.
        o.ExpireTimeSpan = TimeSpan.FromDays(7);
    });
    builder.Services.AddOptions<CookieAuthenticationOptions>(IdentityConstants.ApplicationScheme)
        .Configure<OctoTicketStore>((options, ticketStore) => options.SessionStore = ticketStore);

    // Service that periodically cleans up expired sessions, OAuth tokens and legacy grants
    builder.Services.AddSingleton<IHostedService, TokenCleanupHostService>();

    // AB#8019: periodic reconciliation of client mirrors (compensation for a failed best-effort mirror sync).
    builder.Services.AddHostedService<ClientMirrorReconciliationHostService>();

    // Add the extra configuration;
    builder.Services.ConfigureOptions<ConfigureOctoOpenApiOptions>();

    builder.Services.TryAddEnumerable(ServiceDescriptor
        .Singleton<IPostConfigureOptions<JwtBearerOptions>, JwtBearerPostConfigureOptions>());
    builder.Services.ConfigureOptions<ConfigureJwtBearerOptions>();

    builder.Services.AddAuthentication()
        .AddJwtBearer(jwt => { jwt.Audience = CommonConstants.OctoApi; });

    // AB#5859: the tenant REST API requires a tenant role on top of the scope for every
    // administration endpoint (same rule as the GraphQL IdentityAdministrationPolicy).
    // OCTO_IDENTITYAPIAUTHORIZATION__ROLEENFORCEMENT=Warn only logs missing roles (transition).
    builder.Services.Configure<IdentityApiAuthorizationOptions>(options =>
        builder.Configuration.GetSection(IdentityApiAuthorizationOptions.SectionName).Bind(options));
    // AB#8165: the admin role migration mode lives in the same section (Off / DryRun / Apply).
    builder.Services.Configure<IdentityServerPersistence.Services.AdminRoleMigration.AdminRoleMigrationOptions>(options =>
        builder.Configuration.GetSection(
            IdentityServerPersistence.Services.AdminRoleMigration.AdminRoleMigrationOptions.SectionName).Bind(options));
    // AB#8305: cleanup of rights-less xt_ shadow users, same section (Off / DryRun / Apply), runs once per start.
    builder.Services.Configure<IdentityServerPersistence.Services.ShadowUserCleanup.ShadowUserCleanupOptions>(options =>
        builder.Configuration.GetSection(
            IdentityServerPersistence.Services.ShadowUserCleanup.ShadowUserCleanupOptions.SectionName).Bind(options));
    builder.Services.AddScoped<IdentityServerPersistence.Services.ShadowUserCleanup.IShadowUserCleanupJob,
        IdentityServerPersistence.Services.ShadowUserCleanup.ShadowUserCleanupJob>();
    builder.Services.AddHostedService<ShadowUserCleanupHostService>();
    builder.Services.AddSingleton<IAuthorizationHandler, IdentityApiRoleAuthorizationHandler>();
    // AB#5861: a missing role is answered 403 {"message": "...requires the role 'X'..."} (AB#5227 shape).
    builder.Services.Replace(ServiceDescriptor
        .Singleton<IAuthorizationMiddlewareResultHandler, IdentityApiForbiddenReasonResultHandler>());
    builder.Services.AddSingleton<IAuthorizationHandler, IdentityApiOwnTenantAuthorizationHandler>();
    builder.Services.AddAuthorization(options => options.AddIdentityApiPolicies());

    builder.Services.AddOctoApiVersioningAndDocumentation(options =>
    {
        options.Scopes = new Dictionary<string, string>
        {
            {
                CommonConstants.OctoApiFullAccess,
                IdentityTexts.Backend_IdentityServices_Api_FullAccess
            },
            {
                CommonConstants.OctoApiReadOnly,
                IdentityTexts.Backend_IdentityServices_Api_ReadOnlyAccess
            }
        };

        options.PolicyScopeMapping = new Dictionary<string, IEnumerable<string>>
        {
            {
                IdentityServiceConstants.IdentityApiReadOnlyPolicy,
                [CommonConstants.OctoApiFullAccess, CommonConstants.OctoApiReadOnly]
            },
            {
                IdentityServiceConstants.IdentityApiReadWritePolicy,
                [CommonConstants.OctoApiFullAccess]
            },
            {
                IdentityServiceConstants.IdentityUserAdministrationReadPolicy,
                [CommonConstants.OctoApiFullAccess, CommonConstants.OctoApiReadOnly]
            },
            {
                IdentityServiceConstants.IdentityUserAdministrationWritePolicy,
                [CommonConstants.OctoApiFullAccess]
            },
            {
                IdentityServiceConstants.IdentityTenantAdministrationReadPolicy,
                [CommonConstants.OctoApiFullAccess, CommonConstants.OctoApiReadOnly]
            },
            {
                IdentityServiceConstants.IdentityTenantAdministrationWritePolicy,
                [CommonConstants.OctoApiFullAccess]
            },
            {
                IdentityServiceConstants.IdentityDirectoryReadPolicy,
                [CommonConstants.OctoApiFullAccess, CommonConstants.OctoApiReadOnly]
            },
            {
                IdentityServiceConstants.IdentityServiceAdministrationPolicy,
                [CommonConstants.OctoApiFullAccess]
            }
        };

        options.XmlDocDataTransferObjectAssemblies =
        [
            typeof(ClientDto).Assembly
        ];

        options.ApiTitle = IdentityTexts.IdentityService_ApiTitle;
        options.ApiDescription = IdentityTexts.IdentityService_ApiDescription;

        options.ClientId = CommonConstants.IdentityServicesSwaggerClientId;
        options.AppName = IdentityTexts.Backend_IdentityServices_UserSchema_Swagger_DisplayName;
    }).AddVersion();

    builder.Services.AddAntiforgery(o => o.SuppressXFrameOptionsHeader = true);

    // API Controllers only (no MVC views)
    builder.Services.AddControllers();

    builder.Services.AddSingleton<IdentityProviderDtoMapper>();

    // Migrations are in the IdentityServerPersistence assembly
    builder.Services.AddMigrations(typeof(IdentityServiceConstants).Assembly);


    var app = builder.Build();

    app.MapObservability();

    // Configure the HTTP request pipeline.
    if (app.Environment.IsDevelopment())
    {
        app.UseDeveloperExceptionPage();
        IdentityModelEventSource.ShowPII = true;
    }
    else
    {
        // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
        app.UseHsts();
    }

    // Because we are behind an ingress the tls connection is terminated at the ingress itself,
    // the cluster is itself secure, and so we reduce complexity by running http, but the discovery
    // documents should always show https.
    app.Use((context, next) =>
    {
        context.Request.Scheme = "https";
        return next();
    });

    app.UseCors();

    // Conversion of request query jwt token to cookie for switch from dashboard to hangfire ui dashboard
    app.UseOctoTenants();
    app.UseOctoCookieBasedAuthentication();

    app.UseHttpsRedirection();
    // index.html must never be cached, so a fresh ClientApp deploy is picked up immediately
    // instead of the browser serving a stale index that references old hashed bundles (AB#5135).
    // The hashed assets (styles-*.css / *-*.js) keep their default caching.
    var spaStaticFileOptions = new StaticFileOptions
    {
        OnPrepareResponse = ctx =>
        {
            if (string.Equals(ctx.File.Name, "index.html", StringComparison.OrdinalIgnoreCase))
            {
                ctx.Context.Response.Headers["Cache-Control"] = "no-store, no-cache, must-revalidate";
                ctx.Context.Response.Headers["Pragma"] = "no-cache";
            }
        }
    };
    app.UseStaticFiles(spaStaticFileOptions);
    app.UseCookiePolicy();

    app.UseOctoApiVersioningAndDocumentation();

    app.UseRouting();

    // After routing, re-resolve the tenant from the route parameter for v1 API requests.
    // The global TenantMiddleware runs before routing and defaults to the system tenant.
    // This middleware overrides that with the actual tenant from the route, so that scoped
    // services (e.g., OctoUserStore) receive the correct tenant repository.
    app.Use(async (context, next) =>
    {
        var tenantId = context.GetRouteValue(InfrastructureCommon.TenantIdRoute) as string;
        if (!string.IsNullOrWhiteSpace(tenantId))
        {
            var systemContext = context.RequestServices.GetRequiredService<ISystemContext>();
            var tenantRepository = await systemContext.TryFindTenantRepositoryAsync(tenantId);
            if (tenantRepository != null)
            {
                context.Items[InfrastructureCommon.TenantRepositoryName] = tenantRepository;
                context.Items[InfrastructureCommon.TenantIdName] = tenantRepository.TenantId;
            }
        }

        await next();
    });

    var supportedCultures = new[] { "en", "de" };
    var localizationOptions = new RequestLocalizationOptions().SetDefaultCulture(supportedCultures[0])
        .AddSupportedCultures(supportedCultures)
        .AddSupportedUICultures(supportedCultures);

    app.UseRequestLocalization(localizationOptions);

    app.UseRateLimiter();

    // The sequence of the add statements in the configure function is of importance.
    app.UseDcrDefaultScope();
    // AB#8177: an unreachable tenant database answers a clear 503 error instead of an unhandled 500. Outside the
    // tenant resolution on purpose: its tenant lookup reads from the database too.
    app.UseTokenEndpointDatabaseFailureHandling();
    app.UseOidcTenantResolution();
    app.UseAuthentication();
    app.UseAuthorization();
    app.UseOctoTenantAuthorization();

    // Map API controllers - MUST come before UseEndpoints middleware runs
    app.MapControllers();

    // RFC 7591 Dynamic Client Registration (AB#4338). Anonymous + rate-limited. Runs against the
    // system tenant (the default at this root, non-tenant-prefixed path); the registered client is
    // flagged for mirroring into every tenant so it resolves wherever the user authenticates via §9
    // email-first tenant-discovery. Returns 404 when DCR is disabled for the deployment.
    app.MapPost("/connect/register", async (
            HttpContext context,
            IDynamicClientRegistrationService dcrService,
            IOptions<OctoIdentityServicesOptions> idOptions) =>
        {
            if (!idOptions.Value.DynamicClientRegistration.Enabled)
            {
                return Results.NotFound();
            }

            DynamicClientRegistrationRequest? request;
            try
            {
                request = await context.Request.ReadFromJsonAsync<DynamicClientRegistrationRequest>(
                    context.RequestAborted);
            }
            catch (Exception)
            {
                return Results.Json(
                    new DynamicClientRegistrationError
                    {
                        Error = "invalid_client_metadata",
                        ErrorDescription = "Malformed registration request body."
                    }, statusCode: StatusCodes.Status400BadRequest);
            }

            if (request == null)
            {
                return Results.Json(
                    new DynamicClientRegistrationError
                    {
                        Error = "invalid_client_metadata",
                        ErrorDescription = "Empty registration request body."
                    }, statusCode: StatusCodes.Status400BadRequest);
            }

            var result = await dcrService.RegisterAsync(request, context.RequestAborted);
            return result.Outcome switch
            {
                DynamicClientRegistrationOutcome.Created =>
                    Results.Json(result.Response, statusCode: StatusCodes.Status201Created),
                DynamicClientRegistrationOutcome.ReturnedExisting =>
                    Results.Json(result.Response, statusCode: StatusCodes.Status200OK),
                DynamicClientRegistrationOutcome.Invalid =>
                    Results.Json(result.Error, statusCode: StatusCodes.Status400BadRequest),
                DynamicClientRegistrationOutcome.CapExceeded =>
                    Results.Json(result.Error, statusCode: StatusCodes.Status403Forbidden),
                DynamicClientRegistrationOutcome.Disabled => Results.NotFound(),
                _ => Results.StatusCode(StatusCodes.Status500InternalServerError)
            };
        })
        .AllowAnonymous()
        .RequireRateLimiting("dcr");

    // Redirect root path to the system tenant's login page
    app.MapGet("/", (IOptions<OctoSystemConfiguration> systemConfig) =>
        Results.Redirect($"/{systemConfig.Value.SystemTenantId}/login"));

    // Serve pre-built Angular files from wwwroot for all environments (index.html no-store, see above)
    app.MapFallbackToFile("index.html", spaStaticFileOptions);

    // Initialisierung abfangen
    app.Lifetime.ApplicationStarted.Register(() =>
    {
        var eventRepository = app.Services.GetRequiredService<IEventRepository>();
        eventRepository.StoreSystemInformationEvent(RtEventSourcesEnum.IdentityService,
            "Identity Services started.");
    });

    app.Run();
}
catch (Exception ex)
{
    //NLog: catch setup errors
    logger.Error(ex, "Stopped program because of exception");
    throw;
}
finally
{
    // Ensure to flush and stop internal timers/threads before application-exit (Avoid segmentation fault on Linux)
    LogManager.Shutdown();
}