// ReSharper disable UnusedAutoPropertyAccessor.Global
// ReSharper disable AutoPropertyCanBeMadeGetOnly.Global

using Meshmakers.Octo.Communication.Contracts.DataTransferObjects;

namespace IdentityServerPersistence.Configuration.Options;

public class OctoIdentityServicesOptions
{
    public OctoIdentityServicesOptions()
    {
        AuthorityUrl = "https://localhost:5003";
        RefineryStudioUrl = "https://localhost:4200";
        BrokerHost = "localhost";
        EnableTokenCleanup = true;
        TokenCleanupInterval = 60 * 60; // default: once an hour
        ClientMirrorReconciliationInterval = 5 * 60; // AB#8019: default every 5 minutes
        AllowDisplayInIframe = false;
        CorsPolicyCacheSeconds = 60;
#if DEBUGL || DEBUG
        MinLogLevel = LogLevelDto.Trace;
#else
        MinLogLevel = LogLevelDto.Warn;
#endif
    }

    /// <summary>
    ///     Gets or sets the prefix for the OctoMesh installation instance.
    /// </summary>
    public string? InstancePrefix { get; set; }

    /// <summary>
    ///     Gets or sets the RabbitMq host name
    /// </summary>
    public string BrokerHost { get; set; }

    /// <summary>
    ///     Gets or sets the RabbitMq user
    /// </summary>
    public string? BrokerUser { get; set; }

    /// <summary>
    ///     Gets or sets the RabbitMq password
    /// </summary>
    public string? BrokerPassword { get; set; }

    /// <summary>
    /// Gets or sets the public URL of the Identity service.
    /// </summary>
    public string AuthorityUrl { get; set; }

    /// <summary>
    /// Gets or sets the path to the certificate file used for signing tokens.
    /// </summary>
    public string? KeyFilePath { get; set; }

    /// <summary>
    /// Gets or sets the password for the certificate file used for signing tokens.
    /// </summary>
    public string? KeyFilePassword { get; set; }

    /// <summary>
    ///     If true, a host service is started to check periodically for expired tokens in grant store
    /// </summary>
    public bool EnableTokenCleanup { get; set; }

    /// <summary>
    ///     The interval in seconds, expired tokens in grant store are checked to be deleted.
    /// </summary>
    public int TokenCleanupInterval { get; set; }

    /// <summary>
    ///     Interval in seconds of the client mirror reconciliation (AB#8019): every identity replica compares the mirrors
    ///     of <c>AutoProvisionInChildTenants</c> clients with their parent client and repairs differences, so a secret
    ///     removed (or added, rotated, expired) in the parent reaches every child tenant within about this time even when
    ///     the immediate sync after the change failed. Default 300; 0 or less switches the job off (only the
    ///     immediate sync and the start-up provisioning remain).
    /// </summary>
    public int ClientMirrorReconciliationInterval { get; set; }

    /// <summary>
    ///     Configure the SecurityHeaders so that displaying
    ///     Identity service in an iframe is allowed.
    /// </summary>
    public bool AllowDisplayInIframe { get; set; }

    /// <summary>
    ///     Lifetime in seconds of the cached Identity CORS policy (AB#5487). After this time the policy is rebuilt
    ///     from the client origins of all tenants, so a missed <c>CorsClientsUpdate</c> event (another pod, a client
    ///     written without event) or a removed origin heals on its own. A policy without any origin is never cached.
    ///     Default 60; a value of 0 or less disables the time-based expiry (event-driven invalidation only).
    /// </summary>
    public int CorsPolicyCacheSeconds { get; set; }

    /// <summary>
    /// Gets or sets the minimal log level to be logged
    /// </summary>
    public LogLevelDto MinLogLevel { get; set; }

    /// <summary>
    /// LEGACY/SEED-ONLY: former filesystem path for ASP.NET Data Protection keys.
    /// Keys are now always persisted in MongoDB (system tenant). When this path is set and
    /// contains key-*.xml files, they are imported once at first key-ring load so existing
    /// sessions survive the migration. Safe to remove after all environments have migrated.
    /// </summary>
    public string? DataProtectionKeysPath { get; set; }

    /// <summary>
    /// Gets or sets the public URL of the Data Refinery Studio SPA.
    /// Used to auto-provision the <c>octo-data-refinery-studio</c> OIDC client with correct
    /// redirect URIs, post-logout URIs, CORS origins, and front-channel logout URI.
    /// When null or empty, the Refinery Studio client is not auto-provisioned.
    /// </summary>
    public string? RefineryStudioUrl { get; set; }

    /// <summary>
    ///     AB#6062: client id of the AI service's own confidential client (its <c>AiMcpAuth:ClientId</c>), the only client
    ///     an edges-only identity-data request may name as the <c>MayActAs</c> actor of an agent client (scope
    ///     <c>octo_agent</c>). Read from identity's own configuration, never from the request. Default
    ///     <c>octo-ai-adapter</c>, the same default as MCP's <c>Mcp:AiServiceClientId</c>; empty refuses every edges-only
    ///     request. Configure via <c>OCTO_IDENTITY__AISERVICECLIENTID</c>.
    /// </summary>
    public string AiServiceClientId { get; set; } = "octo-ai-adapter";

    /// <summary>
    ///     Per-service public-URL overrides consumed by the blueprint apply pipeline. Keys are
    ///     the service slug (e.g. <c>"mcp"</c>); values are the explicit URL to surface as
    ///     <c>${octo.&lt;slug&gt;.publicUrl}</c> at blueprint apply time. Used in dev / Start-Octo
    ///     environments where services run natively on localhost with different ports and the
    ///     <c>${octo.scheme}://&lt;slug&gt;.${octo.domain}</c> composition pattern does not fit.
    /// </summary>
    /// <remarks>
    ///     <para>
    ///         Resolution order in <see cref="IdentityServerPersistence.Services.IdentityBlueprintVariableProvider"/>:
    ///         <list type="number">
    ///             <item>If this dictionary has an entry for the slug → use it verbatim.</item>
    ///             <item>Else if <c>octo.domain</c> is non-empty →
    ///                 <c>${octo.scheme}://&lt;slug&gt;.${octo.domain}</c>.</item>
    ///             <item>Else → empty string (the blueprint apply still succeeds; the OIDC
    ///                 failure at user login is the deliberate signal the operator forgot to
    ///                 set the URL — same pattern as <see cref="RefineryStudioUrl"/>).</item>
    ///         </list>
    ///     </para>
    ///     <para>
    ///         Configure via <c>OCTO_IDENTITY__SERVICEPUBLICURLOVERRIDES__MCP=https://localhost:5017</c>
    ///         in local dev. Cluster deployments leave it empty and rely on
    ///         <c>OCTO_BLUEPRINTS__DOMAIN</c> + the composition pattern.
    ///     </para>
    /// </remarks>
    public Dictionary<string, string> ServicePublicUrlOverrides { get; set; } =
        new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    ///     Named families of additional URI entries injected into blueprint-managed
    ///     <c>RtClient</c> URI lists at Identity startup via the <c>{{family.NAME}}</c>
    ///     placeholder in the <c>System.Identity.Bootstrap</c> seed (AB#4209 Step 2b).
    ///     Each placeholder expands to <em>all</em> entries under <paramref name="NAME"/>
    ///     (0..N) with <c>Source = "family:NAME"</c> on the resulting <c>ClientUriEntry</c>
    ///     records.
    /// </summary>
    /// <remarks>
    ///     <para>
    ///         Configure via repeated env vars, e.g.
    ///         <c>OCTO_IDENTITY__URIFAMILIES__LOCAL-DEV__0=http://localhost:4200/</c>,
    ///         <c>OCTO_IDENTITY__URIFAMILIES__LOCAL-DEV__1=http://localhost:5173/</c>.
    ///         Empty / unset families resolve to no entries — the seed placeholder is
    ///         dropped silently so production clusters that leave dev families unconfigured
    ///         stay clean.
    ///     </para>
    ///     <para>
    ///         Entries are stored verbatim. The resolver is intentionally dumb about list
    ///         semantics (redirect-URI vs. CORS-origin): the operator is responsible for
    ///         picking values that match the target list's format contract. When the same
    ///         family is referenced from lists with incompatible formats (e.g. a trailing
    ///         slash matters for redirect URIs but breaks CORS origins on some IdentityServer
    ///         versions), configure two families with different names.
    ///     </para>
    ///     <para>
    ///         Family entries are <em>ephemeral</em>: every blueprint re-apply regenerates
    ///         them from the current configuration. The Step 2a preservation pass explicitly
    ///         skips <c>Source: "family:*"</c> entries when capturing pre-apply state, so
    ///         removing a family member from env config and restarting is enough to drop
    ///         the URI from the DB — no manual cleanup needed.
    ///     </para>
    /// </remarks>
    public Dictionary<string, List<string>> UriFamilies { get; set; } =
        new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    ///     RFC 7591 Dynamic Client Registration (AB#4338). Lets spec-compliant interactive MCP
    ///     clients (e.g. Claude Code) self-register a public authorization-code+PKCE client instead
    ///     of relying on a pre-seeded client id. Opt-in per deployment (default OFF) and hard-gated
    ///     (loopback redirects, PKCE, no secret, fixed scopes, TTL, per-tenant cap, rate limit).
    /// </summary>
    public DynamicClientRegistrationOptions DynamicClientRegistration { get; set; } = new();

    /// <summary>
    ///     <c>GET /api/tenant-topology</c> (AB#7044): limits of the tenant-topology endpoint.
    /// </summary>
    public TenantTopologyOptions TenantTopology { get; set; } = new();

    /// <summary>
    ///     AB#7854: limits of the sign-in endpoints (password, LDAP, second factor, recovery code).
    /// </summary>
    public SignInRateLimitOptions SignInRateLimit { get; set; } = new();

    /// <summary>
    ///     AB#8341: limit of <c>POST ExternalTenantUserMappings/sourceUserLookup</c> per caller and target tenant.
    /// </summary>
    public SourceUserLookupRateLimitOptions SourceUserLookupRateLimit { get; set; } = new();

    /// <summary>
    ///     AB#8432: optimistic concurrency of <c>PUT CrossTenantGrantPermissions</c>.
    /// </summary>
    public CrossTenantGrantPermissionsOptions CrossTenantGrantPermissions { get; set; } = new();

    /// <summary>
    ///     AB#5530: encryption at rest of the ASP.NET Data Protection key ring (configuration section
    ///     <c>Identity:DataProtection</c>).
    /// </summary>
    public IdentityDataProtectionOptions DataProtection { get; set; } = new();
}

/// <summary>
///     Optimistic concurrency of the cross-tenant grant allow-list (<c>GET/PUT {tenant}/v1/CrossTenantGrantPermissions</c>,
///     AB#8432). <c>GET</c> and <c>PUT</c> always answer an <c>ETag</c>, and a <c>PUT</c> with <c>If-Match</c> is always
///     checked (stale: <c>412</c>, list unchanged).
/// </summary>
public class CrossTenantGrantPermissionsOptions
{
    /// <summary>
    ///     <c>Identity:CrossTenantGrantPermissions:RequireIfMatch</c> (env
    ///     <c>OCTO_IDENTITY__CROSSTENANTGRANTPERMISSIONS__REQUIREIFMATCH</c>). <c>true</c>: a <c>PUT</c> without
    ///     <c>If-Match</c> answers <c>428 Precondition Required</c>. <c>false</c> (default during the client rollout): a
    ///     <c>PUT</c> without <c>If-Match</c> replaces the list unconditionally, as before AB#8432, so clients that do
    ///     not send it yet (Refinery Studio AB#8430, octo-sdk before AB#8432) keep working. Switch it on once every client
    ///     sends <c>If-Match</c>; see <c>docs/CONCEPT-SIBLING-TENANT-GRANTS.md</c> §6.
    /// </summary>
    public bool RequireIfMatch { get; set; }
}

/// <summary>
///     Encryption at rest of the ASP.NET Data Protection key ring (AB#5530). The keys are wrapped with the
///     platform key ring <c>SecretEncryption</c> (<c>OCTO_SECRETENCRYPTION__KEYS__&lt;id&gt;</c>,
///     <c>OCTO_SECRETENCRYPTION__ACTIVEKEYID</c>); see <c>docs/rollout-identity-dataprotection-encryption.md</c>.
/// </summary>
public class IdentityDataProtectionOptions
{
    /// <summary>
    ///     <c>Identity:DataProtection:EncryptExistingKeys</c> (env
    ///     <c>OCTO_IDENTITY__DATAPROTECTION__ENCRYPTEXISTINGKEYS</c>), default <c>false</c>.
    ///     <list type="bullet">
    ///         <item><c>false</c> (release 1): stored keys are read as they are; new keys are written unencrypted while
    ///         the store already holds keys, so pods of the previous image keep reading them during a rolling update.
    ///         A store without any key (fresh installation) gets its keys encrypted.</item>
    ///         <item><c>true</c> (per cluster, once every pod runs an image with the decryptor): new keys are written
    ///         encrypted and a one-time, idempotent startup step rewrites every stored plain key encrypted (same key
    ///         id, same dates, same key material - nobody is logged out). Identity refuses to start when no
    ///         <c>SecretEncryption</c> key is configured.</item>
    ///     </list>
    ///     Switching back to <c>false</c> does not decrypt stored keys.
    /// </summary>
    public bool EncryptExistingKeys { get; set; }
}

/// <summary>
///     Rate limits of the interactive sign-in endpoints (AB#7854): <c>login</c>, <c>ldap-login</c>, <c>login-2fa</c>,
///     <c>login-2fa-email</c>, <c>send-2fa-email</c>, <c>login-recovery</c>. Environment variables:
///     <c>OCTO_IDENTITY__SIGNINRATELIMIT__ENABLED</c>, <c>…__PERMITSPERACCOUNTPERMINUTE</c>,
///     <c>…__CONCURRENTATTEMPTSPERACCOUNT</c>, <c>…__PERMITSPERCLIENTIPPERMINUTE</c>, <c>…__USEFORWARDEDFOR</c>.
/// </summary>
/// <remarks>
///     The limits are kept in memory per pod. They complement the lockout (5 failures, 5 minutes): the lockout is
///     counted on the user document, the limits stop bursts before they reach it.
/// </remarks>
public class SignInRateLimitOptions
{
    /// <summary>Switches the limits on (default). Off only for diagnosis.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    ///     Attempts per account (user name for password logins, the user for second-factor and recovery-code attempts)
    ///     in a sliding minute. Default 10.
    /// </summary>
    public int PermitsPerAccountPerMinute { get; set; } = 10;

    /// <summary>
    ///     Attempts of one account that may run at the same time. Default 1: parallel attempts are refused, so they cannot
    ///     all be evaluated before the lockout of the first ones is visible.
    /// </summary>
    public int ConcurrentAttemptsPerAccount { get; set; } = 1;

    /// <summary>Attempts per client address in a sliding minute, over all accounts and endpoints. Default 60.</summary>
    public int PermitsPerClientIpPerMinute { get; set; } = 60;

    /// <summary>
    ///     Take the client address from the right-most <c>X-Forwarded-For</c> entry (the one the ingress adds) instead of
    ///     the TCP peer, which behind the ingress is the ingress pod. Default <c>true</c>. Turn off only when the service
    ///     is reachable without a proxy that sets the header.
    /// </summary>
    public bool UseForwardedFor { get; set; } = true;
}

/// <summary>
///     Limit of the source user lookup (<c>POST ExternalTenantUserMappings/sourceUserLookup</c>, AB#8341) per caller
///     (subject, or client id of a service token) and target tenant: a sliding window, kept in memory per pod. Hits and
///     misses count alike. Environment variables: <c>OCTO_IDENTITY__SOURCEUSERLOOKUPRATELIMIT__ENABLED</c>,
///     <c>…__PERMITLIMIT</c>, <c>…__WINDOW</c>.
/// </summary>
public class SourceUserLookupRateLimitOptions
{
    /// <summary>Switches the limit on (default). Off only for diagnosis.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Lookups per caller and target tenant within <see cref="Window" />. Default 20.</summary>
    public int PermitLimit { get; set; } = 20;

    /// <summary>Length of the sliding window. Default 10 minutes (<c>00:10:00</c>).</summary>
    public TimeSpan Window { get; set; } = TimeSpan.FromMinutes(10);
}

/// <summary>
///     Configuration of the tenant-topology endpoint (AB#7044). Environment variables:
///     <c>OCTO_IDENTITY__TENANTTOPOLOGY__RATELIMITPERMITSPERMINUTE</c>, <c>…__MAXNODES</c>.
/// </summary>
public class TenantTopologyOptions
{
    /// <summary>Per-subject sliding-window permit count per minute (default 60: an app asks once per session).</summary>
    public int RateLimitPermitsPerMinute { get; set; } = 60;

    /// <summary>
    ///     Upper bound of tenants walked below one scope. Reaching it fails closed (503) instead of
    ///     answering with a partial list.
    /// </summary>
    public int MaxNodes { get; set; } = 5000;
}

/// <summary>
///     Configuration for the hand-rolled RFC 7591 Dynamic Client Registration endpoint
///     (<c>POST /connect/register</c>). See <see cref="OctoIdentityServicesOptions.DynamicClientRegistration"/>.
/// </summary>
public class DynamicClientRegistrationOptions
{
    /// <summary>
    ///     Enabled by default so spec-compliant interactive MCP clients (Claude Code) work out of the
    ///     box. When set to false the <c>/connect/register</c> endpoint returns 404 and the
    ///     <c>registration_endpoint</c> is not advertised in discovery. Registration is open but hard
    ///     gated (loopback-only redirects, PKCE, public client, server-fixed scopes, per-IP rate limit,
    ///     per-tenant cap, TTL), and a registered client still requires a real user login to obtain a
    ///     token — so default-on is acceptable. Disable per deployment via
    ///     <c>OCTO_IDENTITY__DYNAMICCLIENTREGISTRATION__ENABLED=false</c>.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    ///     The exact scope set a dynamically-registered client is granted. Client-supplied scopes
    ///     are ignored — the server fixes them. Includes <c>offline_access</c> for silent refresh.
    /// </summary>
    public List<string> AllowedScopes { get; set; } =
        ["openid", "profile", "email", "role", "octo_api", "offline_access"];

    /// <summary>
    ///     Lifetime of a dynamically-registered client. The cleanup sweep erases dynamic clients
    ///     past this age (measured from registration).
    /// </summary>
    public int ClientTtlDays { get; set; } = 90;

    /// <summary>
    ///     Maximum number of live dynamically-registered clients per tenant. Registration is
    ///     refused once the cap is hit (dedupe of identical redirect sets keeps this low in practice).
    /// </summary>
    public int MaxClientsPerTenant { get; set; } = 100;

    /// <summary>
    ///     Per-IP sliding-window permit count per minute for the registration endpoint.
    /// </summary>
    public int RateLimitPermitsPerMinute { get; set; } = 5;
}