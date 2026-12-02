using IdentityServerPersistence.Configuration.Options;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace IdentityServerPersistence.Services.DynamicClientRegistration;

/// <inheritdoc />
public sealed class DynamicClientRegistrationService(
    ISystemContext systemContext,
    IClientMirrorProvisioningService mirrorProvisioning,
    IOptions<OctoIdentityServicesOptions> options,
    ILogger<DynamicClientRegistrationService> logger)
    : IDynamicClientRegistrationService
{
    /// <summary>
    ///     Client-id prefix of all dynamically-registered clients. Public so the authorize-time
    ///     default-scope middleware can recognize DCR clients without a store lookup. Deliberately
    ///     product-neutral ("dcr" = Dynamic Client Registration): the feature is a generic identity
    ///     capability — MCP clients (Claude Code) are merely its first consumer.
    /// </summary>
    public const string ClientIdPrefix = "octo-dcr-";

    private static readonly SemaphoreSlim RegistrationGate = new(1, 1);

    public async Task<DynamicClientRegistrationResult> RegisterAsync(
        DynamicClientRegistrationRequest request, CancellationToken cancellationToken = default)
    {
        var dcrOptions = options.Value.DynamicClientRegistration;
        if (!dcrOptions.Enabled)
        {
            return Disabled();
        }

        // --- Gate (Phase 3 refines the config knobs; the structural rules live here) ------------
        var redirectUris = request.RedirectUris ?? [];
        if (redirectUris.Count == 0)
        {
            return Invalid("invalid_redirect_uri", "At least one redirect_uri is required.");
        }

        foreach (var uri in redirectUris)
        {
            if (!LoopbackRedirectUri.IsLoopbackHttp(uri))
            {
                return Invalid("invalid_redirect_uri",
                    $"redirect_uri '{uri}' is not an allowed loopback http URI (127.0.0.1 / [::1] / localhost).");
            }
        }

        if (!string.IsNullOrEmpty(request.TokenEndpointAuthMethod) &&
            !string.Equals(request.TokenEndpointAuthMethod, "none", StringComparison.Ordinal))
        {
            return Invalid("invalid_client_metadata",
                "Only public clients are supported (token_endpoint_auth_method must be 'none').");
        }

        if (request.GrantTypes is { Count: > 0 } &&
            request.GrantTypes.Any(g => g is not ("authorization_code" or "refresh_token")))
        {
            return Invalid("invalid_client_metadata",
                "Only the authorization_code (+ refresh_token) grant is supported.");
        }

        // --- Persist into the system tenant (mirrored to all tenants below) ---------------------
        var systemTenantId = systemContext.TenantId;
        var repository = await systemContext.TryFindTenantRepositoryAsync(systemTenantId);
        if (repository == null)
        {
            logger.LogError("DCR: system tenant repository '{TenantId}' could not be resolved", systemTenantId);
            return Invalid("temporarily_unavailable", "Registration is temporarily unavailable.");
        }

        // Native clients pick a new loopback port per launch (RFC 8252 §7.3), so the port of a registered loopback
        // entry is not part of the identity of a registration: a request that differs only in that port reuses
        // the live client. Reuse follows the authorize check exactly, so a reused client accepts every requested URI.
        var requestedUris = new HashSet<string>(redirectUris, StringComparer.Ordinal);

        RtClient client;
        DynamicClientRegistrationOutcome outcome;
        await RegistrationGate.WaitAsync(cancellationToken);
        try
        {
            using var session = await repository.GetSessionAsync();
            session.StartTransaction();

            var now = DateTime.UtcNow;
            // Use decoded records for set matching so legacy redirect URI storage still deduplicates.
            var liveClients =
                await repository.GetRtEntitiesByTypeAsync<RtClient>(session, LiveClientsQuery(now));
            var duplicate = liveClients.Items.FirstOrDefault(c => IsEquivalentRegistration(c, requestedUris));
            if (duplicate != null)
            {
                client = duplicate;
                outcome = DynamicClientRegistrationOutcome.ReturnedExisting;
            }
            else
            {
                if (liveClients.TotalCount >= dcrOptions.MaxClientsPerTenant)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    await session.CommitTransactionAsync();
                    logger.LogWarning("DCR: per-tenant cap {Cap} reached; refusing registration",
                        dcrOptions.MaxClientsPerTenant);
                    return new DynamicClientRegistrationResult(DynamicClientRegistrationOutcome.CapExceeded, null,
                        new DynamicClientRegistrationError
                        {
                            Error = "access_denied",
                            ErrorDescription = "Dynamic client registration cap reached for this instance."
                        });
                }

                cancellationToken.ThrowIfCancellationRequested();
                client = BuildClient(request, redirectUris, dcrOptions, now);
                await repository.InsertOneRtEntityAsync(session, client);
                outcome = DynamicClientRegistrationOutcome.Created;
            }

            cancellationToken.ThrowIfCancellationRequested();
            await session.CommitTransactionAsync();
        }
        finally
        {
            RegistrationGate.Release();
        }

        // A retry can repair interrupted provisioning using the already persisted registration.
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            await mirrorProvisioning.ProvisionSingleClientAcrossTenantsAsync(
                systemTenantId, client.ClientId, cancellationToken);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            logger.LogError(ex, "DCR: mirroring of dynamic client '{ClientId}' into child tenants failed",
                client.ClientId);
        }

        cancellationToken.ThrowIfCancellationRequested();
        logger.LogInformation("DCR: client '{ClientId}' registration outcome {Outcome} (expires {Expiry:o})",
            client.ClientId, outcome, client.DynamicRegistrationExpiresAt);
        return new DynamicClientRegistrationResult(outcome, BuildResponse(client, dcrOptions), null);
    }

    private static RtEntityQueryOptions LiveClientsQuery(DateTime now)
    {
        // The resolver reads either fields or nested groups at each level.
        var query = RtEntityQueryOptions.Create();
        query.AddNestedFilter(FieldFilterCriteria.Create()
            .FieldFilter(nameof(RtClient.DynamicRegistration), FieldFilterOperator.Equals, true));
        query.AddNestedFilter(FieldFilterCriteria.Create(LogicalOperators.Or)
            .FieldIsNull(nameof(RtClient.DynamicRegistrationExpiresAt))
            .FieldFilter(nameof(RtClient.DynamicRegistrationExpiresAt), FieldFilterOperator.GreaterThan, now));
        return query;
    }

    private static RtClient BuildClient(DynamicClientRegistrationRequest request, List<string> redirectUris,
        DynamicClientRegistrationOptions dcrOptions, DateTime now)
    {
        var redirectList = new AttributeRecordValueList<RtClientUriEntryRecord>();
        foreach (var uri in redirectUris)
        {
            redirectList.Add(new RtClientUriEntryRecord { Uri = uri, Source = ClientUriSources.Dynamic });
        }

        return new RtClient
        {
            Enabled = true,
            ClientId = ClientIdPrefix + Guid.NewGuid().ToString("N"),
            ClientName = string.IsNullOrWhiteSpace(request.ClientName)
                ? "Dynamically registered MCP client"
                : request.ClientName,
            ProtocolType = "oidc",

            AllowedGrantTypes = new AttributeStringValueList(["authorization_code"]),
            RequirePkce = true,
            RequireClientSecret = false,
            AllowAccessTokensViaBrowser = false,
            AlwaysIncludeUserClaimsInIdToken = true,
            AccessTokenType = RtTokenTypeEnum.Jwt,
            RequireConsent = false,
            AllowOfflineAccess = true,

            RedirectUris = redirectList,
            // Scopes are server-fixed, never client-chosen.
            AllowedScopes = new AttributeStringValueList(dcrOptions.AllowedScopes.ToList()),

            // System-tenant client, mirrored into every tenant like the built-in MCP clients.
            AutoProvisionInChildTenants = true,
            DynamicRegistration = true,
            DynamicRegistrationExpiresAt = now.AddDays(dcrOptions.ClientTtlDays)
        };
    }

    private static DynamicClientRegistrationResponse BuildResponse(RtClient client,
        DynamicClientRegistrationOptions dcrOptions)
    {
        var issuedAt = client.DynamicRegistrationExpiresAt.HasValue
            ? new DateTimeOffset(
                    DateTime.SpecifyKind(client.DynamicRegistrationExpiresAt.Value.AddDays(-dcrOptions.ClientTtlDays),
                        DateTimeKind.Utc))
                .ToUnixTimeSeconds()
            : 0;

        return new DynamicClientRegistrationResponse
        {
            ClientId = client.ClientId,
            ClientIdIssuedAt = issuedAt,
            RedirectUris = RedirectUriSet(client).ToList(),
            GrantTypes = ["authorization_code", "refresh_token"],
            ResponseTypes = ["code"],
            TokenEndpointAuthMethod = "none",
            Scope = string.Join(' ', dcrOptions.AllowedScopes),
            ClientName = client.ClientName
        };
    }

    private static HashSet<string> RedirectUriSet(RtClient client)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        if (client.RedirectUris == null)
        {
            return set;
        }

        foreach (var entry in client.RedirectUris)
        {
            if (!string.IsNullOrEmpty(entry.Uri))
            {
                set.Add(entry.Uri);
            }
        }

        return set;
    }

    /// <summary>
    ///     True when every requested redirect URI is accepted by an entry of the client and every entry is requested.
    ///     An entry accepts a URI the way the authorize endpoint does: exactly, or, for an entry registration stored
    ///     (<see cref="ClientUriSources.Dynamic" />), on any loopback port.
    /// </summary>
    private static bool IsEquivalentRegistration(RtClient client, IReadOnlyCollection<string> requestedUris)
    {
        var entries = client.RedirectUris?.Where(e => !string.IsNullOrEmpty(e.Uri)).ToList() ?? [];
        return requestedUris.All(uri => entries.Any(entry => Accepts(entry, uri))) &&
               entries.All(entry => requestedUris.Any(uri => Accepts(entry, uri)));

        static bool Accepts(RtClientUriEntryRecord entry, string uri) =>
            string.Equals(entry.Uri, uri, StringComparison.Ordinal) ||
            (string.Equals(entry.Source, ClientUriSources.Dynamic, StringComparison.Ordinal) &&
             LoopbackRedirectUri.MatchesIgnoringPort(entry.Uri, uri));
    }

    private static DynamicClientRegistrationResult Disabled()
        => new(DynamicClientRegistrationOutcome.Disabled, null, null);

    private static DynamicClientRegistrationResult Invalid(string error, string description)
        => new(DynamicClientRegistrationOutcome.Invalid, null,
            new DynamicClientRegistrationError { Error = error, ErrorDescription = description });
}
