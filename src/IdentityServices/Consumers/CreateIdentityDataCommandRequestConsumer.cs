using IdentityServerPersistence.Services;
using IdentityServerPersistence.Services.PipelineServiceAccounts;
using Duende.IdentityModel;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using IdentityServerPersistence;
using IdentityServerPersistence.Configuration.Options;
using Meshmakers.Octo.Backend.IdentityServices.Services;
using Meshmakers.Octo.Common.DistributionEventHub.Consumers;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Commands;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Commands.Payloads;
using Microsoft.Extensions.Options;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace Meshmakers.Octo.Backend.IdentityServices.Consumers;

// ReSharper disable once ClassNeverInstantiated.Global
public class CreateIdentityDataCommandRequestConsumer(
    ILogger<CreateIdentityDataCommandRequestConsumer> logger,
    ISystemContext systemContext,
    IOptions<OctoIdentityServicesOptions> identityOptions,
    DeclaredRolePolicy declaredRolePolicy)
    : IDistributedConsumer<CreateIdentityDataCommandRequest>
{
    public async Task ConsumeAsync(IDistributedContext<CreateIdentityDataCommandRequest> context)
    {
        var message = context.Message;

        ITenantContext tenantContext = systemContext;
        if (message.TenantId != systemContext.TenantId)
        {
            tenantContext = await systemContext.GetChildTenantContextAsync(message.TenantId);
        }

        var tenantRepository = tenantContext.GetTenantRepository();

        // By name, "embedded version or newer" (CK v2 Phase 1 G-H2): with the engine's downgrade guard a tenant
        // may keep a NEWER System.Identity than this service embeds, and the former exact-version check answered
        // "no identity CK" for it. A higher major (R-L4): this service is too old for the tenant — WARN and
        // proceed against the installed model.
        var identityModel = await CkModelCompatibility.GetAsync(tenantContext, SystemIdentityCkIds.CkModelId);
        if (identityModel.IsNewerMajor)
        {
            logger.LogWarning("Creating identity data for tenant '{TenantId}' anyway: {Reason}", message.TenantId,
                CkModelCompatibility.TooOldMessage(message.TenantId, identityModel));
        }

        if (!identityModel.IsSatisfied)
        {
            // That means that the tenant is not configured to use an
            // own identity management. We do nothing in this case and return information to the producer
            await context.RespondAsync(new EnumCommandResponse<CreateIdentityDataResult>
            { Response = CreateIdentityDataResult.FailedTenantHasNoIdentityCk });
            return;
        }

        using var session = await tenantRepository.GetSessionAsync();
        try
        {
            session.StartTransaction();

            if (context.Message.ApiScopes != null)
            {
                foreach (var distApiScopeDto in context.Message.ApiScopes)
                {
                    await CreateApiScopeIfNotExistAsync(session, tenantRepository, distApiScopeDto);
                }
            }

            if (context.Message.ApiResources != null)
            {
                foreach (var distApiResourcesDto in context.Message.ApiResources)
                {
                    await CreateApiResourceIfNotExistAsync(session, tenantRepository, distApiResourcesDto);
                }
            }

            if (context.Message.Clients != null)
            {
                foreach (var distClientDto in context.Message.Clients)
                {
                    await CreateClientIfNotExistAsync(session, tenantRepository, distClientDto);
                }
            }

            await session.CommitTransactionAsync();

            // The work above only covers the *caller's* identity data (its API scopes, resources and
            // clients). The tenant's own default configuration — roles, groups, TenantOwners — is seeded by
            // this service's SetupTenantAsync via the System.Identity.Bootstrap blueprint, which runs on a
            // completely different trigger and can fail independently. Reporting Success regardless made
            // the caller mark the tenant fully provisioned while it had no roles at all, so no administrator
            // could ever be provisioned (AB#4690). Report the difference instead of hiding it.
            var seeded = await HasIdentityDataSeedAsync(tenantRepository);
            if (!seeded)
            {
                logger.LogWarning(
                    "Identity data for tenant '{TenantId}' was created, but the tenant has no roles yet — " +
                    "its identity default configuration is not seeded. Reporting seed-pending so the caller retries.",
                    message.TenantId);
            }

            await context.RespondAsync(new EnumCommandResponse<CreateIdentityDataResult>
            {
                Response = seeded
                    ? CreateIdentityDataResult.Success
                    : CreateIdentityDataResult.SuccessIdentityDataSeedPending
            });
        }
        catch (Exception e)
        {
            logger.LogError(e, "Error while creating identity data");
            throw;
        }
    }

    /// <summary>
    /// True when the tenant's identity default configuration has been seeded. Roles are the discriminator:
    /// they are what <c>ProvisionCurrentUser</c> needs and the first thing the
    /// <c>System.Identity.Bootstrap</c> blueprint installs, so "no roles" is exactly the half-provisioned
    /// state we must not report as success (AB#4690).
    /// </summary>
    private static async Task<bool> HasIdentityDataSeedAsync(ITenantRepository tenantRepository)
    {
        using var session = await tenantRepository.GetSessionAsync();
        var roles = await tenantRepository.GetRtEntitiesByTypeAsync<RtRole>(session,
            RtEntityQueryOptions.Create(), take: 1);
        return roles.Items.Any();
    }

    private static async Task CreateApiScopeIfNotExistAsync(IOctoSession session, ITenantRepository tenantRepository,
        DistApiScopeDto distApiScopeDto)
    {
        var queryOptions = RtEntityQueryOptions.Create()
            .FieldFilter(nameof(RtApiScope.Name), FieldFilterOperator.Equals, distApiScopeDto.Name);

        var result = await tenantRepository.GetRtEntitiesByTypeAsync<RtApiScope>(session, queryOptions);
        if (!result.Items.Any())
        {
            var rtApiScope = new RtApiScope
            {
                Name = distApiScopeDto.Name,
                DisplayName = distApiScopeDto.DisplayName,
                Enabled = true
            };
            await tenantRepository.InsertOneRtEntityAsync(session, rtApiScope);
        }
    }

    private static async Task CreateApiResourceIfNotExistAsync(IOctoSession session, ITenantRepository tenantRepository,
        DistApiResourcesDto distApiResourcesDto)
    {
        var queryOptions = RtEntityQueryOptions.Create()
            .FieldFilter(nameof(RtApiResource.Name), FieldFilterOperator.Equals, distApiResourcesDto.Name);

        var result = await tenantRepository.GetRtEntitiesByTypeAsync<RtApiResource>(session, queryOptions);
        if (!result.Items.Any())
        {
            var rtApiResource = new RtApiResource
            {
                Name = distApiResourcesDto.Name,
                DisplayName = distApiResourcesDto.DisplayName,
                Description = distApiResourcesDto.Description,
                Enabled = true,
                Scopes = new AttributeStringValueList(distApiResourcesDto.Scopes.ToList())
            };
            await tenantRepository.InsertOneRtEntityAsync(session, rtApiResource);
        }
    }

    /// <summary>
    ///     True when a <see cref="DistClientDto" /> is an <b>edges-only</b> request for an agent client: the
    ///     request asks for the agent scope (<c>octo_agent</c>), or the client it names already exists with that scope. Agent
    ///     clients are owned by their blueprint (System.Ai.Builder seeds <c>system-ai-builder-agent</c>), so such a request
    ///     never creates, replaces or changes the client (name, description, scopes, grant types, secrets and roles stay the
    ///     blueprint's); it only adds the <c>MayActAs</c> edge from the configured actor (<see cref="EnsureAgentActorEdgeAsync" />).
    ///     No producer creates agent clients over the bus.
    /// </summary>
    internal static bool IsAgentClient(DistClientDto distClientDto, RtClient? existingClient) =>
        distClientDto.AllowedScopes?.Contains(AgentExchangeConstants.AgentScope) == true ||
        existingClient?.AllowedScopes?.Contains(AgentExchangeConstants.AgentScope) == true;

    private async Task CreateClientIfNotExistAsync(IOctoSession session, ITenantRepository tenantRepository,
        DistClientDto distClientDto)
    {
        if (IsAgentClient(distClientDto, await FindClientAsync(session, tenantRepository, distClientDto.ClientId)))
        {
            await EnsureAgentActorEdgeAsync(session, tenantRepository, distClientDto);
            return;
        }

        var queryOptions = RtEntityQueryOptions.Create()
            .FieldFilter(nameof(RtClient.ClientId), FieldFilterOperator.Equals, distClientDto.ClientId);

        var rtClient = new RtClient
        {
            Enabled = true,
            ClientId = distClientDto.ClientId,

            ClientName = distClientDto.ClientName,
            ClientUri = distClientDto.ClientUri,

            AllowedGrantTypes = new AttributeStringValueList(distClientDto.AllowedGrantTypes.ToList()),

            RequirePkce = true,
            // AB#5027: was hard-coded false. Still false for every producer that predates the
            // property, so nothing about the existing swagger/SPA clients changes; a
            // client_credentials service account sets it to true and ships a secret below.
            RequireClientSecret = distClientDto.RequireClientSecret,

            AccessTokenType = RtTokenTypeEnum.Jwt,
            AllowAccessTokensViaBrowser = true,
            AlwaysIncludeUserClaimsInIdToken = true,
            RequireConsent = distClientDto.RequireConsent,

            RedirectUris = WrapAsBaseSourcedUris(distClientDto.RedirectUris),
            PostLogoutRedirectUris = WrapAsBaseSourcedUris(distClientDto.PostLogoutRedirectUris),
            AllowedCorsOrigins = WrapAsBaseSourcedUris(distClientDto.AllowedCorsOrigins),
            AllowOfflineAccess = distClientDto.AllowOfflineAccess,
            AllowedScopes = new AttributeStringValueList(distClientDto.AllowedScopes.ToList()),

            // Single Logout (SLO) configuration
            FrontChannelLogoutUri = distClientDto.FrontChannelLogoutUri,
            FrontChannelLogoutSessionRequired = distClientDto.FrontChannelLogoutSessionRequired,
            BackChannelLogoutUri = distClientDto.BackChannelLogoutUri,
            BackChannelLogoutSessionRequired = distClientDto.BackChannelLogoutSessionRequired
        };

        var result = await tenantRepository.GetRtEntitiesByTypeAsync<RtClient>(session, queryOptions);
        var existingClient = result.Items.FirstOrDefault();

        // AB#5027 — client secret. The producer sends the PLAINTEXT; only the SHA-256 hash
        // (the legacy shared-secret convention OctoSecretHasher implements, identical to
        // ClientsController — a drift here silently makes every provisioned client
        // unauthenticatable) is ever stored; the plaintext is never logged, echoed or persisted.
        //
        // Order of preference is what makes a second provisioning run a no-op:
        //   * a plaintext arrived  -> (re-)issue: replace the secret list with its hash.
        //   * nothing arrived      -> PRESERVE whatever the existing client already has. Without
        //     this the wholesale ReplaceOneRtEntityByIdAsync below would silently drop a live
        //     secret on the next identity-data pass — harmless while no bus client had one,
        //     fatal now that a service account does.
        if (!string.IsNullOrWhiteSpace(distClientDto.ClientSecret))
        {
            rtClient.ClientSecrets = new AttributeRecordValueList<RtSecretRecord>
            {
                new() { Value = OctoSecretHasher.HashSecret(distClientDto.ClientSecret) }
            };
        }
        else if (existingClient != null)
        {
            rtClient.ClientSecrets = existingClient.ClientSecrets;
        }

        // A re-registration never drops the mirror settings an operator set (the replace below writes a fresh entity):
        // AutoProvisionInChildTenants and the mirror role allow-list MirrorRoleNames are kept, so the client's mirrors
        // stay maintained with the roles they had. Nor does it turn a disabled client back on: services re-register
        // their clients at every start, and a disable is how an administrator stops a client (the agent exchange
        // refuses the tokens of a disabled actor); only an administrator enables it again.
        rtClient.Enabled = existingClient?.Enabled ?? true;
        rtClient.AutoProvisionInChildTenants = existingClient?.AutoProvisionInChildTenants == true;
        if (existingClient != null)
        {
            rtClient.MirrorRoleNames = existingClient.MirrorRoleNames;
        }

        OctoObjectId clientRtId;
        if (existingClient == null)
        {
            await tenantRepository.InsertOneRtEntityAsync(session, rtClient);
            clientRtId = rtClient.RtId;
        }
        else
        {
            clientRtId = existingClient.RtId;
            // AB#8054: written with the version read in this transaction, so the replace advances rtVersion (a plain
            // replace does not) and the version checks of the other client writers - the client mirror reconciliation
            // among them - see it. A concurrent writer surfaces as RtVersionConflictException; the message is retried.
            await tenantRepository.ReplaceOneRtEntityByIdAsync(session, clientRtId, rtClient, existingClient.RtVersion);
        }

        await EnsureAssignedRolesAsync(session, tenantRepository, clientRtId, distClientDto);
        await EnsureMayActAsEdgesAsync(session, tenantRepository, clientRtId, distClientDto);
    }

    /// <summary>
    ///     Edges-only mode for an agent client (<see cref="IsAgentClient" />): the AI service asks for the edge from
    ///     its own client (the actor of the interactive runs) to the agent's client. Invariants: the client is never created,
    ///     replaced or changed; only one edge is added, from exactly one actor to exactly this client; the request may carry
    ///     nothing else (no roles, no secret); the actor must be the client identity's <b>own configuration</b> names
    ///     (<see cref="OctoIdentityServicesOptions.AiServiceClientId" />, never the request's choice), must exist in the
    ///     tenant, must be confidential (requires a secret and has one), must not be the agent itself and must not be an agent
    ///     client (scope <c>octo_agent</c>) - an agent never acts as another agent. The target is an agent client only when
    ///     the client <b>in identity's store</b> already holds the scope <c>octo_agent</c>; the request's own scopes never
    ///     decide it (Security Office, review of PR 350: otherwise a request claiming <c>octo_agent</c> for an existing
    ///     service account would give the AI service client a MayActAs edge to it). Anything else is refused with a warning
    ///     and changes nothing. Idempotent: an existing edge is left alone. A tenant without the agent client (blueprint not
    ///     installed) is skipped.
    /// </summary>
    private async Task EnsureAgentActorEdgeAsync(IOctoSession session, ITenantRepository tenantRepository,
        DistClientDto distClientDto)
    {
        var actors = distClientDto.MayActAsClientIds?
            .Where(id => !string.IsNullOrWhiteSpace(id)).Distinct(StringComparer.Ordinal).ToList() ?? [];
        if (actors.Count != 1 || distClientDto.AssignedRoleNames is { Length: > 0 } ||
            !string.IsNullOrWhiteSpace(distClientDto.ClientSecret))
        {
            logger.LogWarning(
                "Edges-only request for agent client '{ClientId}' in tenant '{TenantId}' refused: it must name exactly one actor and carry no roles or secret.",
                distClientDto.ClientId, tenantRepository.TenantId);
            return;
        }

        var actorClientId = actors[0];
        var allowedActor = identityOptions.Value.AiServiceClientId?.Trim();
        if (string.IsNullOrEmpty(allowedActor) || !string.Equals(actorClientId, allowedActor, StringComparison.Ordinal))
        {
            logger.LogWarning(
                "Edges-only request for agent client '{ClientId}' in tenant '{TenantId}' refused: actor '{ActorClientId}' is not the configured AI service client (Identity:AiServiceClientId).",
                distClientDto.ClientId, tenantRepository.TenantId, actorClientId);
            return;
        }

        var agent = await FindClientAsync(session, tenantRepository, distClientDto.ClientId);
        if (agent == null)
        {
            logger.LogInformation(
                "Agent client '{ClientId}' does not exist in tenant '{TenantId}' (blueprint not installed); no MayActAs edge added.",
                distClientDto.ClientId, tenantRepository.TenantId);
            return;
        }

        if (agent.AllowedScopes?.Contains(AgentExchangeConstants.AgentScope) != true)
        {
            logger.LogWarning(
                "Edges-only request for client '{ClientId}' in tenant '{TenantId}' refused: the stored client is no agent client (no scope octo_agent); the request's scopes never make it one.",
                distClientDto.ClientId, tenantRepository.TenantId);
            return;
        }

        var actor = string.Equals(actorClientId, distClientDto.ClientId, StringComparison.Ordinal)
            ? null
            : await FindClientAsync(session, tenantRepository, actorClientId);
        if (actor == null || actor.AllowedScopes?.Contains(AgentExchangeConstants.AgentScope) == true ||
            !actor.RequireClientSecret || actor.ClientSecrets == null || !actor.ClientSecrets.Any())
        {
            logger.LogWarning(
                "Edges-only request for agent client '{ClientId}' in tenant '{TenantId}' refused: actor '{ActorClientId}' is unknown, the agent itself, an agent client or not a confidential client.",
                distClientDto.ClientId, tenantRepository.TenantId, actorClientId);
            return;
        }

        var clientCkTypeId = RtEntityExtensions.GetRtCkTypeId<RtClient>();
        var actorEntityId = new RtEntityId(clientCkTypeId, actor.RtId);
        var agentEntityId = new RtEntityId(clientCkTypeId, agent.RtId);
        if (await tenantRepository.GetRtAssociationOrDefaultAsync(session, actorEntityId, agentEntityId,
                IdentityAssociationConstants.MayActAsId) != null)
        {
            return;
        }

        var operationResult = new OperationResult();
        await tenantRepository.ApplyChangesAsync(session,
            new List<AssociationUpdateInfo>
            {
                AssociationUpdateInfo.CreateInsert(actorEntityId, agentEntityId, IdentityAssociationConstants.MayActAsId)
            },
            operationResult);
        if (operationResult.HasErrors || operationResult.HasFatalErrors)
        {
            throw new InvalidOperationException(
                $"Failed to add the MayActAs edge '{actorClientId}' -> '{distClientDto.ClientId}' in tenant '{tenantRepository.TenantId}': " +
                string.Join("; ", operationResult.GetMessages()));
        }

        logger.LogInformation("Added the MayActAs edge '{ActorClientId}' -> agent client '{ClientId}' in tenant '{TenantId}'",
            actorClientId, distClientDto.ClientId, tenantRepository.TenantId);
    }

    private static async Task<RtClient?> FindClientAsync(IOctoSession session, ITenantRepository tenantRepository,
        string clientId)
    {
        var query = RtEntityQueryOptions.Create()
            .FieldFilter(nameof(RtClient.ClientId), FieldFilterOperator.Equals, clientId);
        var result = await tenantRepository.GetRtEntitiesByTypeAsync<RtClient>(session, query, take: 2);
        return result.Items.Count() == 1 ? result.Items.First() : null;
    }

    /// <summary>
    ///     AB#5114: materialises the <c>System.Identity/MayActAs</c> edges declared by
    ///     <see cref="DistClientDto.MayActAsClientIds" /> — for every named ACTOR client id that
    ///     resolves in the tenant, ensures the edge actor→<b>this</b> client. The edge is what the
    ///     impersonation grant and the on-behalf-of <c>requested_client_id</c> extension authorize
    ///     against, so this is the bus-side half of secretless pipeline service accounts: the
    ///     Communication Controller declares "this adapter may act as this SA" on the same message
    ///     that provisions the SA.
    ///     <para>
    ///     Additive and idempotent, exactly like the pre-AB#5111 role semantics — deliberately NOT
    ///     the declarative sync <see cref="EnsureAssignedRolesAsync" /> applies to prefixed
    ///     clients: an edge is an authorization another producer or an operator may legitimately
    ///     have granted, and v1 has no safe signal to distinguish "not mine" from "revoked".
    ///     Existing edges are left alone, edges to actors not in the list are never removed, and
    ///     an unknown actor client id is skipped with a warning rather than failing the whole
    ///     identity-data setup — the actor's client may simply arrive on a later provisioning pass
    ///     (seed ordering), mirroring the unresolvable-role handling. A <c>null</c> list (every
    ///     pre-AB#5114 producer) changes nothing.
    ///     </para>
    /// </summary>
    private async Task EnsureMayActAsEdgesAsync(IOctoSession session, ITenantRepository tenantRepository,
        OctoObjectId clientRtId, DistClientDto distClientDto)
    {
        if (distClientDto.MayActAsClientIds == null || distClientDto.MayActAsClientIds.Count == 0)
        {
            return;
        }

        var clientCkTypeId = RtEntityExtensions.GetRtCkTypeId<RtClient>();
        var targetEntityId = new RtEntityId(clientCkTypeId, clientRtId);
        var updates = new List<AssociationUpdateInfo>();

        foreach (var actorClientId in distClientDto.MayActAsClientIds
                     .Where(id => !string.IsNullOrWhiteSpace(id))
                     .Distinct(StringComparer.Ordinal))
        {
            if (string.Equals(actorClientId, distClientDto.ClientId, StringComparison.Ordinal))
            {
                // A self-edge would state "this client may become itself" — meaningless, and a
                // likely producer bug worth surfacing.
                logger.LogWarning(
                    "MayActAs actor '{ActorClientId}' declared for client '{ClientId}' in tenant '{TenantId}' names the client itself; skipped.",
                    actorClientId, distClientDto.ClientId, tenantRepository.TenantId);
                continue;
            }

            var actorQuery = RtEntityQueryOptions.Create()
                .FieldFilter(nameof(RtClient.ClientId), FieldFilterOperator.Equals, actorClientId);
            var actors = await tenantRepository.GetRtEntitiesByTypeAsync<RtClient>(session, actorQuery, take: 1);
            var actor = actors.Items.FirstOrDefault();
            if (actor == null)
            {
                logger.LogWarning(
                    "MayActAs actor client '{ActorClientId}' declared for client '{ClientId}' in tenant '{TenantId}' does not exist; " +
                    "the edge is skipped. Re-run the identity data setup once the actor client is provisioned.",
                    actorClientId, distClientDto.ClientId, tenantRepository.TenantId);
                continue;
            }

            var actorEntityId = new RtEntityId(clientCkTypeId, actor.RtId);
            var existing = await tenantRepository.GetRtAssociationOrDefaultAsync(
                session, actorEntityId, targetEntityId, IdentityAssociationConstants.MayActAsId);
            if (existing != null)
            {
                continue;
            }

            updates.Add(AssociationUpdateInfo.CreateInsert(
                actorEntityId, targetEntityId, IdentityAssociationConstants.MayActAsId));
        }

        if (updates.Count == 0)
        {
            return;
        }

        var operationResult = new OperationResult();
        await tenantRepository.ApplyChangesAsync(session, updates, operationResult);
        if (operationResult.HasErrors || operationResult.HasFatalErrors)
        {
            throw new InvalidOperationException(
                $"Failed to materialise MayActAs edges for client '{distClientDto.ClientId}' in tenant '{tenantRepository.TenantId}': " +
                string.Join("; ", operationResult.GetMessages()));
        }

        logger.LogInformation(
            "Materialised {EdgeCount} MayActAs edge(s) towards client '{ClientId}' in tenant '{TenantId}'",
            updates.Count, distClientDto.ClientId, tenantRepository.TenantId);
    }

    /// <summary>
    ///     AB#5111: client-id prefix of the Communication Controller's pipeline service accounts
    ///     (<c>PipelineServiceAccountProvisioningService.BuildClientId</c>). For clients under this
    ///     prefix a non-null <c>AssignedRoleNames</c> is a <b>declaration</b> and the role edges are
    ///     fully synced (add missing, remove superfluous); every other client keeps the additive
    ///     AB#5027 semantics. The prefix is the only signal available: <c>DistClientDto</c> lives in
    ///     octo-common-services and gaining a "sync mode" property there would force a contract
    ///     release across every producer for a behaviour only these clients want.
    /// </summary>
    internal const string PipelineServiceAccountClientIdPrefix = IdentityServiceConstants.PipelineServiceAccountClientIdPrefix;

    /// <summary>How many roles of one normalized name are read for <see cref="DeclaredRolePolicy" />.</summary>
    private const int MaxRoleMatches = 10;

    /// <summary>
    ///     AB#5027: assigns the requested roles to the client through the <c>AssignedRole</c>
    ///     association — the same edge <c>ClientRoleStore</c> writes, so the roles land in the
    ///     <c>client_credentials</c> token via <c>TokenEndpointController.HandleClientCredentialsAsync</c>.
    ///     <para>
    ///     <c>IClientRoleStore</c> cannot be used from here: it resolves its repository through
    ///     <c>IMultiTenancyResolverService.GetTenantRepository()</c>, i.e. the HTTP-scoped tenant, and
    ///     this consumer runs on the message bus with no HTTP context — it would silently write into
    ///     the system tenant. The association is therefore written directly against the tenant
    ///     repository this consumer already resolved from the message.
    ///     </para>
    ///     <para>
    ///     Additive and idempotent by default: existing edges are left alone, roles the DTO does not
    ///     mention are never removed (the client may legitimately have been granted more by an
    ///     operator), and an unknown role name is logged and skipped rather than failing the whole
    ///     identity-data setup — the roles seed (<c>System.Identity.Bootstrap</c>) runs on an
    ///     independent trigger and may legitimately not have landed yet, which the caller already
    ///     handles via <see cref="CreateIdentityDataResult.SuccessIdentityDataSeedPending" />.
    ///     </para>
    ///     <para>
    ///     AB#5111 exception — declarative sync for pipeline service accounts (client-id prefix
    ///     <see cref="PipelineServiceAccountClientIdPrefix" />): a non-null role list on such a
    ///     client is its complete declaration, so edges to roles outside the list are removed. Two
    ///     safeties keep that from destroying anything by accident: a <c>null</c> list still means
    ///     "leave the roles alone" (the controller sends null for legacy, undeclared accounts and
    ///     for rotations), and removal is skipped entirely while any declared role name is
    ///     unresolvable — half a declaration must not delete the surviving half.
    ///     </para>
    ///     <para>
    ///     Every declared role, and every baseline role, passes <see cref="DeclaredRolePolicy" /> first, for every client:
    ///     judged by the role entities (rtId, <c>rtWellKnownName</c>, name, normalized name) its name resolves to, a role
    ///     the RoleChangeGuard would not let a <c>UserManagement</c> caller without platform roles grant (a platform role
    ///     outside the pipeline baseline, by name or by entity, or an ambiguous name) is refused: logged, counted, not
    ///     written. A decided refusal counts as resolved but not declared, so the declarative sync removes an edge to it
    ///     that exists already; an ambiguous name, or an unreadable platform role set, blocks the removal like an unknown
    ///     name. A pass whose removal is blocked (unknown, ambiguous or look-alike names) still removes the account's edges
    ///     to refused platform roles, judged on each edge's own target role
    ///     (<see cref="DeclaredRolePolicy.IsRefusedPlatformRole" />); only an unreadable platform role set removes nothing.
    ///     </para>
    /// </summary>
    private async Task EnsureAssignedRolesAsync(IOctoSession session, ITenantRepository tenantRepository,
        OctoObjectId clientRtId, DistClientDto distClientDto)
    {
        if (!PipelineServiceAccountBaselineRoles.IsPipelineServiceAccount(distClientDto.ClientId))
        {
            await EnsureAssignedRolesCoreAsync(session, tenantRepository, clientRtId, distClientDto);
            return;
        }

        // The tenant-setup grant writes the same baseline edges: serialise (a second identical edge is not rejected).
        using var _ = await PipelineServiceAccountRoleLock.AcquireAsync(tenantRepository.TenantId);
        await EnsureAssignedRolesCoreAsync(session, tenantRepository, clientRtId, distClientDto);
    }

    private async Task EnsureAssignedRolesCoreAsync(IOctoSession session, ITenantRepository tenantRepository,
        OctoObjectId clientRtId, DistClientDto distClientDto)
    {
        // AB#6467 / AB#6457 / AB#8581: every pipeline service account holds the baseline roles of
        // PipelineServiceAccountBaselineRoles (FileManagement, StreamDataReader). Applied on EVERY command that touches
        // such a client, declared role list or not, so a new account is covered the moment the controller creates it, a
        // legacy account (null list) gets them additively, and a declarative sync never removes them again. The
        // tenant-setup pass (PipelineServiceAccountRoleGrant) covers accounts that exist already and the case that a
        // role seed was pending here. A system grant: it does not go through the role change guard.
        var (baselineRoleIds, baselineBlocksRemoval) =
            PipelineServiceAccountBaselineRoles.IsPipelineServiceAccount(distClientDto.ClientId)
                ? await FindBaselineRoleIdsAsync(session, tenantRepository, distClientDto.ClientId)
                : ([], false);

        if (distClientDto.AssignedRoleNames == null)
        {
            await EnsureRoleEdgesAsync(session, tenantRepository, clientRtId, distClientDto.ClientId, baselineRoleIds);
            return;
        }

        // AB#5111: declared service accounts sync fully; everyone else stays additive — and for
        // them an empty list means "nothing to add", exactly as before.
        var isDeclarativeSync = PipelineServiceAccountBaselineRoles.IsPipelineServiceAccount(distClientDto.ClientId);
        if (!isDeclarativeSync && distClientDto.AssignedRoleNames.Length == 0)
        {
            return;
        }

        var clientEntityId = new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtClient>(), clientRtId);

        var currentAssociations = await tenantRepository.GetRtAssociationsAsync(
            session,
            clientEntityId,
            RtAssociationExtendedQueryOptions.Create(
                GraphDirections.Outbound,
                roleId: IdentityAssociationConstants.AssignedRoleId));
        var currentRoleIds = currentAssociations.Items.Select(a => a.TargetRtId.ToString()).ToHashSet();

        var roleCkTypeId = RtEntityExtensions.GetRtCkTypeId<RtRole>();
        var updates = new List<AssociationUpdateInfo>();
        var declaredRoleIds = new HashSet<string>();
        var allDeclaredRolesResolved = !baselineBlocksRemoval;

        foreach (var roleName in distClientDto.AssignedRoleNames.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var matches = await FindRolesAsync(session, tenantRepository, roleName);
            if (matches.Count == 0)
            {
                allDeclaredRolesResolved = false;
                logger.LogWarning(
                    "Role '{RoleName}' requested for client '{ClientId}' in tenant '{TenantId}' does not exist; " +
                    "the client is created without it. Re-run the identity data setup once the tenant's role seed is in place.",
                    roleName, distClientDto.ClientId, tenantRepository.TenantId);
                continue;
            }

            var decision = declaredRolePolicy.Evaluate(roleName, matches);
            if (!decision.IsAllowed)
            {
                DeclaredRolePolicy.RecordRefusal(decision.Reason!);
                if (decision.BlocksRemoval)
                {
                    // Like an unknown name: half a judgement must not delete the surviving half of the declaration.
                    allDeclaredRolesResolved = false;
                }

                logger.LogWarning(
                    "Role '{RoleName}' declared for client '{ClientId}' in tenant '{TenantId}' was refused ({Reason}): the " +
                    "identity bus path grants no platform role outside the pipeline baseline ({Baseline}) and no role " +
                    "whose name resolves to several roles.",
                    roleName, distClientDto.ClientId, tenantRepository.TenantId, decision.Reason,
                    string.Join(", ", DeclaredRolePolicy.BaselineRoleNames));
                continue;
            }

            var role = decision.Role!;
            declaredRoleIds.Add(role.RtId.ToString());

            if (currentRoleIds.Contains(role.RtId.ToString()))
            {
                continue;
            }

            updates.Add(AssociationUpdateInfo.CreateInsert(
                clientEntityId,
                new RtEntityId(roleCkTypeId, role.RtId),
                IdentityAssociationConstants.AssignedRoleId));
        }

        foreach (var baselineRoleId in baselineRoleIds)
        {
            // Implicitly declared: kept by the sync below, added when missing. A role the declaration names as well
            // (StreamDataReader, AB#8563) was already inserted by the loop above when missing, so it is written once.
            if (declaredRoleIds.Add(baselineRoleId.ToString()) && !currentRoleIds.Contains(baselineRoleId.ToString()))
            {
                updates.Add(AssociationUpdateInfo.CreateInsert(
                    clientEntityId,
                    new RtEntityId(roleCkTypeId, baselineRoleId),
                    IdentityAssociationConstants.AssignedRoleId));
            }
        }

        var removedCount = 0;
        if (isDeclarativeSync)
        {
            // AB#5111: the declaration is complete and fully resolvable — edges outside it go. While any name is
            // unresolvable (seed pending) or undecided, only the edges to refused platform roles go: removing the
            // known-good edges because the seed has not landed would take a working service account down for a transient
            // reason, but an escalated platform role edge must not survive the pass (no declaration can grant it here).
            var undeclared = currentAssociations.Items
                .Where(a => !declaredRoleIds.Contains(a.TargetRtId.ToString()))
                .ToList();
            var toRemove = allDeclaredRolesResolved
                ? undeclared
                : await RefusedPlatformRoleEdgesAsync(session, tenantRepository, undeclared);
            foreach (var association in toRemove)
            {
                removedCount++;
                updates.Add(AssociationUpdateInfo.CreateDelete(
                    clientEntityId,
                    new RtEntityId(roleCkTypeId, association.TargetRtId),
                    IdentityAssociationConstants.AssignedRoleId));
            }
        }

        if (updates.Count == 0)
        {
            return;
        }

        var operationResult = new OperationResult();
        await tenantRepository.ApplyChangesAsync(session, updates, operationResult);
        if (operationResult.HasErrors || operationResult.HasFatalErrors)
        {
            throw new InvalidOperationException(
                $"Failed to assign roles to client '{distClientDto.ClientId}' in tenant '{tenantRepository.TenantId}': " +
                string.Join("; ", operationResult.GetMessages()));
        }

        logger.LogInformation(
            "Synced roles of client '{ClientId}' in tenant '{TenantId}': {AddedCount} added, {RemovedCount} removed",
            distClientDto.ClientId, tenantRepository.TenantId, updates.Count - removedCount, removedCount);
    }

    /// <summary>
    ///     Of <paramref name="associations" />, the edges whose own target role is a refused platform role
    ///     (<see cref="DeclaredRolePolicy.IsRefusedPlatformRole" />). The target entity is judged, never a name lookup, so a
    ///     role that only shares the lookup key of a held role cannot take that edge away; nothing when the platform role set
    ///     could not be read.
    /// </summary>
    private async Task<IReadOnlyList<RtAssociation>> RefusedPlatformRoleEdgesAsync(IOctoSession session,
        ITenantRepository tenantRepository, IReadOnlyList<RtAssociation> associations)
    {
        if (associations.Count == 0)
        {
            return [];
        }

        var targetIds = associations.Select(a => a.TargetRtId).Distinct().ToList();
        var roles = await tenantRepository.GetRtEntitiesByIdAsync<RtRole>(session, targetIds,
            RtEntityQueryOptions.Create());
        var refusedIds = roles.Items
            .Where(declaredRolePolicy.IsRefusedPlatformRole)
            .Select(role => role.RtId.ToString())
            .ToHashSet();
        return associations.Where(a => refusedIds.Contains(a.TargetRtId.ToString())).ToList();
    }

    /// <summary>
    ///     The roles of one name. Role lookups key off the upper-invariant NormalizedName everywhere in this service; the
    ///     matches are read (up to <see cref="MaxRoleMatches" />; two already make a name ambiguous), so the policy judges
    ///     the entities, not whichever one the store returns first.
    /// </summary>
    private static async Task<IReadOnlyList<RtRole>> FindRolesAsync(IOctoSession session,
        ITenantRepository tenantRepository, string roleName)
    {
        var roleQuery = RtEntityQueryOptions.Create()
            .FieldFilter(nameof(RtRole.NormalizedName), FieldFilterOperator.Equals, roleName.ToUpperInvariant());
        var roles = await tenantRepository.GetRtEntitiesByTypeAsync<RtRole>(session, roleQuery, take: MaxRoleMatches);
        return roles.Items.ToList();
    }

    /// <summary>
    ///     The rtIds of the pipeline service account baseline roles seeded in the tenant. A role that is not seeded yet is
    ///     logged and skipped; the next tenant setup grants it. <c>BlocksRemoval</c> is <c>true</c> when the policy could
    ///     not decide a baseline role completely (see <see cref="DeclaredRoleDecision.BlocksRemoval" />).
    /// </summary>
    private async Task<(IReadOnlyList<OctoObjectId> RoleIds, bool BlocksRemoval)> FindBaselineRoleIdsAsync(
        IOctoSession session, ITenantRepository tenantRepository, string clientId)
    {
        var roleIds = new List<OctoObjectId>();
        var blocksRemoval = false;
        foreach (var roleName in PipelineServiceAccountBaselineRoles.ForIdentityDataCommand())
        {
            var matches = await FindRolesAsync(session, tenantRepository, roleName);
            if (matches.Count > 0)
            {
                // The baseline is granted through the same rule as a declaration: a seeded role that only shares the
                // lookup key (NormalizedName) but carries a platform name, or a platform entity, is not a baseline role.
                var decision = declaredRolePolicy.Evaluate(roleName, matches);
                if (decision.IsAllowed)
                {
                    roleIds.Add(decision.Role!.RtId);
                    continue;
                }

                DeclaredRolePolicy.RecordRefusal(decision.Reason!);
                blocksRemoval |= decision.BlocksRemoval;
                logger.LogWarning(
                    "Baseline role '{Role}' of pipeline service account '{ClientId}' in tenant '{TenantId}' was refused " +
                    "({Reason}): a role of that name is not the baseline role", roleName, clientId,
                    tenantRepository.TenantId, decision.Reason);
                continue;
            }

            // Warning on purpose (nlog.config defaults to Warn): until the role seed lands and the next tenant setup
            // runs PipelineServiceAccountRoleGrant, the account lacks the role.
            logger.LogWarning(
                "Pipeline service account '{ClientId}' in tenant '{TenantId}' has no {Role} yet: the role does not exist " +
                "(seed pending); it is granted on the next tenant setup",
                clientId, tenantRepository.TenantId, roleName);
        }

        return (roleIds, blocksRemoval);
    }

    /// <summary>
    ///     Inserts the <c>AssignedRole</c> edges from the client to the roles it does not hold yet (additive, idempotent;
    ///     never removes an edge).
    /// </summary>
    private async Task EnsureRoleEdgesAsync(IOctoSession session, ITenantRepository tenantRepository,
        OctoObjectId clientRtId, string clientId, IReadOnlyList<OctoObjectId> roleRtIds)
    {
        if (roleRtIds.Count == 0)
        {
            return;
        }

        var clientEntityId = new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtClient>(), clientRtId);
        var current = await tenantRepository.GetRtAssociationsAsync(session, clientEntityId,
            RtAssociationExtendedQueryOptions.Create(GraphDirections.Outbound,
                roleId: IdentityAssociationConstants.AssignedRoleId));
        var roleCkTypeId = RtEntityExtensions.GetRtCkTypeId<RtRole>();
        var updates = roleRtIds
            .Distinct()
            .Where(roleRtId => current.Items.All(a => a.TargetRtId != roleRtId))
            .Select(roleRtId => AssociationUpdateInfo.CreateInsert(clientEntityId,
                new RtEntityId(roleCkTypeId, roleRtId), IdentityAssociationConstants.AssignedRoleId))
            .ToList();
        if (updates.Count == 0)
        {
            return;
        }

        var operationResult = new OperationResult();
        await tenantRepository.ApplyChangesAsync(session, updates, operationResult);
        if (operationResult.HasErrors || operationResult.HasFatalErrors)
        {
            throw new InvalidOperationException(
                $"Failed to assign roles to client '{clientId}' in tenant '{tenantRepository.TenantId}': " +
                string.Join("; ", operationResult.GetMessages()));
        }

        logger.LogInformation(
            "Granted {Count} baseline role(s) to pipeline service account '{ClientId}' in tenant '{TenantId}'",
            updates.Count, clientId, tenantRepository.TenantId);
    }

    /// <summary>
    ///     Wraps cross-service-pushed URI strings as <see cref="ClientUriEntry"/> records with
    ///     <c>Source = <see cref="IdentityServerPersistence.ClientUriSources.Base"/></c>. Reason: the
    ///     distribution-event-hub identity bootstrap mirrors blueprint-managed clients into child
    ///     tenants, so these entries are conceptually blueprint-seeded data flowing across services
    ///     and DO get rewritten on every blueprint re-apply — which is fine because the next event-hub
    ///     message re-creates them.
    /// </summary>
    private static AttributeRecordValueList<RtClientUriEntryRecord> WrapAsBaseSourcedUris(IEnumerable<string> uris)
    {
        var list = new AttributeRecordValueList<RtClientUriEntryRecord>();
        foreach (var uri in uris)
        {
            list.Add(new RtClientUriEntryRecord { Uri = uri, Source = IdentityServerPersistence.ClientUriSources.Base });
        }

        return list;
    }
}