using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServices.IntegrationTests.Infrastructure;
using Meshmakers.Octo.Backend.IdentityServices.Methods;
using Meshmakers.Octo.Common.DistributionEventHub.Services;
using Meshmakers.Octo.Communication.Contracts;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.DataPermissions;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Methods;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Meshmakers.Octo.Services.Methods;
using Meshmakers.Octo.Services.Methods.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.TenantApi;

/// <summary>
///     Fields, hosts and helpers of the admin provisioning facade tests: the admin provisioning writes of
///     <c>AdminProvisioningController</c> and the mapping create of <c>ExternalTenantUserMappingsController</c> are
///     facades of the static <c>ExternalTenantUserMapping</c> methods <c>ProvisionAdmin</c>,
///     <c>ProvisionAdminWithGroups</c>, <c>ProvisionCurrentUser</c>, <c>RemoveAdminProvisioning</c> and
///     <c>CreateMapping</c>. AB#9629: the cases are split by topic into
///     <see cref="AdminProvisioningRestMethodFacadeTests" /> and <see cref="AdminProvisioningRoleGrantFacadeTests" />,
///     so they run in parallel; each class has its own factory and hosts.
/// </summary>
public abstract class AdminProvisioningRestMethodFacadeTestBase : IntegrationTestBase, IDisposable, IAsyncLifetime
{
    private protected const string TenantManagement = "TenantManagement";
    private protected const string UserManagement = "UserManagement";

    private protected readonly FacadeAuditCapture _audit;
    private protected readonly RequestStateProbe _probe;
    private protected readonly IDistributionEventHubService _eventHub;
    private protected readonly SwitchableDataPermissionEvaluator _evaluator;
    private protected readonly System.Collections.Concurrent.ConcurrentQueue<string> _errors;

    protected AdminProvisioningRestMethodFacadeTestBase(CustomWebApplicationFactory factory) : base(factory)
    {
        // AB#9629 (L3): one host per configuration for the whole class (see Host); what it captures is reset per test.
        _audit = factory.GetOrCreateShared("audit", () => new FacadeAuditCapture());
        _probe = factory.GetOrCreateShared("probe", () => new RequestStateProbe());
        _eventHub = factory.GetOrCreateShared("event-hub", () => Substitute.For<IDistributionEventHubService>());
        _evaluator = factory.GetOrCreateShared("evaluator", () => new SwitchableDataPermissionEvaluator());
        _errors = factory.GetOrCreateShared("errors", () => new System.Collections.Concurrent.ConcurrentQueue<string>());
        _audit.Reset();
        _probe.Reset();
        _eventHub.ClearReceivedCalls();
        _errors.Clear();
    }

    /// <summary>
    ///     Every role a provisioning call grants must be held by the caller, so the administrator of these tests
    ///     holds every role of the system tenant that provisioning gives (all but <c>AiBudgetAdmin</c>), like a
    ///     <c>TenantOwners</c> member.
    /// </summary>
    private protected string[] _ownerRoles = [];

    public async ValueTask InitializeAsync()
    {
        _ownerRoles = (await RoleNamesAsync(NormalizedSystemTenantId)).ToArray();
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }

    public void Dispose()
    {
        GC.SuppressFinalize(this);
    }

    #region Helpers

    /// <summary>The names of the roles the TenantOwners group of <paramref name="tenantId" /> carries directly.</summary>
    private protected async Task<List<string>> TenantOwnersRoleNamesAsync(string tenantId)
    {
        var owners = new OctoObjectId(await TenantOwnersGroupIdAsync(tenantId));
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        var edges = await repo.GetRtAssociationsAsync(session,
            new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), owners),
            RtAssociationExtendedQueryOptions.Create(GraphDirections.Outbound,
                roleId: IdentityServerPersistence.IdentityAssociationConstants.AssignedRoleId));
        var names = new List<string>();
        foreach (var edge in edges.Items)
        {
            if (await repo.GetRtEntityByRtIdAsync<RtRole>(session, edge.TargetRtId) is { Name: { } name })
            {
                names.Add(name);
            }
        }

        await session.CommitTransactionAsync();
        return names;
    }

    /// <summary>Adds an <c>AssignedRole</c> edge from the group to the role.</summary>
    private protected async Task LinkGroupRoleAsync(string tenantId, OctoObjectId groupId, OctoObjectId roleId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.ApplyChangesAsync(session,
            [
                AssociationUpdateInfo.CreateInsert(new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), groupId),
                    new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtRole>(), roleId),
                    IdentityServerPersistence.IdentityAssociationConstants.AssignedRoleId)
            ],
            new OperationResult());
        await session.CommitTransactionAsync();
    }

    private protected CkMethodPrincipal Admin() =>
        new(OctoObjectId.GenerateNewId().ToString(), _ownerRoles, ["octo_api"])
        {
            TokenTenantId = NormalizedSystemTenantId
        };

    /// <summary>
    ///     The names of the roles of <paramref name="tenantId" /> that admin provisioning gives (all but AiBudgetAdmin and
    ///     ClientProvisioning).
    /// </summary>
    private protected async Task<List<string>> RoleNamesAsync(string tenantId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtRole>(session, RtEntityQueryOptions.Create())).Items
            .Select(r => r.Name!)
            .Where(n => !string.Equals(n, "AiBudgetAdmin", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(n, "ClientProvisioning", StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    /// <summary>The TenantOwners group of <paramref name="tenantId" />.</summary>
    private protected async Task<string> TenantOwnersGroupIdAsync(string tenantId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtGroup>(session, RtEntityQueryOptions.Create()
                .FieldEquals(nameof(RtGroup.NormalizedGroupName), "TENANTOWNERS")))
            .Items.Single().RtId.ToString();
    }

    /// <summary>Makes <paramref name="childGroupId" /> a nested (child) group of <paramref name="parentGroupId" />.</summary>
    private protected async Task NestGroupAsync(string tenantId, OctoObjectId parentGroupId, OctoObjectId childGroupId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.ApplyChangesAsync(session,
            [
                AssociationUpdateInfo.CreateInsert(
                    new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), parentGroupId),
                    new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), childGroupId),
                    IdentityServerPersistence.IdentityAssociationConstants.ChildGroupId)
            ],
            new OperationResult());
        await session.CommitTransactionAsync();
    }

    private protected static string NewName(string prefix) => $"{prefix}-{Guid.NewGuid():N}"[..20];

    private protected string ProvisioningUrl(string target, string path) =>
        TenantApiUrl(path.Length == 0 ? $"adminProvisioning/{target}" : $"adminProvisioning/{target}/{path}");

    /// <summary>
    ///     The host of a configuration, shared by the tests of this class (AB#9629, L3). A data policy
    ///     (<paramref name="evaluator" />) goes through one host whose switchable evaluator is set to the calling test's.
    /// </summary>
    private protected WebApplicationFactory<Program> Host(bool enforceTenantGate = false, bool roleEnforcementWarn = false,
        IRtDataPermissionEvaluator? evaluator = null)
    {
        if (evaluator != null)
        {
            _evaluator.Current = evaluator;
        }

        var audit = _audit;
        var eventHub = _eventHub;
        var probe = _probe;
        var errors = _errors;
        var switchable = _evaluator;
        var withPolicy = evaluator != null;
        return Factory.SharedWithWebHostBuilder(
            $"gate={enforceTenantGate};warn={roleEnforcementWarn};policy={withPolicy}", b =>
        {
            if (roleEnforcementWarn)
            {
                b.UseSetting("IdentityApiAuthorization:RoleEnforcement", "Warn");
            }

            if (enforceTenantGate)
            {
                b.UseSetting("TenantAuthorization:UserTokenEnforcement", "Enforce");
            }

            b.ConfigureTestServices(services =>
            {
                // The test host has no broker: drop the bus side of the method host (announcement, heartbeat).
                foreach (var descriptor in services
                             .Where(d => d.ImplementationType?.Name is "CkMethodHandlerStartupService"
                                 or "CkMethodHandlerHeartbeatService").ToList())
                {
                    services.Remove(descriptor);
                }

                services.AddSingleton(audit.Events);
                services.RemoveAll<IDistributionEventHubService>();
                services.AddSingleton(eventHub);
                services.AddSingleton<ICkInProcessAmbientStateProbe>(probe);
                services.AddSingleton<IStartupFilter, MarkRequestsStartupFilter>();
                services.AddLogging(l => l.AddProvider(new ErrorCapture(errors)));
                if (withPolicy)
                {
                    services.AddSingleton<IRtDataPermissionEvaluator>(switchable);
                }
            });
        });
    }

    /// <summary>
    ///     Starts <paramref name="host" /> now. Its start runs the setup of every tenant, which takes the TenantOwners edges
    ///     to AiBudgetAdmin/ClientProvisioning off; a test that seeds such an edge starts the host first, so the edge is
    ///     still there when the call under test runs.
    /// </summary>
    private protected static void StartHost(WebApplicationFactory<Program> host) => _ = host.Services;

    private protected async Task<CkMethodResponse> DispatchAsync(WebApplicationFactory<Program> host, CkMethodPrincipal caller,
        string methodId, object parameters, string? tenantId = null)
    {
        var request = new CkMethodRequest(tenantId ?? NormalizedSystemTenantId)
        {
            InvocationId = Guid.NewGuid(),
            MethodId = methodId,
            CkTypeId = IdentityMethodFacade.ExternalTenantUserMappingCkTypeId,
            TargetRtId = null,
            ParametersJson = JsonSerializer.Serialize(parameters, parameters.GetType(), CkMethodJson.Options),
            DeadlineUtc = DateTime.UtcNow.AddSeconds(90)
        };
        using (CkMethodPrincipalScope.Begin(caller))
        {
            return await host.Services.GetRequiredService<ICkMethodDispatcher>()
                .InvokeAsync(request, TestContext.Current.CancellationToken);
        }
    }

    /// <summary>
    ///     AB#9629: a child tenant the tests of this class share - slot "a", and slot "b" where a test needs a second one
    ///     that is no ancestor of the first. Every tenant setup imports the whole seed and every host start sets up every
    ///     tenant again, so a tenant per test was most of this class's run time. A test on a shared tenant writes only its
    ///     own users, groups and mappings and counts the mappings before and after; a test that changes what applies to the
    ///     whole tenant (an e-mail domain rule, an identity provider, two roles of one name, the TenantOwners group, a
    ///     migration) creates its own tenant with <see cref="CreateChildTenantAsync" /> and says why.
    /// </summary>
    private protected Task<string> SharedChildTenantAsync(string slot = "a") =>
        Factory.GetOrCreateSharedAsync($"admin-provisioning-child|{slot}", CreateChildTenantAsync);

    private protected async Task<string> CreateChildTenantAsync()
    {
        var childTenantId = $"apfc{Guid.NewGuid():N}"[..20];
        var systemContext = Factory.Services.GetRequiredService<ISystemContext>();
        using (var session = await systemContext.GetAdminSessionAsync())
        {
            session.StartTransaction();
            await systemContext.CreateChildTenantAsync(session, childTenantId, childTenantId);
            await session.CommitTransactionAsync();
        }

        using (var scope = CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDefaultConfigurationCreatorService>()
                .SetupAsync(childTenantId);
        }

        var deadline = DateTimeOffset.UtcNow + TenantRegistry.MissRefreshInterval + TimeSpan.FromSeconds(10);
        while (DateTimeOffset.UtcNow < deadline)
        {
            using var scope = CreateScope();
            if (await scope.ServiceProvider.IsTenantKnownAsync(childTenantId))
            {
                return childTenantId;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(500), TestContext.Current.CancellationToken);
        }

        throw new TimeoutException($"Tenant '{childTenantId}' did not appear in the registry.");
    }

    /// <summary>A data policy under which the caller may not write the group <paramref name="groupRtId" />; everything else is open.</summary>
    private protected static IRtDataPermissionEvaluator GroupNotWritable(string groupRtId)
    {
        var evaluator = Substitute.For<IRtDataPermissionEvaluator>();
        evaluator.EvaluateAsync(Arg.Any<IRuntimeRepository>(), Arg.Any<RtSecurityContext>(), Arg.Any<RtEntityId>(),
                Arg.Any<RtDataAction>(), Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns(call =>
                call.ArgAt<RtEntityId>(2).CkTypeId.ToString().EndsWith("/Group", StringComparison.Ordinal) &&
                call.ArgAt<RtEntityId>(2).RtId.ToString() == groupRtId &&
                call.ArgAt<RtDataAction>(3) != RtDataAction.Read
                    ? new RtDataPermissionVerdict(RtDataPermissionDecision.NotPermitted, RtDataPermissionReason.NoGrant)
                    : new RtDataPermissionVerdict(RtDataPermissionDecision.Allowed, RtDataPermissionReason.Open));
        evaluator.EvaluateTypeAsync(Arg.Any<IRuntimeRepository>(), Arg.Any<RtSecurityContext>(),
                Arg.Any<RtCkId<CkTypeId>>(), Arg.Any<RtDataAction>(), Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns(new RtDataPermissionVerdict(RtDataPermissionDecision.Allowed, RtDataPermissionReason.Open));
        return evaluator;
    }

    private protected static CkMethodPrincipal UserManager(string tenantId) =>
        new(OctoObjectId.GenerateNewId().ToString(), [UserManagement], ["octo_api"]) { TokenTenantId = tenantId };

    /// <summary>A new group of <paramref name="tenantId" /> that carries the seeded built-in role <paramref name="roleName" />.</summary>
    private protected async Task<OctoObjectId> GroupWithRoleAsync(string tenantId, string roleName) =>
        await GroupWithRoleIdAsync(tenantId, new OctoObjectId(await RoleIdAsync(tenantId, roleName)));

    /// <summary>A new role of <paramref name="tenantId" />; a custom role without <paramref name="wellKnownName" />.</summary>
    private protected async Task<string> InsertRoleAsync(string tenantId, string name, string? wellKnownName)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        var role = new RtRole
        {
            RtId = OctoObjectId.GenerateNewId(), Name = name, NormalizedName = name.ToUpperInvariant(),
            RtWellKnownName = wellKnownName
        };
        await repo.InsertOneRtEntityAsync(session, role);
        return role.RtId.ToString();
    }

    /// <summary>A new group of <paramref name="tenantId" /> that carries the role <paramref name="roleId" />.</summary>
    private protected async Task<OctoObjectId> GroupWithRoleIdAsync(string tenantId, OctoObjectId roleId)
    {
        var groupId = new OctoObjectId(await GroupIdAsync(tenantId));
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.ApplyChangesAsync(session,
            [
                AssociationUpdateInfo.CreateInsert(new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), groupId),
                    new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtRole>(), roleId),
                    IdentityServerPersistence.IdentityAssociationConstants.AssignedRoleId)
            ],
            new OperationResult());
        await session.CommitTransactionAsync();
        return groupId;
    }

    private protected async Task RuleAsync(string tenantId, string pattern, OctoObjectId groupId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        await repo.InsertOneRtEntityAsync(session, new RtEmailDomainGroupRule
        {
            RtId = OctoObjectId.GenerateNewId(), EmailDomainPattern = pattern, TargetGroupRtId = groupId.ToString()
        });
    }

    /// <summary>An enabled Octo tenant provider of <paramref name="tenantId" /> for logins from <paramref name="parentTenantId" />, self-registration off.</summary>
    private protected async Task OctoTenantProviderAsync(string tenantId, string parentTenantId, OctoObjectId defaultGroupId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        await repo.InsertOneRtEntityAsync(session, new RtOctoTenantIdentityProvider
        {
            RtId = OctoObjectId.GenerateNewId(), Name = NewName("otp"), IsEnabled = true, AllowSelfRegistration = false,
            ParentTenantId = parentTenantId, DefaultGroupRtId = defaultGroupId.ToString()
        });
    }

    private protected async Task<ITenantRepository> RepositoryAsync(string tenantId) =>
        (await Factory.Services.GetRequiredService<ISystemContext>().TryFindTenantRepositoryAsync(tenantId))!;

    private protected async Task<string> RoleIdAsync(string tenantId, string roleName)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtRole>(session, RtEntityQueryOptions.Create()
                .FieldEquals(nameof(RtRole.NormalizedName), roleName.ToUpperInvariant())))
            .Items.Single().RtId.ToString();
    }

    /// <summary>A new group of the target tenant (the default configuration seeds only TenantOwners).</summary>
    private protected async Task<string> GroupIdAsync(string tenantId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        var name = NewName("grp");
        var group = new RtGroup
        {
            RtId = OctoObjectId.GenerateNewId(), GroupName = name, NormalizedGroupName = name.ToUpperInvariant()
        };
        await repo.InsertOneRtEntityAsync(session, group);
        return group.RtId.ToString();
    }

    private protected async Task<RtExternalTenantUserMapping?> MappingAsync(string tenantId, string sourceUserId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtExternalTenantUserMapping>(session, RtEntityQueryOptions.Create()
                .FieldEquals(nameof(RtExternalTenantUserMapping.SourceUserId), sourceUserId)))
            .Items.SingleOrDefault();
    }

    private protected async Task<int> MappingCountAsync(string tenantId)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtExternalTenantUserMapping>(session, RtEntityQueryOptions.Create()))
            .Items.Count();
    }

    private protected async Task<RtExternalTenantUserMapping> SeedMappingAsync(string tenantId, RtUser user)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        var mapping = new RtExternalTenantUserMapping
        {
            RtId = OctoObjectId.GenerateNewId(),
            SourceTenantId = NormalizedSystemTenantId,
            SourceUserId = user.RtId.ToString(),
            SourceUserName = user.UserName!
        };
        await repo.InsertOneRtEntityAsync(session, mapping);
        return mapping;
    }

    /// <summary>
    ///     The names of the roles a mapping grants: its own role list and the roles of the groups it is a member of.
    /// </summary>
    private protected async Task<List<string>> GrantedRoleNamesAsync(string tenantId, RtExternalTenantUserMapping mapping)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        var roleIds = new HashSet<OctoObjectId>((mapping.MappedRoleIds?.ToList() ?? []).Select(id => new OctoObjectId(id)));
        var memberships = await repo.GetRtAssociationsAsync(session, mapping.ToRtEntityId(),
            RtAssociationExtendedQueryOptions.Create(GraphDirections.Inbound,
                roleId: IdentityServerPersistence.IdentityAssociationConstants.GroupMemberId));
        foreach (var membership in memberships.Items)
        {
            var roleEdges = await repo.GetRtAssociationsAsync(session,
                new RtEntityId(RtEntityExtensions.GetRtCkTypeId<RtGroup>(), membership.OriginRtId),
                RtAssociationExtendedQueryOptions.Create(GraphDirections.Outbound,
                    roleId: IdentityServerPersistence.IdentityAssociationConstants.AssignedRoleId));
            roleIds.UnionWith(roleEdges.Items.Select(e => e.TargetRtId));
        }

        var names = new List<string>();
        foreach (var roleId in roleIds)
        {
            if (await repo.GetRtEntityByRtIdAsync<RtRole>(session, roleId) is { Name: { } name })
            {
                names.Add(name);
            }
        }

        return names;
    }

    private protected async Task<List<string>> GroupNamesAsync(string tenantId, RtExternalTenantUserMapping mapping)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        var edges = await repo.GetRtAssociationsAsync(session, mapping.ToRtEntityId(),
            RtAssociationExtendedQueryOptions.Create(GraphDirections.Inbound,
                roleId: IdentityServerPersistence.IdentityAssociationConstants.GroupMemberId));
        var names = new List<string>();
        foreach (var edge in edges.Items)
        {
            var group = await repo.GetRtEntityByRtIdAsync<RtGroup>(session, edge.OriginRtId);
            if (group != null)
            {
                names.Add(group.GroupName);
            }
        }

        return names.Order(StringComparer.Ordinal).ToList();
    }

    #endregion

    /// <summary>Error log lines of the host (exception type and message), so a failing handler names its cause.</summary>
    private protected sealed class ErrorCapture(System.Collections.Concurrent.ConcurrentQueue<string> sink)
        : Microsoft.Extensions.Logging.ILoggerProvider
    {
        public Microsoft.Extensions.Logging.ILogger CreateLogger(string categoryName) => new Logger(sink, categoryName);

        public void Dispose()
        {
        }

        private sealed class Logger(System.Collections.Concurrent.ConcurrentQueue<string> sink, string category)
            : Microsoft.Extensions.Logging.ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) =>
                logLevel >= Microsoft.Extensions.Logging.LogLevel.Error;

            public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId,
                TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            {
                if (IsEnabled(logLevel))
                {
                    sink.Enqueue($"{category}: {exception?.GetType().Name} {exception?.Message}");
                }
            }
        }
    }
}
