using System.Text;
using System.Text.Json;
using FluentAssertions;
using IdentityServerPersistence;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using IdentityServices.IntegrationTests.Infrastructure;
using Meshmakers.Octo.Backend.IdentityServices.Methods;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Methods;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Meshmakers.Octo.Services.Methods;
using Meshmakers.Octo.Services.Methods.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.Methods;

/// <summary>
///     The provisioning path of <c>Client.AddRole-1</c> (AB#10818, decision F5a; System.Identity 3.11.0) on the real host and
///     real MongoDB. Invariant: a service client holding <c>ClientProvisioning</c> assigns a role only to a client it
///     provisioned itself and only a role named on <c>Identity:ClientProvisioning:AllowedRoleNames</c>; an empty or missing
///     list assigns nothing; the name is checked against the list before any role is read, so the lookup without the caller's
///     data permission never sees another name. One test per abuse case: a role not on the list, a foreign client (another
///     provisioner's, an administrator's), an empty and a missing list, a platform role on the list, an ambiguous name, a
///     lookup with a non-listed name, the caller rule (act and user tokens), SetRoles/RemoveRole; and normal provisioning
///     without roles is unchanged.
/// </summary>
public class ClientProvisioningRoleMethodTests : IntegrationTestBase, IDisposable
{
    private const string Prefix = "agent-host-";
    private const string ApiScope = "octo_api";
    private const string ProvisionerA = "provisioner-a";
    private const string ProvisionerB = "provisioner-b";
    private const string AdminSubject = "507f1f77bcf86cd799439021";
    private const string ReporterRole = "AgentSessionReporter";
    private const string OtherRole = "SomeOtherAppRole";

    private readonly List<WebApplicationFactory<Program>> _hosts = [];
    private readonly RecordingRoleLookup _lookup = new();

    public ClientProvisioningRoleMethodTests(CustomWebApplicationFactory factory) : base(factory)
    {
    }

    public void Dispose()
    {
        foreach (var host in _hosts)
        {
            host.Dispose();
        }

        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task TheProvisioner_AssignsAnAllowListedRole_ToItsOwnClient_OnceAndAudited()
    {
        var ct = TestContext.Current.CancellationToken;
        var host = HostWith([ReporterRole]);
        await EnsureRoleAsync(ReporterRole);
        var own = await CreateOwnedAsync(host, ProvisionerA, ct);

        var outcome = await AddRoleAsync(host, ProvisionerA, own.RtId, ReporterRole, ct);

        outcome.IsSuccess.Should().BeTrue(Describe(outcome.Failure));
        (await RoleNamesAsync(host, own)).Should().BeEquivalentTo([ReporterRole]);
        _lookup.Names.Should().Equal([ReporterRole]);

        // Again: held already, nothing written, still a success.
        (await AddRoleAsync(host, ProvisionerA, own.RtId, " agentsessionreporter ", ct)).IsSuccess.Should().BeTrue();
        (await RoleNamesAsync(host, own)).Should().BeEquivalentTo([ReporterRole]);
    }

    [Fact]
    public async Task ARoleNotOnTheAllowList_IsRefused_BeforeAnyRoleIsRead_AndNothingIsAssigned()
    {
        var ct = TestContext.Current.CancellationToken;
        var host = HostWith([ReporterRole]);
        await EnsureRoleAsync(OtherRole);
        var own = await CreateOwnedAsync(host, ProvisionerA, ct);

        foreach (var name in new[] { OtherRole, "TenantManagement", "UserManagement", "ClientProvisioning", "", "  " })
        {
            var outcome = await AddRoleAsync(host, ProvisionerA, own.RtId, name, ct);
            AssertForbidden(outcome.Failure, ClientProvisioningReasons.RoleNotAllowed);
        }

        _lookup.Names.Should().BeEmpty("a name off the list never reaches the lookup without data permission");
        (await RoleNamesAsync(host, own)).Should().BeEmpty();
    }

    [Fact]
    public async Task AClientTheProvisionerDidNotProvision_IsRefused_AnotherProvisionersAndAnAdministrators()
    {
        var ct = TestContext.Current.CancellationToken;
        var host = HostWith([ReporterRole]);
        await EnsureRoleAsync(ReporterRole);
        var foreign = await CreateOwnedAsync(host, ProvisionerB, ct);
        var adminsClient = await CreateByAdminAsync(host, $"{Prefix}{Guid.NewGuid():N}", ct);

        AssertForbidden((await AddRoleAsync(host, ProvisionerA, foreign.RtId, ReporterRole, ct)).Failure,
            ClientProvisioningReasons.NotOwner);
        AssertForbidden((await AddRoleAsync(host, ProvisionerA, adminsClient.RtId, ReporterRole, ct)).Failure,
            ClientProvisioningReasons.NotOwner);

        _lookup.Names.Should().BeEmpty();
        (await RoleNamesAsync(host, foreign)).Should().BeEmpty();
        (await RoleNamesAsync(host, adminsClient)).Should().BeEmpty();
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("blank")]
    public async Task WithoutAnAllowList_TheProvisionerAssignsNoRole_FailClosed(string list)
    {
        var ct = TestContext.Current.CancellationToken;
        var host = list switch
        {
            "missing" => HostWith(null),
            _ => HostWith(["", "   "])
        };
        await EnsureRoleAsync(ReporterRole);
        var own = await CreateOwnedAsync(host, ProvisionerA, ct);

        AssertForbidden((await AddRoleAsync(host, ProvisionerA, own.RtId, ReporterRole, ct)).Failure,
            ClientProvisioningReasons.RoleNotAllowed);

        _lookup.Names.Should().BeEmpty();
        (await RoleNamesAsync(host, own)).Should().BeEmpty();
    }

    [Fact]
    public async Task APlatformRoleOnTheAllowList_IsIgnored_TheListCannotGrantAdministration()
    {
        var ct = TestContext.Current.CancellationToken;
        var host = HostWith(["TenantManagement", "ClientProvisioning", "SecretManagement"]);
        var own = await CreateOwnedAsync(host, ProvisionerA, ct);

        foreach (var name in new[] { "TenantManagement", "ClientProvisioning", "SecretManagement" })
        {
            AssertForbidden((await AddRoleAsync(host, ProvisionerA, own.RtId, name, ct)).Failure,
                ClientProvisioningReasons.RoleNotAllowed);
        }

        _lookup.Names.Should().BeEmpty();
        (await RoleNamesAsync(host, own)).Should().BeEmpty();
    }

    [Fact]
    public async Task AnAllowListedNameThatSeveralRolesCarry_IsRefused_NotTheFirstOneAssigned()
    {
        var ct = TestContext.Current.CancellationToken;
        var ambiguous = $"AmbiguousReporter{Guid.NewGuid():N}";
        var host = HostWith([ambiguous]);
        await InsertRoleAsync(ambiguous);
        await InsertRoleAsync(ambiguous);
        var own = await CreateOwnedAsync(host, ProvisionerA, ct);

        AssertForbidden((await AddRoleAsync(host, ProvisionerA, own.RtId, ambiguous, ct)).Failure,
            ClientProvisioningReasons.RoleNotAllowed);
        (await RoleNamesAsync(host, own)).Should().BeEmpty();
    }

    [Theory]
    [InlineData("act")]
    [InlineData("sub")]
    [InlineData("none")]
    public async Task ACallerThatIsNotItsOwnServiceToken_IsRefused_BeforeAnyRoleIsRead(string kind)
    {
        var ct = TestContext.Current.CancellationToken;
        var host = HostWith([ReporterRole]);
        await EnsureRoleAsync(ReporterRole);
        var own = await CreateOwnedAsync(host, ProvisionerA, ct);
        var token = kind switch
        {
            "act" => Jwt(new { client_id = ProvisionerA, act = new { sub = "someone" } }),
            "sub" => Jwt(new { client_id = ProvisionerA, sub = AdminSubject }),
            _ => null
        };

        var outcome = await InvokeAsync<ClientAddRoleHandler, ClientAddRoleParameters>(host, Provisioner(ProvisionerA),
            token, SystemIdentityCkIds.ClientAddRoleMethodId, own.RtId.ToString(),
            new ClientAddRoleParameters { RoleName = ReporterRole }, ct);

        AssertForbidden(outcome.Failure, ClientProvisioningReasons.ServiceTokenRequired);
        _lookup.Names.Should().BeEmpty();
        (await RoleNamesAsync(host, own)).Should().BeEmpty();
    }

    [Fact]
    public async Task SetRolesAndRemoveRole_StillRefuseTheProvisioner_EvenWithAnAllowList()
    {
        var ct = TestContext.Current.CancellationToken;
        var host = HostWith([ReporterRole]);
        await EnsureRoleAsync(ReporterRole);
        var own = await CreateOwnedAsync(host, ProvisionerA, ct);
        (await AddRoleAsync(host, ProvisionerA, own.RtId, ReporterRole, ct)).IsSuccess.Should().BeTrue();

        var set = await InvokeAsync<ClientSetRolesHandler, ClientSetRolesParameters>(host, Provisioner(ProvisionerA),
            Jwt(new { client_id = ProvisionerA }), SystemIdentityCkIds.ClientSetRolesMethodId, own.RtId.ToString(),
            new ClientSetRolesParameters { RoleNames = [ReporterRole, "TenantManagement"] }, ct);
        var remove = await InvokeAsync<ClientRemoveRoleHandler, ClientRemoveRoleParameters>(host,
            Provisioner(ProvisionerA), Jwt(new { client_id = ProvisionerA }), SystemIdentityCkIds.ClientRemoveRoleMethodId,
            own.RtId.ToString(), new ClientRemoveRoleParameters { RoleName = ReporterRole }, ct);

        set.Failure!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        remove.Failure!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        (await RoleNamesAsync(host, own)).Should().BeEquivalentTo([ReporterRole]);
    }

    [Fact]
    public async Task NormalProvisioning_WithAnAllowList_StillCreatesClientsWithoutAnyRole()
    {
        var ct = TestContext.Current.CancellationToken;
        var host = HostWith([ReporterRole]);
        await EnsureRoleAsync(ReporterRole);

        var own = await CreateOwnedAsync(host, ProvisionerA, ct);
        (await UpdateAsync(host, ProvisionerA, own.RtId, new ClientUpdateClientParameters { Enabled = false }, ct))
            .IsSuccess.Should().BeTrue();

        (await RoleNamesAsync(host, own)).Should().BeEmpty("a role comes only from an explicit Client.AddRole");
        _lookup.Names.Should().BeEmpty();
    }

    [Fact]
    public async Task AnAdministrator_KeepsTheGuardedPath_TheAllowListDoesNotApply()
    {
        var ct = TestContext.Current.CancellationToken;
        var host = HostWith([ReporterRole]);
        await EnsureRoleAsync(OtherRole);
        var client = await CreateByAdminAsync(host, $"admin-made-{Guid.NewGuid():N}", ct);

        var outcome = await InvokeAsync<ClientAddRoleHandler, ClientAddRoleParameters>(host,
            new CkMethodPrincipal(AdminSubject, ["TenantManagement", "UserManagement"], [ApiScope], null,
                NormalizedSystemTenantId), null, SystemIdentityCkIds.ClientAddRoleMethodId, client.RtId.ToString(),
            new ClientAddRoleParameters { RoleName = OtherRole }, ct);

        outcome.IsSuccess.Should().BeTrue(Describe(outcome.Failure));
        _lookup.Names.Should().BeEmpty("the administrator path reads roles with its own data permission");
        (await RoleNamesAsync(host, client)).Should().BeEquivalentTo([OtherRole]);
    }

    // --- helpers -------------------------------------------------------------------------------------------------------

    private static void AssertForbidden(CkMethodFailure? failure, string reason)
    {
        failure.Should().NotBeNull();
        failure!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        failure.Parameters.Should().Contain("reason", reason);
    }

    private static string Describe(CkMethodFailure? failure) =>
        failure == null ? "" : $"{failure.Code} {JsonSerializer.Serialize(failure.Parameters)}";

    private CkMethodPrincipal Provisioner(string clientId) =>
        new(null, [IdentityServiceConstants.ClientProvisioningRole], [ApiScope], clientId, NormalizedSystemTenantId);

    private CkMethodPrincipal Admin() =>
        new(AdminSubject, ["TenantManagement", "SecretManagement"], [ApiScope], null, NormalizedSystemTenantId);

    /// <summary>An unsigned JWT with the given payload: the handler reads claims of a token the method host validated.</summary>
    private static string Jwt(object payload)
    {
        static string Encode(string json) => Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(json));
        return $"{Encode("{\"alg\":\"none\",\"typ\":\"JWT\"}")}.{Encode(JsonSerializer.Serialize(payload))}.";
    }

    /// <summary>A host with the prefix and the given role allow list (<c>null</c>: the setting is missing).</summary>
    private WebApplicationFactory<Program> HostWith(string[]? roleNames)
    {
        var host = Factory.WithWebHostBuilder(b =>
        {
            b.UseSetting($"{ClientProvisioningOptions.SectionName}:AllowedClientIdPrefixes:0", Prefix);
            if (roleNames != null)
            {
                for (var i = 0; i < roleNames.Length; i++)
                {
                    b.UseSetting($"{ClientProvisioningOptions.SectionName}:AllowedRoleNames:{i}", roleNames[i]);
                }
            }

            b.ConfigureTestServices(services =>
            {
                foreach (var descriptor in services
                             .Where(d => d.ImplementationType?.Name is "CkMethodHandlerStartupService"
                                 or "CkMethodHandlerHeartbeatService").ToList())
                {
                    services.Remove(descriptor);
                }

                // Records every name that reaches the lookup without data permission, then reads as production does.
                services.AddScoped<IProvisioningRoleLookup>(sp =>
                {
                    _lookup.Inner = ActivatorUtilities.CreateInstance<ProvisioningRoleLookup>(sp);
                    return _lookup;
                });
            });
        });
        _hosts.Add(host);
        return host;
    }

    private Task<CkMethodOutcome> AddRoleAsync(WebApplicationFactory<Program> host, string provisioner, OctoObjectId target,
        string roleName, CancellationToken ct) =>
        InvokeAsync<ClientAddRoleHandler, ClientAddRoleParameters>(host, Provisioner(provisioner),
            Jwt(new { client_id = provisioner }), SystemIdentityCkIds.ClientAddRoleMethodId, target.ToString(),
            new ClientAddRoleParameters { RoleName = roleName }, ct);

    private Task<CkMethodOutcome> UpdateAsync(WebApplicationFactory<Program> host, string provisioner,
        OctoObjectId target, ClientUpdateClientParameters parameters, CancellationToken ct) =>
        InvokeAsync<ClientUpdateClientHandler, ClientUpdateClientParameters>(host, Provisioner(provisioner),
            Jwt(new { client_id = provisioner }), SystemIdentityCkIds.ClientUpdateClientMethodId, target.ToString(),
            parameters, ct);

    private async Task<CkMethodOutcome> InvokeAsync<THandler, TParameters>(WebApplicationFactory<Program> host,
        CkMethodPrincipal principal, string? token, string methodId, string target, TParameters parameters,
        CancellationToken ct)
        where THandler : ICkMethodHandler<TParameters> where TParameters : class
    {
        using var scope = host.Services.CreateScope();
        var handler = ActivatorUtilities.CreateInstance<THandler>(scope.ServiceProvider);
        return await handler.HandleAsync(new CkMethodContext<TParameters>(Request(methodId, target, token), parameters)
        {
            CallerPrincipal = principal
        }, ct);
    }

    private async Task<CkMethodOutcome<ClientCreateClientResult>> CreateAsync(WebApplicationFactory<Program> host,
        CkMethodPrincipal principal, string? token, ClientCreateClientParameters parameters, CancellationToken ct)
    {
        using var scope = host.Services.CreateScope();
        var handler = ActivatorUtilities.CreateInstance<ClientCreateClientHandler>(scope.ServiceProvider);
        return await handler.HandleAsync(new CkMethodContext<ClientCreateClientParameters>(
            Request(SystemIdentityCkIds.ClientCreateClientMethodId, null, token), parameters)
        {
            CallerPrincipal = principal
        }, ct);
    }

    private CkMethodRequest Request(string methodId, string? target, string? token) => new(NormalizedSystemTenantId)
    {
        InvocationId = Guid.NewGuid(),
        MethodId = methodId,
        CkTypeId = "System.Identity/Client",
        TargetRtId = target,
        DeadlineUtc = TestHostMethodDeadlineFloor.DeadlineFromNow(),
        CallerAccessToken = token,
        ParametersJson = "{}"
    };

    private async Task<RtClient> CreateOwnedAsync(WebApplicationFactory<Program> host, string provisioner,
        CancellationToken ct)
    {
        var clientId = $"{Prefix}{Guid.NewGuid():N}";
        var outcome = await CreateAsync(host, Provisioner(provisioner), Jwt(new { client_id = provisioner }),
            new ClientCreateClientParameters
            {
                ClientId = clientId, ClientSecret = $"owned-secret-{Guid.NewGuid():N}", AllowedScopes = [ApiScope]
            }, ct);
        outcome.IsSuccess.Should().BeTrue(Describe(outcome.Failure));
        return (await FindAsync(host, clientId))!;
    }

    private async Task<RtClient> CreateByAdminAsync(WebApplicationFactory<Program> host, string clientId,
        CancellationToken ct)
    {
        var outcome = await CreateAsync(host, Admin(), null, new ClientCreateClientParameters
        {
            ClientId = clientId, AllowedGrantTypes = ["client_credentials"], RequireClientSecret = true
        }, ct);
        outcome.IsSuccess.Should().BeTrue(Describe(outcome.Failure));
        return (await FindAsync(host, clientId))!;
    }

    private static async Task<RtClient?> FindAsync(WebApplicationFactory<Program> host, string clientId)
    {
        using var scope = host.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<IOctoClientStore>().FindRtClientByIdAsync(clientId);
    }

    private async Task<List<string>> RoleNamesAsync(WebApplicationFactory<Program> host, RtClient client)
    {
        using var scope = host.Services.CreateScope();
        var ids = await scope.ServiceProvider.GetRequiredService<IClientRoleStore>().GetDirectRoleIdsAsync(client.RtId);
        var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<RtRole>>();
        var names = new List<string>();
        foreach (var id in ids)
        {
            names.Add((await roleManager.FindByIdAsync(id))?.Name ?? id);
        }

        return names;
    }

    private async Task<ITenantRepository> RepositoryAsync() =>
        (await Factory.Services.GetRequiredService<ISystemContext>().TryFindTenantRepositoryAsync(NormalizedSystemTenantId))!;

    /// <summary>An app role of the name (with an <c>rtWellKnownName</c>, as a blueprint seeds it), unless it exists.</summary>
    private async Task EnsureRoleAsync(string name)
    {
        var repo = await RepositoryAsync();
        using (var session = await repo.GetSessionAsync())
        {
            var existing = await repo.GetRtEntitiesByTypeAsync<RtRole>(session, RtEntityQueryOptions.Create()
                .FieldFilter(nameof(RtRole.NormalizedName), FieldFilterOperator.Equals, name.ToUpperInvariant()));
            if (existing.Items.Any())
            {
                return;
            }
        }

        await InsertRoleAsync(name);
    }

    private async Task InsertRoleAsync(string name)
    {
        var repo = await RepositoryAsync();
        using var session = await repo.GetSessionAsync();
        session.StartTransaction();
        await repo.InsertOneRtEntityAsync(session, new RtRole
        {
            RtId = OctoObjectId.GenerateNewId(), Name = name, NormalizedName = name.ToUpperInvariant(),
            RtWellKnownName = name
        });
        await session.CommitTransactionAsync();
    }

    /// <summary>Records the names that reach the lookup without the caller's data permission.</summary>
    private sealed class RecordingRoleLookup : IProvisioningRoleLookup
    {
        private readonly List<string> _names = [];

        public IProvisioningRoleLookup? Inner { get; set; }

        public IReadOnlyList<string> Names
        {
            get
            {
                lock (_names)
                {
                    return _names.ToList();
                }
            }
        }

        public Task<IReadOnlyList<RtRole>> FindRolesAsync(string allowedRoleName, CancellationToken cancellationToken)
        {
            lock (_names)
            {
                _names.Add(allowedRoleName);
            }

            return Inner!.FindRolesAsync(allowedRoleName, cancellationToken);
        }
    }
}
