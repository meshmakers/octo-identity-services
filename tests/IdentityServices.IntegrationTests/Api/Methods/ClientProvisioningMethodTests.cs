using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using FluentAssertions;
using IdentityServerPersistence;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.SystemStores;
using IdentityServices.IntegrationTests.Infrastructure;
using Meshmakers.Octo.Backend.IdentityServices.Methods;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Methods;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Meshmakers.Octo.Services.Methods;
using Meshmakers.Octo.Services.Methods.Authorization;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.Methods;

/// <summary>
///     The client provisioning path of <c>Client.CreateClient-1</c>, <c>Client.UpdateClient-1</c> and
///     <c>Client.DeleteClient-1</c> (System.Identity 3.10.0) on the real host and real MongoDB. Invariant: a service client
///     holding <c>ClientProvisioning</c> (and no tenant administration role) creates only <c>client_credentials</c> clients
///     with a configured client id prefix, without roles, URIs, offline access or mirrors, is recorded as their owner, and
///     updates (enable, disable, secret) and deletes only those - with its own client-credentials token, never with an
///     exchanged, impersonated or user token. One test per abuse case: another owner, another or no prefix, a rename that
///     drops the prefix, a wider shape on create and on update, the role, membership, secret and mirror methods, act, sub
///     and missing tokens, a missing scope and an unsafe prefix configuration. The end-to-end test shows the per-client
///     token lifetime and that a disabled client gets no new token at once while an issued token keeps its lifetime.
/// </summary>
public class ClientProvisioningMethodTests : IntegrationTestBase, IDisposable
{
    private const string Prefix = "agent-host-";
    private const string ApiScope = "octo_api";
    private const string ProvisionerA = "provisioner-a";
    private const string ProvisionerB = "provisioner-b";
    private const string AdminSubject = "507f1f77bcf86cd799439021";

    private readonly WebApplicationFactory<Program> _host;

    public ClientProvisioningMethodTests(CustomWebApplicationFactory factory) : base(factory)
    {
        _host = HostWith([Prefix], secretRoleEnforcement: "Enforce");
    }

    public void Dispose()
    {
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task Provisioner_CreatesAPrefixedClient_AsItsOwner_WithTheNarrowShape_TheLifetime_AndTheSecretAsAHash()
    {
        var ct = TestContext.Current.CancellationToken;
        var clientId = NewHostId();
        const string secret = "host-secret-value-0001";

        var outcome = await CreateAsync(ProvisionerA, new ClientCreateClientParameters
        {
            ClientId = clientId, ClientName = "A host", ClientSecret = secret, AllowedGrantTypes = ["client_credentials"],
            AllowedScopes = [ApiScope], AccessTokenLifetime = 300
        }, ct);

        outcome.IsSuccess.Should().BeTrue(Describe(outcome.Failure));
        var stored = (await FindAsync(clientId))!;
        stored.ProvisionedByClientId.Should().Be(ProvisionerA);
        stored.AllowedGrantTypes.Should().Equal("client_credentials");
        stored.AllowedScopes.Should().Contain(ApiScope);
        stored.RequireClientSecret.Should().BeTrue();
        stored.RequirePkce.Should().BeFalse();
        stored.AllowAccessTokensViaBrowser.Should().BeFalse();
        stored.AllowOfflineAccess.Should().BeFalse();
        stored.AutoProvisionInChildTenants.Should().BeFalse();
        stored.RedirectUris.Should().BeEmpty();
        stored.AccessTokenLifetime.Should().Be(300);
        stored.ClientSecrets.Should().ContainSingle().Which.Value.Should().NotBe(secret, "stored as a hash");
        (await AssignedRoleCountAsync(stored)).Should().Be(0, "a provisioned client holds no role");
    }

    [Theory]
    [InlineData("other-host-1")]
    [InlineData("agent-hos")]
    [InlineData("agent-host-")]
    [InlineData("AGENT-HOST-1")]
    [InlineData("x-agent-host-1")]
    [InlineData("octo-cli")]
    public async Task Create_WithoutTheConfiguredPrefix_IsRefused_AndNothingIsCreated(string clientId)
    {
        var ct = TestContext.Current.CancellationToken;
        var before = await FindAsync(clientId);

        var outcome = await CreateAsync(ProvisionerA, new ClientCreateClientParameters { ClientId = clientId }, ct);

        AssertForbidden(outcome.Failure, ClientProvisioningReasons.PrefixNotAllowed);
        var after = await FindAsync(clientId);
        (after?.ProvisionedByClientId).Should().Be(before?.ProvisionedByClientId, "nothing was created or changed");
        (after == null).Should().Be(before == null);
    }

    public static TheoryData<string> WiderShapes =>
    [
        "grant:urn:ietf:params:oauth:grant-type:token-exchange", "grant:urn:meshmakers:params:oauth:grant-type:impersonate",
        "grant:authorization_code", "grant:urn:ietf:params:oauth:grant-type:device_code", "grant:refresh_token",
        "grant:password", "grant:urn:meshmakers:params:oauth:grant-type:on-behalf-of", "scope:octo_agent",
        "scope:ai.llm.invoke", "redirectUris", "postLogoutRedirectUris",
        "allowedCorsOrigins", "clientUri", "frontChannelLogoutUri", "backChannelLogoutUri", "allowOfflineAccess",
        "requireClientSecret", "autoProvisionInChildTenants"
    ];

    [Theory]
    [MemberData(nameof(WiderShapes))]
    public async Task Create_WithAWiderShape_IsRefused_AndNothingIsCreated(string shape)
    {
        var ct = TestContext.Current.CancellationToken;
        var parameters = new ClientCreateClientParameters
        {
            ClientId = NewHostId(), ClientSecret = $"shape-secret-{Guid.NewGuid():N}"
        };
        Widen(parameters, shape);

        var outcome = await CreateAsync(ProvisionerA, parameters, ct);

        outcome.Failure!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed, shape);
        outcome.Failure.Parameters![CkMethodErrorParameters.Field].Should().NotBe("clientSecret",
            "the wider shape is refused, not the secret");
        (await FindAsync(parameters.ClientId)).Should().BeNull();
    }

    [Fact]
    public async Task Create_WithoutASecret_IsRefused_AProvisionedClientIsAlwaysConfidential()
    {
        var ct = TestContext.Current.CancellationToken;
        var clientId = NewHostId();

        var outcome = await CreateAsync(ProvisionerA, new ClientCreateClientParameters { ClientId = clientId }, ct);

        outcome.Failure!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed);
        outcome.Failure.Parameters![CkMethodErrorParameters.Field].Should().Be("clientSecret");
        outcome.Failure.Parameters[CkMethodErrorParameters.Reason].Should().Be("required");
        (await FindAsync(clientId)).Should().BeNull();
    }

    [Theory]
    [InlineData("act")]
    [InlineData("sub-in-token")]
    [InlineData("user-principal")]
    [InlineData("no-token")]
    [InlineData("token-of-another-client")]
    [InlineData("not-a-jwt")]
    public async Task ACallerThatIsNotItsOwnServiceToken_IsRefused_OnCreateUpdateAndDelete(string kind)
    {
        var ct = TestContext.Current.CancellationToken;
        var own = await CreateOwnedAsync(ProvisionerA, ct);
        var principal = kind == "user-principal"
            ? new CkMethodPrincipal(AdminSubject, [IdentityServiceConstants.ClientProvisioningRole], [ApiScope], null,
                NormalizedSystemTenantId)
            : Provisioner(ProvisionerA);
        var token = kind switch
        {
            "act" => Jwt(new { client_id = ProvisionerA, act = new { client_id = "someone-else" } }),
            "sub-in-token" => Jwt(new { client_id = ProvisionerA, sub = AdminSubject }),
            "no-token" => null,
            "token-of-another-client" => Jwt(new { client_id = ProvisionerB }),
            "not-a-jwt" => "not-a-jwt",
            _ => Jwt(new { client_id = ProvisionerA })
        };
        var newId = NewHostId();

        var create = await InvokeCreateAsync(principal, token, new ClientCreateClientParameters { ClientId = newId }, ct);
        var update = await InvokeUpdateAsync(principal, token, own.RtId, new ClientUpdateClientParameters { Enabled = false },
            ct);
        var delete = await InvokeDeleteAsync(principal, token, own.RtId, ct);

        AssertForbidden(create.Failure, ClientProvisioningReasons.ServiceTokenRequired);
        AssertForbidden(update.Failure, ClientProvisioningReasons.ServiceTokenRequired);
        AssertForbidden(delete.Failure, ClientProvisioningReasons.ServiceTokenRequired);
        (await FindAsync(newId)).Should().BeNull();
        (await FindAsync(own.ClientId))!.Enabled.Should().BeTrue("the refused update changed nothing");
    }

    [Fact]
    public async Task WithoutTheOctoApiScope_TheRoleIsNotAdmitted()
    {
        var ct = TestContext.Current.CancellationToken;
        var principal = new CkMethodPrincipal(null, [IdentityServiceConstants.ClientProvisioningRole], ["octo_api.read_only"],
            ProvisionerA, NormalizedSystemTenantId);

        var outcome = await InvokeCreateAsync(principal, Jwt(new { client_id = ProvisionerA }),
            new ClientCreateClientParameters { ClientId = NewHostId() }, ct);

        AssertForbidden(outcome.Failure, "role-required");
    }

    [Theory]
    [InlineData("")]
    [InlineData("xt_")]
    [InlineData("xt_agent-")]
    [InlineData("octo-")]
    [InlineData("oct")]
    [InlineData("ag")]
    [InlineData("  ")]
    public async Task WithoutASafePrefixConfigured_TheRoleCreatesNothing(string prefix)
    {
        var ct = TestContext.Current.CancellationToken;
        var host = HostWith(prefix.Length == 0 ? [] : [prefix]);
        foreach (var clientId in new[] { $"xt_agent-{Guid.NewGuid():N}", $"octo-{Guid.NewGuid():N}", NewHostId(), $"ag{Guid.NewGuid():N}" })
        {
            var outcome = await InvokeCreateAsync(Provisioner(ProvisionerA), Jwt(new { client_id = ProvisionerA }),
                new ClientCreateClientParameters { ClientId = clientId }, ct, host);

            AssertForbidden(outcome.Failure, ClientProvisioningReasons.PrefixNotAllowed);
            (await FindAsync(clientId)).Should().BeNull();
        }
    }

    [Fact]
    public async Task AClientOfAnotherProvisioner_CannotBeUpdatedDisabledRotatedOrDeleted()
    {
        var ct = TestContext.Current.CancellationToken;
        var foreign = await CreateOwnedAsync(ProvisionerB, ct);

        foreach (var change in new[]
                 {
                     new ClientUpdateClientParameters { Enabled = false },
                     new ClientUpdateClientParameters { ClientSecret = "taken-over-secret-0001" },
                     new ClientUpdateClientParameters { AccessTokenLifetime = 3600 }
                 })
        {
            AssertForbidden((await UpdateAsync(ProvisionerA, foreign.RtId, change, ct)).Failure,
                ClientProvisioningReasons.NotOwner);
        }

        AssertForbidden((await DeleteAsync(ProvisionerA, foreign.RtId, ct)).Failure, ClientProvisioningReasons.NotOwner);
        var stored = (await FindAsync(foreign.ClientId))!;
        stored.Enabled.Should().BeTrue();
        stored.ProvisionedByClientId.Should().Be(ProvisionerB);
        stored.ClientSecrets.Should().BeEquivalentTo(foreign.ClientSecrets);
    }

    [Fact]
    public async Task AClientAnAdministratorCreated_IsNeverTheProvisionersOwn_WithOrWithoutThePrefix()
    {
        var ct = TestContext.Current.CancellationToken;
        var prefixed = await CreateByAdminAsync(NewHostId(), ct);
        var unprefixed = await CreateByAdminAsync($"service-{Guid.NewGuid():N}", ct);

        prefixed.ProvisionedByClientId.Should().BeNullOrEmpty("the administrator path records no owner");
        AssertForbidden((await UpdateAsync(ProvisionerA, prefixed.RtId, new ClientUpdateClientParameters { Enabled = false },
            ct)).Failure, ClientProvisioningReasons.NotOwner);
        AssertForbidden((await DeleteAsync(ProvisionerA, prefixed.RtId, ct)).Failure, ClientProvisioningReasons.NotOwner);
        AssertForbidden((await UpdateAsync(ProvisionerA, unprefixed.RtId,
            new ClientUpdateClientParameters { Enabled = false }, ct)).Failure, ClientProvisioningReasons.PrefixNotAllowed);
        AssertForbidden((await DeleteAsync(ProvisionerA, unprefixed.RtId, ct)).Failure,
            ClientProvisioningReasons.PrefixNotAllowed);
        (await FindAsync(prefixed.ClientId))!.Enabled.Should().BeTrue();
        (await FindAsync(unprefixed.ClientId)).Should().NotBeNull();
    }

    [Theory]
    [InlineData("service-renamed")]
    [InlineData("agent-host-renamed")]
    public async Task ARename_OfAnOwnClient_IsRefused_SoThePrefixCannotBeDropped(string newIdStem)
    {
        var ct = TestContext.Current.CancellationToken;
        var own = await CreateOwnedAsync(ProvisionerA, ct);
        var newId = $"{newIdStem}-{Guid.NewGuid():N}";

        var outcome = await UpdateAsync(ProvisionerA, own.RtId, new ClientUpdateClientParameters { ClientId = newId }, ct);

        outcome.Failure!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed);
        (await FindAsync(newId)).Should().BeNull();
        (await FindAsync(own.ClientId)).Should().NotBeNull();
    }

    [Theory]
    [MemberData(nameof(WiderShapes))]
    public async Task AnUpdate_ThatWidensAnOwnClient_IsRefused(string shape)
    {
        var ct = TestContext.Current.CancellationToken;
        var own = await CreateOwnedAsync(ProvisionerA, ct);
        var parameters = new ClientUpdateClientParameters();
        Widen(parameters, shape);

        var outcome = await UpdateAsync(ProvisionerA, own.RtId, parameters, ct);

        outcome.Failure!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed, shape);
        var stored = (await FindAsync(own.ClientId))!;
        stored.AllowedGrantTypes.Should().Equal("client_credentials");
        stored.RedirectUris.Should().BeEmpty();
        stored.AllowOfflineAccess.Should().BeFalse();
        stored.AutoProvisionInChildTenants.Should().BeFalse();
        stored.RequireClientSecret.Should().BeTrue();
    }

    [Fact]
    public async Task TheOwner_DisablesEnablesAndRotatesTheSecret_WithoutSecretManagement_AndDeletes()
    {
        var ct = TestContext.Current.CancellationToken;
        var own = await CreateOwnedAsync(ProvisionerA, ct);
        var before = own.ClientSecrets.Single().Value;

        (await UpdateAsync(ProvisionerA, own.RtId, new ClientUpdateClientParameters { Enabled = false }, ct)).IsSuccess
            .Should().BeTrue();
        (await FindAsync(own.ClientId))!.Enabled.Should().BeFalse();
        (await UpdateAsync(ProvisionerA, own.RtId,
                new ClientUpdateClientParameters { Enabled = true, ClientSecret = "rotated-secret-0002", AccessTokenLifetime = 120 },
                ct))
            .IsSuccess.Should().BeTrue("the role is the right to rotate its own client's secret (Enforce mode host)");
        var stored = (await FindAsync(own.ClientId))!;
        stored.Enabled.Should().BeTrue();
        stored.AccessTokenLifetime.Should().Be(120);
        stored.ClientSecrets.Should().ContainSingle().Which.Value.Should().NotBe(before);

        (await DeleteAsync(ProvisionerA, own.RtId, ct)).IsSuccess.Should().BeTrue();
        (await FindAsync(own.ClientId)).Should().BeNull();
    }

    [Fact]
    public async Task TheRoleMembershipSecretAndMirrorMethods_RefuseTheProvisioner_OnItsOwnClient()
    {
        var ct = TestContext.Current.CancellationToken;
        var own = await CreateOwnedAsync(ProvisionerA, ct);
        var target = own.RtId.ToString();

        var outcomes = new List<(string Method, CkMethodFailure? Failure)>
        {
            ("SetRoles", (await InvokeAsync<ClientSetRolesHandler, ClientSetRolesParameters>(
                SystemIdentityCkIds.ClientSetRolesMethodId, target, new ClientSetRolesParameters { RoleNames = ["TenantManagement"] }, ct)).Failure),
            ("AddRole", (await InvokeAsync<ClientAddRoleHandler, ClientAddRoleParameters>(
                SystemIdentityCkIds.ClientAddRoleMethodId, target, new ClientAddRoleParameters { RoleName = "ClientProvisioning" }, ct)).Failure),
            ("AddSecret", (await InvokeResultAsync<ClientAddSecretHandler, ClientAddSecretParameters, ClientAddSecretResult>(
                SystemIdentityCkIds.ClientAddSecretMethodId, target, new ClientAddSecretParameters(), ct)).Failure),
            ("SetMirrorAutoProvision", (await InvokeAsync<ClientSetMirrorAutoProvisionHandler, ClientSetMirrorAutoProvisionParameters>(
                SystemIdentityCkIds.ClientSetMirrorAutoProvisionMethodId, target, new ClientSetMirrorAutoProvisionParameters { Enabled = true }, ct)).Failure),
            ("GroupAddMember", (await InvokeAsync<GroupAddMemberHandler, GroupAddMemberParameters>(
                SystemIdentityCkIds.GroupAddMemberMethodId, OctoObjectId.GenerateNewId().ToString(), new GroupAddMemberParameters { MemberKind = RtGroupMemberKindEnum.Client, MemberId = target }, ct)).Failure)
        };

        foreach (var (method, failure) in outcomes)
        {
            failure.Should().NotBeNull(method);
            failure!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden, method);
        }

        (await AssignedRoleCountAsync((await FindAsync(own.ClientId))!)).Should().Be(0);
        (await FindAsync(own.ClientId))!.AutoProvisionInChildTenants.Should().BeFalse();
    }

    [Theory]
    [InlineData(59)]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(3601)]
    public async Task AnAccessTokenLifetimeOutOfRange_IsRefused_AlsoForAnAdministrator(int seconds)
    {
        var ct = TestContext.Current.CancellationToken;
        var clientId = NewHostId();

        var byAdmin = await InvokeCreateAsync(Admin(), null,
            new ClientCreateClientParameters { ClientId = clientId, AccessTokenLifetime = seconds }, ct);
        var byProvisioner = await CreateAsync(ProvisionerA,
            new ClientCreateClientParameters
            {
                ClientId = clientId, AccessTokenLifetime = seconds, ClientSecret = $"lifetime-secret-{Guid.NewGuid():N}"
            }, ct);

        byAdmin.Failure!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed);
        byAdmin.Failure.Parameters![CkMethodErrorParameters.Field].Should().Be("accessTokenLifetime");
        byProvisioner.Failure!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed);
        byProvisioner.Failure.Parameters![CkMethodErrorParameters.Field].Should().Be("accessTokenLifetime");
        (await FindAsync(clientId)).Should().BeNull();
    }

    [Fact]
    public async Task AnAdministrator_KeepsTheAdministratorPath_NoOwner_DefaultLifetimeUnchanged()
    {
        var ct = TestContext.Current.CancellationToken;
        var stored = await CreateByAdminAsync($"service-{Guid.NewGuid():N}", ct);

        stored.ProvisionedByClientId.Should().BeNullOrEmpty();
        stored.AccessTokenLifetime.Should().Be(3600, "a client created without a lifetime keeps the platform default");
        (await InvokeUpdateAsync(Admin(), null, stored.RtId, new ClientUpdateClientParameters { AccessTokenLifetime = 600 }, ct))
            .IsSuccess.Should().BeTrue();
        (await FindAsync(stored.ClientId))!.AccessTokenLifetime.Should().Be(600);
    }

    [Fact]
    public async Task EndToEnd_ARealProvisionerToken_CreatesAHostClient_WithTheLifetime_DisablingStopsNewTokensAtOnce()
    {
        var ct = TestContext.Current.CancellationToken;
        await EnsureApiScopeAsync();
        var provisionerId = $"provisioner-{Guid.NewGuid():N}";
        const string provisionerSecret = "provisioner-secret-0001";
        await CreateProvisionerClientAsync(provisionerId, provisionerSecret);
        try
        {
            await RunEndToEndAsync(provisionerId, provisionerSecret, ct);
        }
        finally
        {
            // The provisioner must not outlive the test: the invariant test requires that nobody holds the role.
            using var scope = _host.Services.CreateScope();
            await scope.ServiceProvider.GetRequiredService<IOctoClientStore>().DeleteAsync(provisionerId);
        }
    }

    private async Task RunEndToEndAsync(string provisionerId, string provisionerSecret, CancellationToken ct)
    {
        var (principal, token) = await TokenAsync(provisionerId, provisionerSecret, ct);
        principal.Roles.Should().Contain(IdentityServiceConstants.ClientProvisioningRole);
        principal.IsServiceToken.Should().BeTrue();

        var hostId = NewHostId();
        const string hostSecret = "host-secret-value-0003";
        var created = await InvokeCreateAsync(principal, token, new ClientCreateClientParameters
        {
            ClientId = hostId, ClientSecret = hostSecret, AllowedScopes = [ApiScope], AccessTokenLifetime = 300
        }, ct);
        created.IsSuccess.Should().BeTrue(Describe(created.Failure));

        // The new client authenticates; its access token lives exactly the configured 300 s.
        var issuedAt = DateTimeOffset.UtcNow;
        var (status, accessToken) = await RequestTokenAsync(hostId, hostSecret, ct);
        status.Should().Be(HttpStatusCode.OK);
        var jwt = new JsonWebToken(accessToken!);
        (jwt.ValidTo - jwt.IssuedAt).TotalSeconds.Should().Be(300);
        jwt.TryGetPayloadValue<object>("act", out _).Should().BeFalse();

        // Disable: the next token request is refused at once.
        var stored = (await FindAsync(hostId))!;
        (await InvokeUpdateAsync(principal, token, stored.RtId, new ClientUpdateClientParameters { Enabled = false }, ct))
            .IsSuccess.Should().BeTrue();
        (await RequestTokenAsync(hostId, hostSecret, ct)).Status.Should().NotBe(HttpStatusCode.OK,
            "a disabled client gets no new token");

        // The token issued before stays a valid JWT until it expires: access tokens are stateless, so its remaining
        // lifetime is at most the client's access-token lifetime (here 300 s), never the 3600 s default.
        jwt.ValidTo.Should().BeAfter(DateTime.UtcNow, "the issued token is not revoked by disabling the client");
        (jwt.ValidTo - issuedAt.UtcDateTime).TotalSeconds.Should().BeLessThanOrEqualTo(301);

        (await InvokeDeleteAsync(principal, token, stored.RtId, ct)).IsSuccess.Should().BeTrue();
        (await FindAsync(hostId)).Should().BeNull();
    }

    /// <summary>Sets the one wider value <paramref name="shape" /> names on create or update parameters.</summary>
    [Fact]
    public async Task AfterTheTenantSetup_NobodyHoldsClientProvisioning_TheRoleIsOnlyAssignedExplicitly()
    {
        // No automatic grant on upgrade: the seed creates the role and the setup gives it to no user, group, mapping or
        // client (also not TenantOwners and not the administrators), in a new tenant as in an existing one.
        var childTenantId = $"cprov{Guid.NewGuid():N}"[..20];
        var systemContext = Factory.Services.GetRequiredService<ISystemContext>();
        using (var adminSession = await systemContext.GetAdminSessionAsync())
        {
            adminSession.StartTransaction();
            // AB#9629: own tenant - asserts that nobody in the whole new tenant holds ClientProvisioning after its
            // setup (SetupAsync path).
            await systemContext.CreateChildTenantAsync(adminSession, childTenantId, childTenantId);
            await adminSession.CommitTransactionAsync();
        }

        using (var scope = CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDefaultConfigurationCreatorService>().SetupAsync(childTenantId);
        }

        foreach (var tenantId in new[] { childTenantId, NormalizedSystemTenantId })
        {
            var repo = (await systemContext.TryFindTenantRepositoryAsync(tenantId))!;
            using var session = await repo.GetSessionAsync();
            var role = (await repo.GetRtEntitiesByTypeAsync<RtRole>(session, RtEntityQueryOptions.Create()
                    .FieldFilter(nameof(RtRole.NormalizedName), FieldFilterOperator.Equals, "CLIENTPROVISIONING")))
                .Items.Single();
            role.RtWellKnownName.Should().Be(IdentityServiceConstants.ClientProvisioningRole, tenantId);
            var holders = (await repo.GetRtAssociationsAsync(session, role.ToRtEntityId(),
                    RtAssociationExtendedQueryOptions.Create(GraphDirections.Inbound,
                        roleId: IdentityAssociationConstants.AssignedRoleId)))
                .Items.Select(a => a.OriginRtId).ToList();
            var holderClientIds = new List<string>();
            foreach (var holder in holders)
            {
                var client = await repo.GetRtEntityByRtIdAsync<RtClient>(session, holder);
                holderClientIds.Add(client?.ClientId ?? $"not-a-client:{holder}");
            }

            // The end-to-end test of this class removes its explicitly assigned provisioner client again.
            holderClientIds.Should().BeEmpty($"no setup step grants the role in tenant '{tenantId}'");
        }
    }

    private static void Widen(object parameters, string shape)
    {
        (string Property, object Value) change = shape switch
        {
            _ when shape.StartsWith("grant:", StringComparison.Ordinal) =>
                ("AllowedGrantTypes", new List<string> { "client_credentials", shape["grant:".Length..] }),
            _ when shape.StartsWith("scope:", StringComparison.Ordinal) =>
                ("AllowedScopes", new List<string> { ApiScope, shape["scope:".Length..] }),
            "redirectUris" => ("RedirectUris", new List<string> { "https://evil.example/cb" }),
            "postLogoutRedirectUris" => ("PostLogoutRedirectUris", new List<string> { "https://evil.example/out" }),
            "allowedCorsOrigins" => ("AllowedCorsOrigins", new List<string> { "https://evil.example" }),
            "clientUri" => ("ClientUri", "https://evil.example"),
            "frontChannelLogoutUri" => ("FrontChannelLogoutUri", "https://evil.example/fc"),
            "backChannelLogoutUri" => ("BackChannelLogoutUri", "https://evil.example/bc"),
            "allowOfflineAccess" => ("AllowOfflineAccess", true),
            "requireClientSecret" => ("RequireClientSecret", false),
            "autoProvisionInChildTenants" => ("AutoProvisionInChildTenants", true),
            _ => throw new ArgumentOutOfRangeException(nameof(shape), shape, null)
        };
        var property = parameters.GetType().GetProperty(change.Property)!;
        var value = change.Value is List<string> list && !property.PropertyType.IsAssignableFrom(typeof(List<string>))
            ? Activator.CreateInstance(property.PropertyType, list)
            : change.Value;
        property.SetValue(parameters, value);
    }

    private static void AssertForbidden(CkMethodFailure? failure, string reason)
    {
        failure.Should().NotBeNull();
        failure!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        failure.Parameters.Should().Contain("reason", reason);
    }

    private static string Describe(CkMethodFailure? failure) =>
        failure == null ? "" : $"{failure.Code} {JsonSerializer.Serialize(failure.Parameters)}";

    private static string NewHostId() => $"{Prefix}{Guid.NewGuid():N}";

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

    /// <summary>
    ///     The host of a prefix list and secret role enforcement, shared by the tests of this class (AB#9629, L3): its
    ///     configuration holds no per-test state.
    /// </summary>
    private WebApplicationFactory<Program> HostWith(string[] prefixes, string? secretRoleEnforcement = null) =>
        Factory.SharedWithWebHostBuilder($"prefixes={string.Join('|', prefixes)};secretRole={secretRoleEnforcement}", b =>
        {
            b.UseSetting("Methods:Identity:EnablePasswordMethods", "true");
            for (var i = 0; i < prefixes.Length; i++)
            {
                b.UseSetting($"{ClientProvisioningOptions.SectionName}:AllowedClientIdPrefixes:{i}", prefixes[i]);
            }

            if (secretRoleEnforcement != null)
            {
                b.UseSetting("IdentityApiAuthorization:SecretManagementRoleEnforcement", secretRoleEnforcement);
            }

            b.ConfigureTestServices(services =>
            {
                // The test host has no broker: drop the bus side of the method host.
                foreach (var descriptor in services
                             .Where(d => d.ImplementationType?.Name is "CkMethodHandlerStartupService"
                                 or "CkMethodHandlerHeartbeatService").ToList())
                {
                    services.Remove(descriptor);
                }
            });
        });

    private Task<CkMethodOutcome<ClientCreateClientResult>> CreateAsync(string provisioner,
        ClientCreateClientParameters parameters, CancellationToken ct) =>
        InvokeCreateAsync(Provisioner(provisioner), Jwt(new { client_id = provisioner }), parameters, ct);

    private Task<CkMethodOutcome> UpdateAsync(string provisioner, OctoObjectId target,
        ClientUpdateClientParameters parameters, CancellationToken ct) =>
        InvokeUpdateAsync(Provisioner(provisioner), Jwt(new { client_id = provisioner }), target, parameters, ct);

    private Task<CkMethodOutcome> DeleteAsync(string provisioner, OctoObjectId target, CancellationToken ct) =>
        InvokeDeleteAsync(Provisioner(provisioner), Jwt(new { client_id = provisioner }), target, ct);

    private async Task<CkMethodOutcome<ClientCreateClientResult>> InvokeCreateAsync(CkMethodPrincipal principal,
        string? token, ClientCreateClientParameters parameters, CancellationToken ct,
        WebApplicationFactory<Program>? host = null)
    {
        using var scope = (host ?? _host).Services.CreateScope();
        var handler = ActivatorUtilities.CreateInstance<ClientCreateClientHandler>(scope.ServiceProvider);
        return await handler.HandleAsync(new CkMethodContext<ClientCreateClientParameters>(
            Request(SystemIdentityCkIds.ClientCreateClientMethodId, null, token), parameters)
        {
            CallerPrincipal = principal
        }, ct);
    }

    private async Task<CkMethodOutcome> InvokeUpdateAsync(CkMethodPrincipal principal, string? token, OctoObjectId target,
        ClientUpdateClientParameters parameters, CancellationToken ct)
    {
        using var scope = _host.Services.CreateScope();
        var handler = ActivatorUtilities.CreateInstance<ClientUpdateClientHandler>(scope.ServiceProvider);
        return await handler.HandleAsync(new CkMethodContext<ClientUpdateClientParameters>(
            Request(SystemIdentityCkIds.ClientUpdateClientMethodId, target.ToString(), token), parameters)
        {
            CallerPrincipal = principal
        }, ct);
    }

    private async Task<CkMethodOutcome> InvokeDeleteAsync(CkMethodPrincipal principal, string? token, OctoObjectId target,
        CancellationToken ct)
    {
        using var scope = _host.Services.CreateScope();
        var handler = ActivatorUtilities.CreateInstance<ClientDeleteClientHandler>(scope.ServiceProvider);
        return await handler.HandleAsync(new CkMethodContext<ClientDeleteClientParameters>(
            Request(SystemIdentityCkIds.ClientDeleteClientMethodId, target.ToString(), token),
            new ClientDeleteClientParameters())
        {
            CallerPrincipal = principal
        }, ct);
    }

    /// <summary>Another method of the client or group, called by provisioner A with its own token.</summary>
    private async Task<CkMethodOutcome> InvokeAsync<THandler, TParameters>(string methodId, string target,
        TParameters parameters, CancellationToken ct)
        where THandler : ICkMethodHandler<TParameters> where TParameters : class
    {
        using var scope = _host.Services.CreateScope();
        var handler = ActivatorUtilities.CreateInstance<THandler>(scope.ServiceProvider);
        return await handler.HandleAsync(new CkMethodContext<TParameters>(
            Request(methodId, target, Jwt(new { client_id = ProvisionerA })), parameters)
        {
            CallerPrincipal = Provisioner(ProvisionerA)
        }, ct);
    }

    private async Task<CkMethodOutcome<TResult>> InvokeResultAsync<THandler, TParameters, TResult>(string methodId,
        string target, TParameters parameters, CancellationToken ct)
        where THandler : ICkMethodHandler<TParameters, TResult> where TParameters : class where TResult : class
    {
        using var scope = _host.Services.CreateScope();
        var handler = ActivatorUtilities.CreateInstance<THandler>(scope.ServiceProvider);
        return await handler.HandleAsync(new CkMethodContext<TParameters>(
            Request(methodId, target, Jwt(new { client_id = ProvisionerA })), parameters)
        {
            CallerPrincipal = Provisioner(ProvisionerA)
        }, ct);
    }

    private CkMethodRequest Request(string methodId, string? target, string? token) => new(NormalizedSystemTenantId)
    {
        InvocationId = Guid.NewGuid(),
        MethodId = methodId,
        CkTypeId = methodId.StartsWith("System.Identity/Group", StringComparison.Ordinal)
            ? "System.Identity/Group"
            : "System.Identity/Client",
        TargetRtId = target,
        DeadlineUtc = TestHostMethodDeadlineFloor.DeadlineFromNow(),
        CallerAccessToken = token,
        ParametersJson = "{}"
    };

    private async Task<RtClient> CreateOwnedAsync(string provisioner, CancellationToken ct)
    {
        var clientId = NewHostId();
        var outcome = await CreateAsync(provisioner, new ClientCreateClientParameters
        {
            ClientId = clientId, ClientSecret = $"owned-secret-{Guid.NewGuid():N}", AllowedScopes = [ApiScope]
        }, ct);
        outcome.IsSuccess.Should().BeTrue(Describe(outcome.Failure));
        return (await FindAsync(clientId))!;
    }

    private async Task<RtClient> CreateByAdminAsync(string clientId, CancellationToken ct)
    {
        var outcome = await InvokeCreateAsync(Admin(), null, new ClientCreateClientParameters
        {
            ClientId = clientId, AllowedGrantTypes = ["client_credentials"], RequireClientSecret = true
        }, ct);
        outcome.IsSuccess.Should().BeTrue(Describe(outcome.Failure));
        return (await FindAsync(clientId))!;
    }

    private async Task<RtClient?> FindAsync(string clientId)
    {
        using var scope = _host.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<IOctoClientStore>().FindRtClientByIdAsync(clientId);
    }

    private async Task<int> AssignedRoleCountAsync(RtClient client)
    {
        using var scope = _host.Services.CreateScope();
        return (await scope.ServiceProvider.GetRequiredService<IClientRoleStore>().GetDirectRoleIdsAsync(client.RtId))
            .Count();
    }

    private async Task<ITenantRepository> RepositoryAsync() =>
        (await Factory.Services.GetRequiredService<ISystemContext>().TryFindTenantRepositoryAsync(NormalizedSystemTenantId))!;

    private async Task EnsureApiScopeAsync()
    {
        var repo = await RepositoryAsync();
        using var session = await repo.GetSessionAsync();
        var existing = await repo.GetRtEntitiesByTypeAsync<RtApiScope>(session, RtEntityQueryOptions.Create()
            .FieldFilter(nameof(RtApiScope.Name), FieldFilterOperator.Equals, ApiScope));
        if (existing.Items.Any())
        {
            return;
        }

        await repo.InsertOneRtEntityAsync(session, new RtApiScope
        {
            RtId = OctoObjectId.GenerateNewId(), Name = ApiScope, DisplayName = "Octo API", Enabled = true,
            ShowInDiscoveryDocument = true, Claims = new AttributeStringValueList(), IsEmphasized = false,
            IsRequired = false
        });
    }

    /// <summary>The provisioning service client: client credentials, scope octo_api, the seeded role ClientProvisioning.</summary>
    private async Task CreateProvisionerClientAsync(string clientId, string secret)
    {
        using (var scope = _host.Services.CreateScope())
        {
            var client = new RtClientBuilder().WithClientId(clientId).WithGrantTypes("client_credentials")
                .WithScopes(ApiScope).RequireClientSecret().RequirePkce(false)
                .WithSecret("SharedSecret", OctoSecretHasher.HashSecret(secret)).Build();
            await scope.ServiceProvider.GetRequiredService<IOctoClientStore>().CreateAsync(client);
        }

        var repo = await RepositoryAsync();
        var stored = (await FindAsync(clientId))!;
        using var session = await repo.GetSessionAsync();
        var role = (await repo.GetRtEntitiesByTypeAsync<RtRole>(session, RtEntityQueryOptions.Create()
                .FieldFilter(nameof(RtRole.NormalizedName), FieldFilterOperator.Equals, "CLIENTPROVISIONING")))
            .Items.Single();
        role.RtWellKnownName.Should().Be(IdentityServiceConstants.ClientProvisioningRole, "seeded by the Bootstrap blueprint");
        session.StartTransaction();
        await repo.ApplyChangesAsync(session,
            [AssociationUpdateInfo.CreateInsert(stored.ToRtEntityId(), role.ToRtEntityId(), IdentityAssociationConstants.AssignedRoleId)],
            new OperationResult());
        await session.CommitTransactionAsync();
    }

    private async Task<(CkMethodPrincipal Principal, string Token)> TokenAsync(string clientId, string secret,
        CancellationToken ct)
    {
        var (status, token) = await RequestTokenAsync(clientId, secret, ct);
        status.Should().Be(HttpStatusCode.OK);
        var jwt = new JsonWebTokenHandler().ReadJsonWebToken(token!);
        var principal = CkMethodPrincipal.FromClaimsPrincipal(new ClaimsPrincipal(new ClaimsIdentity(jwt.Claims, "test")));
        return (principal, token!);
    }

    private async Task<(HttpStatusCode Status, string? Token)> RequestTokenAsync(string clientId, string secret,
        CancellationToken ct)
    {
        using var http = _host.CreateClient();
        var response = await http.PostAsync("/connect/token", new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = clientId,
                ["client_secret"] = secret,
                ["scope"] = ApiScope,
                ["acr_values"] = $"tenant:{NormalizedSystemTenantId}"
            }), ct);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            return (response.StatusCode, null);
        }

        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(ct))!;
        return (response.StatusCode, body["access_token"]!.GetValue<string>());
    }
}
