using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using IdentityServerPersistence.Services.Login;
using IdentityServerPersistence.SystemStores;
using IdentityServices.IntegrationTests.Infrastructure;
using Meshmakers.Octo.Backend.IdentityServices.Methods;
using Meshmakers.Octo.Communication.Contracts.DataTransferObjects;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.DataPermissions;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Methods;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Meshmakers.Octo.Services.Methods;
using Meshmakers.Octo.Services.Methods.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Microsoft.AspNetCore.Identity;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.TenantApi;

/// <summary>
///     the REST create, update and delete endpoints of identity providers, e-mail domain group rules, data permissions
///     and policies and clients, and the update and delete of external tenant user mappings, are facades of the
///     System.Identity 3.8.0 methods. Real MongoDB, real identity host (the secret-carrying methods registered on the bus,
///     <c>Methods:Identity:EnablePasswordMethods=true</c>, so the dispatcher path is the GraphQL gateway's). The tests prove:
///     REST and the method leave the same stored state (parity per type); a secret is written but never returned, neither by
///     REST nor in a method result or audit event; the REST policy and the declared roles; another tenant's token, a caller
///     without the role and a caller who may not write the type are refused and change nothing; the Bootstrap seeds still
///     import.
/// </summary>
public class IdentityCrudWave2RestMethodFacadeTests : IntegrationTestBase, IAsyncDisposable
{
    private const string UserManagement = "UserManagement";
    private const string TenantManagement = "TenantManagement";
    private const string SecretManagement = "SecretManagement";

    private readonly FacadeAuditCapture _audit;
    private readonly RequestStateProbe _probe;
    private readonly SwitchableDataPermissionEvaluator _evaluator;
    private readonly List<OctoObjectId> _createdGroups = [];
    private readonly List<string> _createdRoles = [];
    private readonly List<OctoObjectId> _createdProviders = [];

    public IdentityCrudWave2RestMethodFacadeTests(CustomWebApplicationFactory factory) : base(factory)
    {
        // AB#9629 (L3): one host per configuration for the whole class (see Host); its captures are reset per test.
        _audit = factory.GetOrCreateShared("audit", () => new FacadeAuditCapture());
        _probe = factory.GetOrCreateShared("probe", () => new RequestStateProbe());
        _evaluator = factory.GetOrCreateShared("evaluator", () => new SwitchableDataPermissionEvaluator());
        _audit.Reset();
        _probe.Reset();
    }

    public async ValueTask DisposeAsync()
    {
        // The groups and built-in roles a test created must not outlive it (tests that enumerate roles or groups).
        if (_createdGroups.Count > 0 || _createdRoles.Count > 0 || _createdProviders.Count > 0)
        {
            using var scope = CreateScope();
            var providers = scope.ServiceProvider.GetRequiredService<IOctoIdentityProviderStore>();
            foreach (var providerId in _createdProviders)
            {
                await providers.RemoveAsync(providerId);
            }

            // rules into the test's groups: a provider write judges every rule target, so none may reach the next test
            var rules = scope.ServiceProvider.GetRequiredService<IEmailDomainGroupRuleStore>();
            var created = _createdGroups.Select(g => g.ToString()).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var rule in (await rules.GetAllAsync()).Where(r => r.TargetGroupRtId != null &&
                         created.Contains(r.TargetGroupRtId.Trim())).ToList())
            {
                await rules.RemoveAsync(rule.RtId);
            }

            var groups = scope.ServiceProvider.GetRequiredService<IGroupStore>();
            foreach (var groupId in _createdGroups)
            {
                await groups.RemoveAsync(groupId);
            }

            var roles = scope.ServiceProvider.GetRequiredService<IRoleStore<RtRole>>();
            foreach (var roleId in _createdRoles)
            {
                if (await roles.FindByIdAsync(roleId, CancellationToken.None) is { } role)
                {
                    await roles.DeleteAsync(role, CancellationToken.None);
                }
            }
        }

        GC.SuppressFinalize(this);
    }

    private static readonly string GoogleCkTypeId = IdentityProviderMethodSupport.CkTypeIdOf<RtGoogleIdentityProvider>();
    private static readonly string OpenLdapCkTypeId = IdentityProviderMethodSupport.CkTypeIdOf<RtOpenLdapIdentityProvider>();

    private static readonly string[] EndpointNames =
    [
        "createProvider", "updateProvider", "deleteProvider", "createRule", "updateRule", "deleteRule", "updateMapping",
        "deleteMapping", "createPermission", "deletePermission", "createPolicy", "deletePolicy", "createClient",
        "updateClient", "deleteClient"
    ];

    public static TheoryData<string> Endpoints => new(EndpointNames);

    [Theory]
    [MemberData(nameof(Endpoints))]
    public async Task EveryEndpoint_RunsItsMethodInProcess_OutsideTheRequest_WithExactlyOneIdentityMethodEvent(
        string endpoint)
    {
        var host = Host();
        var caller = FacadeCaller.User(UserManagement, TenantManagement);
        using var client = caller.Client(host);

        var call = await CallAsync(client, endpoint);

        call.Response.StatusCode.Should().Be(call.Expected,
            $"{endpoint}: {await call.Response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}");
        var events = _audit.All.Where(e => e.GetValueOrDefault("methodId") == call.MethodId).ToList();
        events.Should().ContainSingle(endpoint);
        events[0]["outcome"].Should().Be(IdentityMethodAuditWriter.SuccessOutcome);
        events[0]["callerSubject"].Should().Be(caller.Subject);
        events[0].GetValueOrDefault("targetRtId").Should().NotBeNullOrEmpty("the created or changed entity is the target");
        _probe.Calls.Should().BeGreaterThan(0, "the method ran through the in-process transport");
        _probe.Violations.Should().Be(0, "the facade opens no request state (session, transaction) around the call");
    }

    [Theory]
    [MemberData(nameof(Endpoints))]
    public async Task ACallerWithoutTheRestPolicyRole_Is403_AndNoMethodRuns(string endpoint)
    {
        var host = Host();
        using var client = FacadeCaller.User("CommunicationManagement").Client(host);

        var call = await CallAsync(client, endpoint);

        call.Response.StatusCode.Should().Be(HttpStatusCode.Forbidden, endpoint);
        _audit.All.Where(e => e.GetValueOrDefault("methodId") == call.MethodId).Should().BeEmpty();
    }

    [Fact]
    public async Task MappingAndDataPermissionEndpoints_StillRequireUserManagement_TenantManagementIsNotEnough()
    {
        var host = Host();
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var mapping = await NewMappingAsync();

        (await client.PostAsJsonAsync(TenantApiUrl("dataPermissions"), new DataPermissionDto { PermissionId = NewName("p") },
            ct)).StatusCode.Should().Be(HttpStatusCode.Forbidden);
        (await client.DeleteAsync(TenantApiUrl($"externalTenantUserMappings/{mapping.RtId}"), ct)).StatusCode.Should()
            .Be(HttpStatusCode.Forbidden);
        // the provider, rule and client endpoints accept TenantManagement (IdentityTenantAdministrationWritePolicy)
        (await client.PostAsJsonAsync(TenantApiUrl("emailDomainGroupRules"), await RuleDtoAsync(NewName("d")), ct)).StatusCode
            .Should().Be(HttpStatusCode.Created);
    }

    [Fact]
    public async Task IdentityProvider_RestAndTheMethod_StoreTheSameProvider_AndTheSecretIsNeverReturned()
    {
        var host = Host();
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var admin = Admin(TenantManagement);
        var ct = TestContext.Current.CancellationToken;
        var restSecret = $"rest-secret-{Guid.NewGuid():N}";
        var methodSecret = $"method-secret-{Guid.NewGuid():N}";

        IdentityProviderDto dto = GoogleDto(NewName("g"), restSecret);
        var rest = await client.PostAsJsonAsync(TenantApiUrl("identityProviders"), dto, ct);
        var restBody = await rest.Content.ReadAsStringAsync(ct);
        rest.StatusCode.Should().Be(HttpStatusCode.OK, restBody);
        restBody.Should().NotContain(restSecret).And.Contain("\"clientSecretIsSet\":true");
        var restRtId = JsonDocument.Parse(restBody).RootElement.GetProperty("rtId").GetString()!;

        var methodName = NewName("g");
        var created = await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId,
            GoogleCkTypeId, null, GoogleParameters(methodName, methodSecret));
        created.Success.Should().BeTrue(created.Error?.Code);
        created.ResultJson.Should().NotContain(methodSecret, "the result is the rtId only");
        var methodRtId = JsonSerializer.Deserialize<string>(created.ResultJson!)!;

        var restStored = await LoadAsync<RtGoogleIdentityProvider>(OctoObjectId.Parse(restRtId));
        var methodStored = await LoadAsync<RtGoogleIdentityProvider>(OctoObjectId.Parse(methodRtId));
        foreach (var stored in new[] { restStored!, methodStored! })
        {
            stored.ClientId.Should().Be("google-client");
            stored.IsEnabled.Should().BeTrue();
            stored.AllowSelfRegistration.Should().BeFalse();
            stored.Description.Should().Be("A provider");
            stored.ClientSecret!.IsProtected.Should().BeTrue("the secret is stored as an encrypted envelope");
        }

        methodStored!.ClientSecret!.Envelope.Should().NotContain(methodSecret);
        AllEventText().Should().NotContain(restSecret).And.NotContain(methodSecret, "no secret in an audit event");

        // Replace without a secret keeps the stored one; called on another concrete type the target is not found.
        var envelopeBefore = methodStored.ClientSecret.Envelope;
        (await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId, GoogleCkTypeId,
            methodRtId, GoogleUpdateParameters(methodName))).Success.Should().BeTrue();
        (await LoadAsync<RtGoogleIdentityProvider>(OctoObjectId.Parse(methodRtId)))!.ClientSecret!.Envelope.Should()
            .Be(envelopeBefore);
        (await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderDeleteIdentityProviderMethodId,
            OpenLdapCkTypeId, methodRtId, new IdentityProviderDeleteIdentityProviderParameters())).Error!.Code.Should()
            .Be(CkMethodErrorCodes.MethodTargetNotFound);
        (await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId,
                "System.Identity/IdentityProvider", null, GoogleParameters(NewName("g"), methodSecret))).Error!.Code
            .Should().Be(CkMethodErrorCodes.MethodValidationFailed, "the abstract base is no provider type");

        // Delete: REST and the method; an unknown id is 404 / METHOD_TARGET_NOT_FOUND.
        (await client.DeleteAsync(TenantApiUrl($"identityProviders/{restRtId}"), ct)).StatusCode.Should()
            .Be(HttpStatusCode.OK);
        (await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderDeleteIdentityProviderMethodId,
            GoogleCkTypeId, methodRtId, new IdentityProviderDeleteIdentityProviderParameters())).Success.Should().BeTrue();
        (await LoadAsync<RtGoogleIdentityProvider>(OctoObjectId.Parse(restRtId))).Should().BeNull();
        (await LoadAsync<RtGoogleIdentityProvider>(OctoObjectId.Parse(methodRtId))).Should().BeNull();
        (await client.DeleteAsync(TenantApiUrl($"identityProviders/{restRtId}"), ct)).StatusCode.Should()
            .Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task LdapProvider_RestAndTheMethod_ApplyTheSameDefaults_AndRefuseAMissingField()
    {
        var host = Host();
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var admin = Admin(TenantManagement);
        var ct = TestContext.Current.CancellationToken;

        IdentityProviderDto dto = new OpenLdapProviderDto
        {
            Name = NewName("l"), IsEnabled = true, Host = "ldap.example.test", UserBaseDn = "ou=people,dc=example"
        };
        var rest = await client.PostAsJsonAsync(TenantApiUrl("identityProviders"), dto, ct);
        rest.StatusCode.Should().Be(HttpStatusCode.OK, await rest.Content.ReadAsStringAsync(ct));
        var restRtId = (await rest.Content.ReadFromJsonAsync<IdentityProviderDto>(ct))!.RtId!.Value;
        var created = await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId,
            OpenLdapCkTypeId, null, new IdentityProviderCreateIdentityProviderParameters
            {
                Name = NewName("l"), Enabled = true, Host = "ldap.example.test", UserBaseDn = "ou=people,dc=example"
            });
        created.Success.Should().BeTrue(created.Error?.Code);

        var restStored = await LoadAsync<RtOpenLdapIdentityProvider>(restRtId);
        var methodStored =
            await LoadAsync<RtOpenLdapIdentityProvider>(OctoObjectId.Parse(JsonSerializer.Deserialize<string>(created.ResultJson!)!));
        methodStored!.Port.Should().Be(restStored!.Port).And.Be(636);
        methodStored.UseTls.Should().Be(restStored.UseTls).And.BeTrue();
        methodStored.UserNameAttribute.Should().Be(restStored.UserNameAttribute).And.Be("uid");

        var missing = await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId,
            OpenLdapCkTypeId, null, new IdentityProviderCreateIdentityProviderParameters { Name = NewName("l"), Enabled = true });
        missing.Error!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed);
        missing.Error.Parameters.Should().Contain(CkMethodErrorParameters.Field, "host");
    }

    [Fact]
    public async Task OpenIdConnectProvider_CalledWithTheGatewayCkTypeId_StoresWhatRestStores_AndUpdatesAndDeletes()
    {
        var host = Host();
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var admin = Admin(TenantManagement);
        var ct = TestContext.Current.CancellationToken;
        var gatewayCkTypeId = GatewayCkTypeIdOf<RtAzureEntraIdIdentityProvider>();
        gatewayCkTypeId.Should().NotBe(IdentityProviderMethodSupport.CkTypeIdOf<RtAzureEntraIdIdentityProvider>(),
            "the gateway sends the element-versioned id, not the version-less id of the REST facade");

        IdentityProviderDto dto = new AzureEntraIdProviderDto
        {
            Name = NewName("e"), IsEnabled = true, AllowSelfRegistration = false, Description = "OpenID Connect",
            TenantId = "entra-tenant", Authority = "https://login.example.test/entra-tenant/v2.0",
            ClientId = "entra-client", ClientSecret = $"rest-secret-{Guid.NewGuid():N}"
        };
        var rest = await client.PostAsJsonAsync(TenantApiUrl("identityProviders"), dto, ct);
        rest.StatusCode.Should().Be(HttpStatusCode.OK, await rest.Content.ReadAsStringAsync(ct));
        var restRtId = (await rest.Content.ReadFromJsonAsync<IdentityProviderDto>(ct))!.RtId!.Value;

        var methodName = NewName("e");
        var parameters = new IdentityProviderCreateIdentityProviderParameters
        {
            Name = methodName, Enabled = true, AllowSelfRegistration = false, Description = "OpenID Connect",
            TenantId = "entra-tenant", Authority = "https://login.example.test/entra-tenant/v2.0",
            ClientId = "entra-client", ClientSecret = $"method-secret-{Guid.NewGuid():N}"
        };
        var created = await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId,
            gatewayCkTypeId, null, parameters);
        created.Success.Should().BeTrue(created.Error?.Code);
        var methodRtId = JsonSerializer.Deserialize<string>(created.ResultJson!)!;

        var restStored = await LoadAsync<RtAzureEntraIdIdentityProvider>(restRtId);
        var methodStored = await LoadAsync<RtAzureEntraIdIdentityProvider>(OctoObjectId.Parse(methodRtId));
        methodStored.Should().NotBeNull("the method created the concrete provider type");
        methodStored!.TenantId.Should().Be(restStored!.TenantId).And.Be("entra-tenant");
        methodStored.Authority.Should().Be(restStored.Authority);
        methodStored.ClientId.Should().Be(restStored.ClientId).And.Be("entra-client");
        methodStored.IsEnabled.Should().Be(restStored.IsEnabled).And.BeTrue();
        methodStored.AllowSelfRegistration.Should().Be(restStored.AllowSelfRegistration).And.BeFalse();
        methodStored.Description.Should().Be(restStored.Description);
        methodStored.ClientSecret!.IsProtected.Should().Be(restStored.ClientSecret!.IsProtected).And.BeTrue();

        // A tenant may hold a newer System.Identity: a higher element version names the same type.
        var newer = await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId,
            "System.Identity/AzureEntraIdIdentityProvider-2", methodRtId, new IdentityProviderUpdateIdentityProviderParameters
            {
                Name = methodName, Enabled = false, AllowSelfRegistration = false, Description = "changed",
                TenantId = "entra-tenant", ClientId = "entra-client"
            });
        newer.Success.Should().BeTrue(newer.Error?.Code);
        var updated = await LoadAsync<RtAzureEntraIdIdentityProvider>(OctoObjectId.Parse(methodRtId));
        updated!.Description.Should().Be("changed");
        updated.IsEnabled.Should().BeFalse();

        (await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderDeleteIdentityProviderMethodId,
            gatewayCkTypeId, methodRtId, new IdentityProviderDeleteIdentityProviderParameters())).Success.Should().BeTrue();
        (await LoadAsync<RtAzureEntraIdIdentityProvider>(OctoObjectId.Parse(methodRtId))).Should().BeNull();
        (await client.DeleteAsync(TenantApiUrl($"identityProviders/{restRtId}"), ct)).StatusCode.Should()
            .Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task LdapProvider_CalledWithTheGatewayCkTypeId_StoresWhatRestStores_AndANewerElementVersionResolves()
    {
        var host = Host();
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var admin = Admin(TenantManagement);
        var ct = TestContext.Current.CancellationToken;
        var gatewayCkTypeId = GatewayCkTypeIdOf<RtOpenLdapIdentityProvider>();
        gatewayCkTypeId.Should().NotBe(OpenLdapCkTypeId, "the gateway sends the element-versioned id");

        IdentityProviderDto dto = new OpenLdapProviderDto
        {
            Name = NewName("l"), IsEnabled = true, Host = "ldap.example.test", UserBaseDn = "ou=people,dc=example"
        };
        var rest = await client.PostAsJsonAsync(TenantApiUrl("identityProviders"), dto, ct);
        rest.StatusCode.Should().Be(HttpStatusCode.OK, await rest.Content.ReadAsStringAsync(ct));
        var restStored = await LoadAsync<RtOpenLdapIdentityProvider>(
            (await rest.Content.ReadFromJsonAsync<IdentityProviderDto>(ct))!.RtId!.Value);

        foreach (var ckTypeId in new[] { gatewayCkTypeId, "System.Identity/OpenLdapIdentityProvider-2" })
        {
            var created = await DispatchAsync(host, admin,
                SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId, ckTypeId, null,
                new IdentityProviderCreateIdentityProviderParameters
                {
                    Name = NewName("l"), Enabled = true, Host = "ldap.example.test", UserBaseDn = "ou=people,dc=example"
                });
            created.Success.Should().BeTrue($"{ckTypeId}: {created.Error?.Code}");

            var methodStored = await LoadAsync<RtOpenLdapIdentityProvider>(
                OctoObjectId.Parse(JsonSerializer.Deserialize<string>(created.ResultJson!)!));
            methodStored.Should().NotBeNull(ckTypeId);
            methodStored!.Host.Should().Be(restStored!.Host);
            methodStored.UserBaseDn.Should().Be(restStored.UserBaseDn);
            methodStored.Port.Should().Be(restStored.Port).And.Be(636);
            methodStored.UseTls.Should().Be(restStored.UseTls).And.BeTrue();
            methodStored.UserNameAttribute.Should().Be(restStored.UserNameAttribute).And.Be("uid");
            methodStored.IsEnabled.Should().Be(restStored.IsEnabled);
        }

        (await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId,
                "System.Identity/IdentityProvider-1", null, new IdentityProviderCreateIdentityProviderParameters
                {
                    Name = NewName("l"), Enabled = true, Host = "ldap.example.test", UserBaseDn = "ou=people,dc=example"
                })).Error!.Code
            .Should().Be(CkMethodErrorCodes.MethodValidationFailed, "the abstract base is no provider type in any version");
    }

    [Fact]
    public async Task EmailDomainGroupRule_RestAndTheMethod_StoreTheSameRule()
    {
        var host = Host();
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var admin = Admin(TenantManagement);
        var ct = TestContext.Current.CancellationToken;
        var g2 = (await NewGroupWithRolesAsync()).ToString();

        var rest = await client.PostAsJsonAsync(TenantApiUrl("emailDomainGroupRules"), await RuleDtoAsync(NewName("r")), ct);
        rest.StatusCode.Should().Be(HttpStatusCode.Created);
        var restRule = (await rest.Content.ReadFromJsonAsync<EmailDomainGroupRuleDto>(ct))!;
        var methodPattern = NewName("m");
        var created = await DispatchAsync(host, admin,
            SystemIdentityCkIds.EmailDomainGroupRuleCreateEmailDomainGroupRuleMethodId,
            IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, null,
            new EmailDomainGroupRuleCreateEmailDomainGroupRuleParameters
            {
                EmailDomainPattern = methodPattern, TargetGroupRtId = restRule.TargetGroupRtId!, Description = "A rule"
            });
        created.Success.Should().BeTrue(created.Error?.Code);
        var methodRtId = OctoObjectId.Parse(JsonSerializer.Deserialize<string>(created.ResultJson!)!);

        var methodRule = await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByIdAsync(methodRtId));
        methodRule!.TargetGroupRtId.Should().Be(restRule.TargetGroupRtId);
        methodRule.Description.Should().Be(restRule.Description);

        // update via REST (description omitted clears it) and via the method; unknown id = 404 / not found
        var put = await client.PutAsJsonAsync(TenantApiUrl($"emailDomainGroupRules/{restRule.RtId}"),
            new EmailDomainGroupRuleDto { EmailDomainPattern = restRule.EmailDomainPattern, TargetGroupRtId = g2 }, ct);
        put.StatusCode.Should().Be(HttpStatusCode.OK);
        (await put.Content.ReadFromJsonAsync<EmailDomainGroupRuleDto>(ct))!.Description.Should().BeNull();
        (await DispatchAsync(host, admin, SystemIdentityCkIds.EmailDomainGroupRuleUpdateEmailDomainGroupRuleMethodId,
            IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, methodRtId.ToString(),
            new EmailDomainGroupRuleUpdateEmailDomainGroupRuleParameters
            {
                EmailDomainPattern = methodPattern, TargetGroupRtId = g2
            })).Success.Should().BeTrue();
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByIdAsync(methodRtId)))!
            .TargetGroupRtId.Should().Be(g2);
        (await client.PutAsJsonAsync(TenantApiUrl($"emailDomainGroupRules/{OctoObjectId.GenerateNewId()}"),
            await RuleDtoAsync(NewName("x")), ct)).StatusCode.Should().Be(HttpStatusCode.NotFound);

        (await client.DeleteAsync(TenantApiUrl($"emailDomainGroupRules/{restRule.RtId}"), ct)).StatusCode.Should()
            .Be(HttpStatusCode.OK);
        (await DispatchAsync(host, admin, SystemIdentityCkIds.EmailDomainGroupRuleDeleteEmailDomainGroupRuleMethodId,
            IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, methodRtId.ToString(),
            new EmailDomainGroupRuleDeleteEmailDomainGroupRuleParameters())).Success.Should().BeTrue();
        (await client.DeleteAsync(TenantApiUrl($"emailDomainGroupRules/{restRule.RtId}"), ct)).StatusCode.Should()
            .Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Mapping_RestAndTheMethod_ReplaceTheRolesAlike_AndDelete()
    {
        var host = Host();
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var admin = Admin(UserManagement);
        var ct = TestContext.Current.CancellationToken;
        var restMapping = await NewMappingAsync();
        var methodMapping = await NewMappingAsync();
        var roleIds = new List<string> { await NewCustomRoleIdAsync() };

        (await client.PutAsJsonAsync(TenantApiUrl($"externalTenantUserMappings/{restMapping.RtId}"),
            new UpdateExternalTenantUserMappingDto { RoleIds = roleIds }, ct)).StatusCode.Should().Be(HttpStatusCode.OK);
        (await DispatchAsync(host, admin, SystemIdentityCkIds.ExternalTenantUserMappingUpdateMappingMethodId,
            IdentityMethodFacade.ExternalTenantUserMappingCkTypeId, methodMapping.RtId.ToString(),
            new ExternalTenantUserMappingUpdateMappingParameters { RoleIds = roleIds })).Success.Should().BeTrue();

        var rest = await WithStoreAsync<IExternalTenantUserMappingStore, RtExternalTenantUserMapping?>(s =>
            s.GetByIdAsync(restMapping.RtId));
        var method = await WithStoreAsync<IExternalTenantUserMappingStore, RtExternalTenantUserMapping?>(s =>
            s.GetByIdAsync(methodMapping.RtId));
        rest!.MappedRoleIds.Should().Equal(roleIds);
        method!.MappedRoleIds.Should().Equal(roleIds);
        method.SourceUserId.Should().Be(methodMapping.SourceUserId, "the source user never changes");

        (await client.DeleteAsync(TenantApiUrl($"externalTenantUserMappings/{restMapping.RtId}"), ct)).StatusCode
            .Should().Be(HttpStatusCode.OK);
        (await DispatchAsync(host, admin, SystemIdentityCkIds.ExternalTenantUserMappingDeleteMappingMethodId,
            IdentityMethodFacade.ExternalTenantUserMappingCkTypeId, methodMapping.RtId.ToString(),
            new ExternalTenantUserMappingDeleteMappingParameters())).Success.Should().BeTrue();
        (await WithStoreAsync<IExternalTenantUserMappingStore, RtExternalTenantUserMapping?>(s =>
            s.GetByIdAsync(methodMapping.RtId))).Should().BeNull();
        (await client.DeleteAsync(TenantApiUrl($"externalTenantUserMappings/{restMapping.RtId}"), ct)).StatusCode
            .Should().Be(HttpStatusCode.NotFound);
    }

    /// <summary>
    ///     A mapped role id that names no role of the tenant - a role name, a malformed id, an empty id, an unknown object id -
    ///     is refused before the role change guard (fail closed, as B6 of admin provisioning): <c>METHOD_VALIDATION_FAILED</c>
    ///     on <c>roleIds</c> with the refused position in <c>invalidIndexes</c>, REST 400, the mapping unchanged (also its valid
    ///     role).
    /// </summary>
    [Fact]
    public async Task MappingUpdate_WithARoleIdThatNamesNoRole_IsAValidationError_AndTheMappingIsUnchanged()
    {
        var host = Host();
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var admin = Admin(UserManagement);
        var ct = TestContext.Current.CancellationToken;

        foreach (var roleIdThatNamesNoRole in new[] { UserManagement, "no-object-id", string.Empty, OctoObjectId.GenerateNewId().ToString() })
        {
            var restMapping = await NewMappingAsync();
            var methodMapping = await NewMappingAsync();
            var roleIds = new List<string> { await NewCustomRoleIdAsync(), roleIdThatNamesNoRole };

            var restResponse = await client.PutAsJsonAsync(TenantApiUrl($"externalTenantUserMappings/{restMapping.RtId}"),
                new UpdateExternalTenantUserMappingDto { RoleIds = roleIds }, ct);
            var methodResponse = await DispatchAsync(host, admin,
                SystemIdentityCkIds.ExternalTenantUserMappingUpdateMappingMethodId,
                IdentityMethodFacade.ExternalTenantUserMappingCkTypeId, methodMapping.RtId.ToString(),
                new ExternalTenantUserMappingUpdateMappingParameters { RoleIds = roleIds });

            restResponse.StatusCode.Should().Be(HttpStatusCode.BadRequest, roleIdThatNamesNoRole);
            methodResponse.Error!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed, roleIdThatNamesNoRole);
            methodResponse.Error.Parameters.Should().Contain("field", "roleIds");
            methodResponse.Error.Parameters.Should().Contain("invalidIndexes", "1", "the custom role at index 0 names a role");
            (await restResponse.Content.ReadAsStringAsync(ct)).Should().Contain("\"invalidIndexes\":\"1\"");
            foreach (var mapping in new[] { restMapping, methodMapping })
            {
                var stored = await WithStoreAsync<IExternalTenantUserMappingStore, RtExternalTenantUserMapping?>(s =>
                    s.GetByIdAsync(mapping.RtId));
                stored!.MappedRoleIds.Should().BeNullOrEmpty(roleIdThatNamesNoRole);
            }
        }
    }

    [Fact]
    public async Task DataPermission_RestAndTheMethod_CreateThePermissionAndPolicyAlike_AndDeleteThem()
    {
        var host = Host();
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var admin = Admin(UserManagement);
        var ct = TestContext.Current.CancellationToken;
        var restId = NewName("dp.rest");
        var methodId = NewName("dp.method");

        (await client.PostAsJsonAsync(TenantApiUrl("dataPermissions"),
            new DataPermissionDto { PermissionId = restId, Description = "d" }, ct)).StatusCode.Should().Be(HttpStatusCode.OK);
        var created = await DispatchAsync(host, admin, SystemIdentityCkIds.DataPermissionCreateDataPermissionMethodId,
            IdentityMethodFacade.DataPermissionCkTypeId, null,
            new DataPermissionCreateDataPermissionParameters { PermissionId = methodId, Description = "d" });
        created.Success.Should().BeTrue(created.Error?.Code);
        // duplicate: REST 409 (was an unhandled 500) / DATA_PERMISSION_ALREADY_EXISTS
        (await client.PostAsJsonAsync(TenantApiUrl("dataPermissions"), new DataPermissionDto { PermissionId = methodId },
            ct)).StatusCode.Should().Be(HttpStatusCode.Conflict);

        var policy = new DataPolicyDto
        {
            TargetCkTypeIds = ["Test.Wave2/Thing"], Actions = ["Read"], Scope = "OwnedOnly", EnforcementMode = "AuditOnly"
        };
        var restPolicy = await client.PostAsJsonAsync(TenantApiUrl($"dataPermissions/{restId}/policies"), policy, ct);
        restPolicy.StatusCode.Should().Be(HttpStatusCode.OK);
        var restPolicyRtId = (await restPolicy.Content.ReadAsStringAsync(ct)).Trim('"');
        var methodPermission = await WithStoreAsync<IDataPermissionStore, RtDataPermission?>(s =>
            s.FindByPermissionIdAsync(methodId));
        var methodPolicy = await DispatchAsync(host, admin, SystemIdentityCkIds.DataPermissionCreatePolicyMethodId,
            IdentityMethodFacade.DataPermissionCkTypeId, methodPermission!.RtId.ToString(),
            new DataPermissionCreatePolicyParameters
            {
                TargetCkTypeIds = ["Test.Wave2/Thing"], Actions = ["Read"], Scope = RtDataPolicyScopeEnum.OwnedOnly,
                EnforcementMode = RtDataPolicyEnforcementModeEnum.AuditOnly
            });
        methodPolicy.Success.Should().BeTrue(methodPolicy.Error?.Code);

        var restPolicies = await WithStoreAsync<IDataPermissionStore, IReadOnlyList<RtDataPolicy>>(async s =>
            await s.GetPoliciesAsync((await s.FindByPermissionIdAsync(restId))!.RtId));
        var methodPolicies =
            await WithStoreAsync<IDataPermissionStore, IReadOnlyList<RtDataPolicy>>(s => s.GetPoliciesAsync(methodPermission.RtId));
        foreach (var stored in new[] { restPolicies.Single(), methodPolicies.Single() })
        {
            stored.TargetCkTypeIds.Should().Equal("Test.Wave2/Thing");
            stored.Actions.Should().Equal("Read");
            stored.Scope.Should().Be(RtDataPolicyScopeEnum.OwnedOnly);
            stored.EnforcementMode.Should().Be(RtDataPolicyEnforcementModeEnum.AuditOnly);
        }

        restPolicies.Single().RtId.ToString().Should().Be(restPolicyRtId);
        (await client.PostAsJsonAsync(TenantApiUrl($"dataPermissions/{NewName("none")}/policies"), policy, ct)).StatusCode
            .Should().Be(HttpStatusCode.NotFound);

        // delete the policy (REST) and the permission with its policies (method)
        (await client.DeleteAsync(TenantApiUrl($"dataPermissions/policies/{restPolicyRtId}"), ct)).StatusCode.Should()
            .Be(HttpStatusCode.OK);
        (await DispatchAsync(host, admin, SystemIdentityCkIds.DataPermissionDeleteDataPermissionMethodId,
            IdentityMethodFacade.DataPermissionCkTypeId, methodPermission.RtId.ToString(),
            new DataPermissionDeleteDataPermissionParameters())).Success.Should().BeTrue();
        (await client.DeleteAsync(TenantApiUrl($"dataPermissions/{restId}"), ct)).StatusCode.Should().Be(HttpStatusCode.OK);
        (await WithStoreAsync<IDataPermissionStore, RtDataPermission?>(s => s.FindByPermissionIdAsync(restId))).Should()
            .BeNull();
        (await WithStoreAsync<IDataPermissionStore, RtDataPermission?>(s => s.FindByPermissionIdAsync(methodId))).Should()
            .BeNull();
        (await client.DeleteAsync(TenantApiUrl($"dataPermissions/{restId}"), ct)).StatusCode.Should()
            .Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Client_RestAndTheMethod_StoreTheSameClient_WithTheServerDefaults_AndTheSecretOnlyAsAHash()
    {
        var host = Host();
        using var client = FacadeCaller.User(TenantManagement, SecretManagement).Client(host);
        var admin = Admin(TenantManagement, SecretManagement);
        var ct = TestContext.Current.CancellationToken;
        var restId = NewName("c");
        var methodId = NewName("c");
        var secret = $"client-secret-{Guid.NewGuid():N}";

        var rest = await client.PostAsJsonAsync(TenantApiUrl("clients"), ClientDto(restId, secret), ct);
        rest.StatusCode.Should().Be(HttpStatusCode.OK, await rest.Content.ReadAsStringAsync(ct));
        var created = await DispatchAsync(host, admin, SystemIdentityCkIds.ClientCreateClientMethodId,
            IdentityMethodFacade.ClientCkTypeId, null, ClientParameters(methodId, secret));
        created.Success.Should().BeTrue(created.Error?.Code);
        created.ResultJson.Should().NotContain(secret);

        var restStored = await FindClientAsync(restId);
        var methodStored = await FindClientAsync(methodId);
        foreach (var stored in new[] { restStored!, methodStored! })
        {
            stored.RequirePkce.Should().BeTrue("server-side default of a new client");
            stored.AccessTokenType.Should().Be(RtTokenTypeEnum.Jwt);
            stored.AllowAccessTokensViaBrowser.Should().BeTrue();
            stored.AlwaysIncludeUserClaimsInIdToken.Should().BeTrue();
            stored.RequireConsent.Should().BeFalse();
            stored.ClientName.Should().Be("A client");
            stored.AllowedGrantTypes.Should().Equal("client_credentials");
            stored.AllowedScopes.Should().Contain("openid", "the octo default scopes").And.Contain("custom_scope");
            stored.RedirectUris.Select(u => (u.Uri, u.Source)).Should().Equal(("https://app.example.test/cb", "api"));
            stored.ClientSecrets.Should().ContainSingle().Which.Value.Should().NotBe(secret, "stored as a hash");
        }

        AllEventText().Should().NotContain(secret);
        (await DispatchAsync(host, admin, SystemIdentityCkIds.ClientCreateClientMethodId, IdentityMethodFacade.ClientCkTypeId,
            null, ClientParameters(methodId, null))).Error!.Code.Should().Be(ClientCrudErrors.ClientAlreadyExists);
        (await client.PostAsJsonAsync(TenantApiUrl("clients"), ClientDto(methodId, null), ct)).StatusCode.Should()
            .Be(HttpStatusCode.Conflict);

        // update: REST and the method; a secret replaces the secrets
        (await client.PutAsJsonAsync(TenantApiUrl($"clients/{restId}"), new ClientDto { ClientName = "Renamed" }, ct))
            .StatusCode.Should().Be(HttpStatusCode.OK);
        (await DispatchAsync(host, admin, SystemIdentityCkIds.ClientUpdateClientMethodId, IdentityMethodFacade.ClientCkTypeId,
            methodStored!.RtId.ToString(), new ClientUpdateClientParameters { ClientName = "Renamed" })).Success.Should()
            .BeTrue();
        (await FindClientAsync(restId))!.ClientName.Should().Be("Renamed");
        (await FindClientAsync(methodId))!.ClientName.Should().Be("Renamed");
        (await FindClientAsync(methodId))!.ClientSecrets.Should().ContainSingle("an update without a secret keeps it");
        (await FindClientAsync(methodId))!.AllowedScopes.Should().Contain("custom_scope",
            "an update without allowedScopes keeps the scopes on the method path");
        (await FindClientAsync(restId))!.AllowedScopes.Should().NotContain("custom_scope",
            "REST resets the scopes to the octo defaults when the body has none, as before");

        // delete: REST and the method; unknown = 404 / not found
        (await client.DeleteAsync(TenantApiUrl($"clients/{restId}"), ct)).StatusCode.Should().Be(HttpStatusCode.OK);
        (await DispatchAsync(host, admin, SystemIdentityCkIds.ClientDeleteClientMethodId, IdentityMethodFacade.ClientCkTypeId,
            methodStored.RtId.ToString(), new ClientDeleteClientParameters())).Success.Should().BeTrue();
        (await FindClientAsync(restId)).Should().BeNull();
        (await FindClientAsync(methodId)).Should().BeNull();
        (await client.DeleteAsync(TenantApiUrl($"clients/{restId}"), ct)).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task AClientSecret_WithoutSecretManagement_IsRefused_OnRestAndTheMethod_AndNothingIsCreated()
    {
        var host = Host(secretRoleEnforcement: "Enforce");
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var restId = NewName("c");
        var methodId = NewName("c");

        (await client.PostAsJsonAsync(TenantApiUrl("clients"), ClientDto(restId, "s3cret-value"),
            TestContext.Current.CancellationToken)).StatusCode.Should().Be(HttpStatusCode.Forbidden);
        var refused = await DispatchAsync(host, Admin(TenantManagement), SystemIdentityCkIds.ClientCreateClientMethodId,
            IdentityMethodFacade.ClientCkTypeId, null, ClientParameters(methodId, "s3cret-value"));
        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("requiredRole", SecretManagement);

        (await FindClientAsync(restId)).Should().BeNull();
        (await FindClientAsync(methodId)).Should().BeNull();
        var withoutSecret = await DispatchAsync(host, Admin(TenantManagement), SystemIdentityCkIds.ClientCreateClientMethodId,
            IdentityMethodFacade.ClientCkTypeId, null, ClientParameters(methodId, null));
        withoutSecret.Success.Should().BeTrue("without a secret TenantManagement is enough, as on REST ({0} {1})",
            withoutSecret.Error?.Code, JsonSerializer.Serialize(withoutSecret.Error?.Parameters));
    }

    [Theory]
    [InlineData(RtDataPermissionDecision.NotPermitted)]
    [InlineData(RtDataPermissionDecision.NotVisible)]
    public async Task DeletingAPermission_WhoseBoundPolicyTheCallerMayNotWrite_IsRefused_AndNothingIsDeleted(
        RtDataPermissionDecision policyDecision)
    {
        // RemoveAsync deletes the bound policies with the permission: the caller must be able to write each of them.
        var host = Host(evaluator: PoliciesNotWritable(policyDecision));
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var restId = await NewPermissionAsync();
        var methodId = await NewPermissionAsync();
        var restPolicy = await NewPolicyAsync(restId);
        var methodPolicy = await NewPolicyAsync(methodId);
        var methodPermission =
            await WithStoreAsync<IDataPermissionStore, RtDataPermission?>(s => s.FindByPermissionIdAsync(methodId));

        var refusal = await DispatchAsync(host, Admin(UserManagement),
            SystemIdentityCkIds.DataPermissionDeleteDataPermissionMethodId, IdentityMethodFacade.DataPermissionCkTypeId,
            methodPermission!.RtId.ToString(), new DataPermissionDeleteDataPermissionParameters());
        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refusal.Error.Parameters.Should().Contain("reason", "data-permission");
        (await client.DeleteAsync(TenantApiUrl($"dataPermissions/{restId}"), ct)).StatusCode.Should()
            .Be(HttpStatusCode.Forbidden);

        foreach (var (permissionId, policyRtId) in new[] { (restId, restPolicy), (methodId, methodPolicy) })
        {
            (await WithStoreAsync<IDataPermissionStore, RtDataPermission?>(s => s.FindByPermissionIdAsync(permissionId)))
                .Should().NotBeNull(permissionId);
            (await LoadAsync<RtDataPolicy>(OctoObjectId.Parse(policyRtId))).Should().NotBeNull(policyRtId);
        }

        // Without a bound policy the same caller deletes the permission (the check is on the policies, not the permission).
        var emptyId = await NewPermissionAsync();
        (await client.DeleteAsync(TenantApiUrl($"dataPermissions/{emptyId}"), ct)).StatusCode.Should().Be(HttpStatusCode.OK);
        (await WithStoreAsync<IDataPermissionStore, RtDataPermission?>(s => s.FindByPermissionIdAsync(emptyId))).Should()
            .BeNull();
    }

    [Fact]
    public async Task UpdatingAProvider_WithoutAllowSelfRegistration_KeepsTheStoredValue()
    {
        var host = Host();
        var admin = Admin(TenantManagement);
        var name = NewName("g");
        var created = await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId,
            GoogleCkTypeId, null, GoogleParameters(name, "s"));
        created.Success.Should().BeTrue(created.Error?.Code);
        var rtId = OctoObjectId.Parse(JsonSerializer.Deserialize<string>(created.ResultJson!)!);
        (await LoadAsync<RtGoogleIdentityProvider>(rtId))!.AllowSelfRegistration.Should().BeFalse();

        // omitted: the stored false stays (a full replace must not switch self-registration on)
        var omitted = new IdentityProviderUpdateIdentityProviderParameters
        {
            Name = name, Enabled = true, Description = "A provider", ClientId = "google-client"
        };
        (await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId,
            GoogleCkTypeId, rtId.ToString(), omitted)).Success.Should().BeTrue();
        (await LoadAsync<RtGoogleIdentityProvider>(rtId))!.AllowSelfRegistration.Should().BeFalse();

        // an explicit value still replaces it, and an omitted one then keeps the new value
        var enable = new IdentityProviderUpdateIdentityProviderParameters
        {
            Name = name, Enabled = true, AllowSelfRegistration = true, Description = "A provider", ClientId = "google-client"
        };
        (await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId,
            GoogleCkTypeId, rtId.ToString(), enable)).Success.Should().BeTrue();
        (await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId,
            GoogleCkTypeId, rtId.ToString(), omitted)).Success.Should().BeTrue();
        (await LoadAsync<RtGoogleIdentityProvider>(rtId))!.AllowSelfRegistration.Should().BeTrue();

        // a create without it keeps the REST DTO default (true)
        var createOmitted = new IdentityProviderCreateIdentityProviderParameters
        {
            Name = NewName("g"), Enabled = true, Description = "A provider", ClientId = "google-client", ClientSecret = "s"
        };
        var second = await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId,
            GoogleCkTypeId, null, createOmitted);
        second.Success.Should().BeTrue(second.Error?.Code);
        (await LoadAsync<RtGoogleIdentityProvider>(OctoObjectId.Parse(JsonSerializer.Deserialize<string>(second.ResultJson!)!)))!
            .AllowSelfRegistration.Should().BeTrue();
    }

    [Fact]
    public async Task ATokenOfAnotherTenant_IsRefused_AndNothingIsCreated()
    {
        var host = Host(enforceTenantGate: true);
        var foreign = new CkMethodPrincipal(Guid.NewGuid().ToString("N"),
            [UserManagement, TenantManagement, SecretManagement], ["octo_api"])
        {
            IsFromAccessToken = true, TokenTenantId = "othertenantcf"
        };
        var providerName = NewName("g");
        var pattern = NewName("d");
        var permissionId = NewName("dp");
        var clientId = NewName("c");

        var refusals = new[]
        {
            await DispatchAsync(host, foreign, SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId,
                GoogleCkTypeId, null, GoogleParameters(providerName, "s")),
            await DispatchAsync(host, foreign, SystemIdentityCkIds.EmailDomainGroupRuleCreateEmailDomainGroupRuleMethodId,
                IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, null,
                new EmailDomainGroupRuleCreateEmailDomainGroupRuleParameters { EmailDomainPattern = pattern, TargetGroupRtId = (await NewGroupWithRolesAsync()).ToString() }),
            await DispatchAsync(host, foreign, SystemIdentityCkIds.DataPermissionCreateDataPermissionMethodId,
                IdentityMethodFacade.DataPermissionCkTypeId, null,
                new DataPermissionCreateDataPermissionParameters { PermissionId = permissionId }),
            await DispatchAsync(host, foreign, SystemIdentityCkIds.ClientCreateClientMethodId,
                IdentityMethodFacade.ClientCkTypeId, null, ClientParameters(clientId, null))
        };

        foreach (var refusal in refusals)
        {
            refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
            refusal.Error.Parameters.Should().Contain("reason", "tenant-not-allowed");
        }

        // The updates and deletes too: every instance method on a fresh target of this tenant, nothing changes.
        foreach (var endpoint in EndpointNames.Where(e => !e.StartsWith("create", StringComparison.Ordinal) ||
                                                          e == "createPolicy"))
        {
            var call = await PrepareMethodCallAsync(endpoint);
            var refusal = await DispatchAsync(host, foreign, call.MethodId, call.CkTypeId, call.TargetRtId, call.Parameters);
            refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden, endpoint);
            refusal.Error.Parameters.Should().Contain("reason", "tenant-not-allowed", endpoint);
            await call.AssertUnchanged();
        }

        using var client = (FacadeCaller.User(UserManagement, TenantManagement) with { TokenTenant = "othertenantcf" })
            .Client(host);
        (await client.PostAsJsonAsync(TenantApiUrl("clients"), ClientDto(clientId, null),
            TestContext.Current.CancellationToken)).StatusCode.Should().Be(HttpStatusCode.Forbidden);
        var providerRtId = await NewProviderAsync();
        (await client.DeleteAsync(TenantApiUrl($"identityProviders/{providerRtId}"),
            TestContext.Current.CancellationToken)).StatusCode.Should().Be(HttpStatusCode.Forbidden);
        (await WithStoreAsync<IOctoIdentityProviderStore, RtIdentityProvider?>(s => s.GetByIdAsync(providerRtId))).Should()
            .NotBeNull();

        (await WithStoreAsync<IOctoIdentityProviderStore, RtIdentityProvider?>(s => s.GetByNameAsync(providerName))).Should()
            .BeNull();
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByDomainPatternAsync(pattern)))
            .Should().BeNull();
        (await WithStoreAsync<IDataPermissionStore, RtDataPermission?>(s => s.FindByPermissionIdAsync(permissionId))).Should()
            .BeNull();
        (await FindClientAsync(clientId)).Should().BeNull();
    }

    [Fact]
    public async Task ACallerWhoMayNotWriteTheType_IsRefusedOnEveryCreate_AndNothingIsCreated()
    {
        var host = Host(denyReads: true);
        using var client = FacadeCaller.User(UserManagement, TenantManagement, SecretManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        IdentityProviderDto provider = GoogleDto(NewName("g"), "s");
        var pattern = NewName("d");
        var permissionId = NewName("dp");
        var clientId = NewName("c");

        (await client.PostAsJsonAsync(TenantApiUrl("identityProviders"), provider, ct)).StatusCode.Should()
            .Be(HttpStatusCode.NotFound);
        (await client.PostAsJsonAsync(TenantApiUrl("emailDomainGroupRules"), await RuleDtoAsync(pattern), ct)).StatusCode.Should()
            .Be(HttpStatusCode.NotFound);
        (await client.PostAsJsonAsync(TenantApiUrl("dataPermissions"), new DataPermissionDto { PermissionId = permissionId },
            ct)).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await client.PostAsJsonAsync(TenantApiUrl("clients"), ClientDto(clientId, null), ct)).StatusCode.Should()
            .Be(HttpStatusCode.NotFound);

        (await WithStoreAsync<IOctoIdentityProviderStore, RtIdentityProvider?>(s => s.GetByNameAsync(provider.Name!)))
            .Should().BeNull();
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByDomainPatternAsync(pattern)))
            .Should().BeNull();
        (await WithStoreAsync<IDataPermissionStore, RtDataPermission?>(s => s.FindByPermissionIdAsync(permissionId))).Should()
            .BeNull();
        (await FindClientAsync(clientId)).Should().BeNull();
    }

    public static TheoryData<string, string> MethodPathRefusals
    {
        get
        {
            var data = new TheoryData<string, string>();
            foreach (var name in EndpointNames)
            {
                data.Add(name, "CommunicationManagement");
                data.Add(name, NoOctoApiScope);
                if (name is "updateMapping" or "deleteMapping" or "createPermission" or "deletePermission" or
                    "createPolicy" or "deletePolicy")
                {
                    data.Add(name, TenantManagement);
                }
            }

            return data;
        }
    }

    private const string NoOctoApiScope = "UserManagement+TenantManagement without octo_api";

    [Theory]
    [MemberData(nameof(MethodPathRefusals))]
    public async Task TheMethodPath_RefusesACallerWithoutTheDeclaredRoleOrScope_AndChangesNothing(string endpoint,
        string callerKind)
    {
        var host = Host();
        var caller = callerKind == NoOctoApiScope
            ? new CkMethodPrincipal(Guid.NewGuid().ToString("N"), [UserManagement, TenantManagement], [])
            : Admin(callerKind);
        var call = await PrepareMethodCallAsync(endpoint);

        var response = await DispatchAsync(host, caller, call.MethodId, call.CkTypeId, call.TargetRtId, call.Parameters);

        response.Success.Should().BeFalse($"{endpoint} by {callerKind}");
        response.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden, $"{endpoint} by {callerKind}");
        await call.AssertUnchanged();
    }

    [Fact]
    public void TheCrudMethods_RunInThisProcess()
    {
        var transport = Host().Services.GetRequiredService<ICkInProcessMethodTransport>();

        foreach (var methodId in new[]
                 {
                     SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId,
                     SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId,
                     SystemIdentityCkIds.IdentityProviderDeleteIdentityProviderMethodId,
                     SystemIdentityCkIds.EmailDomainGroupRuleCreateEmailDomainGroupRuleMethodId,
                     SystemIdentityCkIds.EmailDomainGroupRuleUpdateEmailDomainGroupRuleMethodId,
                     SystemIdentityCkIds.EmailDomainGroupRuleDeleteEmailDomainGroupRuleMethodId,
                     SystemIdentityCkIds.ExternalTenantUserMappingUpdateMappingMethodId,
                     SystemIdentityCkIds.ExternalTenantUserMappingDeleteMappingMethodId,
                     SystemIdentityCkIds.DataPermissionCreateDataPermissionMethodId,
                     SystemIdentityCkIds.DataPermissionDeleteDataPermissionMethodId,
                     SystemIdentityCkIds.DataPermissionCreatePolicyMethodId,
                     SystemIdentityCkIds.DataPolicyDeleteDataPolicyMethodId,
                     SystemIdentityCkIds.ClientCreateClientMethodId, SystemIdentityCkIds.ClientUpdateClientMethodId,
                     SystemIdentityCkIds.ClientDeleteClientMethodId
                 })
        {
            transport.CanHandle(methodId).Should().BeTrue(methodId);
        }
    }

    // A rule adds every new user of its domain to the target group, so the caller must be able to write that group
    // (and the group a rule leaves). Abuse cases: a read-only group, an unreadable group, moving a rule onto a read-only group,
    // moving a rule away from a read-only group, deleting a rule of a read-only group. Every refusal stores nothing.

    // E-mail domain patterns and identity provider names are unique per tenant (ignoring case), and a rule must point
    // at an existing group - on REST and on the method alike.

    [Fact]
    public async Task EmailDomainGroupRule_ADuplicatePattern_IsRefused_ByRestAndTheMethod_IgnoringCase()
    {
        var host = Host();
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var admin = Admin(TenantManagement);
        var ct = TestContext.Current.CancellationToken;
        var pattern = NewName("dup") + ".example";

        var first = await client.PostAsJsonAsync(TenantApiUrl("emailDomainGroupRules"), await RuleDtoAsync(pattern), ct);
        first.StatusCode.Should().Be(HttpStatusCode.Created, await first.Content.ReadAsStringAsync(ct));
        var firstRule = (await first.Content.ReadFromJsonAsync<EmailDomainGroupRuleDto>(ct))!;

        (await client.PostAsJsonAsync(TenantApiUrl("emailDomainGroupRules"), await RuleDtoAsync(pattern.ToUpperInvariant()),
            ct)).StatusCode.Should().Be(HttpStatusCode.Conflict);
        (await DispatchAsync(host, admin, SystemIdentityCkIds.EmailDomainGroupRuleCreateEmailDomainGroupRuleMethodId,
                IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, null,
                new EmailDomainGroupRuleCreateEmailDomainGroupRuleParameters
                {
                    EmailDomainPattern = pattern, TargetGroupRtId = (await NewGroupWithRolesAsync()).ToString()
                })).Error!.Code.Should().Be(EmailDomainGroupRuleMethodErrors.RuleAlreadyExists);

        // update of another rule onto the pattern: refused on both transports, the other rule keeps its pattern
        var other = await NewRuleAsync();
        var otherPattern = (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByIdAsync(other)))!
            .EmailDomainPattern;
        (await client.PutAsJsonAsync(TenantApiUrl($"emailDomainGroupRules/{other}"), await RuleDtoAsync(pattern), ct))
            .StatusCode.Should().Be(HttpStatusCode.Conflict);
        (await DispatchAsync(host, admin, SystemIdentityCkIds.EmailDomainGroupRuleUpdateEmailDomainGroupRuleMethodId,
                IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, other.ToString(),
                new EmailDomainGroupRuleUpdateEmailDomainGroupRuleParameters
                {
                    EmailDomainPattern = pattern.ToUpperInvariant(), TargetGroupRtId = (await NewGroupWithRolesAsync()).ToString()
                })).Error!.Code.Should().Be(EmailDomainGroupRuleMethodErrors.RuleAlreadyExists);
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByIdAsync(other)))!
            .EmailDomainPattern.Should().Be(otherPattern);

        // the rule itself keeps its pattern on an update
        (await client.PutAsJsonAsync(TenantApiUrl($"emailDomainGroupRules/{firstRule.RtId}"),
                new EmailDomainGroupRuleDto { EmailDomainPattern = pattern, TargetGroupRtId = firstRule.TargetGroupRtId }, ct))
            .StatusCode.Should().Be(HttpStatusCode.OK);

        (await WithStoreAsync<IEmailDomainGroupRuleStore, IEnumerable<RtEmailDomainGroupRule>>(s => s.GetAllAsync()))
            .Count(r => string.Equals(r.EmailDomainPattern, pattern, StringComparison.OrdinalIgnoreCase)).Should().Be(1);
    }

    [Fact]
    public async Task EmailDomainGroupRule_AGroupThatDoesNotExist_IsRefused_ByRestAndTheMethod_AndStoresNothing()
    {
        var host = Host();
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var admin = Admin(TenantManagement);
        var ct = TestContext.Current.CancellationToken;
        var restPattern = NewName("ng");
        var methodPattern = NewName("ng");

        foreach (var missing in new[] { OctoObjectId.GenerateNewId().ToString(), "no-object-id" })
        {
            (await client.PostAsJsonAsync(TenantApiUrl("emailDomainGroupRules"),
                    new EmailDomainGroupRuleDto { EmailDomainPattern = restPattern, TargetGroupRtId = missing }, ct))
                .StatusCode.Should().Be(HttpStatusCode.BadRequest);
            var created = await DispatchAsync(host, admin,
                SystemIdentityCkIds.EmailDomainGroupRuleCreateEmailDomainGroupRuleMethodId,
                IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, null,
                new EmailDomainGroupRuleCreateEmailDomainGroupRuleParameters
                {
                    EmailDomainPattern = methodPattern, TargetGroupRtId = missing
                });
            created.Error!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed);
            created.Error.Parameters.Should().Contain("field", "targetGroupRtId");
        }

        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByDomainPatternAsync(restPattern)))
            .Should().BeNull();
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByDomainPatternAsync(methodPattern)))
            .Should().BeNull();

        // an update onto a group that does not exist leaves the rule as it was
        var group = (await NewGroupWithRolesAsync()).ToString();
        var rule = await NewRuleAsync(group);
        (await DispatchAsync(host, admin, SystemIdentityCkIds.EmailDomainGroupRuleUpdateEmailDomainGroupRuleMethodId,
                IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, rule.ToString(),
                new EmailDomainGroupRuleUpdateEmailDomainGroupRuleParameters
                {
                    EmailDomainPattern = NewName("ng"), TargetGroupRtId = OctoObjectId.GenerateNewId().ToString()
                })).Error!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed);
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByIdAsync(rule)))!
            .TargetGroupRtId.Should().Be(group);
    }

    [Fact]
    public async Task IdentityProvider_ADuplicateName_IsRefused_ByRestAndTheMethod_IgnoringCase()
    {
        var host = Host();
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var admin = Admin(TenantManagement);
        var ct = TestContext.Current.CancellationToken;
        var name = NewName("dupp");

        var rest = await client.PostAsJsonAsync(TenantApiUrl("identityProviders"), (IdentityProviderDto)GoogleDto(name, "s"), ct);
        rest.StatusCode.Should().Be(HttpStatusCode.OK, await rest.Content.ReadAsStringAsync(ct));
        var restRtId = JsonDocument.Parse(await rest.Content.ReadAsStringAsync(ct)).RootElement.GetProperty("rtId").GetString()!;

        (await client.PostAsJsonAsync(TenantApiUrl("identityProviders"),
            (IdentityProviderDto)GoogleDto(name.ToUpperInvariant(), "s"), ct)).StatusCode.Should().Be(HttpStatusCode.Conflict);
        (await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId,
                GoogleCkTypeId, null, GoogleParameters(name, "s"))).Error!.Code.Should()
            .Be(IdentityProviderMethodErrors.IdentityProviderAlreadyExists);

        // another provider renamed onto the name: refused on both transports, it keeps its name
        var other = await NewProviderAsync();
        var otherName = (await WithStoreAsync<IOctoIdentityProviderStore, RtIdentityProvider?>(s => s.GetByIdAsync(other)))!.Name;
        (await client.PutAsJsonAsync(TenantApiUrl($"identityProviders/{other}"), (IdentityProviderDto)GoogleDto(name, null), ct))
            .StatusCode.Should().Be(HttpStatusCode.Conflict);
        (await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId, GoogleCkTypeId,
                other.ToString(), GoogleUpdateParameters(name.ToUpperInvariant()))).Error!.Code.Should()
            .Be(IdentityProviderMethodErrors.IdentityProviderAlreadyExists);
        (await WithStoreAsync<IOctoIdentityProviderStore, RtIdentityProvider?>(s => s.GetByIdAsync(other)))!.Name.Should()
            .Be(otherName);

        // the provider itself keeps its name on an update
        (await DispatchAsync(host, admin, SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId, GoogleCkTypeId,
            restRtId, GoogleUpdateParameters(name))).Success.Should().BeTrue();
        (await WithStoreAsync<IOctoIdentityProviderStore, IEnumerable<RtIdentityProvider>>(s => s.GetAllAsync()))
            .Count(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)).Should().Be(1);
    }

    [Fact]
    public async Task EmailDomainGroupRule_Create_IntoAReadOnlyGroup_IsForbidden_ByRestAndTheMethod_AndStoresNothing()
    {
        var group = (await NewGroupWithRolesAsync()).ToString();
        var host = Host(evaluator: GroupNotWritable(group, RtDataPermissionDecision.NotPermitted));
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var restPattern = NewName("ro");
        var methodPattern = NewName("ro");

        var rest = await client.PostAsJsonAsync(TenantApiUrl("emailDomainGroupRules"),
            new EmailDomainGroupRuleDto { EmailDomainPattern = restPattern, TargetGroupRtId = group }, ct);
        var method = await DispatchAsync(host, Admin(UserManagement),
            SystemIdentityCkIds.EmailDomainGroupRuleCreateEmailDomainGroupRuleMethodId,
            IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, null,
            new EmailDomainGroupRuleCreateEmailDomainGroupRuleParameters
            {
                EmailDomainPattern = methodPattern, TargetGroupRtId = group
            });

        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden, await rest.Content.ReadAsStringAsync(ct));
        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        method.Error.Parameters.Should().Contain("reason", "data-permission");
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByDomainPatternAsync(restPattern)))
            .Should().BeNull();
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByDomainPatternAsync(methodPattern)))
            .Should().BeNull();
    }

    [Fact]
    public async Task EmailDomainGroupRule_Create_IntoAnUnreadableGroup_IsNotFound_WithoutTellingItExists_AndStoresNothing()
    {
        var group = (await NewGroupWithRolesAsync()).ToString();
        var host = Host(evaluator: GroupNotWritable(group, RtDataPermissionDecision.NotVisible));
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var restPattern = NewName("nv");
        var methodPattern = NewName("nv");

        var rest = await client.PostAsJsonAsync(TenantApiUrl("emailDomainGroupRules"),
            new EmailDomainGroupRuleDto { EmailDomainPattern = restPattern, TargetGroupRtId = group }, ct);
        var method = await DispatchAsync(host, Admin(UserManagement),
            SystemIdentityCkIds.EmailDomainGroupRuleCreateEmailDomainGroupRuleMethodId,
            IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, null,
            new EmailDomainGroupRuleCreateEmailDomainGroupRuleParameters
            {
                EmailDomainPattern = methodPattern, TargetGroupRtId = group
            });

        rest.StatusCode.Should().Be(HttpStatusCode.BadRequest, await rest.Content.ReadAsStringAsync(ct));
        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed);
        method.Error.Parameters.Should().Contain(CkMethodErrorParameters.Field, "targetGroupRtId");
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByDomainPatternAsync(restPattern)))
            .Should().BeNull();
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByDomainPatternAsync(methodPattern)))
            .Should().BeNull();
    }

    [Fact]
    public async Task EmailDomainGroupRule_Update_OntoAReadOnlyGroup_IsForbidden_AndTheRuleIsUnchanged()
    {
        var readOnly = (await NewGroupWithRolesAsync()).ToString();
        var host = Host(evaluator: GroupNotWritable(readOnly, RtDataPermissionDecision.NotPermitted));
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var original = (await NewGroupWithRolesAsync()).ToString();
        var restRule = await NewRuleAsync(original);
        var methodRule = await NewRuleAsync(original);

        var rest = await client.PutAsJsonAsync(TenantApiUrl($"emailDomainGroupRules/{restRule}"),
            new EmailDomainGroupRuleDto { EmailDomainPattern = NewName("u"), TargetGroupRtId = readOnly }, ct);
        var method = await DispatchAsync(host, Admin(UserManagement),
            SystemIdentityCkIds.EmailDomainGroupRuleUpdateEmailDomainGroupRuleMethodId,
            IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, methodRule.ToString(),
            new EmailDomainGroupRuleUpdateEmailDomainGroupRuleParameters
            {
                EmailDomainPattern = NewName("u"), TargetGroupRtId = readOnly
            });

        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden, await rest.Content.ReadAsStringAsync(ct));
        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        foreach (var rtId in new[] { restRule, methodRule })
        {
            (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByIdAsync(rtId)))!
                .TargetGroupRtId.Should().Be(original, "a refused update changes nothing");
        }
    }

    [Fact]
    public async Task EmailDomainGroupRule_Update_AwayFromAReadOnlyGroup_IsForbidden_AndSoIsKeepingIt()
    {
        var readOnly = (await NewGroupWithRolesAsync()).ToString();
        var host = Host(evaluator: GroupNotWritable(readOnly, RtDataPermissionDecision.NotPermitted));
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var rule = await NewRuleAsync(readOnly);
        var writable = (await NewGroupWithRolesAsync()).ToString();

        var away = await client.PutAsJsonAsync(TenantApiUrl($"emailDomainGroupRules/{rule}"),
            new EmailDomainGroupRuleDto { EmailDomainPattern = NewName("a"), TargetGroupRtId = writable }, ct);
        var methodAway = await DispatchAsync(host, Admin(UserManagement),
            SystemIdentityCkIds.EmailDomainGroupRuleUpdateEmailDomainGroupRuleMethodId,
            IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, rule.ToString(),
            new EmailDomainGroupRuleUpdateEmailDomainGroupRuleParameters
            {
                EmailDomainPattern = NewName("a"), TargetGroupRtId = writable
            });

        away.StatusCode.Should().Be(HttpStatusCode.Forbidden, await away.Content.ReadAsStringAsync(ct));
        methodAway.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByIdAsync(rule)))!
            .TargetGroupRtId.Should().Be(readOnly);

        // the stored group stays the target: no group changes its future members, but the rule's own target group is still
        // read-only, so even a description change is refused (the rule keeps adding users to that group)
        var same = await client.PutAsJsonAsync(TenantApiUrl($"emailDomainGroupRules/{rule}"),
            new EmailDomainGroupRuleDto { EmailDomainPattern = NewName("s"), TargetGroupRtId = readOnly }, ct);
        same.StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task EmailDomainGroupRule_Delete_OfAReadOnlyGroup_IsForbidden_AndTheRuleStays()
    {
        var readOnly = (await NewGroupWithRolesAsync()).ToString();
        var host = Host(evaluator: GroupNotWritable(readOnly, RtDataPermissionDecision.NotPermitted));
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var restRule = await NewRuleAsync(readOnly);
        var methodRule = await NewRuleAsync(readOnly);

        var rest = await client.DeleteAsync(TenantApiUrl($"emailDomainGroupRules/{restRule}"), ct);
        var method = await DispatchAsync(host, Admin(UserManagement),
            SystemIdentityCkIds.EmailDomainGroupRuleDeleteEmailDomainGroupRuleMethodId,
            IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, methodRule.ToString(),
            new EmailDomainGroupRuleDeleteEmailDomainGroupRuleParameters());

        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden, await rest.Content.ReadAsStringAsync(ct));
        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        method.Error.Parameters.Should().Contain("reason", "data-permission");
        foreach (var rtId in new[] { restRule, methodRule })
        {
            (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s => s.GetByIdAsync(rtId)))
                .Should().NotBeNull("a refused delete keeps the rule");
        }
    }

    [Fact]
    public async Task EmailDomainGroupRule_AWritableGroup_UnderTheSamePolicy_IsCreatedMovedAndDeleted()
    {
        var readOnly = (await NewGroupWithRolesAsync()).ToString();
        var host = Host(evaluator: GroupNotWritable(readOnly, RtDataPermissionDecision.NotPermitted));
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var first = (await NewGroupWithRolesAsync()).ToString();
        var second = (await NewGroupWithRolesAsync()).ToString();

        var created = await client.PostAsJsonAsync(TenantApiUrl("emailDomainGroupRules"),
            new EmailDomainGroupRuleDto { EmailDomainPattern = NewName("w"), TargetGroupRtId = first }, ct);
        created.StatusCode.Should().Be(HttpStatusCode.Created, await created.Content.ReadAsStringAsync(ct));
        var rule = (await created.Content.ReadFromJsonAsync<EmailDomainGroupRuleDto>(ct))!;
        (await client.PutAsJsonAsync(TenantApiUrl($"emailDomainGroupRules/{rule.RtId}"),
                new EmailDomainGroupRuleDto { EmailDomainPattern = rule.EmailDomainPattern, TargetGroupRtId = second }, ct))
            .StatusCode.Should().Be(HttpStatusCode.OK);
        (await client.DeleteAsync(TenantApiUrl($"emailDomainGroupRules/{rule.RtId}"), ct)).StatusCode.Should()
            .Be(HttpStatusCode.OK);
    }

    // A provider's default group and a rule's target group add users at their first login, so setting one runs the
    // role change guard of a member added to the group. Abuse cases: provider default group with a built-in role the caller
    // does not hold (create, update, also through a nested group), provider default group under an enforcing data policy
    // (create, update onto, move away, clear, delete; unreadable group), rule into a group with a built-in role the caller does
    // not hold (create, update by method and REST). Every refusal stores nothing.

    [Fact]
    public async Task IdentityProvider_DefaultGroupWithABuiltInRoleTheCallerLacks_IsRefused_RoleNotHeld_AndStoresNothing()
    {
        var host = Host();
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var role = await NewBuiltInRoleAsync();
        var group = (await NewGroupWithRolesAsync(role)).ToString();
        var restName = NewName("dg");
        var methodName = NewName("dg");

        var restDto = GoogleDto(restName, "s");
        restDto.DefaultGroupRtId = group;
        var rest = await client.PostAsJsonAsync(TenantApiUrl("identityProviders"), (IdentityProviderDto)restDto, ct);
        var parameters = GoogleParameters(methodName, "s", group);
        var method = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId, GoogleCkTypeId, null, parameters);

        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden, await rest.Content.ReadAsStringAsync(ct));
        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        method.Error.Parameters.Should().Contain("reason", "role-not-held");
        method.Error.Parameters.Should().Contain("roleNames", role);
        (await ProviderNamedAsync(restName)).Should().BeNull();
        (await ProviderNamedAsync(methodName)).Should().BeNull();

        // update: setting the group on an existing provider is refused the same way, the provider keeps no default group
        var existing = await NewProviderAsync();
        var update = GoogleUpdateParameters(NewName("dg"), group);
        var updated = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId, GoogleCkTypeId, existing.ToString(), update);
        updated.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        (await LoadAsync<RtGoogleIdentityProvider>(existing))!.DefaultGroupRtId.Should().BeNull();

        // a caller who holds the role may set it
        var holder = await DispatchAsync(host, Admin(TenantManagement, role),
            SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId, GoogleCkTypeId, existing.ToString(), update);
        holder.Success.Should().BeTrue(holder.Error?.Code);
        (await LoadAsync<RtGoogleIdentityProvider>(existing))!.DefaultGroupRtId.Should().Be(group);

        // abuse: a caller without the role keeps the default group and changes who may join it (here the provider's
        // client); the other fields decide who joins, so an update that keeps the group is guarded too
        var keepGroup = GoogleUpdateParameters(NewName("dg"), group, allowSelfRegistration: true);
        var kept = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId, GoogleCkTypeId, existing.ToString(),
            keepGroup);
        kept.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        kept.Error.Parameters.Should().Contain("reason", "role-not-held");
        (await LoadAsync<RtGoogleIdentityProvider>(existing))!.Name.Should().NotBe(keepGroup.Name);
    }

    [Fact]
    public async Task IdentityProvider_DefaultGroupUnderAnEnforcingPolicy_NeedsWriteOnTheGroup_ForCreateAndDelete()
    {
        var readOnly = (await NewGroupWithRolesAsync()).ToString();
        var host = Host(evaluator: GroupNotWritable(readOnly, RtDataPermissionDecision.NotPermitted));
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var restName = NewName("dp");

        var restDto = GoogleDto(restName, "s");
        restDto.DefaultGroupRtId = readOnly;
        var rest = await client.PostAsJsonAsync(TenantApiUrl("identityProviders"), (IdentityProviderDto)restDto, ct);
        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden, await rest.Content.ReadAsStringAsync(ct));
        (await ProviderNamedAsync(restName)).Should().BeNull();

        var existing = await NewProviderAsync(readOnly);
        var deleted = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderDeleteIdentityProviderMethodId, GoogleCkTypeId, existing.ToString(),
            new IdentityProviderDeleteIdentityProviderParameters());
        deleted.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        deleted.Error.Parameters.Should().Contain("reason", "data-permission");
        (await LoadAsync<RtGoogleIdentityProvider>(existing)).Should().NotBeNull("a refused delete keeps the provider");

        var cleared = GoogleUpdateParameters(NewName("dp"));
        var clearing = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId, GoogleCkTypeId, existing.ToString(), cleared);
        clearing.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden, "clearing the default group takes users away from it");
        (await LoadAsync<RtGoogleIdentityProvider>(existing))!.DefaultGroupRtId.Should().Be(readOnly);
    }

    [Fact]
    public async Task EmailDomainGroupRule_IntoAGroupWithABuiltInRoleTheCallerLacks_IsRefused_RoleNotHeld_AndStoresNothing()
    {
        var host = Host();
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var role = await NewBuiltInRoleAsync();
        var group = (await NewGroupWithRolesAsync(role)).ToString();
        // the spelling of the id must not matter: the login parses it, so must the guard
        var upper = group.ToUpperInvariant();
        var restPattern = NewName("bi");
        var methodPattern = NewName("bi");

        var rest = await client.PostAsJsonAsync(TenantApiUrl("emailDomainGroupRules"),
            new EmailDomainGroupRuleDto { EmailDomainPattern = restPattern, TargetGroupRtId = upper }, ct);
        var method = await DispatchAsync(host, Admin(UserManagement),
            SystemIdentityCkIds.EmailDomainGroupRuleCreateEmailDomainGroupRuleMethodId,
            IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, null,
            new EmailDomainGroupRuleCreateEmailDomainGroupRuleParameters
            {
                EmailDomainPattern = methodPattern, TargetGroupRtId = group
            });

        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden, await rest.Content.ReadAsStringAsync(ct));
        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        method.Error.Parameters.Should().Contain("reason", "role-not-held");
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(x => x.GetByDomainPatternAsync(restPattern)))
            .Should().BeNull();
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(x => x.GetByDomainPatternAsync(methodPattern)))
            .Should().BeNull();

        // update: moving an existing rule onto the group is refused, the rule keeps its target
        var original = (await NewGroupWithRolesAsync()).ToString();
        var rule = await NewRuleAsync(original);
        var moved = await DispatchAsync(host, Admin(UserManagement),
            SystemIdentityCkIds.EmailDomainGroupRuleUpdateEmailDomainGroupRuleMethodId,
            IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, rule.ToString(),
            new EmailDomainGroupRuleUpdateEmailDomainGroupRuleParameters
            {
                EmailDomainPattern = NewName("bi"), TargetGroupRtId = group
            });
        moved.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(x => x.GetByIdAsync(rule)))!
            .TargetGroupRtId.Should().Be(original);

        // a caller who holds the role may create the rule
        var holderPattern = NewName("bi");
        (await DispatchAsync(host, Admin(UserManagement, role),
            SystemIdentityCkIds.EmailDomainGroupRuleCreateEmailDomainGroupRuleMethodId,
            IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, null,
            new EmailDomainGroupRuleCreateEmailDomainGroupRuleParameters
            {
                EmailDomainPattern = holderPattern, TargetGroupRtId = group
            })).Success.Should().BeTrue();

        // abuse: a caller without the role keeps the target group and points the rule at a domain of their own, by REST
        // and by the method; the pattern decides who joins, so an update that keeps the group is guarded too
        var holderRule = (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(x =>
            x.GetByDomainPatternAsync(holderPattern)))!.RtId;
        var restRetarget = await client.PutAsJsonAsync(TenantApiUrl($"emailDomainGroupRules/{holderRule}"),
            new EmailDomainGroupRuleDto { EmailDomainPattern = NewName("attacker"), TargetGroupRtId = group }, ct);
        var methodRetarget = await DispatchAsync(host, Admin(UserManagement),
            SystemIdentityCkIds.EmailDomainGroupRuleUpdateEmailDomainGroupRuleMethodId,
            IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, holderRule.ToString(),
            new EmailDomainGroupRuleUpdateEmailDomainGroupRuleParameters
            {
                EmailDomainPattern = NewName("attacker"), TargetGroupRtId = group
            });

        restRetarget.StatusCode.Should().Be(HttpStatusCode.Forbidden, await restRetarget.Content.ReadAsStringAsync(ct));
        methodRetarget.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        methodRetarget.Error.Parameters.Should().Contain("reason", "role-not-held");
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(x => x.GetByIdAsync(holderRule)))!
            .EmailDomainPattern.Should().Be(holderPattern, "a refused update changes nothing");
    }

    [Fact]
    public async Task IdentityProvider_AdmittingNewUsers_WhileARuleTargetsAGroupWithABuiltInRoleTheCallerLacks_IsRefused()
    {
        // every new user of a self-registering provider also joins the target of each e-mail domain rule matching the
        // (unverified) e-mail the provider sends, so a provider the caller controls must not reach a group they could
        // not add a member to, even with no default group
        var host = Host();
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var role = await NewBuiltInRoleAsync();
        var group = (await NewGroupWithRolesAsync(role)).ToString();
        await NewRuleAsync(group);
        var restName = NewName("ar");
        var methodName = NewName("ar");
        var restDto = GoogleDto(restName, "s");
        restDto.AllowSelfRegistration = true;
        var rest = await client.PostAsJsonAsync(TenantApiUrl("identityProviders"), (IdentityProviderDto)restDto, ct);
        var method = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId, GoogleCkTypeId, null,
            new IdentityProviderCreateIdentityProviderParameters
            {
                Name = methodName, Enabled = true, AllowSelfRegistration = true, Description = "A provider",
                ClientId = "attacker-client", ClientSecret = "s"
            });

        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden, await rest.Content.ReadAsStringAsync(ct));
        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        method.Error.Parameters.Should().Contain("reason", "role-not-held");
        (await ProviderNamedAsync(restName)).Should().BeNull();
        (await ProviderNamedAsync(methodName)).Should().BeNull();

        // updating an existing provider so that it admits new users (pointing it at another client) is refused the same way
        var existing = await NewProviderAsync();
        var storedName = (await LoadAsync<RtGoogleIdentityProvider>(existing))!.Name;
        var opened = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId, GoogleCkTypeId, existing.ToString(),
            new IdentityProviderUpdateIdentityProviderParameters
            {
                Name = NewName("ar"), Enabled = true, AllowSelfRegistration = true, Description = "A provider",
                ClientId = "attacker-client"
            });
        opened.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        var unchanged = (await LoadAsync<RtGoogleIdentityProvider>(existing))!;
        unchanged.Name.Should().Be(storedName, "a refused update changes nothing");
        unchanged.ClientId.Should().Be("google-client");

        // a provider that admits nobody new adds nobody to the rule's group; a caller who holds the role may open it
        (await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId, GoogleCkTypeId, null,
            GoogleParameters(NewName("ar"), "s"))).Success.Should().BeTrue();
        var holder = await DispatchAsync(host, Admin(TenantManagement, role),
            SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId, GoogleCkTypeId, null,
            new IdentityProviderCreateIdentityProviderParameters
            {
                Name = NewName("ar"), Enabled = true, AllowSelfRegistration = true, Description = "A provider",
                ClientId = "google-client", ClientSecret = "s"
            });
        holder.Success.Should().BeTrue(holder.Error?.Code);
    }

    [Fact]
    public async Task IdentityProvider_AdmittingNewUsers_WhileARuleTargetsAGroupTheCallerMayNotWrite_IsForbidden_DisabledPasses()
    {
        var target = (await NewGroupWithRolesAsync()).ToString();
        var host = Host(evaluator: GroupNotWritable(target, RtDataPermissionDecision.NotPermitted));
        await NewRuleAsync(target);
        var openName = NewName("dp");
        var disabledName = NewName("dp");

        var open = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId, GoogleCkTypeId, null,
            new IdentityProviderCreateIdentityProviderParameters
            {
                Name = openName, Enabled = true, AllowSelfRegistration = true, Description = "A provider",
                ClientId = "google-client", ClientSecret = "s"
            });
        // a disabled provider admits nobody, also with self-registration on
        var disabled = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId, GoogleCkTypeId, null,
            new IdentityProviderCreateIdentityProviderParameters
            {
                Name = disabledName, Enabled = false, AllowSelfRegistration = true, Description = "A provider",
                ClientId = "google-client", ClientSecret = "s"
            });

        open.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        open.Error.Parameters.Should().Contain("reason", "data-permission");
        (await ProviderNamedAsync(openName)).Should().BeNull();
        disabled.Success.Should().BeTrue(disabled.Error?.Code);
    }

    /// <summary>
    ///     A group that does not exist cannot be judged by the guard, so it cannot be an automatic assignment target: a
    ///     group that later gets that rtId would otherwise receive users nobody checked.
    /// </summary>
    [Fact]
    public async Task AutomaticAssignment_ToAGroupThatDoesNotExist_IsNotFound_ForRulesAndProviders()
    {
        var host = Host();
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var missing = OctoObjectId.GenerateNewId().ToString();
        var pattern = NewName("nx");

        var rest = await client.PostAsJsonAsync(TenantApiUrl("emailDomainGroupRules"),
            new EmailDomainGroupRuleDto { EmailDomainPattern = pattern, TargetGroupRtId = missing }, ct);
        var provider = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId, GoogleCkTypeId, null,
            GoogleParameters(NewName("nx"), "s", missing));

        rest.StatusCode.Should().Be(HttpStatusCode.BadRequest, await rest.Content.ReadAsStringAsync(ct));
        provider.Error!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed);
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(x => x.GetByDomainPatternAsync(pattern)))
            .Should().BeNull();
    }

    /// <summary>
    ///     A group that no longer exists has no members to lose, so leaving it needs no write on it: a rule or provider that
    ///     still names a deleted group can be deleted or cleared also under a policy that hides the missing group.
    /// </summary>
    [Fact]
    public async Task AutomaticAssignment_LeavingADeletedGroup_UnderAPolicyThatHidesIt_IsAllowed()
    {
        var deleted = OctoObjectId.GenerateNewId().ToString();
        var host = Host(evaluator: GroupNotWritable(deleted, RtDataPermissionDecision.NotVisible));
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var rule = await NewRuleAsync(deleted);
        var provider = await NewProviderAsync(deleted);

        (await client.DeleteAsync(TenantApiUrl($"emailDomainGroupRules/{rule}"), ct)).StatusCode.Should()
            .Be(HttpStatusCode.OK);
        var cleared = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId, GoogleCkTypeId, provider.ToString(),
            GoogleUpdateParameters(NewName("cl")));

        cleared.Success.Should().BeTrue(cleared.Error?.Code);
        (await LoadAsync<RtGoogleIdentityProvider>(provider))!.DefaultGroupRtId.Should().BeNull();
    }

    /// <summary>The login parses the stored group id, so it is stored trimmed and in the spelling the checks used.</summary>
    [Fact]
    public async Task AutomaticAssignment_GroupId_IsStoredTrimmedAndCanonical()
    {
        var host = Host();
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var group = (await NewGroupWithRolesAsync()).ToString();
        var pattern = NewName("tr");

        var rest = await client.PostAsJsonAsync(TenantApiUrl("emailDomainGroupRules"),
            new EmailDomainGroupRuleDto { EmailDomainPattern = pattern, TargetGroupRtId = $"  {group.ToUpperInvariant()} " },
            ct);

        rest.StatusCode.Should().Be(HttpStatusCode.Created, await rest.Content.ReadAsStringAsync(ct));
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(x => x.GetByDomainPatternAsync(pattern)))!
            .TargetGroupRtId.Should().Be(group);
    }

    [Fact]
    public async Task EmailDomainGroupRule_RestUpdate_OntoAGroupWithABuiltInRoleTheCallerLacks_IsForbidden_AndTheRuleIsUnchanged()
    {
        var host = Host();
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var group = (await NewGroupWithRolesAsync(await NewBuiltInRoleAsync())).ToString();
        var stored = (await NewGroupWithRolesAsync()).ToString();
        var rule = await NewRuleAsync(stored);

        var rest = await client.PutAsJsonAsync(TenantApiUrl($"emailDomainGroupRules/{rule}"),
            new EmailDomainGroupRuleDto { EmailDomainPattern = NewName("bu"), TargetGroupRtId = group }, ct);

        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden, await rest.Content.ReadAsStringAsync(ct));
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(x => x.GetByIdAsync(rule)))!
            .TargetGroupRtId.Should().Be(stored, "a refused update changes nothing");
    }

    [Fact]
    public async Task IdentityProvider_DefaultGroupThatGetsABuiltInRoleOnlyThroughANestedGroup_IsRefused_RoleNotHeld()
    {
        var host = Host();
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var role = await NewBuiltInRoleAsync();
        var inner = await NewGroupWithRolesAsync(role);
        var outer = await NewGroupWithRolesAsync();
        await WithStoreAsync<IGroupStore, bool>(async s =>
        {
            await s.AddMemberGroupAsync(outer, inner.ToString());
            return true;
        });
        var restName = NewName("ng");
        var methodName = NewName("ng");

        var restDto = GoogleDto(restName, "s");
        restDto.DefaultGroupRtId = outer.ToString();
        var rest = await client.PostAsJsonAsync(TenantApiUrl("identityProviders"), (IdentityProviderDto)restDto, ct);
        var method = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId, GoogleCkTypeId, null,
            GoogleParameters(methodName, "s", outer.ToString()));

        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden, await rest.Content.ReadAsStringAsync(ct));
        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        method.Error.Parameters.Should().Contain("reason", "role-not-held");
        method.Error.Parameters.Should().Contain("roleNames", role);
        (await ProviderNamedAsync(restName)).Should().BeNull();
        (await ProviderNamedAsync(methodName)).Should().BeNull();
    }

    [Fact]
    public async Task IdentityProvider_DefaultGroupTheCallerCannotRead_IsNotFound_WithoutTellingItExists_AndStoresNothing()
    {
        var group = (await NewGroupWithRolesAsync()).ToString();
        var host = Host(evaluator: GroupNotWritable(group, RtDataPermissionDecision.NotVisible));
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var restName = NewName("nv");
        var methodName = NewName("nv");

        var restDto = GoogleDto(restName, "s");
        restDto.DefaultGroupRtId = group;
        var rest = await client.PostAsJsonAsync(TenantApiUrl("identityProviders"), (IdentityProviderDto)restDto, ct);
        var method = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId, GoogleCkTypeId, null,
            GoogleParameters(methodName, "s", group));

        rest.StatusCode.Should().Be(HttpStatusCode.BadRequest, await rest.Content.ReadAsStringAsync(ct));
        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodValidationFailed);
        method.Error.Parameters.Should().Contain(CkMethodErrorParameters.Field, "defaultGroupRtId");
        (await ProviderNamedAsync(restName)).Should().BeNull();
        (await ProviderNamedAsync(methodName)).Should().BeNull();
    }

    [Fact]
    public async Task IdentityProvider_Update_OntoAReadOnlyGroup_IsForbidden_ByRestAndTheMethod_AndTheProviderIsUnchanged()
    {
        var readOnly = (await NewGroupWithRolesAsync()).ToString();
        var host = Host(evaluator: GroupNotWritable(readOnly, RtDataPermissionDecision.NotPermitted));
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var restProvider = await NewProviderAsync();
        var methodProvider = await NewProviderAsync();

        var restDto = GoogleDto(NewName("ro"), null);
        restDto.DefaultGroupRtId = readOnly;
        var rest = await client.PutAsJsonAsync(TenantApiUrl($"identityProviders/{restProvider}"), (IdentityProviderDto)restDto,
            ct);
        var method = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId, GoogleCkTypeId, methodProvider.ToString(),
            GoogleUpdateParameters(NewName("ro"), readOnly));

        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden, await rest.Content.ReadAsStringAsync(ct));
        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        method.Error.Parameters.Should().Contain("reason", "data-permission");
        foreach (var rtId in new[] { restProvider, methodProvider })
        {
            (await LoadAsync<RtGoogleIdentityProvider>(rtId))!.DefaultGroupRtId.Should()
                .BeNull("a refused update changes nothing");
        }
    }

    [Fact]
    public async Task IdentityProvider_MovedAwayFromAReadOnlyGroup_OrDeletedByRest_IsForbidden_AndTheProviderStays()
    {
        var readOnly = (await NewGroupWithRolesAsync()).ToString();
        var host = Host(evaluator: GroupNotWritable(readOnly, RtDataPermissionDecision.NotPermitted));
        using var client = FacadeCaller.User(TenantManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var provider = await NewProviderAsync(readOnly);
        var writable = (await NewGroupWithRolesAsync()).ToString();

        var restDto = GoogleDto(NewName("mv"), null);
        restDto.DefaultGroupRtId = writable;
        var restAway = await client.PutAsJsonAsync(TenantApiUrl($"identityProviders/{provider}"), (IdentityProviderDto)restDto,
            ct);
        var methodAway = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId, GoogleCkTypeId, provider.ToString(),
            GoogleUpdateParameters(NewName("mv"), writable));
        var restDelete = await client.DeleteAsync(TenantApiUrl($"identityProviders/{provider}"), ct);

        restAway.StatusCode.Should().Be(HttpStatusCode.Forbidden, await restAway.Content.ReadAsStringAsync(ct));
        methodAway.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden, "moving the default group takes users away");
        restDelete.StatusCode.Should().Be(HttpStatusCode.Forbidden, await restDelete.Content.ReadAsStringAsync(ct));
        (await LoadAsync<RtGoogleIdentityProvider>(provider))!.DefaultGroupRtId.Should().Be(readOnly);
    }

    #region A mapping write judges the groups the mapped person's first login joins

    /// <summary>
    ///     Abuse cases 1 and 3, and the fail-closed rule: a rule into a group with a built-in role the caller lacks
    ///     refuses a mapping update on both transports, also though the mapped person's e-mail matches no rule today (the
    ///     login reads the e-mail the source tenant sends at the first login); the mapping stays unchanged.
    /// </summary>
    [Fact]
    public async Task MappingUpdate_WhileARuleTargetsAGroupWithABuiltInRoleTheCallerLacks_IsRefused_AndTheMappingIsUnchanged()
    {
        var host = Host();
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var role = await NewBuiltInRoleAsync();
        await NewRuleAsync((await NewGroupWithRolesAsync(role)).ToString());
        var restMapping = await NewMappingAsync(NewName("src"));
        var methodMapping = await NewMappingAsync(NewName("src"));
        var roleIds = new List<string> { await NewCustomRoleIdAsync() };

        var rest = await client.PutAsJsonAsync(TenantApiUrl($"externalTenantUserMappings/{restMapping.RtId}"),
            new UpdateExternalTenantUserMappingDto { RoleIds = roleIds }, ct);
        var method = await DispatchAsync(host, Admin(UserManagement),
            SystemIdentityCkIds.ExternalTenantUserMappingUpdateMappingMethodId,
            IdentityMethodFacade.ExternalTenantUserMappingCkTypeId, methodMapping.RtId.ToString(),
            new ExternalTenantUserMappingUpdateMappingParameters { RoleIds = roleIds });

        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden, await rest.Content.ReadAsStringAsync(ct));
        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        method.Error.Parameters.Should().Contain("reason", "role-not-held");
        (await LoadAsync<RtExternalTenantUserMapping>(restMapping.RtId))!.MappedRoleIds.Should().BeNullOrEmpty();
        (await LoadAsync<RtExternalTenantUserMapping>(methodMapping.RtId))!.MappedRoleIds.Should().BeNullOrEmpty();
    }

    /// <summary>
    ///     Abuse case 2: the default group of the enabled Octo tenant provider for the mapping's source tenant (with
    ///     self-registration off, so only the mapping admits the person) refuses the update on both transports. A disabled
    ///     provider and a provider of another source tenant add nobody and do not count.
    /// </summary>
    [Fact]
    public async Task MappingUpdate_WhenTheSourceProvidersDefaultGroupHasABuiltInRoleTheCallerLacks_IsRefused()
    {
        var host = Host();
        using var client = FacadeCaller.User(UserManagement).Client(host);
        var ct = TestContext.Current.CancellationToken;
        var role = await NewBuiltInRoleAsync();
        var group = (await NewGroupWithRolesAsync(role)).ToString();
        var source = NewName("src");
        var disabledSource = NewName("src");
        await NewOctoTenantProviderAsync(source, group);
        await NewOctoTenantProviderAsync(disabledSource, group, enabled: false);
        var restMapping = await NewMappingAsync(source);
        var methodMapping = await NewMappingAsync(source);
        var roleIds = new List<string> { await NewCustomRoleIdAsync() };

        var rest = await client.PutAsJsonAsync(TenantApiUrl($"externalTenantUserMappings/{restMapping.RtId}"),
            new UpdateExternalTenantUserMappingDto { RoleIds = roleIds }, ct);
        var method = await DispatchAsync(host, Admin(UserManagement),
            SystemIdentityCkIds.ExternalTenantUserMappingUpdateMappingMethodId,
            IdentityMethodFacade.ExternalTenantUserMappingCkTypeId, methodMapping.RtId.ToString(),
            new ExternalTenantUserMappingUpdateMappingParameters { RoleIds = roleIds });

        rest.StatusCode.Should().Be(HttpStatusCode.Forbidden, await rest.Content.ReadAsStringAsync(ct));
        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        method.Error.Parameters.Should().Contain("reason", "role-not-held");
        (await LoadAsync<RtExternalTenantUserMapping>(restMapping.RtId))!.MappedRoleIds.Should().BeNullOrEmpty();
        (await LoadAsync<RtExternalTenantUserMapping>(methodMapping.RtId))!.MappedRoleIds.Should().BeNullOrEmpty();

        foreach (var other in new[] { disabledSource, NewName("src") })
        {
            var unaffected = await DispatchAsync(host, Admin(UserManagement),
                SystemIdentityCkIds.ExternalTenantUserMappingUpdateMappingMethodId,
                IdentityMethodFacade.ExternalTenantUserMappingCkTypeId, (await NewMappingAsync(other)).RtId.ToString(),
                new ExternalTenantUserMappingUpdateMappingParameters { RoleIds = roleIds });
            unaffected.Success.Should().BeTrue($"{other}: {unaffected.Error?.Code}");
        }
    }

    /// <summary>A first-login group the caller may not write refuses the update (<c>data-permission</c>).</summary>
    [Fact]
    public async Task MappingUpdate_WhileARuleTargetsAGroupTheCallerMayNotWrite_IsForbidden_DataPermission()
    {
        var target = (await NewGroupWithRolesAsync()).ToString();
        var host = Host(evaluator: GroupNotWritable(target, RtDataPermissionDecision.NotPermitted));
        await NewRuleAsync(target);
        var mapping = await NewMappingAsync(NewName("src"));

        var method = await DispatchAsync(host, Admin(UserManagement),
            SystemIdentityCkIds.ExternalTenantUserMappingUpdateMappingMethodId,
            IdentityMethodFacade.ExternalTenantUserMappingCkTypeId, mapping.RtId.ToString(),
            new ExternalTenantUserMappingUpdateMappingParameters { RoleIds = [await NewCustomRoleIdAsync()] });

        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        method.Error.Parameters.Should().Contain("reason", "data-permission");
        (await LoadAsync<RtExternalTenantUserMapping>(mapping.RtId))!.MappedRoleIds.Should().BeNullOrEmpty();
    }

    /// <summary>
    ///     Regression: a caller who holds every role of the first-login groups may update the mapping, and the first
    ///     login still adds the person to the provider's default group and to the matching rule's target (the fix does not
    ///     change the login).
    /// </summary>
    [Fact]
    public async Task MappingUpdate_ByACallerHoldingTheRoles_Succeeds_AndTheFirstLoginStillJoinsTheGroups()
    {
        var host = Host();
        var role = await NewBuiltInRoleAsync();
        var defaultGroup = await NewGroupWithRolesAsync(role);
        var ruleGroup = await NewGroupWithRolesAsync(role);
        var ruleId = await NewRuleAsync(ruleGroup.ToString());
        var source = NewName("src");
        var providerId = await NewOctoTenantProviderAsync(source, defaultGroup.ToString());
        var mapping = await NewMappingAsync(source);
        var roleIds = new List<string> { await NewCustomRoleIdAsync() };

        var method = await DispatchAsync(host, Admin(UserManagement, role),
            SystemIdentityCkIds.ExternalTenantUserMappingUpdateMappingMethodId,
            IdentityMethodFacade.ExternalTenantUserMappingCkTypeId, mapping.RtId.ToString(),
            new ExternalTenantUserMappingUpdateMappingParameters { RoleIds = roleIds });
        method.Success.Should().BeTrue(method.Error?.Code);
        (await LoadAsync<RtExternalTenantUserMapping>(mapping.RtId))!.MappedRoleIds.Should().Equal(roleIds);

        var pattern = (await LoadAsync<RtEmailDomainGroupRule>(ruleId))!.EmailDomainPattern;
        var user = await CreateTestUserAsync(NewName("fl"), $"person@{pattern}");
        var provider = await LoadAsync<RtOctoTenantIdentityProvider>(providerId);
        using (var scope = CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<ILoginGroupAssignmentService>().AssignGroupsAsync(user, provider);
        }

        foreach (var group in new[] { defaultGroup, ruleGroup })
        {
            var members = await WithStoreAsync<IGroupStore, IReadOnlyCollection<string>>(async s =>
                (await s.GetMemberUserIdsAsync(group)).ToList());
            members.Should().Contain(user.RtId.ToString());
        }
    }

    #endregion

    #region E-mail domain rules apply only to an e-mail the identity provider verified

    /// <summary>
    ///     Abuse case A1 (order): an enabled self-registering provider exists first; then a caller without a built-in
    ///     role of G writes a rule into G. The rule write is judged as a member change of G for its writer: refused
    ///     (<c>role-not-held</c>), nothing stored. A caller who holds the role passes.
    /// </summary>
    [Fact]
    public async Task EmailDomainGroupRule_Create_WhileASelfRegisteringProviderExists_IsJudgedForTheRuleWriter()
    {
        var host = Host();
        var role = await NewBuiltInRoleAsync();
        var group = (await NewGroupWithRolesAsync(role)).ToString();
        var provider = new RtGoogleIdentityProvider
        {
            RtId = OctoObjectId.GenerateNewId(), Name = NewName("sr"), IsEnabled = true, AllowSelfRegistration = true,
            ClientId = "google-client", ClientSecret = RtSecretValue.Pending("seeded-secret")
        };
        await WithStoreAsync<IOctoIdentityProviderStore, bool>(async s =>
        {
            await s.StoreAsync(provider);
            return true;
        });
        _createdProviders.Add(provider.RtId);
        var refusedPattern = NewName("a1");
        var allowedPattern = NewName("a1ok");

        var refused = await DispatchAsync(host, Admin(TenantManagement),
            SystemIdentityCkIds.EmailDomainGroupRuleCreateEmailDomainGroupRuleMethodId,
            IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, null,
            new EmailDomainGroupRuleCreateEmailDomainGroupRuleParameters
            {
                EmailDomainPattern = refusedPattern, TargetGroupRtId = group
            });
        var allowed = await DispatchAsync(host, Admin(TenantManagement, role),
            SystemIdentityCkIds.EmailDomainGroupRuleCreateEmailDomainGroupRuleMethodId,
            IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, null,
            new EmailDomainGroupRuleCreateEmailDomainGroupRuleParameters
            {
                EmailDomainPattern = allowedPattern, TargetGroupRtId = group
            });

        refused.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refused.Error.Parameters.Should().Contain("reason", "role-not-held");
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s =>
            s.GetByDomainPatternAsync(refusedPattern))).Should().BeNull("a refused rule is not stored");
        allowed.Success.Should().BeTrue(allowed.Error?.Code);
        (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s =>
            s.GetByDomainPatternAsync(allowedPattern)))!.TargetGroupRtId.Should().Be(group);
    }

    /// <summary>
    ///     Abuse case A2 against the stored data: a new external user whose e-mail the provider did not verify
    ///     (<c>EmailConfirmed</c> false) joins no rule target, but the provider's default group; a verified one joins both.
    /// </summary>
    [Fact]
    public async Task FirstLogin_JoinsTheRuleTarget_OnlyWithAVerifiedEmail()
    {
        var defaultGroup = await NewGroupWithRolesAsync();
        var ruleGroup = await NewGroupWithRolesAsync();
        var ruleId = await NewRuleAsync(ruleGroup.ToString());
        var pattern = (await LoadAsync<RtEmailDomainGroupRule>(ruleId))!.EmailDomainPattern;
        var provider = await LoadAsync<RtGoogleIdentityProvider>(await NewProviderAsync(defaultGroup.ToString()));
        var unverified = await CreateTestUserAsync(NewName("uv"), $"victim@{pattern}", emailConfirmed: false);
        var verified = await CreateTestUserAsync(NewName("vf"), $"person@{pattern}", emailConfirmed: true);

        using (var scope = CreateScope())
        {
            var service = scope.ServiceProvider.GetRequiredService<ILoginGroupAssignmentService>();
            await service.AssignGroupsAsync(unverified, provider);
            await service.AssignGroupsAsync(verified, provider);
        }

        var ruleMembers = await WithStoreAsync<IGroupStore, IReadOnlyCollection<string>>(async s =>
            (await s.GetMemberUserIdsAsync(ruleGroup)).ToList());
        var defaultMembers = await WithStoreAsync<IGroupStore, IReadOnlyCollection<string>>(async s =>
            (await s.GetMemberUserIdsAsync(defaultGroup)).ToList());
        ruleMembers.Should().NotContain(unverified.RtId.ToString()).And.Contain(verified.RtId.ToString());
        defaultMembers.Should().Contain(unverified.RtId.ToString()).And.Contain(verified.RtId.ToString());
    }

    #endregion

    /// <summary>A custom role (no <c>rtWellKnownName</c>) of the tenant: a real role id the guard lets anyone grant.</summary>
    private async Task<string> NewCustomRoleIdAsync()
    {
        using var scope = CreateScope();
        var role = new RtRoleBuilder().WithName(NewName("custom")).Build();
        (await scope.ServiceProvider.GetRequiredService<RoleManager<RtRole>>().CreateAsync(role)).Succeeded.Should()
            .BeTrue();
        _createdRoles.Add(role.RtId.ToString());
        return role.RtId.ToString();
    }

    private async Task<string> NewBuiltInRoleAsync()
    {
        var name = NewName(TestPlatformRoles.Prefix + "bag");
        using var scope = CreateScope();
        var role = new RtRoleBuilder().WithName(name).Build();
        role.RtWellKnownName = name;
        (await scope.ServiceProvider.GetRequiredService<RoleManager<RtRole>>().CreateAsync(role)).Succeeded.Should()
            .BeTrue();
        _createdRoles.Add(role.RtId.ToString());
        return name;
    }

    private async Task<OctoObjectId> NewGroupWithRolesAsync(params string[] roleNames)
    {
        using var scope = CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IGroupStore>();
        var roles = scope.ServiceProvider.GetRequiredService<RoleManager<RtRole>>();
        var name = NewName("gag");
        var group = new RtGroup
        {
            RtId = OctoObjectId.GenerateNewId(), GroupName = name, NormalizedGroupName = name.ToUpperInvariant()
        };
        await store.StoreAsync(group);
        var ids = new List<string>();
        foreach (var roleName in roleNames)
        {
            ids.Add((await roles.FindByNameAsync(roleName))!.RtId.ToString());
        }

        await store.SetRoleIdsAsync(group.RtId, ids);
        _createdGroups.Add(group.RtId);
        return group.RtId;
    }

    private async Task<RtIdentityProvider?> ProviderNamedAsync(string name) =>
        (await WithStoreAsync<IOctoIdentityProviderStore, IEnumerable<RtIdentityProvider>>(x => x.GetAllAsync()))
        .FirstOrDefault(p => p.Name == name);

    /// <summary>
    ///     An enforcing data policy on one group: every write of it answers <paramref name="decision" /> (a read too when
    ///     it is <c>NotVisible</c>); everything else, other groups included, is open.
    /// </summary>
    private static IRtDataPermissionEvaluator GroupNotWritable(string groupRtId, RtDataPermissionDecision decision)
    {
        var evaluator = Substitute.For<IRtDataPermissionEvaluator>();
        evaluator.EvaluateAsync(Arg.Any<IRuntimeRepository>(), Arg.Any<RtSecurityContext>(), Arg.Any<RtEntityId>(),
                Arg.Any<RtDataAction>(), Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns(call =>
                call.ArgAt<RtEntityId>(2).CkTypeId.ToString().EndsWith("/Group", StringComparison.Ordinal) &&
                call.ArgAt<RtEntityId>(2).RtId.ToString() == groupRtId &&
                (call.ArgAt<RtDataAction>(3) != RtDataAction.Read || decision == RtDataPermissionDecision.NotVisible)
                    ? new RtDataPermissionVerdict(decision, RtDataPermissionReason.NoGrant)
                    : new RtDataPermissionVerdict(RtDataPermissionDecision.Allowed, RtDataPermissionReason.Open));
        evaluator.EvaluateTypeAsync(Arg.Any<IRuntimeRepository>(), Arg.Any<RtSecurityContext>(),
                Arg.Any<RtCkId<CkTypeId>>(), Arg.Any<RtDataAction>(), Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns(new RtDataPermissionVerdict(RtDataPermissionDecision.Allowed, RtDataPermissionReason.Open));
        return evaluator;
    }

    #region Helpers

    /// <summary>
    ///     The host of a configuration, shared by the tests of this class (AB#9629, L3): built once per configuration, not
    ///     once per test. A data policy (<paramref name="denyReads" />, <paramref name="evaluator" />) goes through one host
    ///     whose switchable evaluator is set to the policy of the calling test.
    /// </summary>
    private WebApplicationFactory<Program> Host(bool enforceTenantGate = false, bool denyReads = false,
        string? secretRoleEnforcement = null, IRtDataPermissionEvaluator? evaluator = null)
    {
        var withPolicy = denyReads || evaluator != null;
        if (withPolicy)
        {
            _evaluator.Current = denyReads ? DenyEverything() : evaluator!;
        }

        var audit = _audit;
        var probe = _probe;
        var switchable = _evaluator;
        return Factory.SharedWithWebHostBuilder(
            $"gate={enforceTenantGate};secretRole={secretRoleEnforcement};policy={withPolicy}", b =>
        {
            // The secret-carrying methods (provider and client create/update) are offered on the bus, so the dispatcher
            // reaches them as the GraphQL gateway would; with the switch off they are local only (REST facade only).
            b.UseSetting("Methods:Identity:EnablePasswordMethods", "true");
            if (enforceTenantGate)
            {
                b.UseSetting("TenantAuthorization:UserTokenEnforcement", "Enforce");
            }

            if (secretRoleEnforcement != null)
            {
                b.UseSetting("IdentityApiAuthorization:SecretManagementRoleEnforcement", secretRoleEnforcement);
            }

            b.ConfigureTestServices(services =>
            {
                services.AddSingleton(audit.Events);
                services.AddSingleton<ICkInProcessAmbientStateProbe>(probe);
                services.AddSingleton<IStartupFilter, MarkRequestsStartupFilter>();
                if (withPolicy)
                {
                    services.AddSingleton<IRtDataPermissionEvaluator>(switchable);
                }
            });
        });
    }

    /// <summary>An enforcing data policy that lets the caller see nothing: no entity and no type.</summary>
    private static IRtDataPermissionEvaluator DenyEverything()
    {
        var evaluator = FacadeDataPolicy.DenyAllReads();
        evaluator.EvaluateTypeAsync(Arg.Any<IRuntimeRepository>(), Arg.Any<RtSecurityContext>(),
                Arg.Any<RtCkId<CkTypeId>>(), Arg.Any<RtDataAction>(), Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns(new RtDataPermissionVerdict(RtDataPermissionDecision.NotVisible, RtDataPermissionReason.NoGrant));
        return evaluator;
    }

    /// <summary>
    ///     An enforcing data policy on data policies: every write of one answers <paramref name="decision" /> (a read too when
    ///     it is <c>NotVisible</c>); everything else is open.
    /// </summary>
    private static IRtDataPermissionEvaluator PoliciesNotWritable(RtDataPermissionDecision decision)
    {
        var evaluator = Substitute.For<IRtDataPermissionEvaluator>();
        evaluator.EvaluateAsync(Arg.Any<IRuntimeRepository>(), Arg.Any<RtSecurityContext>(), Arg.Any<RtEntityId>(),
                Arg.Any<RtDataAction>(), Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns(call =>
                call.ArgAt<RtEntityId>(2).CkTypeId.ToString().EndsWith("/DataPolicy", StringComparison.Ordinal) &&
                (call.ArgAt<RtDataAction>(3) != RtDataAction.Read || decision == RtDataPermissionDecision.NotVisible)
                    ? new RtDataPermissionVerdict(decision, RtDataPermissionReason.NoGrant)
                    : new RtDataPermissionVerdict(RtDataPermissionDecision.Allowed, RtDataPermissionReason.Open));
        return evaluator;
    }

    private static CkMethodPrincipal Admin(params string[] roles) => new(Guid.NewGuid().ToString("N"), roles, ["octo_api"]);

    private string AllEventText() => JsonSerializer.Serialize(_audit.All);

    private sealed record EndpointCall(HttpResponseMessage Response, string MethodId, HttpStatusCode Expected);

    /// <summary>Calls one of the fifteen endpoints with a valid change on fresh entities.</summary>
    private async Task<EndpointCall> CallAsync(HttpClient client, string endpoint)
    {
        var ct = TestContext.Current.CancellationToken;
        switch (endpoint)
        {
            case "createProvider":
                return new EndpointCall(await client.PostAsJsonAsync(TenantApiUrl("identityProviders"),
                        (IdentityProviderDto)GoogleDto(NewName("g"), "s"), ct),
                    SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId, HttpStatusCode.OK);
            case "updateProvider":
                return new EndpointCall(await client.PutAsJsonAsync(TenantApiUrl($"identityProviders/{await NewProviderAsync()}"),
                        (IdentityProviderDto)GoogleDto(NewName("g"), null), ct),
                    SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId, HttpStatusCode.OK);
            case "deleteProvider":
                return new EndpointCall(await client.DeleteAsync(TenantApiUrl($"identityProviders/{await NewProviderAsync()}"), ct),
                    SystemIdentityCkIds.IdentityProviderDeleteIdentityProviderMethodId, HttpStatusCode.OK);
            case "createRule":
                return new EndpointCall(await client.PostAsJsonAsync(TenantApiUrl("emailDomainGroupRules"),
                        await RuleDtoAsync(NewName("d")), ct),
                    SystemIdentityCkIds.EmailDomainGroupRuleCreateEmailDomainGroupRuleMethodId, HttpStatusCode.Created);
            case "updateRule":
                return new EndpointCall(await client.PutAsJsonAsync(TenantApiUrl($"emailDomainGroupRules/{await NewRuleAsync()}"),
                        await RuleDtoAsync(NewName("d")), ct),
                    SystemIdentityCkIds.EmailDomainGroupRuleUpdateEmailDomainGroupRuleMethodId, HttpStatusCode.OK);
            case "deleteRule":
                return new EndpointCall(await client.DeleteAsync(TenantApiUrl($"emailDomainGroupRules/{await NewRuleAsync()}"), ct),
                    SystemIdentityCkIds.EmailDomainGroupRuleDeleteEmailDomainGroupRuleMethodId, HttpStatusCode.OK);
            case "updateMapping":
                return new EndpointCall(await client.PutAsJsonAsync(
                        TenantApiUrl($"externalTenantUserMappings/{(await NewMappingAsync()).RtId}"),
                        new UpdateExternalTenantUserMappingDto { RoleIds = [] }, ct),
                    SystemIdentityCkIds.ExternalTenantUserMappingUpdateMappingMethodId, HttpStatusCode.OK);
            case "deleteMapping":
                return new EndpointCall(await client.DeleteAsync(
                        TenantApiUrl($"externalTenantUserMappings/{(await NewMappingAsync()).RtId}"), ct),
                    SystemIdentityCkIds.ExternalTenantUserMappingDeleteMappingMethodId, HttpStatusCode.OK);
            case "createPermission":
                return new EndpointCall(await client.PostAsJsonAsync(TenantApiUrl("dataPermissions"),
                        new DataPermissionDto { PermissionId = NewName("dp") }, ct),
                    SystemIdentityCkIds.DataPermissionCreateDataPermissionMethodId, HttpStatusCode.OK);
            case "deletePermission":
                return new EndpointCall(await client.DeleteAsync(TenantApiUrl($"dataPermissions/{await NewPermissionAsync()}"), ct),
                    SystemIdentityCkIds.DataPermissionDeleteDataPermissionMethodId, HttpStatusCode.OK);
            case "createPolicy":
                return new EndpointCall(await client.PostAsJsonAsync(
                        TenantApiUrl($"dataPermissions/{await NewPermissionAsync()}/policies"),
                        new DataPolicyDto { TargetCkTypeIds = ["Test.Wave2/Thing"], EnforcementMode = "AuditOnly" }, ct),
                    SystemIdentityCkIds.DataPermissionCreatePolicyMethodId, HttpStatusCode.OK);
            case "deletePolicy":
                return new EndpointCall(await client.DeleteAsync(TenantApiUrl($"dataPermissions/policies/{await NewPolicyAsync()}"), ct),
                    SystemIdentityCkIds.DataPolicyDeleteDataPolicyMethodId, HttpStatusCode.OK);
            case "createClient":
                return new EndpointCall(await client.PostAsJsonAsync(TenantApiUrl("clients"), ClientDto(NewName("c"), null), ct),
                    SystemIdentityCkIds.ClientCreateClientMethodId, HttpStatusCode.OK);
            case "updateClient":
                return new EndpointCall(await client.PutAsJsonAsync(TenantApiUrl($"clients/{(await NewClientAsync()).ClientId}"),
                        new ClientDto { ClientName = "Renamed" }, ct),
                    SystemIdentityCkIds.ClientUpdateClientMethodId, HttpStatusCode.OK);
            default:
                return new EndpointCall(await client.DeleteAsync(TenantApiUrl($"clients/{(await NewClientAsync()).ClientId}"), ct),
                    SystemIdentityCkIds.ClientDeleteClientMethodId, HttpStatusCode.OK);
        }
    }

    private sealed record MethodCall(string MethodId, string CkTypeId, string? TargetRtId, object Parameters,
        Func<Task> AssertUnchanged);

    /// <summary>
    ///     One of the fifteen methods with a valid change on fresh entities, as the GraphQL gateway sends it, and the check that
    ///     nothing was written (no created entity, the target unchanged or still there).
    /// </summary>
    private async Task<MethodCall> PrepareMethodCallAsync(string endpoint)
    {
        var newName = NewName("mp");
        switch (endpoint)
        {
            case "createProvider":
                return new MethodCall(SystemIdentityCkIds.IdentityProviderCreateIdentityProviderMethodId, GoogleCkTypeId, null,
                    GoogleParameters(newName, "s"),
                    async () => (await WithStoreAsync<IOctoIdentityProviderStore, RtIdentityProvider?>(s =>
                        s.GetByNameAsync(newName))).Should().BeNull());
            case "updateProvider":
            case "deleteProvider":
            {
                var rtId = await NewProviderAsync();
                return new MethodCall(
                    endpoint == "updateProvider"
                        ? SystemIdentityCkIds.IdentityProviderUpdateIdentityProviderMethodId
                        : SystemIdentityCkIds.IdentityProviderDeleteIdentityProviderMethodId, GoogleCkTypeId, rtId.ToString(),
                    endpoint == "updateProvider"
                        ? GoogleUpdateParameters(newName)
                        : new IdentityProviderDeleteIdentityProviderParameters(),
                    async () => (await WithStoreAsync<IOctoIdentityProviderStore, RtIdentityProvider?>(s =>
                        s.GetByIdAsync(rtId)))!.Name.Should().NotBe(newName));
            }
            case "createRule":
                return new MethodCall(SystemIdentityCkIds.EmailDomainGroupRuleCreateEmailDomainGroupRuleMethodId,
                    IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, null,
                    new EmailDomainGroupRuleCreateEmailDomainGroupRuleParameters
                    {
                        EmailDomainPattern = newName, TargetGroupRtId = (await NewGroupWithRolesAsync()).ToString()
                    },
                    async () => (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s =>
                        s.GetByDomainPatternAsync(newName))).Should().BeNull());
            case "updateRule":
            case "deleteRule":
            {
                var rtId = await NewRuleAsync();
                return new MethodCall(
                    endpoint == "updateRule"
                        ? SystemIdentityCkIds.EmailDomainGroupRuleUpdateEmailDomainGroupRuleMethodId
                        : SystemIdentityCkIds.EmailDomainGroupRuleDeleteEmailDomainGroupRuleMethodId,
                    IdentityMethodFacade.EmailDomainGroupRuleCkTypeId, rtId.ToString(),
                    endpoint == "updateRule"
                        ? new EmailDomainGroupRuleUpdateEmailDomainGroupRuleParameters
                        {
                            EmailDomainPattern = newName, TargetGroupRtId = (await NewGroupWithRolesAsync()).ToString()
                        }
                        : new EmailDomainGroupRuleDeleteEmailDomainGroupRuleParameters(),
                    async () => (await WithStoreAsync<IEmailDomainGroupRuleStore, RtEmailDomainGroupRule?>(s =>
                        s.GetByIdAsync(rtId)))!.EmailDomainPattern.Should().NotBe(newName));
            }
            case "updateMapping":
            case "deleteMapping":
            {
                var mapping = await NewMappingAsync();
                var customRoleId = await NewCustomRoleIdAsync();
                return new MethodCall(
                    endpoint == "updateMapping"
                        ? SystemIdentityCkIds.ExternalTenantUserMappingUpdateMappingMethodId
                        : SystemIdentityCkIds.ExternalTenantUserMappingDeleteMappingMethodId,
                    IdentityMethodFacade.ExternalTenantUserMappingCkTypeId, mapping.RtId.ToString(),
                    endpoint == "updateMapping"
                        ? new ExternalTenantUserMappingUpdateMappingParameters { RoleIds = [customRoleId] }
                        : new ExternalTenantUserMappingDeleteMappingParameters(),
                    async () => (await WithStoreAsync<IExternalTenantUserMappingStore, RtExternalTenantUserMapping?>(s =>
                        s.GetByIdAsync(mapping.RtId)))!.MappedRoleIds?.ToList().Should().NotContain(customRoleId));
            }
            case "createPermission":
                return new MethodCall(SystemIdentityCkIds.DataPermissionCreateDataPermissionMethodId,
                    IdentityMethodFacade.DataPermissionCkTypeId, null,
                    new DataPermissionCreateDataPermissionParameters { PermissionId = newName },
                    async () => (await WithStoreAsync<IDataPermissionStore, RtDataPermission?>(s =>
                        s.FindByPermissionIdAsync(newName))).Should().BeNull());
            case "deletePermission":
            case "createPolicy":
            {
                var permissionId = await NewPermissionAsync();
                var permission =
                    await WithStoreAsync<IDataPermissionStore, RtDataPermission?>(s => s.FindByPermissionIdAsync(permissionId));
                return new MethodCall(
                    endpoint == "deletePermission"
                        ? SystemIdentityCkIds.DataPermissionDeleteDataPermissionMethodId
                        : SystemIdentityCkIds.DataPermissionCreatePolicyMethodId,
                    IdentityMethodFacade.DataPermissionCkTypeId, permission!.RtId.ToString(),
                    endpoint == "deletePermission"
                        ? new DataPermissionDeleteDataPermissionParameters()
                        : new DataPermissionCreatePolicyParameters
                        {
                            TargetCkTypeIds = ["Test.Wave2/Thing"], Scope = RtDataPolicyScopeEnum.All,
                            EnforcementMode = RtDataPolicyEnforcementModeEnum.AuditOnly
                        },
                    async () =>
                    {
                        (await WithStoreAsync<IDataPermissionStore, RtDataPermission?>(s =>
                            s.FindByPermissionIdAsync(permissionId))).Should().NotBeNull();
                        (await WithStoreAsync<IDataPermissionStore, IReadOnlyList<RtDataPolicy>>(s =>
                            s.GetPoliciesAsync(permission.RtId))).Should().BeEmpty();
                    });
            }
            case "deletePolicy":
            {
                var policyRtId = await NewPolicyAsync();
                return new MethodCall(SystemIdentityCkIds.DataPolicyDeleteDataPolicyMethodId,
                    IdentityMethodFacade.DataPolicyCkTypeId, policyRtId, new DataPolicyDeleteDataPolicyParameters(),
                    async () => (await LoadAsync<RtDataPolicy>(OctoObjectId.Parse(policyRtId))).Should().NotBeNull());
            }
            case "createClient":
                return new MethodCall(SystemIdentityCkIds.ClientCreateClientMethodId, IdentityMethodFacade.ClientCkTypeId, null,
                    ClientParameters(newName, null), async () => (await FindClientAsync(newName)).Should().BeNull());
            default:
            {
                var stored = await NewClientAsync();
                return new MethodCall(
                    endpoint == "updateClient"
                        ? SystemIdentityCkIds.ClientUpdateClientMethodId
                        : SystemIdentityCkIds.ClientDeleteClientMethodId,
                    IdentityMethodFacade.ClientCkTypeId, stored.RtId.ToString(),
                    endpoint == "updateClient"
                        ? new ClientUpdateClientParameters { ClientName = newName }
                        : new ClientDeleteClientParameters(),
                    async () => (await FindClientAsync(stored.ClientId))!.ClientName.Should().NotBe(newName));
            }
        }
    }

    /// <summary>The method as the GraphQL gateway reaches it: the dispatcher of the identity host, caller in scope.</summary>
    private async Task<CkMethodResponse> DispatchAsync(WebApplicationFactory<Program> host, CkMethodPrincipal caller,
        string methodId, string ckTypeId, string? targetRtId, object parameters)
    {
        var request = new CkMethodRequest(NormalizedSystemTenantId)
        {
            InvocationId = Guid.NewGuid(),
            MethodId = methodId,
            CkTypeId = ckTypeId,
            TargetRtId = targetRtId,
            ParametersJson = JsonSerializer.Serialize(parameters, parameters.GetType(), CkMethodJson.Options),
            DeadlineUtc = TestHostMethodDeadlineFloor.DeadlineFromNow()
        };
        using (CkMethodPrincipalScope.Begin(caller))
        {
            return await host.Services.GetRequiredService<ICkMethodDispatcher>()
                .InvokeAsync(request, TestContext.Current.CancellationToken);
        }
    }

    /// <summary>
    ///     The CK type id the GraphQL gateway puts into the method request: the full name of the concrete type's RtCkId, with
    ///     the element version (the mutation field of the concrete type carries that id).
    /// </summary>
    private static string GatewayCkTypeIdOf<T>() where T : RtIdentityProvider, new() =>
        RtEntityExtensions.GetRtCkTypeId<T>().FullName;

    private static string NewName(string prefix) => $"{prefix}_{Guid.NewGuid():N}";

    private static GoogleIdentityProviderDto GoogleDto(string name, string? secret) => new()
    {
        Name = name, IsEnabled = true, AllowSelfRegistration = false, Description = "A provider",
        ClientId = "google-client", ClientSecret = secret
    };

    private static IdentityProviderCreateIdentityProviderParameters GoogleParameters(string name, string secret,
        string? defaultGroupRtId = null) => new()
    {
        Name = name, Enabled = true, AllowSelfRegistration = false, Description = "A provider", ClientId = "google-client",
        ClientSecret = secret, DefaultGroupRtId = defaultGroupRtId
    };

    private static IdentityProviderUpdateIdentityProviderParameters GoogleUpdateParameters(string name,
        string? defaultGroupRtId = null, bool allowSelfRegistration = false) => new()
    {
        Name = name, Enabled = true, AllowSelfRegistration = allowSelfRegistration, Description = "A provider", ClientId = "google-client",
        DefaultGroupRtId = defaultGroupRtId
    };

    /// <summary>A rule into a new group without roles (an automatic assignment needs an existing group).</summary>
    private async Task<EmailDomainGroupRuleDto> RuleDtoAsync(string pattern) => new()
    {
        EmailDomainPattern = pattern, TargetGroupRtId = (await NewGroupWithRolesAsync()).ToString(), Description = "A rule"
    };

    private static ClientDto ClientDto(string clientId, string? secret) => new()
    {
        ClientId = clientId, ClientName = "A client", AllowedGrantTypes = ["client_credentials"],
        RedirectUris = ["https://app.example.test/cb"], AllowedScopes = ["custom_scope"], ClientSecret = secret,
        RequireClientSecret = secret != null, IsEnabled = true
    };

    private static ClientCreateClientParameters ClientParameters(string clientId, string? secret) => new()
    {
        ClientId = clientId, ClientName = "A client", AllowedGrantTypes = ["client_credentials"],
        RedirectUris = ["https://app.example.test/cb"], AllowedScopes = ["custom_scope"], ClientSecret = secret,
        RequireClientSecret = secret != null
    };

    private async Task<OctoObjectId> NewProviderAsync(string? defaultGroupRtId = null)
    {
        var provider = new RtGoogleIdentityProvider
        {
            RtId = OctoObjectId.GenerateNewId(), Name = NewName("gp"), IsEnabled = true, ClientId = "google-client",
            ClientSecret = RtSecretValue.Pending("seeded-secret"), DefaultGroupRtId = defaultGroupRtId
        };
        await WithStoreAsync<IOctoIdentityProviderStore, bool>(async s =>
        {
            await s.StoreAsync(provider);
            return true;
        });
        return provider.RtId;
    }

    private async Task<OctoObjectId> NewRuleAsync(string? targetGroupRtId = null)
    {
        var rule = new RtEmailDomainGroupRule
        {
            RtId = OctoObjectId.GenerateNewId(), EmailDomainPattern = NewName("dr"),
            TargetGroupRtId = targetGroupRtId ?? (await NewGroupWithRolesAsync()).ToString()
        };
        await WithStoreAsync<IEmailDomainGroupRuleStore, bool>(async s =>
        {
            await s.StoreAsync(rule);
            return true;
        });
        return rule.RtId;
    }

    private async Task<OctoObjectId> NewOctoTenantProviderAsync(string parentTenantId, string? defaultGroupRtId,
        bool enabled = true)
    {
        var provider = new RtOctoTenantIdentityProvider
        {
            RtId = OctoObjectId.GenerateNewId(), Name = NewName("otp"), IsEnabled = enabled,
            AllowSelfRegistration = false, ParentTenantId = parentTenantId, DefaultGroupRtId = defaultGroupRtId
        };
        await WithStoreAsync<IOctoIdentityProviderStore, bool>(async s =>
        {
            await s.StoreAsync(provider);
            return true;
        });
        _createdProviders.Add(provider.RtId);
        return provider.RtId;
    }

    private async Task<RtExternalTenantUserMapping> NewMappingAsync(string sourceTenantId = "sourcetenant")
    {
        var mapping = new RtExternalTenantUserMapping
        {
            RtId = OctoObjectId.GenerateNewId(), SourceTenantId = sourceTenantId, SourceUserId = Guid.NewGuid().ToString("N"),
            SourceUserName = NewName("u")
        };
        await WithStoreAsync<IExternalTenantUserMappingStore, bool>(async s =>
        {
            await s.StoreAsync(mapping);
            return true;
        });
        return mapping;
    }

    private async Task<string> NewPermissionAsync()
    {
        var permissionId = NewName("dpn");
        await WithStoreAsync<IDataPermissionStore, OctoObjectId>(s => s.CreateAsync(permissionId, null));
        return permissionId;
    }

    private async Task<string> NewPolicyAsync(string? permissionId = null)
    {
        permissionId ??= await NewPermissionAsync();
        var rtId = await WithStoreAsync<IDataPermissionStore, OctoObjectId>(s => s.CreatePolicyAsync(permissionId,
            ["Test.Wave2/Thing"], [], RtDataPolicyScopeEnum.All, RtDataPolicyEnforcementModeEnum.AuditOnly));
        return rtId.ToString();
    }

    private async Task<RtClient> NewClientAsync()
    {
        var client = ClientChange.NewClient();
        new ClientChange(NewName("cc"), true, "Client", null, ["client_credentials"], null, null, null, null, null, null,
            null, null, null, null, null, null).ApplyTo(client, isCreate: true);
        await WithStoreAsync<IOctoClientStore, bool>(async s =>
        {
            await s.CreateAsync(client);
            return true;
        });
        return (await FindClientAsync(client.ClientId))!;
    }

    private Task<RtClient?> FindClientAsync(string clientId) =>
        WithStoreAsync<IOctoClientStore, RtClient?>(s => s.FindRtClientByIdAsync(clientId));

    private async Task<T?> LoadAsync<T>(OctoObjectId rtId) where T : RtEntity, new()
    {
        using var scope = CreateScope();
        var repository = scope.ServiceProvider.GetRequiredService<IMultiTenancyResolverService>().GetTenantRepository();
        using var session = await repository.GetSessionAsync();
        session.StartTransaction();
        var entity = await repository.GetRtEntityByRtIdAsync<T>(session, rtId);
        await session.CommitTransactionAsync();
        return entity;
    }

    private async Task<TResult> WithStoreAsync<TStore, TResult>(Func<TStore, Task<TResult>> action) where TStore : notnull
    {
        using var scope = CreateScope();
        return await action(scope.ServiceProvider.GetRequiredService<TStore>());
    }

    #endregion
}
