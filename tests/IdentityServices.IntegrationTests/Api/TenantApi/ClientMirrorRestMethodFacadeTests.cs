using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using IdentityServerPersistence.Services;
using IdentityServerPersistence.Services.Migrations;
using IdentityServerPersistence.SystemStores;
using IdentityServices.IntegrationTests.Infrastructure;
using Meshmakers.Octo.Backend.IdentityServices.Methods;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Meshmakers.Octo.Common.DistributionEventHub.Services;
using Meshmakers.Octo.Communication.Contracts.DataTransferObjects;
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
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServices.IntegrationTests.Api.TenantApi;

/// <summary>
///     The client mirror write endpoints of <c>ClientMirrorController</c> and <c>ClientAutoProvisionFlagController</c> are
///     facades of <c>Client.ProvisionMirrors</c>, <c>ProvisionMirrorInTenant</c>, <c>RotateMirrorSecret</c>,
///     <c>RemoveMirror</c> and <c>SetMirrorAutoProvision</c>. Real MongoDB, real identity host, real child tenants. These
///     tests prove that every endpoint runs its method in-process outside the request with one <c>Identity.Method</c> event
///     and nothing on the broker, that REST and the method leave the same mirror state in parent and child, that the
///     rotated secret is never logged, audited or traced, the cross-tenant rule (a child outside the caller's subtree is
///     refused and nothing is written there) and the abuse cases.
///     <para>
///         Memory: every test host is a full identity host, and every child tenant imports the whole system
///         CK model. The hosts are therefore built once per class and variant (<see cref="MirrorFacadeHosts" />) and
///         shared by the cases; the capture sinks they write to are shared with them and reset at the start of every
///         case. Every case drops the child tenants it created when it ends.
///     </para>
/// </summary>
public class ClientMirrorRestMethodFacadeTests : IntegrationTestBase,
    IClassFixture<ClientMirrorRestMethodFacadeTests.MirrorFacadeHosts>, IAsyncLifetime
{
    private const string TenantManagement = "TenantManagement";
    private const string SecretManagement = "SecretManagement";
    private const string ApiScope = "client-mirror-facade-api";

    private readonly MirrorFacadeHosts _shared;
    private readonly FacadeAuditCapture _audit;
    private readonly RequestStateProbe _probe;
    private readonly IDistributionEventHubService _eventHub;
    private readonly ConcurrentQueue<(LogLevel Level, string Text)> _logs;
    private readonly int _probeCallsAtStart;
    private readonly int _probeViolationsAtStart;
    private readonly ConcurrentQueue<string> _activityTags = new();
    private readonly ActivityListener _activities;

    /// <summary>The child tenants this case created, in creation order, with the parent each was created under.</summary>
    private readonly List<(string TenantId, string? ParentTenantId)> _createdTenants = [];

    public ClientMirrorRestMethodFacadeTests(CustomWebApplicationFactory factory, MirrorFacadeHosts shared) : base(factory)
    {
        _shared = shared;
        _shared.BeginCase();
        _audit = shared.Audit;
        _probe = shared.Probe;
        _eventHub = shared.EventHub;
        _logs = shared.Logs;
        _probeCallsAtStart = _probe.Calls;
        _probeViolationsAtStart = _probe.Violations;
        _activities = new ActivityListener
        {
            ShouldListenTo = _ => true,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity =>
            {
                _activityTags.Enqueue(activity.DisplayName);
                foreach (var tag in activity.TagObjects)
                {
                    _activityTags.Enqueue($"{tag.Key}={tag.Value}");
                }
            }
        };
        ActivitySource.AddActivityListener(_activities);
    }

    public static TheoryData<bool> SwitchValues => new() { false, true };

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    /// <summary>
    ///     Drops the child tenants of this case, children before their parents, and removes the case's activity listener.
    ///     xUnit calls only this method on a class that is both disposable kinds, so everything is released here.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        try
        {
            var systemContext = Factory.Services.GetRequiredService<ISystemContext>();
            for (var i = _createdTenants.Count - 1; i >= 0; i--)
            {
                var (tenantId, parentTenantId) = _createdTenants[i];
                try
                {
                    ITenantContext parentContext = parentTenantId == null
                        ? systemContext
                        : await systemContext.GetChildTenantContextAsync(parentTenantId);
                    using var session = await parentContext.GetAdminSessionAsync();
                    session.StartTransaction();
                    await parentContext.DropChildTenantAsync(session, tenantId);
                    await session.CommitTransactionAsync();
                }
                catch (Exception ex)
                {
                    // Clean-up is best effort: a tenant left behind costs memory, never a result.
                    TestContext.Current.TestOutputHelper?.WriteLine(
                        $"Dropping child tenant '{tenantId}' failed: {ex.Message}");
                }
            }
        }
        finally
        {
            _activities.Dispose();
        }
    }

    #region REST runs the method

    [Theory]
    [MemberData(nameof(SwitchValues))]
    public async Task EveryMirrorWriteEndpoint_RunsItsMethodInProcess_OutsideTheRequest_OneEvent_NothingOnTheBroker(
        bool switchOn)
    {
        var host = Host(switchOn);
        var ct = TestContext.Current.CancellationToken;
        var client = await NewClientAsync(flagged: false);
        var child = await SharedChildAsync();
        using var http = FacadeCaller.User(TenantManagement, SecretManagement).Client(host);
        var rtId = client.RtId.ToString();

        (await http.PatchAsJsonAsync(MirrorFlagUrl(client), new { enabled = true }, ct)).StatusCode.Should()
            .Be(HttpStatusCode.NoContent);
        var provisioned = await http.PostAsync(MirrorsUrl(client, $"provisionInTenant?childTenantId={child}"), null, ct);
        provisioned.StatusCode.Should().Be(HttpStatusCode.OK, await provisioned.Content.ReadAsStringAsync(ct));
        (await provisioned.Content.ReadFromJsonAsync<ClientMirrorProvisionResponseDto>(ct))!.FlaggedClientsConsidered
            .Should().BeGreaterThanOrEqualTo(1);
        var backfill = await http.PostAsync(MirrorsUrl(client, "provisionInExistingTenants"), null, ct);
        backfill.StatusCode.Should().Be(HttpStatusCode.OK, await backfill.Content.ReadAsStringAsync(ct));
        var rotated = await http.PostAsync(MirrorsUrl(client, $"{child}/secret"), null, ct);
        rotated.StatusCode.Should().Be(HttpStatusCode.OK, await rotated.Content.ReadAsStringAsync(ct));
        var secret = (await rotated.Content.ReadFromJsonAsync<JsonElement>(ct)).GetProperty("secret").GetString()!;
        (await http.DeleteAsync(MirrorsUrl(client, child), ct)).StatusCode.Should().Be(HttpStatusCode.NoContent);

        foreach (var methodId in new[]
                 {
                     SystemIdentityCkIds.ClientSetMirrorAutoProvisionMethodId,
                     SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
                     SystemIdentityCkIds.ClientProvisionMirrorsMethodId,
                     SystemIdentityCkIds.ClientRotateMirrorSecretMethodId,
                     SystemIdentityCkIds.ClientRemoveMirrorMethodId
                 })
        {
            _audit.For(methodId, rtId).Should().ContainSingle(methodId).Which["outcome"].Should().Be("SUCCESS");
        }

        (_probe.Calls - _probeCallsAtStart).Should().Be(5,
            "every REST call ran its method through the in-process transport");
        (_probe.Violations - _probeViolationsAtStart).Should().Be(0,
            "the facade opens no request state (session, transaction) around the call");
        AssertNothingReachedTheBroker();
        AssertSecretNowhere(secret);
        (await GetTrackingRowAsync(client.ClientId!, child)).Should().BeNull();
        (await FindMirrorAsync(child, client.ClientId!)).Should().BeNull();
    }

    [Fact]
    public void SwitchOff_TheRotationIsLocalOnly_TheOtherMirrorMethodsAreOnTheBus()
    {
        var off = new IdentityMethodsOptions();
        IdentityMethodHost.SelectHandlers(off).Select(h => h.MethodId).Should()
            .NotContain(SystemIdentityCkIds.ClientRotateMirrorSecretMethodId)
            .And.Contain(SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId)
            .And.Contain(SystemIdentityCkIds.ClientRemoveMirrorMethodId);
        IdentityMethodHost.SelectLocalOnlyHandlers(off).Select(h => h.MethodId).Should()
            .Contain(SystemIdentityCkIds.ClientRotateMirrorSecretMethodId);
        Host(false).Services.GetRequiredService<ICkInProcessMethodTransport>()
            .CanHandle(SystemIdentityCkIds.ClientRotateMirrorSecretMethodId).Should().BeTrue();
    }

    #endregion

    #region Same mirror state as REST

    [Fact]
    public async Task RestAndMethod_LeaveTheSameMirrorStateInParentAndChild_ForMirrorsFromTheChildSetup()
    {
        var host = Host(true);
        var ct = TestContext.Current.CancellationToken;
        var restClient = await NewClientAsync(flagged: true);
        var methodClient = await NewClientAsync(flagged: true);
        // AB#9629: own tenant - the original path: both clients exist before the child, the child's setup creates
        // the mirrors, and the explicit provisioning finds them present.
        var child = await CreateChildTenantAsync();
        using var http = FacadeCaller.User(TenantManagement, SecretManagement).Client(host);

        // provision into one child
        (await http.PostAsync(MirrorsUrl(restClient, $"provisionInTenant?childTenantId={child}"), null, ct)).StatusCode
            .Should().Be(HttpStatusCode.OK);
        var provisioned = await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
            methodClient.RtId.ToString(), new ClientProvisionMirrorInTenantParameters { ChildTenantId = child });
        provisioned.Success.Should().BeTrue(provisioned.Error?.Code);
        JsonDocument.Parse(provisioned.ResultJson!).RootElement.GetProperty("flaggedClientsConsidered").GetInt32()
            .Should().BeGreaterThanOrEqualTo(2);
        foreach (var client in new[] { restClient, methodClient })
        {
            (await GetTrackingRowAsync(client.ClientId!, child)).Should().NotBeNull();
            (await FindMirrorAsync(child, client.ClientId!)).Should().NotBeNull();
        }

        // rotate: each mirror gets its own secret, which authenticates in the child and only there
        var restSecret = (await (await http.PostAsync(MirrorsUrl(restClient, $"{child}/secret"), null, ct)).Content
            .ReadFromJsonAsync<JsonElement>(ct)).GetProperty("secret").GetString()!;
        var rotated = await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientRotateMirrorSecretMethodId,
            methodClient.RtId.ToString(), new ClientRotateMirrorSecretParameters { ChildTenantId = child });
        rotated.Success.Should().BeTrue(rotated.Error?.Code);
        var methodSecret = JsonSerializer.Deserialize<string>(rotated.ResultJson!)!;
        (await RequestTokenAsync(host, child, restClient.ClientId!, restSecret, ct)).Should().Be(HttpStatusCode.OK);
        (await RequestTokenAsync(host, child, methodClient.ClientId!, methodSecret, ct)).Should().Be(HttpStatusCode.OK);
        (await RequestTokenAsync(host, NormalizedSystemTenantId, methodClient.ClientId!, methodSecret, ct)).Should()
            .Be(HttpStatusCode.Unauthorized, "a mirror secret proves exactly one tenant");
        foreach (var client in new[] { restClient, methodClient })
        {
            (await FindMirrorAsync(child, client.ClientId!))!.ClientSecrets.Should()
                .ContainSingle(s => ClientMirrorSecrets.IsOwnSecret(s), "the mirror's own secret is marked for the sync");
        }

        // auto-provision flag
        (await http.PatchAsJsonAsync(MirrorFlagUrl(restClient), new { enabled = false }, ct)).StatusCode.Should()
            .Be(HttpStatusCode.NoContent);
        (await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientSetMirrorAutoProvisionMethodId,
            methodClient.RtId.ToString(), new ClientSetMirrorAutoProvisionParameters { Enabled = false })).Success
            .Should().BeTrue();
        (await LoadAsync(restClient)).AutoProvisionInChildTenants.Should().BeFalse();
        (await LoadAsync(methodClient)).AutoProvisionInChildTenants.Should().BeFalse();

        // a client without the flag: REST 400, the method AUTO_PROVISION_DISABLED; nothing is provisioned
        (await http.PostAsync(MirrorsUrl(restClient, "provisionInExistingTenants"), null, ct)).StatusCode.Should()
            .Be(HttpStatusCode.BadRequest);
        (await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientProvisionMirrorsMethodId,
                methodClient.RtId.ToString(), new ClientProvisionMirrorsParameters())).Error!.Code.Should()
            .Be(ClientMirrorMethodErrors.AutoProvisionDisabled);

        // remove: both mirrors and tracking rows go; a second remove is REST 404 / MIRROR_NOT_FOUND
        (await http.DeleteAsync(MirrorsUrl(restClient, child), ct)).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientRemoveMirrorMethodId, methodClient.RtId.ToString(),
            new ClientRemoveMirrorParameters { ChildTenantId = child })).Success.Should().BeTrue();
        foreach (var client in new[] { restClient, methodClient })
        {
            (await GetTrackingRowAsync(client.ClientId!, child)).Should().BeNull();
            (await FindMirrorAsync(child, client.ClientId!)).Should().BeNull();
        }

        (await http.DeleteAsync(MirrorsUrl(restClient, child), ct)).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientRemoveMirrorMethodId, methodClient.RtId.ToString(),
                new ClientRemoveMirrorParameters { ChildTenantId = child })).Error!.Code.Should()
            .Be(ClientMirrorMethodErrors.MirrorNotFound);
        AssertSecretNowhere(restSecret);
        AssertSecretNowhere(methodSecret);
    }

    [Fact]
    public async Task Backfill_RestAndMethod_ProvisionTheSameMirrors()
    {
        var host = Host(true);
        var ct = TestContext.Current.CancellationToken;
        var (restParent, restChild, restClient) = await IsolatedParentAsync();
        var (methodParent, methodChild, methodClient) = await IsolatedParentAsync();
        using var http = FacadeCaller.User(TenantManagement).Client(host);

        var rest = await http.PostAsync(MirrorsUrl(restClient, "provisionInExistingTenants", restParent), null, ct);
        var method = await DispatchAsync(host, Admin(methodParent), SystemIdentityCkIds.ClientProvisionMirrorsMethodId,
            methodClient.RtId.ToString(), new ClientProvisionMirrorsParameters(), methodParent);

        rest.StatusCode.Should().Be(HttpStatusCode.OK, await rest.Content.ReadAsStringAsync(ct));
        method.Success.Should().BeTrue(method.Error?.Code);
        var restBody = (await rest.Content.ReadFromJsonAsync<ClientMirrorBackfillResponseDto>(ct))!;
        using var methodBody = JsonDocument.Parse(method.ResultJson!);
        restBody.ChildTenantsConsidered.Should().Be(1);
        restBody.NewlyProvisioned.Should().Be(1);
        methodBody.RootElement.GetProperty("childTenantsConsidered").GetInt32().Should().Be(restBody.ChildTenantsConsidered);
        methodBody.RootElement.GetProperty("newlyProvisioned").GetInt32().Should().Be(restBody.NewlyProvisioned);
        methodBody.RootElement.GetProperty("alreadyPresent").GetInt32().Should().Be(restBody.AlreadyPresent);
        (await GetTrackingRowAsync(restClient.ClientId!, restChild, restParent)).Should().NotBeNull();
        (await GetTrackingRowAsync(methodClient.ClientId!, methodChild, methodParent)).Should().NotBeNull();
        (await FindMirrorAsync(restChild, restClient.ClientId!)).Should().NotBeNull();
        (await FindMirrorAsync(methodChild, methodClient.ClientId!)).Should().NotBeNull();
    }

    #endregion

    #region Cross-tenant rule and abuse cases

    [Fact]
    public async Task AChildOutsideTheCallersSubtree_IsRefused_AndNothingIsWrittenInEitherTenant()
    {
        var host = Host(true);
        var (parent, _, client) = await IsolatedParentAsync();
        var sibling = await CreateChildTenantAsync();
        // A caller whose token was issued for the parent; the sibling is not in its subtree.
        var caller = Admin(parent);

        foreach (var (methodId, parameters) in new (string, object)[]
                 {
                     (SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
                         new ClientProvisionMirrorInTenantParameters { ChildTenantId = sibling }),
                     (SystemIdentityCkIds.ClientRotateMirrorSecretMethodId,
                         new ClientRotateMirrorSecretParameters { ChildTenantId = sibling }),
                     (SystemIdentityCkIds.ClientRemoveMirrorMethodId, new ClientRemoveMirrorParameters { ChildTenantId = sibling })
                 })
        {
            var refusal = await DispatchAsync(host, caller, methodId, client.RtId.ToString(), parameters, parent);
            refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden, methodId);
            refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
            _audit.For(methodId, client.RtId.ToString()).Should().ContainSingle()
                .Which["outcome"].Should().Be(CkMethodErrorCodes.MethodForbidden);
        }

        (await GetTrackingRowAsync(client.ClientId!, sibling, parent)).Should().BeNull();
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().BeNull("no client is written in the foreign tenant");
    }

    [Fact]
    public async Task AChildThatIsNoTenantOfTheParentsSubtree_IsRefusedByTheServiceToo()
    {
        // The caller's token tenant is the system tenant (reaches everything); the method runs in a child tenant whose
        // subtree does not contain the sibling, so the parent-subtree rule of the mirror service refuses it.
        var host = Host(true);
        var parent = await CreateChildTenantAsync();
        var sibling = await CreateChildTenantAsync();
        var client = await NewClientAsync(flagged: true, tenantId: parent);

        var refusal = await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
            client.RtId.ToString(), new ClientProvisionMirrorInTenantParameters { ChildTenantId = sibling }, parent);

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().BeNull();
    }

    [Fact]
    public async Task ATokenOfAnotherTenant_IsRefused_AndNothingChanges()
    {
        var host = Host(true, enforceTenantGate: true);
        var (parent, child, client) = await IsolatedParentAsync();
        var foreign = Admin() with { IsFromAccessToken = true, TokenTenantId = "othertenantmf" };

        var method = await DispatchAsync(host, foreign, SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
            client.RtId.ToString(), new ClientProvisionMirrorInTenantParameters { ChildTenantId = child }, parent);

        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        method.Error.Parameters.Should().Contain("reason", "tenant-not-allowed");
        using var http = (FacadeCaller.User(TenantManagement) with { TokenTenant = "othertenantmf" }).Client(host);
        (await http.PostAsync(MirrorsUrl(client, $"provisionInTenant?childTenantId={child}", parent), null,
            TestContext.Current.CancellationToken)).StatusCode.Should().Be(HttpStatusCode.Forbidden);
        (await GetTrackingRowAsync(client.ClientId!, child, parent)).Should().BeNull();
        (await FindMirrorAsync(child, client.ClientId!)).Should().BeNull();
    }

    [Fact]
    public async Task ACallerWithoutTheDeclaredRole_IsRefused_AndNothingChanges()
    {
        var host = Host(true);
        var (parent, child, client) = await IsolatedParentAsync();
        var outsider = new CkMethodPrincipal(Guid.NewGuid().ToString("N"), ["CommunicationManagement"], ["octo_api"])
        {
            TokenTenantId = parent
        };

        foreach (var (methodId, parameters) in new (string, object)[]
                 {
                     (SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
                         new ClientProvisionMirrorInTenantParameters { ChildTenantId = child }),
                     (SystemIdentityCkIds.ClientProvisionMirrorsMethodId, new ClientProvisionMirrorsParameters()),
                     (SystemIdentityCkIds.ClientRotateMirrorSecretMethodId,
                         new ClientRotateMirrorSecretParameters { ChildTenantId = child }),
                     (SystemIdentityCkIds.ClientSetMirrorAutoProvisionMethodId,
                         new ClientSetMirrorAutoProvisionParameters { Enabled = false }),
                     (SystemIdentityCkIds.ClientRemoveMirrorMethodId, new ClientRemoveMirrorParameters { ChildTenantId = child })
                 })
        {
            (await DispatchAsync(host, outsider, methodId, client.RtId.ToString(), parameters, parent)).Error!.Code.Should()
                .Be(CkMethodErrorCodes.MethodForbidden, methodId);
        }

        using var http = FacadeCaller.User("CommunicationManagement").Client(host);
        (await http.PostAsync(MirrorsUrl(client, $"provisionInTenant?childTenantId={child}", parent), null,
            TestContext.Current.CancellationToken)).StatusCode.Should().Be(HttpStatusCode.Forbidden);
        (await GetTrackingRowAsync(client.ClientId!, child, parent)).Should().BeNull();
        (await LoadAsync(client, parent)).AutoProvisionInChildTenants.Should().BeTrue();
    }

    [Fact]
    public async Task AParentClientTheCallerCannotRead_Is404_AndNothingIsProvisioned()
    {
        var host = Host(true, denyAllReads: true);
        var (parent, child, client) = await IsolatedParentAsync();

        var method = await DispatchAsync(host, Admin(parent), SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
            client.RtId.ToString(), new ClientProvisionMirrorInTenantParameters { ChildTenantId = child }, parent);
        method.Error!.Code.Should().Be(CkMethodErrorCodes.MethodTargetNotFound);
        using var http = FacadeCaller.User(TenantManagement).Client(host);
        (await http.PostAsync(MirrorsUrl(client, $"provisionInTenant?childTenantId={child}", parent), null,
            TestContext.Current.CancellationToken)).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await GetTrackingRowAsync(client.ClientId!, child, parent)).Should().BeNull();
    }

    [Fact]
    public async Task TheRotation_NeedsTheSecretRole_WhenSecretManagementIsEnforced()
    {
        var host = Host(true, enforceSecretManagement: true);
        var client = await NewClientAsync(flagged: true);
        var child = await SharedChildAsync();
        await ProvisionAsync(host, client, child);
        var ownBefore = OwnSecretValues(await FindMirrorAsync(child, client.ClientId!));

        var refusal = await DispatchAsync(host,
            new CkMethodPrincipal(Guid.NewGuid().ToString("N"), [TenantManagement], ["octo_api"])
                { TokenTenantId = NormalizedSystemTenantId },
            SystemIdentityCkIds.ClientRotateMirrorSecretMethodId, client.RtId.ToString(),
            new ClientRotateMirrorSecretParameters { ChildTenantId = child });

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        OwnSecretValues(await FindMirrorAsync(child, client.ClientId!)).Should()
            .Equal(ownBefore, "no new mirror secret was issued");
    }

    [Fact]
    public async Task TheBackfill_InATenantOutsideTheCallersSubtree_IsRefused_AndNothingIsWritten()
    {
        var host = Host(true);
        var (parent, child, client) = await IsolatedParentAsync();
        var sibling = await CreateChildTenantAsync();
        // A caller past the tenant check whose token tenant is a sibling of the tenant it calls in, as an allow-listed
        // cross-tenant service client is: the backfill would write into the children of a tenant outside its subtree.
        var caller = Admin(sibling);

        var refusal = await DispatchAsync(host, caller, SystemIdentityCkIds.ClientProvisionMirrorsMethodId,
            client.RtId.ToString(), new ClientProvisionMirrorsParameters(), parent);

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        (await GetTrackingRowAsync(client.ClientId!, child, parent)).Should().BeNull();
        (await FindMirrorAsync(child, client.ClientId!)).Should().BeNull("no client is written in the child tenant");
    }

    [Fact]
    public async Task TheRotation_UnderRoleEnforcementWarn_IsStagedForItsRestFacadeOnly_NeverOnTheBus()
    {
        var host = Host(true, enforceSecretManagement: true, roleEnforcementWarn: true);
        var ct = TestContext.Current.CancellationToken;
        var client = await NewClientAsync(flagged: true);
        var child = await SharedChildAsync();
        await ProvisionAsync(host, client, child);
        var ownBefore = OwnSecretValues(await FindMirrorAsync(child, client.ClientId!));

        // A caller with TenantManagement only, without SecretManagement: refused over the bus (the GraphQL gateway).
        var refusal = await DispatchAsync(host,
            new CkMethodPrincipal(Guid.NewGuid().ToString("N"), [TenantManagement], ["octo_api"])
                { TokenTenantId = NormalizedSystemTenantId },
            SystemIdentityCkIds.ClientRotateMirrorSecretMethodId, client.RtId.ToString(),
            new ClientRotateMirrorSecretParameters { ChildTenantId = child });

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refusal.Error.Parameters.Should().Contain("reason", "role-required");
        OwnSecretValues(await FindMirrorAsync(child, client.ClientId!)).Should()
            .Equal(ownBefore, "no new mirror secret was issued over the bus");

        // The same caller through the REST facade keeps the staged answer of existing REST callers.
        using var http = FacadeCaller.User(TenantManagement).Client(host);
        var rotated = await http.PostAsync(MirrorsUrl(client, $"{child}/secret"), null, ct);
        rotated.StatusCode.Should().Be(HttpStatusCode.OK, await rotated.Content.ReadAsStringAsync(ct));
    }

    #endregion

    #region Mirrors outside the provider's subtree, tenant id case

    [Fact]
    public async Task AStaleMirrorOutsideTheSubtree_IsRemovedByTheProvider_WhenItTracksExactlyThatPair()
    {
        var host = Host(true);
        var (provider, sibling, client) = await StaleMirrorAsync();

        var response = await DispatchAsync(host, Admin(provider), SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = sibling }, provider);

        response.Success.Should().BeTrue(response.Error?.Code);
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().BeNull("the provider's stale mirror is gone");
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().BeNull();
        _audit.For(SystemIdentityCkIds.ClientRemoveMirrorMethodId, client.RtId.ToString()).Should().ContainSingle()
            .Which.Should().Contain("staleOutOfSubtree", "true");
        _logs.Should().Contain(l => l.Level == LogLevel.Information &&
                                    l.Text.Contains("Removed a stale client mirror outside the provider's subtree"));
    }

    [Fact]
    public async Task AStaleMirrorOutsideTheSubtree_IsRemovedOverRest_UnderRoleEnforcementEnforce()
    {
        // The REST route keeps the scope filter; it passes the tracked pair on to the handler.
        var host = Host(true);
        var ct = TestContext.Current.CancellationToken;
        var (provider, sibling, client) = await StaleMirrorAsync();
        using var http = (FacadeCaller.User(TenantManagement) with { TokenTenant = provider }).Client(host);

        var response = await http.DeleteAsync(MirrorsUrl(client, sibling.ToUpperInvariant(), provider), ct);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent, await response.Content.ReadAsStringAsync(ct));
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().BeNull("the provider's stale mirror is gone");
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().BeNull();
    }

    [Fact]
    public async Task OverRest_AnUntrackedChildOrAnotherTenantsCaller_StaysForbidden_AndNothingIsTouched()
    {
        var host = Host(true);
        var ct = TestContext.Current.CancellationToken;
        var (provider, sibling, client) = await StaleMirrorAsync();
        var untracked = await CreateChildTenantAsync();
        await InsertChildClientAsync(untracked, client.ClientId!, markedBy: provider);

        using var own = (FacadeCaller.User(TenantManagement) with { TokenTenant = provider }).Client(host);
        (await own.DeleteAsync(MirrorsUrl(client, untracked, provider), ct)).StatusCode.Should()
            .Be(HttpStatusCode.Forbidden, "no tracking row for that child");
        using var foreign = (FacadeCaller.User(TenantManagement) with { TokenTenant = untracked }).Client(host);
        (await foreign.DeleteAsync(MirrorsUrl(client, sibling, provider), ct)).StatusCode.Should()
            .Be(HttpStatusCode.Forbidden, "the caller's tenant is not the provider");

        (await FindMirrorAsync(untracked, client.ClientId!)).Should().NotBeNull();
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().NotBeNull();
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().NotBeNull();
    }

    [Fact]
    public async Task AChildOutsideTheSubtree_WithoutATrackingRow_StaysOutOfScope_AndItsClientSurvives()
    {
        var host = Host(true);
        var provider = await CreateChildTenantAsync();
        var sibling = await CreateChildTenantAsync();
        var client = await NewClientAsync(flagged: true, tenantId: provider);
        // A client of the sibling with the same id that even carries the provider's marker, but no tracking row.
        await InsertChildClientAsync(sibling, client.ClientId!, markedBy: provider);

        var refusal = await DispatchAsync(host, Admin(provider), SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = sibling }, provider);

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden, "never MIRROR_NOT_FOUND");
        refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().NotBeNull("nothing is touched without the row");
    }

    [Fact]
    public async Task ASiblingTenantsCaller_CannotRemoveTheProvidersStaleMirror_OnTheMethodPath()
    {
        // Abuse case: a caller past the tenant check whose token tenant is a sibling of the provider (an allow-listed
        // cross-tenant service client, a tenant admin while the tenant gate is not enforced), with write access to the
        // provider's client, names the provider's stale child. The child is outside the caller's subtree, but the
        // provider's tracking row must not turn that refusal into a removal.
        var host = Host(true);
        var (provider, staleChild, client) = await StaleMirrorAsync();
        var sibling = await CreateChildTenantAsync();

        var refusal = await DispatchAsync(host, Admin(sibling), SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = staleChild }, provider);

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        (await FindMirrorAsync(staleChild, client.ClientId!)).Should().NotBeNull("the provider's mirror stays");
        (await GetTrackingRowAsync(client.ClientId!, staleChild, provider)).Should().NotBeNull();
    }

    [Fact]
    public async Task ASiblingTenantsCaller_CannotRemoveTheProvidersLiveMirror_InItsOwnChild()
    {
        // Abuse case: the same sibling caller names a normal child inside the provider's subtree. The refusal (the child
        // is outside the caller's subtree) must not reach the provider's tracking row and erase its live mirror.
        var host = Host(true);
        var (parent, child, client) = await IsolatedParentAsync();
        var provisioned = await DispatchAsync(host, Admin(parent),
            SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId, client.RtId.ToString(),
            new ClientProvisionMirrorInTenantParameters { ChildTenantId = child }, parent);
        provisioned.Success.Should().BeTrue(provisioned.Error?.Code);
        var sibling = await CreateChildTenantAsync();

        var refusal = await DispatchAsync(host, Admin(sibling), SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = child }, parent);

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        (await FindMirrorAsync(child, client.ClientId!)).Should().NotBeNull("the provider's live mirror stays");
        (await GetTrackingRowAsync(client.ClientId!, child, parent)).Should().NotBeNull();
    }

    [Theory]
    [InlineData("service-client")]
    [InlineData("tenant-admin")]
    public async Task ACallerOfAnotherSubtreeThatHoldsTheStaleChild_CannotRemoveTheProvidersMirror(string kind)
    {
        // Abuse case: the stale child moved under another tenant A. A caller of A (an allow-listed cross-tenant service
        // client of A, or an admin of A) passes the caller's subtree check for that child; the stale removal is still
        // the provider's alone.
        var host = Host(true);
        var other = await CreateChildTenantAsync();
        var provider = await CreateChildTenantAsync();
        var staleChild = await CreateChildTenantAsync(other);
        var client = await NewClientAsync(flagged: true, tenantId: provider);
        await InsertChildClientAsync(staleChild, client.ClientId!, markedBy: provider);
        await InsertTrackingRowAsync(provider, client.ClientId!, staleChild);
        var caller = kind == "service-client"
            ? new CkMethodPrincipal(null, [TenantManagement, SecretManagement], ["octo_api"], $"svc-{Guid.NewGuid():N}",
                null) { TokenTenantId = other }
            : Admin(other);

        var refusal = await DispatchAsync(host, caller, SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = staleChild }, provider);

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        (await FindMirrorAsync(staleChild, client.ClientId!)).Should().NotBeNull("the provider's mirror stays");
        (await GetTrackingRowAsync(client.ClientId!, staleChild, provider)).Should().NotBeNull();
    }

    [Fact]
    public async Task ACallerWithoutAKnownTenant_DoesNotEnterTheStaleRemoval()
    {
        // A refusal for a reason other than "the provider's child outside its subtree": the caller's tenant is unknown, so
        // the target rule refuses every child. That refusal stands; the provider's tracking row is not consulted.
        var host = Host(true);
        var (provider, staleChild, client) = await StaleMirrorAsync();
        var caller = new CkMethodPrincipal(Guid.NewGuid().ToString("N"), [TenantManagement, SecretManagement],
            ["octo_api"]);

        var refusal = await DispatchAsync(host, caller, SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = staleChild }, provider);

        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        (await FindMirrorAsync(staleChild, client.ClientId!)).Should().NotBeNull("the provider's mirror stays");
        (await GetTrackingRowAsync(client.ClientId!, staleChild, provider)).Should().NotBeNull();
    }

    [Fact]
    public async Task TheSystemTenant_RemovesTheProvidersStaleMirror()
    {
        // The established rule: a caller of the system tenant reaches every tenant, so it may remove the stale mirror the
        // provider still tracks, exactly as the provider itself.
        var host = Host(true);
        var (provider, staleChild, client) = await StaleMirrorAsync();

        var response = await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = staleChild }, provider);

        response.Success.Should().BeTrue(response.Error?.Code);
        (await FindMirrorAsync(staleChild, client.ClientId!)).Should().BeNull();
        (await GetTrackingRowAsync(client.ClientId!, staleChild, provider)).Should().BeNull();
    }

    [Fact]
    public async Task AStaleRow_WhoseChildHoldsOnlyAnUnmarkedClientOfThatId_DropsTheRow_TheClientSurvives()
    {
        var host = Host(true);
        var provider = await CreateChildTenantAsync();
        var sibling = await CreateChildTenantAsync();
        var client = await NewClientAsync(flagged: true, tenantId: provider);
        await InsertChildClientAsync(sibling, client.ClientId!, markedBy: null);
        await InsertTrackingRowAsync(provider, client.ClientId!, sibling);

        var response = await DispatchAsync(host, Admin(provider), SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = sibling }, provider);

        response.Success.Should().BeTrue(response.Error?.Code);
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().NotBeNull("a client of the child itself is never erased");
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().BeNull();
    }

    [Fact]
    public async Task Reconciliation_OutsideTheSubtree_RemovesARotatedSecret_AddsNothing_KeepsTheRow()
    {
        var (provider, sibling, client) = await StaleMirrorAsync(inheritedSecretHash: "old-hash");
        await RewriteSecretsAsync(provider, client, "new-hash");
        using var scope = CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>();

        var result = await service.ReconcileMirrorsAsync(provider, TestContext.Current.CancellationToken);

        result.MirrorsOutOfSubtree.Should().Be(1);
        var mirror = (await FindMirrorAsync(sibling, client.ClientId!))!;
        mirror.ClientSecrets.Should().NotContain(s => s.Value == "old-hash", "a secret the provider removed is removed");
        mirror.ClientSecrets.Should().NotContain(s => s.Value == "new-hash", "nothing widening reaches the child");
        mirror.ClientSecrets.Should().ContainSingle(s => ClientMirrorSecrets.IsOwnSecret(s), "the own secret stays");
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().NotBeNull("the row is kept");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OutsideTheSubtree_DisablingTheProvider_StrippingAScope_ShorteningTheLifetime_ReachTheMirror(bool viaSync)
    {
        // Invariant 4: revocation at the provider reaches a mirror outside its subtree, through reconciliation and sync.
        var (provider, sibling, client) = await StaleMirrorAsync();
        await UpdateClientAsync(sibling, (await FindMirrorAsync(sibling, client.ClientId!))!,
            c => c.AccessTokenLifetime = 3600);
        var parent = await UpdateClientAsync(provider, client, c =>
        {
            c.Enabled = false;
            c.AllowedScopes = new AttributeStringValueList();
            c.AccessTokenLifetime = 120;
        });
        using var scope = CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>();

        if (viaSync)
        {
            (await service.SyncMirrorsForClientAsync(provider, parent)).MirrorsSkipped.Should().Be(1);
        }
        else
        {
            (await service.ReconcileMirrorsAsync(provider, TestContext.Current.CancellationToken)).MirrorsOutOfSubtree
                .Should().Be(1);
        }

        var mirror = (await FindMirrorAsync(sibling, client.ClientId!))!;
        mirror.Enabled.Should().BeFalse("disabling the provider's client disables its mirror");
        mirror.AllowedScopes.Should().BeEmpty("a scope the provider removed is removed");
        mirror.AccessTokenLifetime.Should().Be(120, "the shorter lifetime is taken");
        mirror.ProvisionedByParentTenantId.Should().Be(provider);
        mirror.ClientSecrets.Should().ContainSingle(s => ClientMirrorSecrets.IsOwnSecret(s), "the own secret stays");
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().NotBeNull("nothing is deleted");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OutsideTheSubtree_EnablingTheProvider_AddingAScope_ALongerLifetime_DoNotReachTheMirror(bool viaSync)
    {
        var (provider, sibling, client) = await StaleMirrorAsync();
        var before = await UpdateClientAsync(sibling, (await FindMirrorAsync(sibling, client.ClientId!))!, c =>
        {
            c.Enabled = false;
            c.AccessTokenLifetime = 3600;
        });
        var parent = await UpdateClientAsync(provider, client, c =>
        {
            c.Enabled = true;
            c.AllowedScopes = new AttributeStringValueList { ApiScope, "widened_scope" };
            c.AccessTokenLifetime = before.AccessTokenLifetime + 3600;
            c.AllowedCorsOrigins = new AttributeRecordValueList<RtClientUriEntryRecord>
            {
                new RtClientUriEntryRecord { Uri = "https://widened.example", Source = "base" }
            };
            c.ClientSecrets.Add(new RtSecretRecord { Type = ClientMirrorSecrets.SharedSecretType, Value = "added-hash" });
        });
        using var scope = CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>();

        if (viaSync)
        {
            await service.SyncMirrorsForClientAsync(provider, parent);
        }
        else
        {
            await service.ReconcileMirrorsAsync(provider, TestContext.Current.CancellationToken);
        }

        var mirror = (await FindMirrorAsync(sibling, client.ClientId!))!;
        mirror.RtVersion.Should().Be(before.RtVersion, "nothing is written into the mirror");
        mirror.Enabled.Should().BeFalse();
        mirror.AllowedScopes.Should().BeEquivalentTo(new[] { ApiScope });
        mirror.AccessTokenLifetime.Should().Be(before.AccessTokenLifetime);
        (mirror.AllowedCorsOrigins?.ToList() ?? []).Should().NotContain(u => u.Uri == "https://widened.example");
        mirror.ClientSecrets.Should().NotContain(s => s.Value == "added-hash");
    }

    [Theory]
    [InlineData("tenant-admin")]
    [InlineData("service-client")]
    public async Task AnAncestorOfTheProvider_ThatIsNotTheSystemTenant_CannotRemoveItsStaleMirror(string kind)
    {
        // Review app finding on ce6d98bf: provider P under G (G not the system tenant), the stale child moved from P to
        // another child Q of G. A caller of G passes the caller-subtree check for that child (it lies in G's subtree), but
        // G is neither the tenant of the call nor the system tenant, so the stale removal stays P's alone.
        var host = Host(true);
        var grandParent = await CreateChildTenantAsync();
        var provider = await CreateChildTenantAsync(grandParent);
        var otherChild = await CreateChildTenantAsync(grandParent);
        var staleChild = await CreateChildTenantAsync(otherChild);
        var client = await NewClientAsync(flagged: true, tenantId: provider);
        await InsertChildClientAsync(staleChild, client.ClientId!, markedBy: provider);
        await InsertTrackingRowAsync(provider, client.ClientId!, staleChild);
        var caller = kind == "service-client"
            ? new CkMethodPrincipal(null, [TenantManagement, SecretManagement], ["octo_api"], $"svc-{Guid.NewGuid():N}",
                null) { TokenTenantId = grandParent }
            : Admin(grandParent);

        var refusal = await DispatchAsync(host, caller, SystemIdentityCkIds.ClientRemoveMirrorMethodId,
            client.RtId.ToString(), new ClientRemoveMirrorParameters { ChildTenantId = staleChild }, provider);

        refusal.Success.Should().BeFalse();
        refusal.Error!.Code.Should().Be(CkMethodErrorCodes.MethodForbidden);
        refusal.Error.Parameters.Should().Contain("reason", CrossTenantMethodSupport.TenantOutOfScopeReason);
        (await FindMirrorAsync(staleChild, client.ClientId!)).Should().NotBeNull("the provider's mirror stays");
        (await GetTrackingRowAsync(client.ClientId!, staleChild, provider)).Should().NotBeNull();
    }

    [Fact]
    public async Task Reconciliation_OutsideTheSubtree_MirrorDeletedByTheChildAdmin_IsNotReCreated_TheRowIsDropped()
    {
        var (provider, sibling, client) = await StaleMirrorAsync();
        var repo = await RepositoryAsync(sibling);
        var mirror = (await FindMirrorAsync(sibling, client.ClientId!))!;
        using (var session = await repo.GetSessionAsync())
        {
            await repo.DeleteOneRtEntityByRtIdAsync<RtClient>(session, mirror.RtId, DeleteOptions.Erase);
        }

        using var scope = CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>();
        var result = await service.ReconcileMirrorsAsync(provider, TestContext.Current.CancellationToken);
        await service.ReconcileMirrorsAsync(provider, TestContext.Current.CancellationToken);

        result.MirrorsRemoved.Should().Be(1);
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().BeNull("never re-created outside the subtree");
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().BeNull();
    }

    [Fact]
    public async Task DeletingTheProviderClient_RemovesItsMirrorOutsideTheSubtree()
    {
        var (provider, sibling, client) = await StaleMirrorAsync();
        using var scope = CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>();

        var result = await service.RemoveMirrorsForClientAsync(provider, client.ClientId!);

        result.MirrorsRemoved.Should().Be(1);
        (await FindMirrorAsync(sibling, client.ClientId!)).Should().BeNull();
        (await GetTrackingRowAsync(client.ClientId!, sibling, provider)).Should().BeNull();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AMixedCaseRowFromBeforeTheMigration_IsRemovedWithEitherSpelling_AfterIt(bool upperCaseInput)
    {
        var host = Host(true);
        var (provider, child, client) = await IsolatedParentAsync();
        await InsertChildClientAsync(child, client.ClientId!, markedBy: provider);
        await InsertTrackingRowAsync(provider, client.ClientId!, child.ToUpperInvariant());
        (await RemoveMirrorMethodAsync(host, provider, client, child)).Error!.Code.Should()
            .Be(ClientMirrorMethodErrors.MirrorNotFound, "before the migration the lower-case id misses the row");

        await MigrateAsync(provider);

        var response = await RemoveMirrorMethodAsync(host, provider, client,
            upperCaseInput ? child.ToUpperInvariant() : child);
        response.Success.Should().BeTrue(response.Error?.Code);
        (await FindMirrorAsync(child, client.ClientId!)).Should().BeNull();
        (await TrackingRowsAsync(provider, client.ClientId!)).Should().BeEmpty();
    }

    [Fact]
    public async Task TheMigration_LowerCasesAndMergesRows_ASecondRunChangesNothing_AndTenantDeleteCleanupFindsThem()
    {
        var (provider, child, client) = await IsolatedParentAsync();
        await InsertTrackingRowAsync(provider, client.ClientId!, child.ToUpperInvariant(), secretHashVersion: 4);
        await InsertTrackingRowAsync(provider, client.ClientId!, child, secretHashVersion: 1);

        await MigrateAsync(provider);
        var once = await TrackingRowsAsync(provider, client.ClientId!);
        await MigrateAsync(provider);
        var twice = await TrackingRowsAsync(provider, client.ClientId!);

        once.Should().ContainSingle();
        once[0].ChildTenantId.Should().Be(child);
        once[0].ParentTenantId.Should().Be(provider);
        once[0].SecretHashVersion.Should().Be(4);
        twice.Should().ContainSingle().Which.RtVersion.Should().Be(once[0].RtVersion, "the second run writes nothing");

        using var scope = CreateScope();
        var removed = await scope.ServiceProvider.GetRequiredService<IClientMirrorProvisioningService>()
            .RemoveMirrorsForChildTenantAsync(provider.ToUpperInvariant(), child.ToUpperInvariant());
        removed.Should().Be(1);
        (await TrackingRowsAsync(provider, client.ClientId!)).Should().BeEmpty();
    }

    /// <summary>
    ///     A provider tenant and a sibling outside its subtree, holding a mirror of the provider's flagged client and the
    ///     provider's tracking row: the state a child is left in when it leaves the subtree by a path the tenant move does
    ///     not guard.
    /// </summary>
    private async Task<(string Provider, string Sibling, RtClient Client)> StaleMirrorAsync(
        string inheritedSecretHash = "inherited-hash")
    {
        var provider = await CreateChildTenantAsync();
        var sibling = await CreateChildTenantAsync();
        var client = await NewClientAsync(flagged: true, tenantId: provider);
        await RewriteSecretsAsync(provider, client, inheritedSecretHash);
        await InsertChildClientAsync(sibling, client.ClientId!, markedBy: provider, inheritedSecretHash);
        await InsertTrackingRowAsync(provider, client.ClientId!, sibling);
        return (provider, sibling, client);
    }

    private async Task RewriteSecretsAsync(string tenantId, RtClient client, string secretHash)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        var stored = (await repo.GetRtEntityByRtIdAsync<RtClient>(session, client.RtId))!;
        stored.ClientSecrets = new AttributeRecordValueList<RtSecretRecord>
        {
            new RtSecretRecord { Type = ClientMirrorSecrets.SharedSecretType, Value = secretHash }
        };
        await repo.ReplaceOneRtEntityByIdAsync(session, stored.RtId, stored, stored.RtVersion);
    }

    private async Task<RtClient> UpdateClientAsync(string tenantId, RtClient client, Action<RtClient> change)
    {
        var repo = await RepositoryAsync(tenantId);
        using var session = await repo.GetSessionAsync();
        var stored = (await repo.GetRtEntityByRtIdAsync<RtClient>(session, client.RtId))!;
        change(stored);
        await repo.ReplaceOneRtEntityByIdAsync(session, stored.RtId, stored, stored.RtVersion);
        return (await repo.GetRtEntityByRtIdAsync<RtClient>(session, client.RtId))!;
    }

    private async Task InsertChildClientAsync(string childTenantId, string clientId, string? markedBy,
        string secretHash = "inherited-hash")
    {
        var repo = await RepositoryAsync(childTenantId);
        var client = new RtClientBuilder().WithClientId(clientId).WithGrantTypes("client_credentials")
            .WithScopes(ApiScope).RequireClientSecret().RequirePkce(false).Build();
        client.ProvisionedByParentTenantId = markedBy;
        client.ClientSecrets = new AttributeRecordValueList<RtSecretRecord>
        {
            new RtSecretRecord { Type = ClientMirrorSecrets.SharedSecretType, Value = secretHash },
            ClientMirrorSecrets.CreateOwnSecretRecord(ClientMirrorSecrets.GenerateSecret())
        };
        using var session = await repo.GetSessionAsync();
        await repo.InsertOneRtEntityAsync(session, client);
    }

    /// <summary>A tracking row as an older identity wrote it: the tenant ids exactly as given.</summary>
    private async Task InsertTrackingRowAsync(string parentTenantId, string clientId, string childTenantId,
        int secretHashVersion = 0)
    {
        var repo = await RepositoryAsync(parentTenantId);
        using var session = await repo.GetSessionAsync();
        await repo.InsertOneRtEntityAsync(session, new RtClientMirror
        {
            RtId = OctoObjectId.GenerateNewId(),
            ParentClientId = clientId,
            ParentTenantId = parentTenantId,
            ChildTenantId = childTenantId,
            ProvisionedAt = DateTime.UtcNow,
            SecretHashVersion = secretHashVersion
        });
    }

    private async Task<List<RtClientMirror>> TrackingRowsAsync(string parentTenantId, string clientId)
    {
        var repo = await RepositoryAsync(parentTenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtClientMirror>(session, RtEntityQueryOptions.Create()
            .FieldFilter(nameof(RtClientMirror.ParentClientId), FieldFilterOperator.Equals, clientId))).Items.ToList();
    }

    private async Task MigrateAsync(string tenantId)
    {
        var tenantContext = await Factory.Services.GetRequiredService<ISystemContext>().GetChildTenantContextAsync(tenantId);
        using var adminSession = await tenantContext.GetAdminSessionAsync();
        var result = await new ClientMirrorTenantIdMigration(NullLogger<ClientMirrorTenantIdMigration>.Instance)
            .MigrateAsync(adminSession, tenantContext);
        result.HasError.Should().BeFalse(result.ErrorText);
    }

    private Task<CkMethodResponse> RemoveMirrorMethodAsync(WebApplicationFactory<Program> host, string provider,
        RtClient client, string childTenantId) =>
        DispatchAsync(host, Admin(provider), SystemIdentityCkIds.ClientRemoveMirrorMethodId, client.RtId.ToString(),
            new ClientRemoveMirrorParameters { ChildTenantId = childTenantId }, provider);

    #endregion

    #region Helpers

    private CkMethodPrincipal Admin(string? tokenTenantId = null) =>
        new(Guid.NewGuid().ToString("N"), [TenantManagement, SecretManagement], ["octo_api"])
        {
            TokenTenantId = tokenTenantId ?? NormalizedSystemTenantId
        };

    /// <summary>
    ///     An isolated parent: a child tenant of the system tenant with one child of its own and a flagged client inserted
    ///     after both (a new tenant mirrors the flagged clients of its parent at setup). The tests that prove "nothing was
    ///     written" run there, so the backfill of another test (which reaches the system tenant's flagged clients) cannot
    ///     provision this client.
    /// </summary>
    private async Task<(string Parent, string Child, RtClient Client)> IsolatedParentAsync()
    {
        var parent = await CreateChildTenantAsync();
        var child = await CreateChildTenantAsync(parent);
        var client = await NewClientAsync(flagged: true, tenantId: parent);
        return (parent, child, client);
    }

    private static List<string?> OwnSecretValues(RtClient? mirror) =>
        mirror?.ClientSecrets?.Where(ClientMirrorSecrets.IsOwnSecret).Select(s => s.Value).ToList() ?? [];

    private string MirrorsUrl(RtClient client, string path, string? tenantId = null) =>
        TenantApiUrl($"clients/{client.ClientId}/mirrors/{path}", tenantId);

    private string MirrorFlagUrl(RtClient client) => TenantApiUrl($"clients/{client.ClientId}/autoProvisionInChildTenants");

    private async Task ProvisionAsync(WebApplicationFactory<Program> host, RtClient client, string child)
    {
        var provisioned = await DispatchAsync(host, Admin(), SystemIdentityCkIds.ClientProvisionMirrorInTenantMethodId,
            client.RtId.ToString(), new ClientProvisionMirrorInTenantParameters { ChildTenantId = child });
        provisioned.Success.Should().BeTrue(provisioned.Error?.Code);
    }

    /// <summary>
    ///     The test host of one configuration variant, built once per class (<see cref="MirrorFacadeHosts" />) and shared by
    ///     every case that asks for the same variant.
    /// </summary>
    private WebApplicationFactory<Program> Host(bool enablePasswordMethods, bool enforceTenantGate = false,
        bool enforceSecretManagement = false, bool denyAllReads = false, bool roleEnforcementWarn = false)
    {
        var key = $"{enablePasswordMethods}|{enforceTenantGate}|{enforceSecretManagement}|{denyAllReads}|{roleEnforcementWarn}";
        return _shared.GetOrAdd(key, () => BuildHost(Factory, _shared, enablePasswordMethods, enforceTenantGate,
            enforceSecretManagement, denyAllReads ? FacadeDataPolicy.DenyAllReads() : null, roleEnforcementWarn));
    }

    private static WebApplicationFactory<Program> BuildHost(CustomWebApplicationFactory factory, MirrorFacadeHosts shared,
        bool enablePasswordMethods, bool enforceTenantGate, bool enforceSecretManagement,
        IRtDataPermissionEvaluator? evaluator, bool roleEnforcementWarn)
    {
        return factory.WithWebHostBuilder(b =>
        {
            if (roleEnforcementWarn)
            {
                b.UseSetting("IdentityApiAuthorization:RoleEnforcement", "Warn");
            }

            b.UseSetting("Methods:Identity:EnablePasswordMethods", enablePasswordMethods ? "true" : "false");
            if (enforceTenantGate)
            {
                b.UseSetting("TenantAuthorization:UserTokenEnforcement", "Enforce");
            }

            if (enforceSecretManagement)
            {
                b.UseSetting("IdentityApiAuthorization:SecretManagementRoleEnforcement", "Enforce");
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

                services.AddSingleton(shared.Audit.Events);
                services.RemoveAll<IDistributionEventHubService>();
                services.AddSingleton(shared.EventHub);
                services.AddSingleton<ICkInProcessAmbientStateProbe>(shared.Probe);
                services.AddSingleton<IStartupFilter, MarkRequestsStartupFilter>();
                services.AddLogging(l => l.AddProvider(new LevelCapture(shared.Logs)));
                if (evaluator != null)
                {
                    services.AddSingleton(evaluator);
                }
            });
        });
    }

    /// <summary>The method as the GraphQL gateway reaches it: the dispatcher of the identity host, caller in scope.</summary>
    private async Task<CkMethodResponse> DispatchAsync(WebApplicationFactory<Program> host, CkMethodPrincipal caller,
        string methodId, string targetRtId, object parameters, string? tenantId = null)
    {
        var request = new CkMethodRequest(tenantId ?? NormalizedSystemTenantId)
        {
            InvocationId = Guid.NewGuid(),
            MethodId = methodId,
            CkTypeId = IdentityMethodFacade.ClientCkTypeId,
            TargetRtId = targetRtId,
            ParametersJson = JsonSerializer.Serialize(parameters, parameters.GetType(), CkMethodJson.Options),
            DeadlineUtc = DateTime.UtcNow.AddSeconds(60)
        };
        using (CkMethodPrincipalScope.Begin(caller))
        {
            return await host.Services.GetRequiredService<ICkMethodDispatcher>()
                .InvokeAsync(request, TestContext.Current.CancellationToken);
        }
    }

    private async Task<RtClient> NewClientAsync(bool flagged, string? tenantId = null)
    {
        var repo = await RepositoryAsync(tenantId ?? NormalizedSystemTenantId);
        await EnsureApiScopeAsync(repo);
        var builder = new RtClientBuilder().WithClientId($"mf-{Guid.NewGuid():N}")
            .WithGrantTypes("client_credentials").WithScopes(ApiScope).RequireClientSecret().RequirePkce(false);
        if (flagged)
        {
            builder.WithAutoProvisionInChildTenants();
        }

        // Inserted through the repository, not the client store: the store's hook would mirror a flagged client into every
        // child tenant at once, and these tests decide when a mirror is provisioned.
        var client = builder.Build();
        using var session = await repo.GetSessionAsync();
        await repo.InsertOneRtEntityAsync(session, client);
        return client;
    }

    private async Task<RtClient> LoadAsync(RtClient client, string? tenantId = null)
    {
        var repo = await RepositoryAsync(tenantId ?? NormalizedSystemTenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntityByRtIdAsync<RtClient>(session, client.RtId))!;
    }

    private static async Task EnsureApiScopeAsync(ITenantRepository repo)
    {
        using var session = await repo.GetSessionAsync();
        var existing = await repo.GetRtEntitiesByTypeAsync<RtApiScope>(session, RtEntityQueryOptions.Create()
            .FieldFilter(nameof(RtApiScope.Name), FieldFilterOperator.Equals, ApiScope));
        if (existing.Items.Any())
        {
            return;
        }

        await repo.InsertOneRtEntityAsync(session, new RtApiScope
        {
            RtId = OctoObjectId.GenerateNewId(),
            Name = ApiScope,
            DisplayName = "Client mirror facade API",
            Enabled = true,
            ShowInDiscoveryDocument = true
        });
    }

    /// <summary>
    ///     AB#9629: the plain child of the system tenant the tests of this class share; a test provisions its client into it
    ///     over the REST facade or the method, as production does. It is not dropped at the end of a test. Every other test
    ///     keeps its own tenants: they arrange a tenant topology (isolated parents, providers, siblings, stale children) and
    ///     prove that nothing was written there, which another test's backfill into the children of the system tenant would
    ///     break in a shared tenant.
    /// </summary>
    private Task<string> SharedChildAsync()
        => Factory.GetOrCreateSharedAsync("mirror-facade-child", () => CreateChildTenantAsync(dropAtTheEnd: false));

    /// <summary>A new child tenant of the system tenant, or of <paramref name="parentTenantId" />.</summary>
    private async Task<string> CreateChildTenantAsync(string? parentTenantId = null, bool dropAtTheEnd = true)
    {
        var childTenantId = $"mfac{Guid.NewGuid():N}"[..20];
        var systemContext = Factory.Services.GetRequiredService<ISystemContext>();
        if (parentTenantId == null)
        {
            using var session = await systemContext.GetAdminSessionAsync();
            session.StartTransaction();
            await systemContext.CreateChildTenantAsync(session, childTenantId, childTenantId);
            await session.CommitTransactionAsync();
        }
        else
        {
            var parentContext = await systemContext.GetChildTenantContextAsync(parentTenantId);
            using var session = await parentContext.GetAdminSessionAsync();
            session.StartTransaction();
            await parentContext.CreateChildTenantAsync(session, childTenantId, childTenantId);
            await session.CommitTransactionAsync();
        }

        if (dropAtTheEnd)
        {
            _createdTenants.Add((childTenantId, parentTenantId));
        }

        using (var scope = CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDefaultConfigurationCreatorService>()
                .SetupAsync(childTenantId);
        }

        await EnsureApiScopeAsync(await RepositoryAsync(childTenantId));
        await WaitUntilRegistryKnowsAsync(childTenantId);
        return childTenantId;
    }

    private async Task WaitUntilRegistryKnowsAsync(string tenantId)
    {
        var deadline = DateTimeOffset.UtcNow + TenantRegistry.MissRefreshInterval + TimeSpan.FromSeconds(10);
        while (DateTimeOffset.UtcNow < deadline)
        {
            using var scope = CreateScope();
            if (await scope.ServiceProvider.IsTenantKnownAsync(tenantId))
            {
                return;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(500), TestContext.Current.CancellationToken);
        }

        throw new TimeoutException($"Tenant '{tenantId}' did not appear in the registry.");
    }

    private async Task<ITenantRepository> RepositoryAsync(string tenantId) =>
        (await Factory.Services.GetRequiredService<ISystemContext>().TryFindTenantRepositoryAsync(tenantId))!;

    private async Task<RtClient?> FindMirrorAsync(string childTenantId, string clientId)
    {
        var repo = await RepositoryAsync(childTenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtClient>(session, RtEntityQueryOptions.Create()
            .FieldFilter(nameof(RtClient.ClientId), FieldFilterOperator.Equals, clientId))).Items.SingleOrDefault();
    }

    private async Task<RtClientMirror?> GetTrackingRowAsync(string clientId, string childTenantId,
        string? parentTenantId = null)
    {
        var repo = await RepositoryAsync(parentTenantId ?? NormalizedSystemTenantId);
        using var session = await repo.GetSessionAsync();
        return (await repo.GetRtEntitiesByTypeAsync<RtClientMirror>(session, RtEntityQueryOptions.Create()
                .FieldFilter(nameof(RtClientMirror.ParentClientId), FieldFilterOperator.Equals, clientId)
                .FieldFilter(nameof(RtClientMirror.ChildTenantId), FieldFilterOperator.Equals, childTenantId)))
            .Items.SingleOrDefault();
    }

    private static async Task<HttpStatusCode> RequestTokenAsync(WebApplicationFactory<Program> host, string tenantId,
        string clientId, string secret, CancellationToken ct)
    {
        using var http = host.CreateClient();
        var response = await http.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["client_secret"] = secret,
            ["scope"] = ApiScope,
            ["acr_values"] = $"tenant:{tenantId}"
        }), ct);
        return response.StatusCode;
    }

    private void AssertNothingReachedTheBroker() =>
        _eventHub.ReceivedCalls().Where(c => c.GetArguments().Any(a => a is CkMethodRequest)).Should()
            .BeEmpty("the mirror methods run in-process; no method request is sent or published");

    /// <summary>The issued mirror secret (clear text and hash) is in no log line, no audit event and no trace tag.</summary>
    private void AssertSecretNowhere(string secret)
    {
        var hash = OctoSecretHasher.HashSecret(secret);
        _logs.Should().NotContain(l => l.Text.Contains(secret, StringComparison.Ordinal), "logs");
        _logs.Where(l => l.Level >= LogLevel.Information).Should()
            .NotContain(l => l.Text.Contains(hash, StringComparison.Ordinal), "no hash at Information or above");
        _audit.All.SelectMany(e => e.Values).Should()
            .NotContain(v => v.Contains(secret, StringComparison.Ordinal) || v.Contains(hash, StringComparison.Ordinal),
                "audit");
        _activityTags.Should().NotContain(t => t.Contains(secret, StringComparison.Ordinal), "traces");
    }

    /// <summary>
    ///     The test hosts of the class, one per configuration variant, built on first use and disposed with the class
    ///     (a host per case ran the CI agent out of memory). The capture sinks the hosts write to live here too;
    ///     <see cref="BeginCase" /> resets them, so every case asserts only what happened during the case.
    /// </summary>
    public sealed class MirrorFacadeHosts : IDisposable
    {
        private readonly Dictionary<string, WebApplicationFactory<Program>> _hosts = new(StringComparer.Ordinal);

        internal FacadeAuditCapture Audit { get; } = new();

        internal RequestStateProbe Probe { get; } = new();

        internal IDistributionEventHubService EventHub { get; } = Substitute.For<IDistributionEventHubService>();

        internal ConcurrentQueue<(LogLevel Level, string Text)> Logs { get; } = new();

        /// <summary>
        ///     Clears what an earlier case left in the sinks. The audit events stay: every case asserts them for its own
        ///     new client, and the secret check over all of them only gets stricter. The probe counts on; a case compares
        ///     its counts with those at its start.
        /// </summary>
        internal void BeginCase()
        {
            EventHub.ClearReceivedCalls();
            Logs.Clear();
        }

        internal WebApplicationFactory<Program> GetOrAdd(string key, Func<WebApplicationFactory<Program>> create)
        {
            lock (_hosts)
            {
                if (!_hosts.TryGetValue(key, out var host))
                {
                    host = create();
                    _hosts.Add(key, host);
                }

                return host;
            }
        }

        public void Dispose()
        {
            lock (_hosts)
            {
                foreach (var host in _hosts.Values)
                {
                    host.Dispose();
                }

                _hosts.Clear();
            }
        }
    }

    private sealed class LevelCapture(ConcurrentQueue<(LogLevel Level, string Text)> sink) : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) => new Logger(sink);

        public void Dispose()
        {
        }

        private sealed class Logger(ConcurrentQueue<(LogLevel Level, string Text)> sink) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                sink.Enqueue((logLevel, formatter(state, exception) + " " + exception));
                if (state is IEnumerable<KeyValuePair<string, object?>> values)
                {
                    foreach (var value in values)
                    {
                        sink.Enqueue((logLevel, $"{value.Key}={value.Value}"));
                    }
                }
            }
        }
    }

    #endregion
}
