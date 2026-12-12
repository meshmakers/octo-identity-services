using System.Diagnostics.Metrics;
using FluentAssertions;
using IdentityServerPersistence.Services;
using Meshmakers.Octo.Common.DistributionEventHub.Services;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Contracts.DistributionEventHub.Messages;
using Microsoft.Extensions.Logging;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Services;

/// <summary>
///     Mirrors whose child tenant is outside the provider's subtree. Invariant: reconciliation and sync never write a
///     widening change (insert, re-create, added secret, roles, CORS) into such a child and never delete there on the
///     strength of a topology read; narrowing writes (every narrowing change of the provider client: disabled, flags
///     towards less access, removed list entries, shorter lifetimes, removed secrets; removing the mirror of a deleted
///     provider client; an explicit removal of a tracked mirror) still run. An unknown subtree is never
///     treated as inside and deletes nothing.
/// </summary>
public class ClientMirrorSubtreeTests
{
    private const string SystemTenantId = "octosystem";
    private const string Provider = "provider";
    private const string Child = "moved";
    private const string ClientId = "ci-deploy";
    private const string InsideChild = "inside";
    private const string OutOfSubtreeText = "Client mirror outside the provider's subtree";

    private readonly ISystemContext _systemContext = Substitute.For<ISystemContext>();
    private readonly ITenantDiscoveryService _discovery = Substitute.For<ITenantDiscoveryService>();
    private readonly ITenantRepository _parentRepo = Substitute.For<ITenantRepository>();
    private readonly ITenantRepository _childRepo = Substitute.For<ITenantRepository>();
    private readonly IOctoSession _parentSession = Substitute.For<IOctoSession>();
    private readonly IOctoSession _childSession = Substitute.For<IOctoSession>();
    private readonly ITenantRepository _insideRepo = Substitute.For<ITenantRepository>();
    private readonly IOctoSession _insideSession = Substitute.For<IOctoSession>();
    private readonly ILogger<ClientMirrorProvisioningService> _logger =
        Substitute.For<ILogger<ClientMirrorProvisioningService>>();
    private readonly IDistributionEventHubService _eventHub = Substitute.For<IDistributionEventHubService>();
    private readonly ClientMirrorProvisioningService _sut;

    public ClientMirrorSubtreeTests()
    {
        _systemContext.TenantId.Returns(SystemTenantId);
        _parentRepo.GetSessionAsync().Returns(_parentSession);
        _childRepo.GetSessionAsync().Returns(_childSession);
        _childRepo.TenantId.Returns(Child);
        _systemContext.TryFindTenantRepositoryAsync(Provider).Returns(_parentRepo);
        _systemContext.TryFindTenantRepositoryAsync(Child).Returns(_childRepo);
        _logger.IsEnabled(Arg.Any<LogLevel>()).Returns(true);
        _sut = new ClientMirrorProvisioningService(_logger, _systemContext, _discovery, _eventHub);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private void ChildIsInside() => _discovery.GetScopeDescendantsAsync(Provider)
        .Returns(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { Child });

    private void ChildIsOutside() => _discovery.GetScopeDescendantsAsync(Provider)
        .Returns(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "other-child" });

    private void SubtreeIsUnknown() => _discovery.GetScopeDescendantsAsync(Provider)
        .Returns((IReadOnlySet<string>?)null);

    // ----- reconciliation, inside the subtree (unchanged) ------------------------------------------------------------

    [Fact]
    public async Task Reconcile_ChildInsideTheSubtree_MissingMirror_IsReCreated_AsBefore()
    {
        ChildIsInside();
        var row = Row();
        SetupRows(row);
        SetupParentClients(Client(("SharedSecret", "h1", null)));
        SetupChildClients();

        var result = await _sut.ReconcileMirrorsAsync(Provider, Ct);

        result.MirrorsRepaired.Should().Be(1);
        result.MirrorsOutOfSubtree.Should().Be(0);
        await _childRepo.Received(1).InsertOneRtEntityAsync(_childSession, Arg.Any<RtClient>());
    }

    [Fact]
    public async Task Reconcile_ChildInsideTheSubtree_RemovedAndAddedSecret_IsSynced_AsBefore()
    {
        ChildIsInside();
        SetupRows(Row());
        SetupParentClients(Client(("SharedSecret", "h2", null)));
        SetupChildClients(Mirror(("SharedSecret", "h1", null)));

        var result = await _sut.ReconcileMirrorsAsync(Provider, Ct);

        result.MirrorsRepaired.Should().Be(1);
        await _childRepo.Received(1).ReplaceOneRtEntityByIdAsync(_childSession, Arg.Any<OctoObjectId>(),
            Arg.Is<RtClient>(c => c.ClientSecrets.Any(s => s.Value == "h2") && c.ClientSecrets.All(s => s.Value != "h1")),
            Arg.Any<ulong>());
    }

    // ----- reconciliation, outside the subtree -----------------------------------------------------------------------

    [Fact]
    public async Task Reconcile_OutsideTheSubtree_MirrorPresent_WritesNothing_KeepsTheRow_WarnsAndCountsOutOfSubtree()
    {
        ChildIsOutside();
        var row = Row();
        SetupRows(row);
        // The provider added a secret, a scope and changed the lifetime: all widening, none of it may reach the child.
        var parent = Client(("SharedSecret", "h1", null), ("SharedSecret", "h-new", null));
        parent.AllowedScopes = new AttributeStringValueList { "octo_api", "extra" };
        var mirror = Mirror(("SharedSecret", "h1", null));
        mirror.AccessTokenLifetime = 3600;
        parent.AccessTokenLifetime = mirror.AccessTokenLifetime + 86400;
        SetupParentClients(parent);
        SetupChildClients(mirror);

        var result = await _sut.ReconcileMirrorsAsync(Provider, Ct);

        result.MirrorsOutOfSubtree.Should().Be(1);
        mirror.AccessTokenLifetime.Should().BeLessThan(parent.AccessTokenLifetime, "the longer lifetime is not passed on");
        result.MirrorsRepaired.Should().Be(0);
        result.MirrorsRemoved.Should().Be(0);
        await AssertNothingWrittenInTheChildAsync();
        await _parentRepo.DidNotReceiveWithAnyArgs()
            .DeleteOneRtEntityByRtIdAsync<RtClientMirror>(default!, default, default!);
        await _parentRepo.DidNotReceiveWithAnyArgs().ReplaceOneRtEntityByIdAsync(default!, default, default(RtClientMirror)!, default);
        WarningsContaining(OutOfSubtreeText).Should().ContainSingle().Which.Should()
            .Contain($"clientId='{ClientId}'").And.Contain($"parent='{Provider}'").And.Contain($"child='{Child}'")
            .And.Contain("remove it with Client.RemoveMirror-1").And.NotContain("h1");
    }

    [Fact]
    public async Task Reconcile_OutsideTheSubtree_ASecretTheProviderRemoved_IsRemoved_TheNewOneIsNotAdded()
    {
        // A2a: rotation at the provider (h1 -> h2) reaches the out-of-subtree mirror as a removal only.
        ChildIsOutside();
        SetupRows(Row());
        SetupParentClients(Client(("SharedSecret", "h2", null)));
        var mirror = Mirror(("SharedSecret", "h1", null));
        mirror.RtVersion = 7;
        SetupChildClients(mirror);

        var result = await _sut.ReconcileMirrorsAsync(Provider, Ct);

        result.MirrorsOutOfSubtree.Should().Be(1);
        await _childRepo.Received(1).ReplaceOneRtEntityByIdAsync(_childSession, mirror.RtId,
            Arg.Is<RtClient>(c => c.ClientSecrets.All(s => s.Value != "h1" && s.Value != "h2") &&
                                  c.ClientSecrets.Count(ClientMirrorSecrets.IsOwnSecret) == 1),
            7UL);
        await _childRepo.DidNotReceiveWithAnyArgs().InsertOneRtEntityAsync(default!, default(RtClient)!);
    }

    [Fact]
    public async Task Reconcile_OutsideTheSubtree_MirrorGoneInTheChild_DropsTheRow_CreatesNothing()
    {
        ChildIsOutside();
        var row = Row();
        SetupRows(row);
        SetupParentClients(Client(("SharedSecret", "h1", null)));
        SetupChildClients();

        var result = await _sut.ReconcileMirrorsAsync(Provider, Ct);

        result.MirrorsRemoved.Should().Be(1);
        await _parentRepo.Received(1)
            .DeleteOneRtEntityByRtIdAsync<RtClientMirror>(_parentSession, row.RtId, DeleteOptions.Erase);
        await AssertNothingWrittenInTheChildAsync();
    }

    [Fact]
    public async Task Reconcile_OutsideTheSubtree_OnlyAnUnmarkedClientOfThatId_IsNotTouched_TheRowIsDropped()
    {
        ChildIsOutside();
        var row = Row();
        SetupRows(row);
        SetupParentClients(Client(("SharedSecret", "h2", null)));
        var own = Client(("SharedSecret", "h1", null));
        own.ProvisionedByParentTenantId = null;
        SetupChildClients(own);

        var result = await _sut.ReconcileMirrorsAsync(Provider, Ct);

        result.MirrorsRemoved.Should().Be(1);
        await AssertNothingWrittenInTheChildAsync();
        await _childRepo.DidNotReceiveWithAnyArgs().DeleteOneRtEntityByRtIdAsync<RtClient>(default!, default, default!);
    }

    [Fact]
    public async Task Reconcile_OutsideTheSubtree_ChildAdminDeletedTheMirror_ItIsNotReCreated_OnAnyLaterPass()
    {
        ChildIsOutside();
        var row = Row();
        SetupRows(row);
        SetupParentClients(Client(("SharedSecret", "h1", null)));
        SetupChildClients();

        await _sut.ReconcileMirrorsAsync(Provider, Ct);
        SetupRows();
        await _sut.ReconcileMirrorsAsync(Provider, Ct);
        await _sut.SyncMirrorsForClientAsync(Provider, Client(("SharedSecret", "h1", null)));

        await _childRepo.DidNotReceiveWithAnyArgs().InsertOneRtEntityAsync(default!, default(RtClient)!);
    }

    [Fact]
    public async Task Reconcile_ChildTenantDoesNotExist_IsSkipped_AndKeepsTheRow()
    {
        ChildIsOutside();
        var row = Row();
        row.ChildTenantId = "deleted";
        SetupRows(row);
        _systemContext.TryFindTenantRepositoryAsync("deleted").Returns(Task.FromResult<ITenantRepository?>(null));

        var result = await _sut.ReconcileMirrorsAsync(Provider, Ct);

        result.MirrorsSkipped.Should().Be(1);
        await _parentRepo.DidNotReceiveWithAnyArgs()
            .DeleteOneRtEntityByRtIdAsync<RtClientMirror>(default!, default, default!);
    }

    [Fact]
    public async Task Reconcile_OutsideTheSubtree_ParentClientDeleted_RemovesTheMarkedMirror_OnTheSecondPass()
    {
        ChildIsOutside();
        var row = Row();
        SetupRows(row);
        SetupParentClients();
        var mirror = Mirror(("SharedSecret", "h1", null));
        SetupChildClients(mirror);

        (await _sut.ReconcileMirrorsAsync(Provider, Ct)).MirrorsRemoved.Should().Be(0);
        var second = await _sut.ReconcileMirrorsAsync(Provider, Ct);

        second.MirrorsRemoved.Should().Be(1);
        await _childRepo.Received(1).DeleteOneRtEntityByRtIdAsync<RtClient>(_childSession, mirror.RtId, DeleteOptions.Erase);
    }

    // ----- reconciliation, unknown subtree (fail-closed) -------------------------------------------------------------

    public static TheoryData<bool> LookupThrows => new() { false, true };

    [Theory]
    [MemberData(nameof(LookupThrows))]
    public async Task Reconcile_UnknownSubtree_MirrorMissing_CreatesNothing_DeletesNothing(bool throws)
    {
        UnknownSubtree(throws);
        var row = Row();
        SetupRows(row);
        SetupParentClients(Client(("SharedSecret", "h1", null)));
        SetupChildClients();

        var result = await _sut.ReconcileMirrorsAsync(Provider, Ct);

        result.MirrorsSkipped.Should().Be(1);
        result.MirrorsRemoved.Should().Be(0);
        await AssertNothingWrittenInTheChildAsync();
        await _parentRepo.DidNotReceiveWithAnyArgs()
            .DeleteOneRtEntityByRtIdAsync<RtClientMirror>(default!, default, default!);
        _logger.ReceivedCalls().Should().Contain(c => IsWarning(c), "an unknown subtree is reported");
    }

    [Theory]
    [MemberData(nameof(LookupThrows))]
    public async Task Reconcile_UnknownSubtree_ParentClientGone_DeletesNothing_OnAnyPass(bool throws)
    {
        UnknownSubtree(throws);
        var row = Row();
        SetupRows(row);
        SetupParentClients();
        SetupChildClients(Mirror(("SharedSecret", "h1", null)));

        await _sut.ReconcileMirrorsAsync(Provider, Ct);
        var second = await _sut.ReconcileMirrorsAsync(Provider, Ct);

        second.MirrorsSkipped.Should().Be(1);
        await _childRepo.DidNotReceiveWithAnyArgs().DeleteOneRtEntityByRtIdAsync<RtClient>(default!, default, default!);
        await _parentRepo.DidNotReceiveWithAnyArgs()
            .DeleteOneRtEntityByRtIdAsync<RtClientMirror>(default!, default, default!);
    }

    [Fact]
    public async Task Reconcile_UnknownSubtree_AnInsideMirrorMissesTheNewSecret_ButLosesTheRemovedOne()
    {
        // The transient case: an in-subtree mirror whose subtree read failed is not widened in this pass (the new secret
        // waits for the next correct pass) but a removed secret is removed at once.
        SubtreeIsUnknown();
        SetupRows(Row());
        SetupParentClients(Client(("SharedSecret", "h2", null)));
        SetupChildClients(Mirror(("SharedSecret", "h1", null)));

        var result = await _sut.ReconcileMirrorsAsync(Provider, Ct);

        result.MirrorsSkipped.Should().Be(1);
        await _childRepo.Received(1).ReplaceOneRtEntityByIdAsync(_childSession, Arg.Any<OctoObjectId>(),
            Arg.Is<RtClient>(c => c.ClientSecrets.All(s => s.Value != "h1" && s.Value != "h2")), Arg.Any<ulong>());
        await _childRepo.DidNotReceiveWithAnyArgs().InsertOneRtEntityAsync(default!, default(RtClient)!);
    }

    // ----- sync after a client change ---------------------------------------------------------------------------------

    [Fact]
    public async Task Sync_OutsideTheSubtree_AddsNothing_RemovesTheRemovedSecret_CountsSkipped()
    {
        ChildIsOutside();
        SetupRows(Row());
        var parent = Client(("SharedSecret", "h2", null));
        parent.AllowedScopes = new AttributeStringValueList { "octo_api", "extra" };
        SetupParentClients(parent);
        SetupChildClients(Mirror(("SharedSecret", "h1", null)));

        var result = await _sut.SyncMirrorsForClientAsync(Provider, parent);

        result.Should().Be(new ClientMirrorSyncResult(0, 0, 1));
        await _childRepo.Received(1).ReplaceOneRtEntityByIdAsync(_childSession, Arg.Any<OctoObjectId>(),
            Arg.Is<RtClient>(c => c.ClientSecrets.All(s => s.Value != "h1" && s.Value != "h2") &&
                                  !c.AllowedScopes.Contains("extra")),
            Arg.Any<ulong>());
        await _childRepo.DidNotReceiveWithAnyArgs().InsertOneRtEntityAsync(default!, default(RtClient)!);
        WarningsContaining(OutOfSubtreeText).Should().ContainSingle();
    }

    [Fact]
    public async Task Sync_OutsideTheSubtree_MirrorMissing_InsertsNothing()
    {
        ChildIsOutside();
        SetupRows(Row());
        var parent = Client(("SharedSecret", "h1", null));
        SetupParentClients(parent);
        SetupChildClients();

        var result = await _sut.SyncMirrorsForClientAsync(Provider, parent);

        result.MirrorsSkipped.Should().Be(1);
        await AssertNothingWrittenInTheChildAsync();
    }

    [Fact]
    public async Task Sync_InsideTheSubtree_WritesTheMirror_AsBefore()
    {
        ChildIsInside();
        SetupRows(Row());
        var parent = Client(("SharedSecret", "h2", null));
        SetupParentClients(parent);
        SetupChildClients(Mirror(("SharedSecret", "h1", null)));

        var result = await _sut.SyncMirrorsForClientAsync(Provider, parent);

        result.MirrorsSynced.Should().Be(1);
        await _childRepo.Received(1).ReplaceOneRtEntityByIdAsync(_childSession, Arg.Any<OctoObjectId>(),
            Arg.Is<RtClient>(c => c.ClientSecrets.Any(s => s.Value == "h2")), Arg.Any<ulong>());
    }

    // ----- explicit removal -------------------------------------------------------------------------------------------

    [Fact]
    public async Task RemoveMirror_OutsideTheSubtree_WithTheProvidersRow_RemovesTheMarkedMirrorAndTheRow()
    {
        ChildIsOutside();
        var row = Row();
        SetupRows(row);
        var mirror = Mirror(("SharedSecret", "h1", null));
        var foreign = Client(("SharedSecret", "x", null));
        foreign.ProvisionedByParentTenantId = "someone-else";
        SetupChildClients(mirror, foreign);

        (await _sut.RemoveMirrorAsync(Provider, ClientId, Child)).Should().BeTrue();

        await _childRepo.Received(1).DeleteOneRtEntityByRtIdAsync<RtClient>(_childSession, mirror.RtId, DeleteOptions.Erase);
        await _childRepo.DidNotReceive().DeleteOneRtEntityByRtIdAsync<RtClient>(_childSession, foreign.RtId, DeleteOptions.Erase);
        await _parentRepo.Received(1)
            .DeleteOneRtEntityByRtIdAsync<RtClientMirror>(_parentSession, row.RtId, DeleteOptions.Erase);
    }

    [Fact]
    public async Task RemoveMirror_OutsideTheSubtree_WithoutARow_IsAScopeRefusal_AndTouchesNothing()
    {
        ChildIsOutside();
        SetupRows();
        SetupChildClients(Mirror(("SharedSecret", "h1", null)));

        await _sut.Invoking(s => s.RemoveMirrorAsync(Provider, ClientId, Child))
            .Should().ThrowAsync<ClientMirrorScopeException>();
        (await _sut.RemoveStaleMirrorAsync(Provider, ClientId, Child)).Should().BeFalse();

        await _childRepo.DidNotReceiveWithAnyArgs().DeleteOneRtEntityByRtIdAsync<RtClient>(default!, default, default!);
        _ = _systemContext.DidNotReceive().TryFindTenantRepositoryAsync(Child);
    }

    [Fact]
    public async Task RotateAndProvision_OutsideTheSubtree_StayRefused_EvenWithATrackingRow()
    {
        ChildIsOutside();
        SetupRows(Row());

        await _sut.Invoking(s => s.RotateMirrorSecretAsync(Provider, ClientId, Child))
            .Should().ThrowAsync<ClientMirrorScopeException>();
        await _sut.Invoking(s => s.ProvisionInTenantAsync(Provider, ClientId, Child))
            .Should().ThrowAsync<ClientMirrorScopeException>();
    }

    [Fact]
    public async Task DeletingTheProviderClient_RemovesItsOutOfSubtreeMirrors_WithoutReadingTheSubtree()
    {
        // A2b: the client delete is the operator's explicit action; it erases every tracked mirror the provider marked,
        // wherever the child lies now, and never an unmarked client of the same id.
        ChildIsOutside();
        var row = Row();
        SetupRows(row);
        var mirror = Mirror(("SharedSecret", "h1", null));
        var unmarked = Client(("SharedSecret", "x", null));
        unmarked.ProvisionedByParentTenantId = null;
        SetupChildClients(mirror, unmarked);

        var result = await _sut.RemoveMirrorsForClientAsync(Provider, ClientId);

        result.MirrorsRemoved.Should().Be(1);
        await _childRepo.Received(1).DeleteOneRtEntityByRtIdAsync<RtClient>(_childSession, mirror.RtId, DeleteOptions.Erase);
        await _childRepo.DidNotReceive().DeleteOneRtEntityByRtIdAsync<RtClient>(_childSession, unmarked.RtId, DeleteOptions.Erase);
        await _parentRepo.Received(1)
            .DeleteOneRtEntityByRtIdAsync<RtClientMirror>(_parentSession, row.RtId, DeleteOptions.Erase);
        await _discovery.DidNotReceiveWithAnyArgs().GetScopeDescendantsAsync(default!);
    }

    // ----- roles outside the subtree: never granted, never adopted, managed ones removed (abuse cases R1-R4) ----------

    public static TheoryData<string, bool> NotInsideStatesAndDryRun()
    {
        var data = new TheoryData<string, bool>();
        foreach (var subtree in NotInside)
        {
            data.Add(subtree, false);
            data.Add(subtree, true);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(NotInsideStatesAndDryRun))]
    public async Task SetMirrorRoles_OutsideTheSubtree_GrantsNoListedRole_WritesNothingThere(string subtree, bool dryRun)
    {
        // R1: the role-list method, applied (dryRun false) or planned, never grants a listed role to such a mirror.
        Subtree(subtree);
        var mirror = Mirror(("SharedSecret", "h1", null));
        SetupRoleScenario(mirror, listed: ["Deployer"], managed: [], edges: []);

        var result = await _sut.SetMirrorRolesAsync(Provider, ClientId, ["Deployer"], dryRun, Ct);

        var tenant = result!.Tenants.Should().ContainSingle().Which;
        tenant.Outcome.Should().Be(MirrorRoleOutcome.Skipped);
        tenant.Added.Should().BeEmpty();
        tenant.Adopted.Should().BeEmpty();
        AssertNoWriteOfAnyKindInTheChild();
    }

    [Theory]
    [MemberData(nameof(NotInsideStatesAndDryRun))]
    public async Task SetMirrorRoles_OutsideTheSubtree_AHeldListedRoleIsNotAdopted(string subtree, bool dryRun)
    {
        // R2: a hand grant of a listed role is not adopted (adopting would let a later list change remove or keep it as
        // identity's): the row is not written and the edge stays.
        Subtree(subtree);
        var mirror = Mirror(("SharedSecret", "h1", null));
        SetupRoleScenario(mirror, listed: ["Deployer"], managed: [], edges: ["Deployer"]);

        var result = await _sut.SetMirrorRolesAsync(Provider, ClientId, ["Deployer"], dryRun, Ct);

        var tenant = result!.Tenants.Should().ContainSingle().Which;
        tenant.Outcome.Should().Be(MirrorRoleOutcome.Skipped);
        tenant.Adopted.Should().BeEmpty();
        AssertNoWriteOfAnyKindInTheChild();
        await _parentRepo.DidNotReceiveWithAnyArgs()
            .ReplaceOneRtEntityByIdAsync(default!, default, default(RtClientMirror)!, default);
    }

    [Theory]
    [MemberData(nameof(NotInsideStates))]
    public async Task ReconcileAndSync_OutsideTheSubtree_GrantNoListedRole(string subtree)
    {
        // R1 on the two background paths: a reconciliation pass and the sync after a client change with a non-empty
        // MirrorRoleNames add no role edge and write nothing into the child.
        Subtree(subtree);
        var mirror = Mirror(("SharedSecret", "h1", null));
        var parent = SetupRoleScenario(mirror, listed: ["Deployer"], managed: [], edges: []);

        await RunOutOfSubtreePassAsync(parent, viaSync: false, subtree);
        await RunOutOfSubtreePassAsync(parent, viaSync: true, subtree);

        AssertNoWriteOfAnyKindInTheChild();
    }

    [Theory]
    [MemberData(nameof(NotInsideStates))]
    public async Task SetMirrorRoles_OutsideTheSubtree_AManagedRoleTheListNoLongerNames_IsRemoved_NothingIsAdded(
        string subtree)
    {
        // R3: revocation reaches the mirror: the managed role Deployer is removed, the newly listed Viewer is not added.
        Subtree(subtree);
        var mirror = Mirror(("SharedSecret", "h1", null));
        SetupRoleScenario(mirror, listed: ["Viewer"], managed: ["Deployer"], edges: ["Deployer"]);

        var result = await _sut.SetMirrorRolesAsync(Provider, ClientId, ["Viewer"], dryRun: false, Ct);

        var tenant = result!.Tenants.Should().ContainSingle().Which;
        tenant.Outcome.Should().Be(MirrorRoleOutcome.Applied);
        tenant.Removed.Should().Equal("Deployer");
        tenant.Added.Should().BeEmpty();
        await _childRepo.Received(1).ApplyChangesAsync(_childSession,
            Arg.Is<IReadOnlyList<AssociationUpdateInfo>>(u => u.Count == 1 &&
                                                              u[0].ModOption == AssociationModOptionsDto.Delete),
            Arg.Any<OperationResult>());
        await _parentRepo.Received(1).ReplaceOneRtEntityByIdAsync(_parentSession, Arg.Any<OctoObjectId>(),
            Arg.Is<RtClientMirror>(r => r.ManagedRoleNames!.Count == 0), Arg.Any<ulong>());
    }

    [Theory]
    [MemberData(nameof(NotInsideStates))]
    public async Task ReconcileAndSync_OutsideTheSubtree_AManagedRoleTheListNoLongerNames_IsRemoved(string subtree)
    {
        // R3 on the background paths: the reconciliation and the sync remove the managed role the list no longer names.
        foreach (var viaSync in new[] { false, true })
        {
            _childRepo.ClearReceivedCalls();
            Subtree(subtree);
            var mirror = Mirror(("SharedSecret", "h1", null));
            var parent = SetupRoleScenario(mirror, listed: [], managed: ["Deployer"], edges: ["Deployer"]);

            await RunOutOfSubtreePassAsync(parent, viaSync, subtree);

            await _childRepo.Received(1).ApplyChangesAsync(_childSession,
                Arg.Is<IReadOnlyList<AssociationUpdateInfo>>(u => u.Count == 1 &&
                                                                  u[0].ModOption == AssociationModOptionsDto.Delete),
                Arg.Any<OperationResult>());
        }
    }

    [Theory]
    [MemberData(nameof(NotInsideStates))]
    public async Task SetMirrorRoles_OutsideTheSubtree_AReCreatedMirror_IsNotTouched(string subtree)
    {
        // R4: the row records another mirror (rtId): its managed roles do not describe this one, nothing is removed or added.
        Subtree(subtree);
        var mirror = Mirror(("SharedSecret", "h1", null));
        SetupRoleScenario(mirror, listed: ["Viewer"], managed: ["Deployer"], edges: ["Deployer"],
            managedMirrorRtId: OctoObjectId.GenerateNewId().ToString());

        var result = await _sut.SetMirrorRolesAsync(Provider, ClientId, ["Viewer"], dryRun: false, Ct);

        result!.Tenants.Should().ContainSingle().Which.Outcome.Should().Be(MirrorRoleOutcome.Skipped);
        AssertNoWriteOfAnyKindInTheChild();
    }

    // ----- CORS invalidation on a partial failure (abuse case C1) ------------------------------------------------------

    public static TheoryData<bool, bool> ViaSyncAndConflict => new()
    {
        { false, false }, { false, true }, { true, false }, { true, true }
    };

    [Theory]
    [MemberData(nameof(ViaSyncAndConflict))]
    public async Task OutsideTheSubtree_ASecondNarrowingWriteFails_TheCorsPolicyIsStillInvalidated(bool viaSync,
        bool conflict)
    {
        // Two marked mirrors of the same id: the first is narrowed (CORS origin removed), the second write fails for good.
        // The child's CORS policy must be invalidated anyway; the next pass finds the first mirror narrow and would not.
        ChildIsOutside();
        SetupRows(Row());
        var parent = Client(("SharedSecret", "h1", null));
        parent.AllowedCorsOrigins = Uris("https://a");
        var firstId = OctoObjectId.GenerateNewId();
        var secondId = OctoObjectId.GenerateNewId();

        // Every read returns the stored (wide) state again, as a real re-read after a conflict does when another writer
        // keeps writing the second mirror.
        RtClient Wide(OctoObjectId id)
        {
            var mirror = Mirror(("SharedSecret", "h1", null));
            mirror.RtId = id;
            mirror.AllowedCorsOrigins = Uris("https://a", "https://b");
            return mirror;
        }

        SetupParentClients(parent);
        _childRepo.GetRtEntitiesByTypeAsync<RtClient>(_childSession, Arg.Any<RtEntityQueryOptions>())
            .Returns(_ =>
            {
                var result = Substitute.For<IResultSet<RtClient>>();
                result.Items.Returns([Wide(firstId), Wide(secondId)]);
                return result;
            });
        Exception failure = conflict
            ? new RtVersionConflictException(new RtEntityId($"System.Identity/Client@{secondId}"), 0)
            : new InvalidOperationException("write failed");
        _childRepo.ReplaceOneRtEntityByIdAsync(_childSession, secondId, Arg.Any<RtClient>(), Arg.Any<ulong>())
            .ThrowsAsync(failure);

        if (viaSync)
        {
            (await _sut.SyncMirrorsForClientAsync(Provider, parent)).MirrorsFailed.Should().Be(1);
        }
        else
        {
            var result = await _sut.ReconcileMirrorsAsync(Provider, Ct);
            (result.MirrorsFailed + result.MirrorsSkipped).Should().Be(1, "the pass did not complete the row");
            result.MirrorsOutOfSubtree.Should().Be(0);
        }

        await _childRepo.Received().ReplaceOneRtEntityByIdAsync(_childSession, firstId,
            Arg.Is<RtClient>(c => c.AllowedCorsOrigins.Select(u => u.Uri).SequenceEqual(new[] { "https://a" })),
            Arg.Any<ulong>());
        await _eventHub.Received(1).PublishAsync(Arg.Is<CorsClientsUpdate>(u => u.TenantId == Child));
    }

    [Fact]
    public async Task OutsideTheSubtree_TheOnlyNarrowingWriteFails_NothingIsPublished()
    {
        // The counterpart: nothing was written, so there is nothing to invalidate.
        ChildIsOutside();
        SetupRows(Row());
        var parent = Client(("SharedSecret", "h1", null));
        parent.AllowedCorsOrigins = Uris("https://a");
        var mirror = Mirror(("SharedSecret", "h1", null));
        mirror.AllowedCorsOrigins = Uris("https://a", "https://b");
        SetupParentClients(parent);
        SetupChildClients(mirror);
        _childRepo.ReplaceOneRtEntityByIdAsync(_childSession, mirror.RtId, Arg.Any<RtClient>(), Arg.Any<ulong>())
            .ThrowsAsync(new InvalidOperationException("write failed"));

        await _sut.ReconcileMirrorsAsync(Provider, Ct);

        await _eventHub.DidNotReceiveWithAnyArgs().PublishAsync(default(CorsClientsUpdate)!);
    }

    // ----- tenant ids -------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("TENANT-A", "tenant-a")]
    [InlineData("  Tenant-A ", "tenant-a")]
    [InlineData("tenant-a", "tenant-a")]
    public void NormalizeTenantId_TrimsAndLowerCases(string input, string expected) =>
        ClientMirrorProvisioningService.NormalizeTenantId(input).Should().Be(expected);

    [Fact]
    public async Task EveryEntry_ResolvesTheTenantsInTheNormalizedForm()
    {
        ChildIsInside();
        SetupRows();
        SetupParentClients();

        await _sut.ReconcileMirrorsAsync(" PROVIDER ", Ct);
        await _sut.SyncMirrorsForClientAsync("Provider", Client());
        await _sut.GetMirrorsAsync("PROVIDER", ClientId);
        await _sut.RemoveMirrorsForChildTenantAsync("Provider", "MOVED");
        (await _sut.RemoveMirrorAsync("Provider", ClientId, " MOVED ")).Should().BeFalse();

        _ = _systemContext.DidNotReceive().TryFindTenantRepositoryAsync(Arg.Is<string>(t => t != t.Trim().ToLowerInvariant()));
    }

    // ----- narrowing rule ---------------------------------------------------------------------------------------------

    [Fact]
    public void NarrowSecrets_KeepsTheOwnSecretAndHeldSecrets_TakesTheEarlierExpiry_AddsNothing()
    {
        var soon = DateTime.UtcNow.AddDays(1);
        var mirror = Mirror(("SharedSecret", "kept", null), ("SharedSecret", "gone", null));
        var parent = Client(("SharedSecret", "kept", soon), ("SharedSecret", "new", null));

        var narrowed = ClientMirrorProvisioningService.NarrowSecrets(mirror.ClientSecrets, parent.ClientSecrets)!;

        narrowed.Should().Contain(s => s.Value == "kept" && s.ExpirationDateTime == soon);
        narrowed.Should().NotContain(s => s.Value == "gone" || s.Value == "new");
        narrowed.Count(ClientMirrorSecrets.IsOwnSecret).Should().Be(1);
    }

    [Fact]
    public void NarrowSecrets_NothingToNarrow_IsNull_AndALaterProviderExpiryIsNotTaken()
    {
        var early = DateTime.UtcNow.AddDays(1);
        var mirror = Mirror(("SharedSecret", "h1", early));
        var parent = Client(("SharedSecret", "h1", early.AddDays(30)), ("SharedSecret", "h2", null));

        ClientMirrorProvisioningService.NarrowSecrets(mirror.ClientSecrets, parent.ClientSecrets).Should().BeNull();
    }

    // ----- every narrowing change reaches an out-of-subtree mirror, no widening one (invariant 4) ---------------------

    /// <summary>
    ///     One case per attribute and direction: <c>Arrange</c> gives mirror and parent the same starting state and then
    ///     changes the parent; <c>Narrowed</c> checks the mirror after a narrowing pass (only for narrowing cases).
    /// </summary>
    private sealed record ChangeCase(Action<RtClient, RtClient> Arrange, Action<RtClient>? Narrowed = null);

    private static AttributeRecordValueList<RtClientUriEntryRecord> Uris(params string[] uris)
    {
        var list = new AttributeRecordValueList<RtClientUriEntryRecord>();
        foreach (var uri in uris)
        {
            list.Add(new RtClientUriEntryRecord { Uri = uri, Source = "base" });
        }

        return list;
    }

    private static void Both(RtClient mirror, RtClient parent, Action<RtClient> set)
    {
        set(mirror);
        set(parent);
    }

    private static readonly IReadOnlyDictionary<string, ChangeCase> NarrowingCases = new Dictionary<string, ChangeCase>
    {
        ["Enabled=false"] = new((m, p) => { Both(m, p, c => c.Enabled = true); p.Enabled = false; },
            m => m.Enabled.Should().BeFalse()),
        ["AllowOfflineAccess=false"] = new((m, p) => { Both(m, p, c => c.AllowOfflineAccess = true); p.AllowOfflineAccess = false; },
            m => m.AllowOfflineAccess.Should().BeFalse()),
        ["AllowAccessTokensViaBrowser=false"] = new(
            (m, p) => { Both(m, p, c => c.AllowAccessTokensViaBrowser = true); p.AllowAccessTokensViaBrowser = false; },
            m => m.AllowAccessTokensViaBrowser.Should().BeFalse()),
        ["AllowPlainTextPkce=false"] = new((m, p) => { Both(m, p, c => c.AllowPlainTextPkce = true); p.AllowPlainTextPkce = false; },
            m => m.AllowPlainTextPkce.Should().BeFalse()),
        ["EnableLocalLogin=false"] = new((m, p) => { Both(m, p, c => c.EnableLocalLogin = true); p.EnableLocalLogin = false; },
            m => m.EnableLocalLogin.Should().BeFalse()),
        ["RequirePkce=true"] = new((m, p) => { Both(m, p, c => c.RequirePkce = false); p.RequirePkce = true; },
            m => m.RequirePkce.Should().BeTrue()),
        ["RequireDPoP=true"] = new((m, p) => { Both(m, p, c => c.RequireDPoP = false); p.RequireDPoP = true; },
            m => m.RequireDPoP.Should().BeTrue()),
        ["RequireConsent=true"] = new((m, p) => { Both(m, p, c => c.RequireConsent = false); p.RequireConsent = true; },
            m => m.RequireConsent.Should().BeTrue()),
        ["scope removed"] = new(
            (m, p) => { Both(m, p, c => c.AllowedScopes = new AttributeStringValueList { "octo_api", "extra" }); p.AllowedScopes = new AttributeStringValueList { "octo_api" }; },
            m => m.AllowedScopes.Should().BeEquivalentTo("octo_api")),
        ["grant type removed"] = new(
            (m, p) => { Both(m, p, c => c.AllowedGrantTypes = new AttributeStringValueList { "client_credentials", "authorization_code" }); p.AllowedGrantTypes = new AttributeStringValueList { "client_credentials" }; },
            m => m.AllowedGrantTypes.Should().BeEquivalentTo("client_credentials")),
        ["all grant types removed"] = new(
            (m, p) => { Both(m, p, c => c.AllowedGrantTypes = new AttributeStringValueList { "client_credentials" }); p.AllowedGrantTypes = new AttributeStringValueList(); },
            m => m.AllowedGrantTypes.Should().BeEmpty()),
        ["redirect uri removed"] = new(
            (m, p) => { Both(m, p, c => c.RedirectUris = Uris("https://a/cb", "https://b/cb")); p.RedirectUris = Uris("https://a/cb"); },
            m => m.RedirectUris.Select(u => u.Uri).Should().BeEquivalentTo("https://a/cb")),
        ["post-logout redirect uri removed"] = new(
            (m, p) => { Both(m, p, c => c.PostLogoutRedirectUris = Uris("https://a/out", "https://b/out")); p.PostLogoutRedirectUris = Uris("https://a/out"); },
            m => m.PostLogoutRedirectUris.Select(u => u.Uri).Should().BeEquivalentTo("https://a/out")),
        ["cors origin removed"] = new(
            (m, p) => { Both(m, p, c => c.AllowedCorsOrigins = Uris("https://a", "https://b")); p.AllowedCorsOrigins = Uris("https://a"); },
            m => m.AllowedCorsOrigins.Select(u => u.Uri).Should().BeEquivalentTo("https://a")),
        ["AccessTokenLifetime shorter"] = new((m, p) => { Both(m, p, c => c.AccessTokenLifetime = 3600); p.AccessTokenLifetime = 300; },
            m => m.AccessTokenLifetime.Should().Be(300)),
        ["IdentityTokenLifetime shorter"] = new((m, p) => { Both(m, p, c => c.IdentityTokenLifetime = 300); p.IdentityTokenLifetime = 60; },
            m => m.IdentityTokenLifetime.Should().Be(60)),
        ["AuthorizationCodeLifetime shorter"] = new((m, p) => { Both(m, p, c => c.AuthorizationCodeLifetime = 300); p.AuthorizationCodeLifetime = 60; },
            m => m.AuthorizationCodeLifetime.Should().Be(60)),
        ["DeviceCodeLifetime shorter"] = new((m, p) => { Both(m, p, c => c.DeviceCodeLifetime = 300); p.DeviceCodeLifetime = 60; },
            m => m.DeviceCodeLifetime.Should().Be(60)),
        ["AbsoluteRefreshTokenLifetime shorter"] = new((m, p) => { Both(m, p, c => c.AbsoluteRefreshTokenLifetime = 2592000); p.AbsoluteRefreshTokenLifetime = 3600; },
            m => m.AbsoluteRefreshTokenLifetime.Should().Be(3600)),
        ["SlidingRefreshTokenLifetime shorter"] = new((m, p) => { Both(m, p, c => c.SlidingRefreshTokenLifetime = 1296000); p.SlidingRefreshTokenLifetime = 3600; },
            m => m.SlidingRefreshTokenLifetime.Should().Be(3600)),
        ["UserSsoLifetime limit instead of none"] = new((m, p) => { Both(m, p, c => c.UserSsoLifetime = null); p.UserSsoLifetime = 3600; },
            m => m.UserSsoLifetime.Should().Be(3600)),
        ["ConsentLifetime shorter"] = new((m, p) => { Both(m, p, c => c.ConsentLifetime = 86400); p.ConsentLifetime = 3600; },
            m => m.ConsentLifetime.Should().Be(3600)),
        ["secret removed"] = new(
            (m, p) => p.ClientSecrets = new AttributeRecordValueList<RtSecretRecord>(),
            m => m.ClientSecrets.Should().ContainSingle().Which.Should().Match<RtSecretRecord>(s => ClientMirrorSecrets.IsOwnSecret(s)))
    };

    private static readonly IReadOnlyDictionary<string, ChangeCase> WideningCases = new Dictionary<string, ChangeCase>
    {
        ["Enabled=true"] = new((m, p) => { Both(m, p, c => c.Enabled = false); p.Enabled = true; }),
        ["AllowOfflineAccess=true"] = new((m, p) => { Both(m, p, c => c.AllowOfflineAccess = false); p.AllowOfflineAccess = true; }),
        ["AllowAccessTokensViaBrowser=true"] = new((m, p) => { Both(m, p, c => c.AllowAccessTokensViaBrowser = false); p.AllowAccessTokensViaBrowser = true; }),
        ["AllowPlainTextPkce=true"] = new((m, p) => { Both(m, p, c => c.AllowPlainTextPkce = false); p.AllowPlainTextPkce = true; }),
        ["EnableLocalLogin=true"] = new((m, p) => { Both(m, p, c => c.EnableLocalLogin = false); p.EnableLocalLogin = true; }),
        ["RequireClientSecret=false"] = new((m, p) => { Both(m, p, c => c.RequireClientSecret = true); p.RequireClientSecret = false; }),
        // A confidential client may use client_credentials and token exchange, a public one may not: no narrowing.
        ["RequireClientSecret=true (public mirror becomes confidential)"] = new((m, p) => { Both(m, p, c => c.RequireClientSecret = false); p.RequireClientSecret = true; }),
        ["RequirePkce=false"] = new((m, p) => { Both(m, p, c => c.RequirePkce = true); p.RequirePkce = false; }),
        ["RequireDPoP=false"] = new((m, p) => { Both(m, p, c => c.RequireDPoP = true); p.RequireDPoP = false; }),
        ["RequireConsent=false"] = new((m, p) => { Both(m, p, c => c.RequireConsent = true); p.RequireConsent = false; }),
        ["scope added"] = new((m, p) => { Both(m, p, c => c.AllowedScopes = new AttributeStringValueList { "octo_api" }); p.AllowedScopes = new AttributeStringValueList { "octo_api", "extra" }; }),
        ["grant type added"] = new((m, p) => { Both(m, p, c => c.AllowedGrantTypes = new AttributeStringValueList { "client_credentials" }); p.AllowedGrantTypes = new AttributeStringValueList { "client_credentials", "password" }; }),
        ["redirect uri added"] = new((m, p) => { Both(m, p, c => c.RedirectUris = Uris("https://a/cb")); p.RedirectUris = Uris("https://a/cb", "https://evil/cb"); }),
        ["post-logout redirect uri added"] = new((m, p) => { Both(m, p, c => c.PostLogoutRedirectUris = Uris("https://a/out")); p.PostLogoutRedirectUris = Uris("https://a/out", "https://evil/out"); }),
        ["cors origin added"] = new((m, p) => { Both(m, p, c => c.AllowedCorsOrigins = Uris("https://a")); p.AllowedCorsOrigins = Uris("https://a", "https://evil"); }),
        ["AccessTokenLifetime longer"] = new((m, p) => { Both(m, p, c => c.AccessTokenLifetime = 300); p.AccessTokenLifetime = 3600; }),
        ["AccessTokenLifetime 0"] = new((m, p) => { Both(m, p, c => c.AccessTokenLifetime = 300); p.AccessTokenLifetime = 0; }),
        ["IdentityTokenLifetime longer"] = new((m, p) => { Both(m, p, c => c.IdentityTokenLifetime = 60); p.IdentityTokenLifetime = 300; }),
        ["AuthorizationCodeLifetime longer"] = new((m, p) => { Both(m, p, c => c.AuthorizationCodeLifetime = 60); p.AuthorizationCodeLifetime = 300; }),
        ["DeviceCodeLifetime longer"] = new((m, p) => { Both(m, p, c => c.DeviceCodeLifetime = 60); p.DeviceCodeLifetime = 300; }),
        ["AbsoluteRefreshTokenLifetime longer"] = new((m, p) => { Both(m, p, c => c.AbsoluteRefreshTokenLifetime = 3600); p.AbsoluteRefreshTokenLifetime = 2592000; }),
        ["AbsoluteRefreshTokenLifetime 0 (server default)"] = new((m, p) => { Both(m, p, c => c.AbsoluteRefreshTokenLifetime = 3600); p.AbsoluteRefreshTokenLifetime = 0; }),
        ["AccessTokenLifetime set where the mirror has the server default"] = new((m, p) => { Both(m, p, c => c.AccessTokenLifetime = 0); p.AccessTokenLifetime = 86400; }),
        ["SlidingRefreshTokenLifetime longer"] = new((m, p) => { Both(m, p, c => c.SlidingRefreshTokenLifetime = 3600); p.SlidingRefreshTokenLifetime = 1296000; }),
        ["UserSsoLifetime none"] = new((m, p) => { Both(m, p, c => c.UserSsoLifetime = 3600); p.UserSsoLifetime = null; }),
        ["ConsentLifetime longer"] = new((m, p) => { Both(m, p, c => c.ConsentLifetime = 3600); p.ConsentLifetime = 86400; }),
        ["secret added"] = new((m, p) => p.ClientSecrets.Add(new RtSecretRecord { Type = "SharedSecret", Value = "h-new" }))
    };

    /// <summary>The subtree states that are not "inside": outside, unknown (lookup returns null), unknown (lookup throws).</summary>
    public const string Outside = "outside";

    public const string UnknownNull = "unknown-null";
    public const string UnknownThrows = "unknown-throws";
    private static readonly string[] NotInside = [Outside, UnknownNull, UnknownThrows];

    public static TheoryData<string> NotInsideStates() => new(NotInside);

    public static TheoryData<string, bool, string> NarrowingKinds() => Kinds(NarrowingCases.Keys);

    public static TheoryData<string, bool, string> WideningKinds() => Kinds(WideningCases.Keys);

    private static TheoryData<string, bool, string> Kinds(IEnumerable<string> kinds)
    {
        var data = new TheoryData<string, bool, string>();
        foreach (var kind in kinds)
        {
            foreach (var subtree in NotInside)
            {
                data.Add(kind, false, subtree);
                data.Add(kind, true, subtree);
            }
        }

        return data;
    }

    private void Subtree(string state)
    {
        switch (state)
        {
            case Outside:
                ChildIsOutside();
                break;
            case UnknownNull:
                UnknownSubtree(throws: false);
                break;
            case UnknownThrows:
                UnknownSubtree(throws: true);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(state), state, null);
        }
    }

    private async Task RunOutOfSubtreePassAsync(RtClient parent, bool viaSync, string subtree = Outside)
    {
        if (viaSync)
        {
            var result = await _sut.SyncMirrorsForClientAsync(Provider, parent);
            result.MirrorsSkipped.Should().Be(1, "a mirror outside the subtree (or of an unknown one) is never synced, only narrowed");
            result.MirrorsSynced.Should().Be(0);
            result.MirrorsFailed.Should().Be(0);
        }
        else
        {
            var result = await _sut.ReconcileMirrorsAsync(Provider, Ct);
            if (subtree == Outside)
            {
                result.MirrorsOutOfSubtree.Should().Be(1);
            }
            else
            {
                result.MirrorsSkipped.Should().Be(1, "an unknown subtree is skipped, never treated as inside");
                result.MirrorsOutOfSubtree.Should().Be(0);
            }

            result.MirrorsRepaired.Should().Be(0);
            result.MirrorsRemoved.Should().Be(0);
            result.MirrorsFailed.Should().Be(0);
        }
    }

    [Theory]
    [MemberData(nameof(NarrowingKinds))]
    public async Task OutsideTheSubtree_ANarrowingChangeOfTheProvider_ReachesTheMirror(string kind, bool viaSync,
        string subtree)
    {
        Subtree(subtree);
        SetupRows(Row());
        var parent = Client(("SharedSecret", "h1", null));
        var mirror = Mirror(("SharedSecret", "h1", null));
        mirror.RtVersion = 4;
        NarrowingCases[kind].Arrange(mirror, parent);
        SetupParentClients(parent);
        SetupChildClients(mirror);

        await RunOutOfSubtreePassAsync(parent, viaSync, subtree);

        await _childRepo.Received(1).ReplaceOneRtEntityByIdAsync(_childSession, mirror.RtId, mirror, 4UL);
        await _eventHub.Received(1).PublishAsync(Arg.Is<CorsClientsUpdate>(u => u.TenantId == Child));
        NarrowingCases[kind].Narrowed!(mirror);
        mirror.ProvisionedByParentTenantId.Should().Be(Provider);
        mirror.ClientSecrets.Count(ClientMirrorSecrets.IsOwnSecret).Should().Be(1, "the mirror's own secret stays");
        await _childRepo.DidNotReceiveWithAnyArgs().InsertOneRtEntityAsync(default!, default(RtClient)!);
        await _childRepo.DidNotReceiveWithAnyArgs().DeleteOneRtEntityByRtIdAsync<RtClient>(default!, default, default!);
    }

    [Theory]
    [MemberData(nameof(WideningKinds))]
    public async Task OutsideTheSubtree_AWideningChangeOfTheProvider_DoesNotReachTheMirror(string kind, bool viaSync,
        string subtree)
    {
        Subtree(subtree);
        SetupRows(Row());
        var parent = Client(("SharedSecret", "h1", null));
        var mirror = Mirror(("SharedSecret", "h1", null));
        WideningCases[kind].Arrange(mirror, parent);
        AccessState(parent).Should().NotBe(AccessState(mirror), "the case must really change the provider");
        var before = FullState(mirror);
        SetupParentClients(parent);
        SetupChildClients(mirror);

        await RunOutOfSubtreePassAsync(parent, viaSync, subtree);

        await AssertNothingWrittenInTheChildAsync();
        AssertNoWriteOfAnyKindInTheChild();
        await _eventHub.DidNotReceiveWithAnyArgs().PublishAsync(default(CorsClientsUpdate)!);
        FullState(mirror).Should().Be(before, "a widening change leaves the mirror as it was");
    }

    /// <summary>Every attribute of the client, own secret and marker included.</summary>
    private static string FullState(RtClient client) => string.Join("|", typeof(RtClient).GetProperties()
        .Where(pi => pi.GetIndexParameters().Length == 0)
        .Select(pi => pi.Name + "=" + ClientMirrorProvisioningService.Normalize(pi.GetValue(client))));

    /// <summary>Every attribute except the mirror marker and the mirror's own secret: what the provider can change.</summary>
    private static string AccessState(RtClient client) => string.Join("|", typeof(RtClient).GetProperties()
        .Where(pi => pi.GetIndexParameters().Length == 0 &&
                     pi.Name is not nameof(RtClient.ProvisionedByParentTenantId) and not nameof(RtClient.ClientSecrets))
        .Select(pi => pi.Name + "=" + ClientMirrorProvisioningService.Normalize(pi.GetValue(client)))
        .Append("secrets=" + ClientMirrorProvisioningService.Normalize(
            client.ClientSecrets?.Where(s => !ClientMirrorSecrets.IsOwnSecret(s)).ToList())));

    [Fact]
    public async Task OutsideTheSubtree_AMixedChange_NarrowsAndWidensNothing()
    {
        ChildIsOutside();
        SetupRows(Row());
        var parent = Client(("SharedSecret", "h1", null), ("SharedSecret", "h-new", null));
        var mirror = Mirror(("SharedSecret", "h1", null));
        Both(mirror, parent, c =>
        {
            c.AllowedScopes = new AttributeStringValueList { "octo_api", "extra" };
            c.AccessTokenLifetime = 3600;
            c.IdentityTokenLifetime = 300;
            c.Enabled = true;
        });
        parent.AllowedScopes = new AttributeStringValueList { "octo_api", "new-scope" };
        parent.AccessTokenLifetime = 600;
        parent.IdentityTokenLifetime = 3000;
        parent.AllowedCorsOrigins = Uris("https://evil");
        SetupParentClients(parent);
        SetupChildClients(mirror);

        await _sut.ReconcileMirrorsAsync(Provider, Ct);

        await _childRepo.Received(1).ReplaceOneRtEntityByIdAsync(_childSession, mirror.RtId, mirror, Arg.Any<ulong>());
        mirror.AllowedScopes.Should().BeEquivalentTo("octo_api");
        mirror.AccessTokenLifetime.Should().Be(600);
        mirror.IdentityTokenLifetime.Should().Be(300);
        mirror.Enabled.Should().BeTrue();
        (mirror.AllowedCorsOrigins?.Select(u => u.Uri).ToList() ?? new List<string>()).Should().NotContain("https://evil");
        mirror.ClientSecrets.Should().NotContain(s => s.Value == "h-new");
    }

    [Fact]
    public async Task OutsideTheSubtree_TheNarrowing_WritesOnlyTheProvidersMarkedClient()
    {
        ChildIsOutside();
        SetupRows(Row());
        var parent = Client(("SharedSecret", "h1", null));
        parent.Enabled = false;
        var unmarked = Client(("SharedSecret", "h1", null));
        unmarked.Enabled = true;
        unmarked.ProvisionedByParentTenantId = "someone-else";
        SetupParentClients(parent);
        SetupChildClients(unmarked);

        await _sut.ReconcileMirrorsAsync(Provider, Ct);

        await AssertNothingWrittenInTheChildAsync();
        unmarked.Enabled.Should().BeTrue();
    }

    [Theory]
    [InlineData(3600, 300, false, 300)]
    [InlineData(300, 3600, false, null)]
    [InlineData(300, 300, false, null)]
    [InlineData(0, 300, false, null)]
    [InlineData(-1, 300, false, null)]
    [InlineData(null, 300, false, null)]
    [InlineData(null, 300, true, 300)]
    [InlineData(0, 300, true, null)]
    [InlineData(300, 0, false, null)]
    [InlineData(300, null, true, null)]
    [InlineData(300, -5, false, null)]
    [InlineData(null, null, true, null)]
    public void ShorterLimit_TakesOnlyAShorterSetLimit_NeverLengthens(int? mirror, int? parent, bool nullIsUnlimited,
        int? expected) =>
        ClientMirrorProvisioningService.ShorterLimit(mirror, parent, nullIsUnlimited).Should().Be(expected);

    // ----- a row the tenant id migration could not normalize ------------------------------------------------------------

    private const string UnmigratedChild = " MOVED";

    private RtClientMirror UnmigratedRow()
    {
        // The migration logs such a row and does not retry it; the subtree check compares the normalized form, so the
        // row is still judged by the child it names.
        _systemContext.TryFindTenantRepositoryAsync(UnmigratedChild).Returns(_childRepo);
        var row = Row();
        row.ChildTenantId = UnmigratedChild;
        return row;
    }

    [Fact]
    public async Task Reconcile_AnUnmigratedRowOutsideTheSubtree_MirrorMissing_IsNotReCreated()
    {
        ChildIsOutside();
        SetupRows(UnmigratedRow());
        SetupParentClients(Client(("SharedSecret", "h1", null)));
        SetupChildClients();

        var result = await _sut.ReconcileMirrorsAsync(Provider, Ct);

        result.MirrorsRepaired.Should().Be(0);
        await AssertNothingWrittenInTheChildAsync();
    }

    [Fact]
    public async Task Sync_AnUnmigratedRowOutsideTheSubtree_AddsNothingWidening()
    {
        ChildIsOutside();
        SetupRows(UnmigratedRow());
        var parent = Client(("SharedSecret", "h1", null), ("SharedSecret", "h-new", null));
        parent.AllowedScopes = new AttributeStringValueList { "octo_api", "extra" };
        SetupParentClients(parent);
        SetupChildClients(Mirror(("SharedSecret", "h1", null)));

        var result = await _sut.SyncMirrorsForClientAsync(Provider, parent);

        result.MirrorsSynced.Should().Be(0);
        await AssertNothingWrittenInTheChildAsync();
        WarningsContaining(OutOfSubtreeText).Should().ContainSingle();
    }

    // ----- backfill (Client.ProvisionMirrors-1, dynamic registration) ---------------------------------------------------

    [Fact]
    public async Task Backfill_AListedChildOutsideTheSubtree_WithoutATrackingRow_GetsNothing_TheChildInsideIsProvisioned()
    {
        // The provider's own child rows still name the moved tenant; the registry walk no longer does.
        SetupBackfill(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { InsideChild });
        SetupRows();

        var result = await _sut.ProvisionForAllChildTenantsAsync(Provider, ClientId);

        result.Should().NotBeNull();
        result!.ChildTenantsConsidered.Should().Be(1, "only the child inside the subtree is considered");
        await AssertNothingWrittenInTheChildAsync();
        await _systemContext.DidNotReceive().TryFindTenantRepositoryAsync(Child);
        await _parentRepo.DidNotReceive().InsertOneRtEntityAsync(_parentSession,
            Arg.Is<RtClientMirror>(r => r.ChildTenantId == Child));
        await _insideRepo.Received(1).InsertOneRtEntityAsync(_insideSession, Arg.Any<RtClient>());
        await _parentRepo.Received(1).InsertOneRtEntityAsync(_parentSession,
            Arg.Is<RtClientMirror>(r => r.ChildTenantId == InsideChild));
        WarningsContaining(OutOfSubtreeText).Should().ContainSingle().Which.Should().Contain($"child='{Child}'");
    }

    [Fact]
    public async Task Backfill_ATrackedMirrorOutsideTheSubtree_DeletedInTheChild_IsNotReCreated_TheRowStays()
    {
        // Only the moved child is listed: the tracking row query answers this row for any child of the test.
        SetupBackfill(new HashSet<string>(StringComparer.OrdinalIgnoreCase), withInsideChild: false);
        SetupRows(Row());

        await _sut.ProvisionForAllChildTenantsAsync(Provider, ClientId);

        await AssertNothingWrittenInTheChildAsync();
        await _parentRepo.DidNotReceiveWithAnyArgs()
            .DeleteOneRtEntityByRtIdAsync<RtClientMirror>(default!, default, default!);
        await _parentRepo.DidNotReceiveWithAnyArgs()
            .ReplaceOneRtEntityByIdAsync(default!, default, default(RtClientMirror)!, default);
    }

    [Fact]
    public async Task Backfill_AnUnknownSubtree_WritesIntoNoChild()
    {
        SetupBackfill(descendants: null);
        SetupRows();

        var result = await _sut.ProvisionForAllChildTenantsAsync(Provider, ClientId);

        result!.ChildTenantsConsidered.Should().Be(0);
        await AssertNothingWrittenInTheChildAsync();
        await _insideRepo.DidNotReceiveWithAnyArgs().InsertOneRtEntityAsync(default!, default(RtClient)!);
        await _parentRepo.DidNotReceiveWithAnyArgs().InsertOneRtEntityAsync(default!, default(RtClientMirror)!);
    }

    [Fact]
    public async Task DynamicRegistration_AListedChildOutsideTheSubtree_GetsNothing()
    {
        SetupBackfill(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { InsideChild });
        SetupRows();

        await _sut.ProvisionSingleClientAcrossTenantsAsync(Provider, ClientId, Ct);

        await AssertNothingWrittenInTheChildAsync();
        await _insideRepo.Received(1).InsertOneRtEntityAsync(_insideSession, Arg.Any<RtClient>());
    }

    // ----- metric -----------------------------------------------------------------------------------------------------

    [Fact]
    public void Metric_CountsOutOfSubtree_WithItsOwnOutcomeLabel()
    {
        var measured = new List<(long Value, string? Outcome)>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, l) =>
        {
            if (instrument.Meter.Name == ClientMirrorReconciliationMetrics.MeterName &&
                instrument.Name == "identity.client_mirror.reconciled")
            {
                l.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((_, value, tags, _) =>
        {
            lock (measured)
            {
                measured.Add((value, tags.ToArray().FirstOrDefault(t => t.Key == "outcome").Value as string));
            }
        });
        listener.Start();

        ClientMirrorReconciliationMetrics.Record(new ClientMirrorReconciliationResult(3, 0, 0, 0, 0, 0, 2), 0);

        lock (measured)
        {
            measured.Should().Contain((2, "out_of_subtree"));
        }
    }

    // ----- helpers ----------------------------------------------------------------------------------------------------

    /// <summary>
    ///     A provider (not the system tenant) with a flagged client whose own child rows list the moved tenant
    ///     (<see cref="Child" />) and, unless <paramref name="withInsideChild" /> is false, <see cref="InsideChild" />; the
    ///     subtree read answers <paramref name="descendants" />. Neither child holds a client yet.
    /// </summary>
    private void SetupBackfill(IReadOnlySet<string>? descendants, bool withInsideChild = true)
    {
        var context = Substitute.For<ITenantContext>();
        context.TenantId.Returns(Provider);
        context.GetTenantRepositoryAsAdmin().Returns(_parentRepo);
        var adminSession = Substitute.For<IOctoAdminSession>();
        context.GetAdminSessionAsync().Returns(adminSession);
        var listed = new List<OctoTenant> { new(Child, "db-" + Child, Provider) };
        if (withInsideChild)
        {
            listed.Add(new OctoTenant(InsideChild, "db-" + InsideChild, Provider));
        }

        var children = Substitute.For<IResultSet<OctoTenant>>();
        children.Items.Returns(listed);
        context.GetChildTenantsAsync(Arg.Any<IOctoAdminSession>(), Arg.Any<int?>(), Arg.Any<int?>()).Returns(children);
        _systemContext.TryFindTenantContextAsync(Provider).Returns(context);
        _discovery.GetScopeDescendantsAsync(Provider).Returns(descendants);

        _insideRepo.GetSessionAsync().Returns(_insideSession);
        _insideRepo.TenantId.Returns(InsideChild);
        _systemContext.TryFindTenantRepositoryAsync(InsideChild).Returns(_insideRepo);
        var noClients = Substitute.For<IResultSet<RtClient>>();
        noClients.Items.Returns(Array.Empty<RtClient>());
        _insideRepo.GetRtEntitiesByTypeAsync<RtClient>(_insideSession, Arg.Any<RtEntityQueryOptions>())
            .Returns(noClients);

        var parent = Client(("SharedSecret", "h1", null));
        parent.AutoProvisionInChildTenants = true;
        SetupParentClients(parent);
        SetupChildClients();
    }

    private void UnknownSubtree(bool throws)
    {
        if (throws)
        {
            _discovery.GetScopeDescendantsAsync(Provider).ThrowsAsync(new TimeoutException("registry unreachable"));
        }
        else
        {
            SubtreeIsUnknown();
        }
    }

    /// <summary>
    ///     A provider client that may carry mirror roles (confidential, client_credentials) with <paramref name="listed" />
    ///     as its list, a tracking row with <paramref name="managed" /> recorded for <paramref name="mirror" /> (or for
    ///     <paramref name="managedMirrorRtId" />), the roles Deployer and Viewer in both tenants, and the mirror holding
    ///     <paramref name="edges" />.
    /// </summary>
    private RtClient SetupRoleScenario(RtClient mirror, string[] listed, string[] managed, string[] edges,
        string? managedMirrorRtId = null)
    {
        var row = Row();
        row.ManagedRoleNames = new AttributeStringValueList(managed.ToList());
        row.ManagedMirrorRtId = managedMirrorRtId ?? mirror.RtId.ToString();
        SetupRows(row);
        var parent = Client(("SharedSecret", "h1", null));
        parent.MirrorRoleNames = new AttributeStringValueList(listed.ToList());
        SetupParentClients(parent);
        SetupChildClients(mirror);

        RtRole Role(string name) => new()
            { RtId = OctoObjectId.GenerateNewId(), Name = name, NormalizedName = name.ToUpperInvariant() };

        var parentRoles = Substitute.For<IResultSet<RtRole>>();
        parentRoles.Items.Returns([Role("Deployer"), Role("Viewer")]);
        _parentRepo.GetRtEntitiesByTypeAsync<RtRole>(_parentSession, Arg.Any<RtEntityQueryOptions>())
            .Returns(parentRoles);
        var childRoleList = new[] { Role("Deployer"), Role("Viewer") };
        var childRoles = Substitute.For<IResultSet<RtRole>>();
        childRoles.Items.Returns(childRoleList);
        _childRepo.GetRtEntitiesByTypeAsync<RtRole>(_childSession, Arg.Any<RtEntityQueryOptions>())
            .Returns(childRoles);
        var associations = Substitute.For<IResultSet<RtAssociation>>();
        associations.Items.Returns(childRoleList.Where(r => edges.Contains(r.Name)).Select(r => new RtAssociation
        {
            OriginRtId = mirror.RtId,
            TargetRtId = r.RtId,
            TargetCkTypeId = r.ToRtEntityId().CkTypeId,
            AssociationRoleId = IdentityAssociationConstants.AssignedRoleId
        }).ToList());
        _childRepo.GetRtAssociationsAsync(_childSession, Arg.Any<RtEntityId>(), Arg.Any<RtAssociationExtendedQueryOptions>())
            .Returns(associations);
        return parent;
    }

    /// <summary>No write of any kind into the child: no entity, no association, no transaction.</summary>
    private void AssertNoWriteOfAnyKindInTheChild()
    {
        string[] writePrefixes = ["Insert", "Replace", "Update", "Delete", "Apply", "Upsert", "Bulk", "Create"];
        _childRepo.ReceivedCalls().Select(c => c.GetMethodInfo().Name)
            .Where(n => writePrefixes.Any(p => n.StartsWith(p, StringComparison.Ordinal)))
            .Should().BeEmpty("nothing may be written into a child outside the provider's subtree");
        _childSession.ReceivedCalls().Select(c => c.GetMethodInfo().Name)
            .Should().NotContain(n => n.Contains("Transaction", StringComparison.Ordinal));
    }

    private async Task AssertNothingWrittenInTheChildAsync()
    {
        await _childRepo.DidNotReceiveWithAnyArgs().InsertOneRtEntityAsync(default!, default(RtClient)!);
        await _childRepo.DidNotReceiveWithAnyArgs()
            .ReplaceOneRtEntityByIdAsync(default!, default, default(RtClient)!, default);
    }

    private static bool IsWarning(NSubstitute.Core.ICall call) =>
        call.GetMethodInfo().Name == "Log" && call.GetArguments()[0] is LogLevel.Warning;

    private List<string> WarningsContaining(string text) => _logger.ReceivedCalls()
        .Where(IsWarning)
        .Select(c => c.GetArguments()[2]?.ToString() ?? string.Empty)
        .Where(m => m.Contains(text, StringComparison.Ordinal))
        .ToList();

    private static RtClient Client(params (string Type, string Value, DateTime? Expiry)[] secrets)
    {
        var client = new RtClientBuilder().WithClientId(ClientId).WithGrantTypes("client_credentials")
            .WithScopes("octo_api").RequireClientSecret().Build();
        client.ClientSecrets = new AttributeRecordValueList<RtSecretRecord>();
        foreach (var (type, value, expiry) in secrets)
        {
            client.ClientSecrets.Add(new RtSecretRecord { Type = type, Value = value, ExpirationDateTime = expiry });
        }

        return client;
    }

    /// <summary>A mirror of the provider in the child: marked, with its own secret beside the inherited ones.</summary>
    private static RtClient Mirror(params (string Type, string Value, DateTime? Expiry)[] secrets)
    {
        var mirror = Client(secrets);
        mirror.ProvisionedByParentTenantId = Provider;
        mirror.ClientSecrets.Add(ClientMirrorSecrets.CreateOwnSecretRecord(ClientMirrorSecrets.GenerateSecret()));
        return mirror;
    }

    private static RtClientMirror Row() => new()
    {
        RtId = OctoObjectId.GenerateNewId(),
        ParentClientId = ClientId,
        ParentTenantId = Provider,
        ChildTenantId = Child,
        ProvisionedAt = DateTime.UtcNow,
        SecretHashVersion = 0
    };

    private void SetupRows(params RtClientMirror[] rows)
    {
        var result = Substitute.For<IResultSet<RtClientMirror>>();
        result.Items.Returns(rows);
        _parentRepo.GetRtEntitiesByTypeAsync<RtClientMirror>(_parentSession, Arg.Any<RtEntityQueryOptions>())
            .Returns(result);
    }

    private void SetupParentClients(params RtClient[] clients)
    {
        var result = Substitute.For<IResultSet<RtClient>>();
        result.Items.Returns(clients);
        _parentRepo.GetRtEntitiesByTypeAsync<RtClient>(_parentSession, Arg.Any<RtEntityQueryOptions>())
            .Returns(result);
    }

    private void SetupChildClients(params RtClient[] clients)
    {
        var result = Substitute.For<IResultSet<RtClient>>();
        result.Items.Returns(clients);
        _childRepo.GetRtEntitiesByTypeAsync<RtClient>(_childSession, Arg.Any<RtEntityQueryOptions>())
            .Returns(result);
    }
}
