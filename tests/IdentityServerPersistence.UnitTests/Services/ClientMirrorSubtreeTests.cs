using System.Diagnostics.Metrics;
using FluentAssertions;
using IdentityServerPersistence.Services;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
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
///     strength of a topology read; narrowing writes (removing a secret the provider no longer holds, removing the mirror
///     of a deleted provider client, an explicit removal of a tracked mirror) still run. An unknown subtree is never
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
        _sut = new ClientMirrorProvisioningService(_logger, _systemContext, _discovery);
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

    [Fact]
    public async Task SetMirrorRoles_OutsideTheSubtree_IsSkipped_NoRoleIsWrittenThere()
    {
        ChildIsOutside();
        SetupRows(Row());
        SetupParentClients(Client(("SharedSecret", "h1", null)));

        var result = await _sut.SetMirrorRolesAsync(Provider, ClientId, ["Deployer"], dryRun: true, Ct);

        result!.Tenants.Should().ContainSingle().Which.Outcome.Should().Be(MirrorRoleOutcome.Skipped);
        _ = _systemContext.DidNotReceive().TryFindTenantRepositoryAsync(Child);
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
