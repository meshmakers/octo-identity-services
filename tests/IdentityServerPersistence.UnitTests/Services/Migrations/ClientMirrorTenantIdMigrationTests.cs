using FluentAssertions;
using IdentityServerPersistence.Services.Migrations;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Services.Migrations;

/// <summary>
///     The tenant id normalization of the client mirror tracking rows: lower-case and trim, merge the rows that collide,
///     idempotent, a failing row does not stop the others.
/// </summary>
public class ClientMirrorTenantIdMigrationTests
{
    private readonly ITenantRepository _repo = Substitute.For<ITenantRepository>();
    private readonly IOctoSession _session = Substitute.For<IOctoSession>();
    private readonly ClientMirrorTenantIdMigration _sut =
        new(NullLogger<ClientMirrorTenantIdMigration>.Instance);

    public ClientMirrorTenantIdMigrationTests()
    {
        _repo.GetSessionAsync().Returns(_session);
    }

    [Fact]
    public async Task MixedCaseRow_IsLowerCased_ChildAndParent()
    {
        var row = Row("ci", " TENANT-A ", parent: "Provider");

        var result = await _sut.NormalizeAsync(_repo, [row], "provider");

        result.Should().Be(new ClientMirrorTenantIdMigration.NormalizeResult(1, 0, 0));
        await _repo.Received(1).ReplaceOneRtEntityByIdAsync(_session, row.RtId,
            Arg.Is<RtClientMirror>(r => r.ChildTenantId == "tenant-a" && r.ParentTenantId == "provider"), row.RtVersion);
    }

    [Fact]
    public async Task CollidingRows_AreMergedIntoOne_HighestVersionThenNewestStays_SpellingTakenByADuplicate_ErasedFirst()
    {
        // A duplicate already holds the lower-case spelling: the unique index allows the kept row's new spelling only
        // after the duplicates are erased (no role tracking to merge, so nothing is written before).
        var old = Row("ci", "TENANT-A", version: 3, provisionedAt: DateTime.UtcNow.AddDays(-10));
        var newestOfLower = Row("ci", "tenant-a", version: 1, provisionedAt: DateTime.UtcNow);
        var sameVersionNewer = Row("ci", "Tenant-A", version: 3, provisionedAt: DateTime.UtcNow.AddDays(-1));
        var otherClient = Row("other", "tenant-a");
        _repo.GetRtEntityByRtIdAsync<RtClientMirror>(_session, sameVersionNewer.RtId).Returns(sameVersionNewer);

        var result = await _sut.NormalizeAsync(_repo, [old, newestOfLower, sameVersionNewer, otherClient], "provider");

        result.Should().Be(new ClientMirrorTenantIdMigration.NormalizeResult(1, 2, 0));
        await _repo.Received(1).DeleteOneRtEntityByRtIdAsync<RtClientMirror>(_session, old.RtId, DeleteOptions.Erase);
        await _repo.Received(1)
            .DeleteOneRtEntityByRtIdAsync<RtClientMirror>(_session, newestOfLower.RtId, DeleteOptions.Erase);
        await _repo.Received(1).ReplaceOneRtEntityByIdAsync(_session, sameVersionNewer.RtId,
            Arg.Is<RtClientMirror>(r => r.ChildTenantId == "tenant-a"), Arg.Any<ulong>());
        await _repo.DidNotReceive()
            .DeleteOneRtEntityByRtIdAsync<RtClientMirror>(_session, otherClient.RtId, Arg.Any<DeleteOptions>());
        Received.InOrder(() =>
        {
            _repo.DeleteOneRtEntityByRtIdAsync<RtClientMirror>(_session, Arg.Any<OctoObjectId>(), DeleteOptions.Erase);
            _repo.DeleteOneRtEntityByRtIdAsync<RtClientMirror>(_session, Arg.Any<OctoObjectId>(), DeleteOptions.Erase);
            _repo.ReplaceOneRtEntityByIdAsync(_session, sameVersionNewer.RtId, Arg.Any<RtClientMirror>(), Arg.Any<ulong>());
        });
    }

    [Fact]
    public async Task CollidingRows_MergeTheirRoleTracking_DeclinedStaysDeclined_IntoTheKeptRow()
    {
        // The kept row is already normalized; only the erased row knows that the child admin declined role X and that the
        // provider manages role Y. Both survive the merge, and X is not managed any more.
        var keep = Row("ci", "tenant-a", version: 2);
        keep.ManagedRoleNames = new AttributeStringValueList(["Reader", "X"]);
        var erased = Row("ci", "TENANT-A", version: 1);
        erased.ManagedRoleNames = new AttributeStringValueList(["Y"]);
        erased.DeclinedRoleNames = new AttributeStringValueList(["X"]);

        var result = await _sut.NormalizeAsync(_repo, [keep, erased], "provider");

        result.Should().Be(new ClientMirrorTenantIdMigration.NormalizeResult(1, 1, 0));
        await _repo.Received(1).DeleteOneRtEntityByRtIdAsync<RtClientMirror>(_session, erased.RtId, DeleteOptions.Erase);
        await _repo.Received(1).ReplaceOneRtEntityByIdAsync(_session, keep.RtId,
            Arg.Is<RtClientMirror>(r => r.ChildTenantId == "tenant-a" &&
                                        r.DeclinedRoleNames!.SequenceEqual(new[] { "X" }) &&
                                        r.ManagedRoleNames!.OrderBy(n => n).SequenceEqual(new[] { "Reader", "Y" })),
            Arg.Any<ulong>());
    }

    [Fact]
    public async Task AFailedWriteOfTheMergedKeptRow_ErasesNoDuplicate()
    {
        // The merged role tracking (declined X) is written before any duplicate is erased; when that write fails, the
        // duplicate and its declined role survive for the next run.
        var keep = Row("ci", "Tenant-A", version: 2);
        var erased = Row("ci", "TENANT-A", version: 1);
        erased.DeclinedRoleNames = new AttributeStringValueList(["X"]);
        _repo.ReplaceOneRtEntityByIdAsync(_session, keep.RtId, Arg.Any<RtClientMirror>(), Arg.Any<ulong>())
            .ThrowsAsync(new InvalidOperationException("version conflict"));

        var result = await _sut.NormalizeAsync(_repo, [keep, erased], "provider");

        result.Should().Be(new ClientMirrorTenantIdMigration.NormalizeResult(0, 0, 1));
        await _repo.DidNotReceiveWithAnyArgs()
            .DeleteOneRtEntityByRtIdAsync<RtClientMirror>(default!, default, default!);
    }

    [Fact]
    public async Task CollidingRows_WithRoleTracking_WriteTheMergedRowBeforeErasing()
    {
        var keep = Row("ci", "Tenant-A", version: 2);
        var erased = Row("ci", "TENANT-A", version: 1);
        erased.DeclinedRoleNames = new AttributeStringValueList(["X"]);

        var result = await _sut.NormalizeAsync(_repo, [keep, erased], "provider");

        result.Should().Be(new ClientMirrorTenantIdMigration.NormalizeResult(1, 1, 0));
        Received.InOrder(() =>
        {
            _repo.ReplaceOneRtEntityByIdAsync(_session, keep.RtId,
                Arg.Is<RtClientMirror>(r => r.ChildTenantId == "tenant-a"), Arg.Any<ulong>());
            _repo.DeleteOneRtEntityByRtIdAsync<RtClientMirror>(_session, erased.RtId, DeleteOptions.Erase);
        });
    }

    [Fact]
    public async Task ADuplicateHoldingTheLowerCaseSpelling_WithADeclinedRole_RolesFirstThenEraseThenRespell()
    {
        // The unique index (client, child) forbids the new spelling while the duplicate holds it: the merged role
        // tracking (declined X) is written in the old spelling, the duplicate erased, the kept row re-read and respelled.
        var keep = Row("ci", "Tenant-A", version: 2);
        var duplicate = Row("ci", "tenant-a", version: 1);
        duplicate.DeclinedRoleNames = new AttributeStringValueList(["X"]);
        var stored = Row("ci", "Tenant-A", version: 2);
        stored.RtId = keep.RtId;
        stored.RtVersion = 3;
        stored.DeclinedRoleNames = new AttributeStringValueList(["X"]);
        _repo.GetRtEntityByRtIdAsync<RtClientMirror>(_session, keep.RtId).Returns(stored);

        var result = await _sut.NormalizeAsync(_repo, [keep, duplicate], "provider");

        result.Should().Be(new ClientMirrorTenantIdMigration.NormalizeResult(1, 1, 0));
        Received.InOrder(() =>
        {
            _repo.ReplaceOneRtEntityByIdAsync(_session, keep.RtId,
                Arg.Is<RtClientMirror>(r => ReferenceEquals(r, keep) && r.ChildTenantId == "Tenant-A" &&
                                            r.DeclinedRoleNames!.SequenceEqual(new[] { "X" })), keep.RtVersion);
            _repo.DeleteOneRtEntityByRtIdAsync<RtClientMirror>(_session, duplicate.RtId, DeleteOptions.Erase);
            _repo.GetRtEntityByRtIdAsync<RtClientMirror>(_session, keep.RtId);
            _repo.ReplaceOneRtEntityByIdAsync(_session, keep.RtId,
                Arg.Is<RtClientMirror>(r => ReferenceEquals(r, stored) && r.ChildTenantId == "tenant-a" &&
                                            r.ParentTenantId == "provider"), 3UL);
        });
    }

    [Fact]
    public async Task ADuplicateHoldingTheLowerCaseSpelling_AFailedRespell_KeepsTheMergedDeclinedRole()
    {
        var keep = Row("ci", "Tenant-A", version: 2);
        var duplicate = Row("ci", "tenant-a", version: 1);
        duplicate.DeclinedRoleNames = new AttributeStringValueList(["X"]);
        var stored = Row("ci", "Tenant-A", version: 2);
        stored.RtId = keep.RtId;
        stored.RtVersion = 3;
        _repo.GetRtEntityByRtIdAsync<RtClientMirror>(_session, keep.RtId).Returns(stored);
        _repo.ReplaceOneRtEntityByIdAsync(_session, keep.RtId, Arg.Is<RtClientMirror>(r => ReferenceEquals(r, stored)),
                Arg.Any<ulong>())
            .ThrowsAsync(new InvalidOperationException("version conflict"));

        var result = await _sut.NormalizeAsync(_repo, [keep, duplicate], "provider");

        result.Should().Be(new ClientMirrorTenantIdMigration.NormalizeResult(0, 1, 1));
        Received.InOrder(() =>
        {
            // The declined role was stored on the kept row before the duplicate was erased.
            _repo.ReplaceOneRtEntityByIdAsync(_session, keep.RtId,
                Arg.Is<RtClientMirror>(r => ReferenceEquals(r, keep) && r.DeclinedRoleNames!.SequenceEqual(new[] { "X" })),
                Arg.Any<ulong>());
            _repo.DeleteOneRtEntityByRtIdAsync<RtClientMirror>(_session, duplicate.RtId, DeleteOptions.Erase);
        });
    }

    [Fact]
    public void MergeRoleTracking_NothingNew_LeavesTheKeptRowUnchanged()
    {
        var keep = Row("ci", "tenant-a");
        keep.ManagedRoleNames = new AttributeStringValueList(["Reader"]);
        var erased = Row("ci", "TENANT-A");
        erased.ManagedRoleNames = new AttributeStringValueList(["Reader"]);

        ClientMirrorTenantIdMigration.MergeRoleTracking(keep, [erased]).Should().BeFalse();
    }

    [Fact]
    public async Task SecondRun_OnNormalizedRows_ChangesNothing()
    {
        var rows = new[] { Row("ci", "tenant-a"), Row("ci", "other") };

        var result = await _sut.NormalizeAsync(_repo, rows, "provider");

        result.Should().Be(new ClientMirrorTenantIdMigration.NormalizeResult(0, 0, 0));
        await _repo.DidNotReceiveWithAnyArgs()
            .ReplaceOneRtEntityByIdAsync(default!, default, default(RtClientMirror)!, default);
        await _repo.DidNotReceiveWithAnyArgs()
            .DeleteOneRtEntityByRtIdAsync<RtClientMirror>(default!, default, default!);
    }

    [Fact]
    public async Task AFailingRow_IsCounted_TheOthersAreStillNormalized()
    {
        var failing = Row("a", "UPPER-A");
        var fine = Row("b", "UPPER-B");
        _repo.ReplaceOneRtEntityByIdAsync(_session, failing.RtId, Arg.Any<RtClientMirror>(), Arg.Any<ulong>())
            .ThrowsAsync(new InvalidOperationException("write failed"));

        var result = await _sut.NormalizeAsync(_repo, [failing, fine], "provider");

        result.Should().Be(new ClientMirrorTenantIdMigration.NormalizeResult(1, 0, 1));
        await _repo.Received(1).ReplaceOneRtEntityByIdAsync(_session, fine.RtId,
            Arg.Is<RtClientMirror>(r => r.ChildTenantId == "upper-b"), Arg.Any<ulong>());
    }

    private static RtClientMirror Row(string clientId, string child, string parent = "provider", int version = 0,
        DateTime? provisionedAt = null) => new()
    {
        RtId = OctoObjectId.GenerateNewId(),
        RtVersion = 2,
        ParentClientId = clientId,
        ParentTenantId = parent,
        ChildTenantId = child,
        ProvisionedAt = provisionedAt ?? DateTime.UtcNow,
        SecretHashVersion = version
    };
}
