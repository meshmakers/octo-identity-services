using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence.Services.AdministratorSetReductions;
using Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Services.Infrastructure.Services;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Xunit;

namespace IdentityServices.UnitTests.Authorization;

/// <summary>
///     Audit criterion of the sole-administrator exception: the records of the sole-administrator exception carry tenant, caller, roles, path and the
///     group or mapping id, and never a token, claim value or other secret of the caller. The reduction record is persisted
///     before its mirror in the tenant event log; a failed write throws (the reducing change is refused then).
/// </summary>
public class SoleAdministratorRecordsTests
{
    private const string TenantId = "tenant-records";
    private const string Subject = "6750a1b2c3d4e5f6a7b8c9d0";
    private const string TokenValue = "eyJhbGciOiJSUzI1NiJ9.secret-token-value.signature";
    private const string ClaimSecret = "claim-secret-value";

    private static readonly DateTime Now = new(2026, 12, 4, 8, 30, 0, DateTimeKind.Utc);

    private readonly IAdministratorSetReductionStore _store = Substitute.For<IAdministratorSetReductionStore>();
    private readonly IMultiTenancyResolverService _tenantResolver = Substitute.For<IMultiTenancyResolverService>();
    private readonly ITenantRepository _repository = Substitute.For<ITenantRepository>();
    private readonly IIdentityAuditService _audit = Substitute.For<IIdentityAuditService>();
    private readonly List<(string TenantId, string EventName, string Message, IReadOnlyDictionary<string, string>? Details)>
        _written = [];

    private readonly SoleAdministratorRecords _records;

    public SoleAdministratorRecordsTests()
    {
        _tenantResolver.GetTenantId().Returns(TenantId);
        _tenantResolver.GetTenantRepository().Returns(_repository);
        _audit.StoreWarningAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(),
                Arg.Any<IReadOnlyDictionary<string, string>?>())
            .Returns(Task.CompletedTask)
            .AndDoes(call => _written.Add((call.ArgAt<string>(0), call.ArgAt<string>(1), call.ArgAt<string>(2),
                call.ArgAt<IReadOnlyDictionary<string, string>?>(3))));
        _records = new SoleAdministratorRecords(_store, _tenantResolver, _audit, new FixedClock(Now));
    }

    /// <summary>
    ///     A caller built from a real principal whose token carries secrets in other claims; none of them may reach a
    ///     record.
    /// </summary>
    private static RoleChangeCaller UserCaller() => RoleChangeCaller.FromPrincipal(new ClaimsPrincipal(
        new ClaimsIdentity(
        [
            new Claim("sub", Subject),
            new Claim("client_id", "octo-studio"),
            new Claim("role", "UserManagement"),
            new Claim("access_token", TokenValue),
            new Claim("email", ClaimSecret)
        ], "test")));

    [Fact]
    public async Task SelfGrant_WritesOneWarning_WithTenantCallerRolesPathAndTarget()
    {
        await _records.RecordSelfGrantAsync(UserCaller(), ["Zeta", "AccountingManagement"], "group-member",
            "6750aaaabbbbccccddddeeee");

        _written.Should().ContainSingle();
        var (tenantId, eventName, message, details) = _written[0];
        tenantId.Should().Be(TenantId);
        eventName.Should().Be(SoleAdministratorRecords.SelfGrantEventName)
            .And.Be("Identity.RoleSelfGrantSoleAdministrator");
        details.Should().NotBeNull();
        details!.Should().BeEquivalentTo(new Dictionary<string, string>
        {
            ["tenantId"] = TenantId,
            ["callerRtId"] = Subject,
            ["roles"] = "AccountingManagement,Zeta",
            ["path"] = "group-member",
            ["targetId"] = "6750aaaabbbbccccddddeeee"
        });
        message.Should().Contain(Subject).And.Contain("AccountingManagement,Zeta").And.Contain("group-member");
    }

    [Fact]
    public async Task SelfGrant_OfADirectRole_HasNoTargetId()
    {
        await _records.RecordSelfGrantAsync(UserCaller(), ["AccountingManagement"], "direct", null);

        _written.Should().ContainSingle();
        _written[0].Details!.Keys.Should().BeEquivalentTo("tenantId", "callerRtId", "roles", "path");
        _written[0].Details!["path"].Should().Be("direct");
    }

    [Fact]
    public async Task Reduction_IsPersistedFirst_WithTimeCallerHoldersAndPath_ThenMirroredToTheEventLog()
    {
        AdministratorSetReduction? persisted = null;
        _store.AppendAsync(_repository, Arg.Do<AdministratorSetReduction>(r => persisted = r))
            .Returns(Task.CompletedTask);

        await _records.RecordReductionAsync(UserCaller(), ["holder-b", "holder-a"], "remove-role");

        Received.InOrder(() =>
        {
            _store.AppendAsync(_repository, Arg.Any<AdministratorSetReduction>());
            _audit.StoreWarningAsync(TenantId, SoleAdministratorRecords.ReductionEventName, Arg.Any<string>(),
                Arg.Any<IReadOnlyDictionary<string, string>?>());
        });
        persisted.Should().NotBeNull();
        persisted!.AtUtc.Should().Be(Now);
        persisted.CallerSubject.Should().Be(Subject);
        persisted.CallerClientId.Should().BeNull("a user session's client is not the caller's identity");
        persisted.RemovedHolderRtIds.Should().Equal("holder-a", "holder-b");
        persisted.Path.Should().Be("remove-role");

        _written.Should().ContainSingle();
        var (tenantId, eventName, message, details) = _written[0];
        tenantId.Should().Be(TenantId);
        eventName.Should().Be("Identity.AdministratorSetReduced");
        details!.Should().BeEquivalentTo(new Dictionary<string, string>
        {
            ["tenantId"] = TenantId,
            ["caller"] = $"subject {Subject}",
            ["removedHolders"] = "holder-a,holder-b",
            ["path"] = "remove-role"
        });
        message.Should().Contain("holder-a,holder-b").And.Contain("remove-role");
    }

    [Fact]
    public async Task Reduction_ByAClient_RecordsTheClientId()
    {
        AdministratorSetReduction? persisted = null;
        _store.AppendAsync(_repository, Arg.Do<AdministratorSetReduction>(r => persisted = r))
            .Returns(Task.CompletedTask);
        var client = new RoleChangeCaller(null, "provisioning-client", ["UserManagement"]);

        await _records.RecordReductionAsync(client, ["holder-a"], "user-delete");

        persisted!.CallerSubject.Should().BeNull();
        persisted.CallerClientId.Should().Be("provisioning-client");
        _written.Should().ContainSingle().Which.Details!["caller"].Should().Be("client provisioning-client");
    }

    [Fact]
    public async Task Reduction_WhoseRecordCannotBeWritten_Throws_AndWritesNoEvent()
    {
        _store.AppendAsync(Arg.Any<ITenantRepository>(), Arg.Any<AdministratorSetReduction>())
            .ThrowsAsync(new InvalidOperationException("store down"));

        var act = () => _records.RecordReductionAsync(UserCaller(), ["holder-a"], "remove-role");

        await act.Should().ThrowAsync<InvalidOperationException>();
        _written.Should().BeEmpty();
    }

    [Fact]
    public async Task NoRecord_CarriesATokenAClaimValueOrTheCallersRoles()
    {
        AdministratorSetReduction? persisted = null;
        _store.AppendAsync(_repository, Arg.Do<AdministratorSetReduction>(r => persisted = r))
            .Returns(Task.CompletedTask);

        await _records.RecordSelfGrantAsync(UserCaller(), ["AccountingManagement"], "direct", null);
        await _records.RecordReductionAsync(UserCaller(), ["holder-a"], "remove-role");

        _written.Should().HaveCount(2);
        var texts = _written.SelectMany(w => new[] { w.TenantId, w.EventName, w.Message }
                .Concat(w.Details!.Keys).Concat(w.Details.Values))
            .Concat([persisted!.CallerSubject ?? "", persisted.CallerClientId ?? "", persisted.Path])
            .Concat(persisted.RemovedHolderRtIds)
            .ToList();
        foreach (var text in texts)
        {
            text.Should().NotContain(TokenValue).And.NotContain("secret-token").And.NotContain(ClaimSecret)
                .And.NotContain("octo-studio").And.NotContainEquivalentOf("bearer")
                .And.NotContain("UserManagement");
        }
    }

    [Fact]
    public async Task NewestReduction_IsReadFromTheTenantsStore_AndTheClockIsTheTimeProvider()
    {
        _store.GetNewestAsync(_repository).Returns(Now.AddHours(-3));

        (await _records.GetNewestReductionAsync()).Should().Be(Now.AddHours(-3));
        _records.UtcNow.Should().Be(Now);
    }

    private sealed class FixedClock(DateTime utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => new(utcNow);
    }
}
