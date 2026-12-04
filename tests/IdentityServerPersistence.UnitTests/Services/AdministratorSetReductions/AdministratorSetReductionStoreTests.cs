using FluentAssertions;
using IdentityServerPersistence.Services.AdministratorSetReductions;
using Meshmakers.Common.Shared;
using Meshmakers.Octo.ConstructionKit.Models.System.Generated.System.v2;
using Xunit;
using ReductionRecord = IdentityServerPersistence.Services.AdministratorSetReductions.AdministratorSetReductions;

namespace IdentityServerPersistence.UnitTests.Services.AdministratorSetReductions;

/// <summary>
///     The reduction record of the sole-administrator exception: a row that cannot be parsed refuses the exception
///     (read side, fail closed) but never blocks a change that reduces the administrator set (append side).
/// </summary>
public class AdministratorSetReductionStoreTests
{
    private static RtTenantConfiguration Row(string? value) => new()
    {
        RtWellKnownName = AdministratorSetReductionStore.ConfigurationKey, ConfigurationValue = value
    };

    [Theory]
    [InlineData("{not json")]
    [InlineData("null")]
    public void Parse_OfABrokenRow_Throws_SoTheExceptionStaysClosed(string value)
    {
        var act = () => AdministratorSetReductionStore.Parse(Row(value));

        act.Should().Throw<Exception>();
    }

    [Theory]
    [InlineData("{not json")]
    [InlineData("null")]
    public void ParseForAppend_OfABrokenRow_StartsAFreshRecord(string value)
    {
        var stored = AdministratorSetReductionStore.ParseForAppend(Row(value), out var replaced);

        replaced.Should().BeTrue();
        stored.Entries.Should().BeEmpty();
    }

    [Fact]
    public void ParseForAppend_OfAValidRow_KeepsItsEntries()
    {
        var at = new DateTime(2026, 12, 3, 10, 0, 0, DateTimeKind.Utc);
        var value = new ReductionRecord
        {
            Entries = [new AdministratorSetReduction { AtUtc = at, RemovedHolderRtIds = ["b"], Path = "user b removed" }]
        }.Serialize();

        var stored = AdministratorSetReductionStore.ParseForAppend(Row(value), out var replaced);

        replaced.Should().BeFalse();
        stored.Entries.Should().ContainSingle().Which.AtUtc.Should().Be(at);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void ParseForAppend_OfAMissingOrEmptyRow_IsNoReplacement(string? value)
    {
        var stored = AdministratorSetReductionStore.ParseForAppend(value == null ? null : Row(value), out var replaced);

        replaced.Should().BeFalse();
        stored.Entries.Should().BeEmpty();
    }
}
