using FluentAssertions;
using IdentityServerPersistence.SystemStores.DataProtection;
using Microsoft.AspNetCore.DataProtection;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Stores.DataProtection;

/// <summary>
///     The opaque secret handle: it names exactly one secret of one owner in one tenant, carries nothing a caller can read,
///     and every foreign, expired, altered or malformed handle simply matches nothing (no exception, no oracle).
/// </summary>
public class ApiSecretHandleProtectorTests
{
    private const string TenantA = "tenant-a";
    private const string TenantB = "tenant-b";
    private const string OwnerRtId = "65f0000000000000000000a1";
    private const string OtherOwnerRtId = "65f0000000000000000000a2";
    private const string StoredValue = "n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=";
    private const string OtherStoredValue = "K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=";

    private readonly MutableTimeProvider _time = new(new DateTimeOffset(2030, 1, 1, 12, 0, 0, TimeSpan.Zero));
    private readonly IDataProtectionProvider _keyRing = new EphemeralDataProtectionProvider();

    private ApiSecretHandleProtector CreateProtector() => new(_keyRing, _time);

    [Fact]
    public void AHandle_MatchesItsSecret_InItsTenant_ForItsOwner()
    {
        var protector = CreateProtector();
        var handle = protector.Protect(TenantA, ApiSecretOwnerKind.Client, OwnerRtId, StoredValue);

        ApiSecretHandleProtector.IsHandle(handle).Should().BeTrue();
        protector.Matches(handle, TenantA, ApiSecretOwnerKind.Client, OwnerRtId, StoredValue).Should().BeTrue();
    }

    [Fact]
    public void AHandle_CarriesNeitherTheStoredValueNorTheOwner()
    {
        var handle = CreateProtector().Protect(TenantA, ApiSecretOwnerKind.Client, OwnerRtId, StoredValue);

        handle.Should().NotContain(StoredValue);
        handle.Should().NotContain(StoredValue.TrimEnd('='));
        handle.Should().NotContain(OwnerRtId);
        handle.Should().NotContain(TenantA);
    }

    [Fact]
    public void AHandleOfTenantA_IsRejectedInTenantB()
    {
        var protector = CreateProtector();
        var handle = protector.Protect(TenantA, ApiSecretOwnerKind.Client, OwnerRtId, StoredValue);

        protector.Matches(handle, TenantB, ApiSecretOwnerKind.Client, OwnerRtId, StoredValue).Should().BeFalse();
    }

    [Fact]
    public void TheTenantIdIsComparedCaseInsensitively_AsTenantIdsAre()
    {
        var protector = CreateProtector();
        var handle = protector.Protect("Tenant-A", ApiSecretOwnerKind.Client, OwnerRtId, StoredValue);

        protector.Matches(handle, "tenant-a", ApiSecretOwnerKind.Client, OwnerRtId, StoredValue).Should().BeTrue();
    }

    [Fact]
    public void AHandle_IsRejectedForAnotherOwner_AnotherOwnerKind_OrAnotherSecret()
    {
        var protector = CreateProtector();
        var handle = protector.Protect(TenantA, ApiSecretOwnerKind.Client, OwnerRtId, StoredValue);

        protector.Matches(handle, TenantA, ApiSecretOwnerKind.Client, OtherOwnerRtId, StoredValue).Should().BeFalse();
        protector.Matches(handle, TenantA, ApiSecretOwnerKind.ApiResource, OwnerRtId, StoredValue).Should().BeFalse();
        protector.Matches(handle, TenantA, ApiSecretOwnerKind.Client, OwnerRtId, OtherStoredValue).Should().BeFalse();
        protector.Matches(handle, TenantA, ApiSecretOwnerKind.Client, OwnerRtId, null).Should().BeFalse();
    }

    [Fact]
    public void AnExpiredHandle_MatchesNothing()
    {
        var protector = CreateProtector();
        var handle = protector.Protect(TenantA, ApiSecretOwnerKind.Client, OwnerRtId, StoredValue);

        _time.Advance(ApiSecretHandleProtector.Lifetime + TimeSpan.FromSeconds(1));

        protector.Matches(handle, TenantA, ApiSecretOwnerKind.Client, OwnerRtId, StoredValue).Should().BeFalse();
    }

    [Fact]
    public void AHandleIssuedWithAnExpiryInThePast_IsRejectedByTheKeyRingItself()
    {
        // The issuer's clock lags: the time-limited protector stamps an expiry before the real now.
        var lagging = new ApiSecretHandleProtector(_keyRing,
            new MutableTimeProvider(DateTimeOffset.UtcNow - ApiSecretHandleProtector.Lifetime - TimeSpan.FromMinutes(1)));
        var handle = lagging.Protect(TenantA, ApiSecretOwnerKind.Client, OwnerRtId, StoredValue);

        new ApiSecretHandleProtector(_keyRing, TimeProvider.System)
            .Matches(handle, TenantA, ApiSecretOwnerKind.Client, OwnerRtId, StoredValue).Should().BeFalse();
    }

    [Fact]
    public void AHandleOfAnotherKeyRing_MatchesNothing()
    {
        var handle = CreateProtector().Protect(TenantA, ApiSecretOwnerKind.Client, OwnerRtId, StoredValue);
        var otherRing = new ApiSecretHandleProtector(new EphemeralDataProtectionProvider(), _time);

        otherRing.Matches(handle, TenantA, ApiSecretOwnerKind.Client, OwnerRtId, StoredValue).Should().BeFalse();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("osh1.")]
    [InlineData("osh1.!!!not-base64!!!")]
    [InlineData("osh1.AAAA")]
    [InlineData("osh1.Zm9yZ2Vk")]
    [InlineData("n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=")]
    public void AForgedOrMalformedHandle_MatchesNothing_AndDoesNotThrow(string? handle)
    {
        var protector = CreateProtector();

        var act = () => protector.Matches(handle, TenantA, ApiSecretOwnerKind.Client, OwnerRtId, StoredValue);

        act.Should().NotThrow();
        act().Should().BeFalse();
    }

    [Fact]
    public void AnAlteredHandle_MatchesNothing()
    {
        var protector = CreateProtector();
        var handle = protector.Protect(TenantA, ApiSecretOwnerKind.Client, OwnerRtId, StoredValue);
        var last = handle[^1];
        var altered = handle[..^1] + (last == 'A' ? 'B' : 'A');

        protector.Matches(altered, TenantA, ApiSecretOwnerKind.Client, OwnerRtId, StoredValue).Should().BeFalse();
    }

    [Fact]
    public void TwoListings_IssueDifferentHandles_ForTheSameSecret_ThatBothMatch()
    {
        var protector = CreateProtector();
        var first = protector.Protect(TenantA, ApiSecretOwnerKind.ApiResource, OwnerRtId, StoredValue);
        var second = protector.Protect(TenantA, ApiSecretOwnerKind.ApiResource, OwnerRtId, StoredValue);

        first.Should().NotBe(second, "a handle is not a stable, comparable id of the secret");
        protector.Matches(first, TenantA, ApiSecretOwnerKind.ApiResource, OwnerRtId, StoredValue).Should().BeTrue();
        protector.Matches(second, TenantA, ApiSecretOwnerKind.ApiResource, OwnerRtId, StoredValue).Should().BeTrue();
    }

    private sealed class MutableTimeProvider(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
    }
}
