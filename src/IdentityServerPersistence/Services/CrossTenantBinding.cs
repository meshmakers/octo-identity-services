using System.Security.Claims;

namespace IdentityServerPersistence.Services;

/// <summary>
///     The identities a cross-tenant session was verified for, bound by id when identity stamps the crossing: the
///     immediate source (the identity the shadow user was created from) and the home identity (the end of the chain).
///     A shadow user's <c>xt_</c> name is data of the tenant database, so its home is read from these ids, and a name
///     that no longer matches them refuses the session.
/// </summary>
public sealed record CrossTenantBinding(
    string SourceTenantId,
    string SourceUserId,
    string HomeTenantId,
    string HomeUserId)
{
    /// <summary>Claim type of <see cref="SourceTenantId" />.</summary>
    public const string SourceTenantClaimType = "xt_src_tid";

    /// <summary>Claim type of <see cref="SourceUserId" />.</summary>
    public const string SourceUserClaimType = "xt_src_uid";

    /// <summary>Claim type of <see cref="HomeTenantId" />.</summary>
    public const string HomeTenantClaimType = "xt_home_tid";

    /// <summary>Claim type of <see cref="HomeUserId" />.</summary>
    public const string HomeUserClaimType = "xt_home_uid";

    /// <summary>The claim types only identity's own sign-in and exchange may stamp.</summary>
    public static readonly IReadOnlyList<string> ClaimTypes =
        [SourceTenantClaimType, SourceUserClaimType, HomeTenantClaimType, HomeUserClaimType];

    /// <summary>A local identity: its own source and home.</summary>
    public static CrossTenantBinding ForLocalIdentity(string tenantId, string userId)
        => new(tenantId, userId, tenantId, userId);

    /// <summary>The binding of a crossing from <paramref name="sourceTenantId" />/<paramref name="sourceUserId" />.</summary>
    public static CrossTenantBinding ForCrossing(string sourceTenantId, string sourceUserId, CrossTenantBinding sourceHome)
        => new(sourceTenantId, sourceUserId, sourceHome.HomeTenantId, sourceHome.HomeUserId);

    /// <summary>Whether <paramref name="claimType" /> is one of <see cref="ClaimTypes" /> (any case).</summary>
    public static bool IsBindingClaimType(string? claimType)
        => claimType != null && ClaimTypes.Contains(claimType, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    ///     The binding the claims carry, or <c>null</c> when a value is missing, empty or present more than once.
    /// </summary>
    public static CrossTenantBinding? Read(IEnumerable<Claim>? claims)
    {
        var claimList = claims?.ToList() ?? [];
        var sourceTenantId = SingleValue(claimList, SourceTenantClaimType);
        var sourceUserId = SingleValue(claimList, SourceUserClaimType);
        var homeTenantId = SingleValue(claimList, HomeTenantClaimType);
        var homeUserId = SingleValue(claimList, HomeUserClaimType);
        if (sourceTenantId == null || sourceUserId == null || homeTenantId == null || homeUserId == null)
        {
            return null;
        }

        return new CrossTenantBinding(sourceTenantId, sourceUserId, homeTenantId, homeUserId);
    }

    /// <summary>The claims of this binding.</summary>
    public IReadOnlyList<Claim> ToClaims() =>
    [
        new(SourceTenantClaimType, SourceTenantId),
        new(SourceUserClaimType, SourceUserId),
        new(HomeTenantClaimType, HomeTenantId),
        new(HomeUserClaimType, HomeUserId)
    ];

    private static string? SingleValue(IReadOnlyList<Claim> claims, string claimType)
    {
        var values = claims.Where(claim => claim.Type == claimType).Select(claim => claim.Value).ToList();
        return values.Count == 1 && !string.IsNullOrWhiteSpace(values[0]) ? values[0] : null;
    }
}
