using System.Security.Claims;
using Microsoft.Extensions.Logging;

namespace IdentityServerPersistence.Services;

/// <summary>
///     Decides as whom a signed-in user may cross a tenant boundary. A local user is its own home. A shadow user
///     (<c>xt_…</c>) is its bound home only when its session carries cross-tenant provenance (<c>amr</c>) and a
///     <see cref="CrossTenantBinding" />, and when its name still unwinds to exactly the bound identities: the first tier
///     of the chain is the bound source user and the last tier the bound home user, both read by id.
/// </summary>
public interface ICrossTenantBindingVerifier
{
    /// <summary>
    ///     The verified binding of <paramref name="userId" /> in <paramref name="tenantId" />, or <c>null</c> (refused).
    /// </summary>
    /// <param name="tenantId">The tenant the user lives in.</param>
    /// <param name="userId">The user's id.</param>
    /// <param name="userName">The user's current, stored name.</param>
    /// <param name="sessionClaims">The claims of the session or subject token.</param>
    Task<CrossTenantBinding?> VerifyAsync(string tenantId, string userId, string? userName,
        IEnumerable<Claim>? sessionClaims);

    /// <summary>
    ///     As <see cref="VerifyAsync" />, for a binding identity itself carried from a verified session (the protected
    ///     cross-tenant login token); <c>null</c> for a shadow user stands for "no verified session".
    /// </summary>
    Task<CrossTenantBinding?> VerifyBindingAsync(string tenantId, string userId, string? userName,
        CrossTenantBinding? binding);
}

/// <inheritdoc />
public class CrossTenantBindingVerifier : ICrossTenantBindingVerifier
{
    private readonly ICrossTenantAuthenticationService _crossTenantAuthService;
    private readonly ICrossTenantShadowUserChainResolver _shadowUserChainResolver;
    private readonly ILogger _logger;

    /// <summary>The verifier as the container builds it.</summary>
    public CrossTenantBindingVerifier(ICrossTenantAuthenticationService crossTenantAuthService,
        ICrossTenantShadowUserChainResolver shadowUserChainResolver, ILogger<CrossTenantBindingVerifier> logger)
        : this(crossTenantAuthService, shadowUserChainResolver, (ILogger)logger)
    {
    }

    /// <summary>The verifier of a service that logs its refusals under its own category.</summary>
    public CrossTenantBindingVerifier(ICrossTenantAuthenticationService crossTenantAuthService,
        ICrossTenantShadowUserChainResolver shadowUserChainResolver, ILogger logger)
    {
        _crossTenantAuthService = crossTenantAuthService;
        _shadowUserChainResolver = shadowUserChainResolver;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<CrossTenantBinding?> VerifyAsync(string tenantId, string userId, string? userName,
        IEnumerable<Claim>? sessionClaims)
    {
        if (!CrossTenantShadowUserName.IsShadowUserName(userName))
        {
            return CrossTenantBinding.ForLocalIdentity(tenantId, userId);
        }

        var claimList = sessionClaims?.ToList() ?? [];
        var binding = CrossTenantSignIn.IsFromVerifiedHomeIdentity(claimList) ? CrossTenantBinding.Read(claimList) : null;
        return await VerifyBindingAsync(tenantId, userId, userName, binding);
    }

    /// <inheritdoc />
    public async Task<CrossTenantBinding?> VerifyBindingAsync(string tenantId, string userId, string? userName,
        CrossTenantBinding? binding)
    {
        if (!CrossTenantShadowUserName.IsShadowUserName(userName))
        {
            return CrossTenantBinding.ForLocalIdentity(tenantId, userId);
        }

        if (binding == null)
        {
            _logger.LogWarning(
                "Cross-tenant binding refused: the session of shadow user '{UserId}' in tenant '{TenantId}' carries no verified source binding",
                userId, tenantId);
            return null;
        }

        var chain = await _shadowUserChainResolver.GetSourceChainAsync(userName);
        if (chain.Count == 0 || CrossTenantShadowUserName.IsShadowUserName(chain[^1].UserName))
        {
            _logger.LogWarning(
                "Cross-tenant binding refused: the name of shadow user '{UserId}' in tenant '{TenantId}' does not unwind to a home user",
                userId, tenantId);
            return null;
        }

        var sourceMatches = await IsBoundTierAsync(chain[0], binding.SourceTenantId, binding.SourceUserId);
        var homeMatches = sourceMatches &&
                          await IsBoundTierAsync(chain[^1], binding.HomeTenantId, binding.HomeUserId);
        if (!homeMatches)
        {
            _logger.LogWarning(
                "Cross-tenant binding refused: the name of shadow user '{UserId}' in tenant '{TenantId}' no longer matches its bound source user '{SourceUserId}' and home user '{HomeUserId}'",
                userId, tenantId, binding.SourceUserId, binding.HomeUserId);
            return null;
        }

        return binding;
    }

    private async Task<bool> IsBoundTierAsync((string TenantId, string UserName) tier, string boundTenantId,
        string boundUserId)
    {
        if (!string.Equals(tier.TenantId, boundTenantId, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var boundUserName = await _crossTenantAuthService.FindUserNameByIdInTenantAsync(boundTenantId, boundUserId);
        return boundUserName != null &&
               string.Equals(boundUserName, tier.UserName, StringComparison.OrdinalIgnoreCase);
    }
}
