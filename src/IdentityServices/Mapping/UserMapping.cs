using Meshmakers.Octo.Communication.Contracts.DataTransferObjects;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace Meshmakers.Octo.Backend.IdentityServices.Mapping;

public static class UserMapping
{
    public static UserDto ToDto(this RtUser user) => new()
    {
        UserId = user.RtId.ToString(),
        Name = user.UserName,
        FirstName = user.FirstName,
        LastName = user.LastName,
        Email = user.Email,
        ResetPasswordOnLogin = user.ResetPasswordOnLogin,
        ExternalLogins = ToExternalLoginDtos(user)
    };

    public static RtUser ToEntity(this UserDto dto)
    {
        var user = new RtUser();
        dto.ApplyTo(user);
        return user;
    }

    /// <summary>
    ///     Copies the profile fields of <paramref name="dto" /> onto <paramref name="user" />. When the e-mail address
    ///     changes (compared like the default lookup normalizer: Unicode-normalized, upper invariant), the confirmation is
    ///     reset: the new address was never confirmed. An unchanged address, also a case-only change, keeps
    ///     <c>EmailConfirmed</c>. A cross-tenant shadow user takes its confirmation from its home user, so a confirmed flag
    ///     left on a changed address would let an unverified address join e-mail domain group rules of another tenant.
    /// </summary>
    public static void ApplyTo(this UserDto dto, RtUser user)
    {
        if (!string.Equals(NormalizeEmail(user.Email), NormalizeEmail(dto.Email), StringComparison.Ordinal))
        {
            user.EmailConfirmed = false;
        }

        user.UserName = dto.Name;
        user.FirstName = dto.FirstName;
        user.LastName = dto.LastName;
        user.Email = dto.Email;
        user.ResetPasswordOnLogin = dto.ResetPasswordOnLogin;
    }

    // Same rule as ASP.NET Core Identity's UpperInvariantLookupNormalizer (the normalizer the user manager uses).
    private static string? NormalizeEmail(string? email) => email?.Normalize().ToUpperInvariant();

    private static List<ExternalLoginDto> ToExternalLoginDtos(RtUser user)
    {
        if (user.UserLogins == null)
        {
            return [];
        }

        return user.UserLogins.Select(ToExternalLoginDto).ToList();
    }

    private static ExternalLoginDto ToExternalLoginDto(RtUserLoginRecord login) => new()
    {
        LoginProvider = login.LoginProvider,
        ProviderDisplayName = login.ProviderDisplayName ?? login.LoginProvider,
        ProviderKey = login.ProviderKey
    };
}
