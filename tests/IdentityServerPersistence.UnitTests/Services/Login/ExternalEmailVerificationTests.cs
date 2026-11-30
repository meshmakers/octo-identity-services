using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence.Services.Login;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Services.Login;

/// <summary>
///     AB#10232: when does an external login count as a verified e-mail? Fail closed: only an explicit verification of the
///     address the login stores, or an administrator-managed directory (LDAP / Active Directory).
/// </summary>
public class ExternalEmailVerificationTests
{
    private const string Email = "victim@example.com";

    public static TheoryData<string> OAuthProviders => new() { "google", "entra", "microsoft", "facebook", "none" };

    /// <summary>Abuse case A2: no claim, <c>false</c> or an unreadable value is unverified, for every OAuth / OIDC provider.</summary>
    [Theory]
    [MemberData(nameof(OAuthProviders))]
    public void AnEmailWithoutAPositiveVerification_IsUnverified(string kind)
    {
        foreach (var verified in new[] { null, "false", "False", "", "yes", "1" })
        {
            var claims = Claims(Email, verified);
            ExternalEmailVerification.IsVerified(Provider(kind), claims, Email)
                .Should().BeFalse($"{kind} with email_verified '{verified ?? "<none>"}'");
        }
    }

    [Theory]
    [InlineData("google")]
    [InlineData("entra")]
    [InlineData("none")]
    public void EmailVerifiedTrue_IsVerified(string kind)
    {
        ExternalEmailVerification.IsVerified(Provider(kind), Claims(Email, "true"), Email).Should().BeTrue();
        // The ASP.NET claim action writes a JSON boolean as "True".
        ExternalEmailVerification.IsVerified(Provider(kind), Claims(Email, "True"), Email).Should().BeTrue();
    }

    /// <summary>A provider sending the claim twice with different values is not trusted.</summary>
    [Fact]
    public void ContradictingVerificationClaims_AreUnverified()
    {
        var claims = Claims(Email, "true");
        claims.Add(new Claim(ExternalEmailVerification.EmailVerifiedClaimType, "false"));

        ExternalEmailVerification.IsVerified(Provider("google"), claims, Email).Should().BeFalse();
    }

    /// <summary>Entra ID: the optional claim <c>xms_edov</c> verifies; any other provider sending it does not.</summary>
    [Fact]
    public void XmsEdov_VerifiesOnlyForEntraId()
    {
        var claims = Claims(Email, null);
        claims.Add(new Claim(ExternalEmailVerification.EntraEmailDomainOwnerVerifiedClaimType, "true"));

        ExternalEmailVerification.IsVerified(Provider("entra"), claims, Email).Should().BeTrue();
        ExternalEmailVerification.IsVerified(Provider("google"), claims, Email).Should().BeFalse();
        ExternalEmailVerification.IsVerified(Provider("facebook"), claims, Email).Should().BeFalse();

        var notOwner = Claims(Email, null);
        notOwner.Add(new Claim(ExternalEmailVerification.EntraEmailDomainOwnerVerifiedClaimType, "false"));
        ExternalEmailVerification.IsVerified(Provider("entra"), notOwner, Email).Should().BeFalse();
    }

    /// <summary>
    ///     The verification belongs to the <c>email</c> claim: an e-mail taken from <c>upn</c> or <c>preferred_username</c>
    ///     is unverified even when <c>email_verified</c> is <c>true</c> for another address.
    /// </summary>
    [Fact]
    public void AnEmailFromAFallbackClaim_IsUnverified()
    {
        var upnOnly = new List<Claim>
        {
            new("upn", Email), new(ExternalEmailVerification.EmailVerifiedClaimType, "true"),
            new(ExternalEmailVerification.EntraEmailDomainOwnerVerifiedClaimType, "true")
        };
        ExternalEmailVerification.IsVerified(Provider("entra"), upnOnly, Email).Should().BeFalse();

        var otherEmail = Claims("attacker@attacker.example", "true");
        ExternalEmailVerification.IsVerified(Provider("google"), otherEmail, Email).Should().BeFalse();
    }

    /// <summary>A3: an LDAP / Active Directory login is verified by configuration, with or without claims.</summary>
    [Fact]
    public void LdapAndActiveDirectory_AreVerifiedByConfiguration()
    {
        ExternalEmailVerification.IsVerified(Provider("openldap"), [], Email).Should().BeTrue();
        ExternalEmailVerification.IsVerified(Provider("ad"), [], Email).Should().BeTrue();
        ExternalEmailVerification.IsVerified(null, [], Email, directoryManaged: true).Should().BeTrue();
    }

    [Fact]
    public void NoEmail_IsNeverVerified()
    {
        ExternalEmailVerification.IsVerified(Provider("openldap"), [], null).Should().BeFalse();
        ExternalEmailVerification.IsVerified(Provider("google"), Claims(Email, "true"), " ").Should().BeFalse();
    }

    private static List<Claim> Claims(string email, string? emailVerified)
    {
        var claims = new List<Claim> { new(ClaimTypes.Email, email) };
        if (emailVerified != null)
        {
            claims.Add(new Claim(ExternalEmailVerification.EmailVerifiedClaimType, emailVerified));
        }

        return claims;
    }

    private static RtIdentityProvider? Provider(string kind)
    {
        var id = OctoObjectId.GenerateNewId();
        return kind switch
        {
            "google" => new RtGoogleIdentityProvider { RtId = id, Name = kind },
            "entra" => new RtAzureEntraIdIdentityProvider { RtId = id, Name = kind },
            "microsoft" => new RtMicrosoftIdentityProvider { RtId = id, Name = kind },
            "facebook" => new RtFacebookIdentityProvider { RtId = id, Name = kind },
            "openldap" => new RtOpenLdapIdentityProvider { RtId = id, Name = kind },
            "ad" => new RtMicrosoftAdIdentityProvider { RtId = id, Name = kind },
            _ => null
        };
    }
}
