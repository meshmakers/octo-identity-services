using System.Security.Claims;
using FluentAssertions;
using IdentityServerPersistence.Services.Login;
using IdentityServerPersistence.SystemStores;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Services.Login;

/// <summary>
///     AB#10232: group membership is never granted on an e-mail address the identity provider did not verify. The verdict
///     (<see cref="ExternalEmailVerification" />) is stored as <c>EmailConfirmed</c>; only a confirmed e-mail makes a new user
///     join the target of a matching e-mail domain rule. The provider's default group is not an e-mail decision and stays.
/// </summary>
public class EmailDomainRuleVerifiedEmailTests
{
    private const string Domain = "example.com";
    private readonly IGroupStore _groups = Substitute.For<IGroupStore>();
    private readonly IEmailDomainGroupRuleStore _rules = Substitute.For<IEmailDomainGroupRuleStore>();
    private readonly RtGroup _ruleTarget = NewGroup("rule-target");
    private readonly RtGroup _defaultGroup = NewGroup("default");
    private readonly LoginGroupAssignmentService _sut;

    public EmailDomainRuleVerifiedEmailTests()
    {
        _groups.FindByIdAsync(Arg.Any<OctoObjectId>()).Returns(ci =>
            new[] { _ruleTarget, _defaultGroup }.FirstOrDefault(g => g.RtId == ci.Arg<OctoObjectId>()));
        _rules.GetAllAsync().Returns(new[]
        {
            new RtEmailDomainGroupRule
            {
                RtId = OctoObjectId.GenerateNewId(), EmailDomainPattern = Domain,
                TargetGroupRtId = _ruleTarget.RtId.ToString()
            }
        }.AsEnumerable());
        _sut = new LoginGroupAssignmentService(_groups, _rules, Substitute.For<IRoleStore<RtRole>>(),
            new BuiltInRoleExternalClaimClassifier(), NullLogger<LoginGroupAssignmentService>.Instance);
    }

    /// <summary>Abuse case A2: an outsider registers with <c>victim@example.com</c>, unverified, and joins no rule target.</summary>
    [Fact]
    public async Task ANewUserWithAnUnverifiedEmailOfTheRuleDomain_JoinsNoRuleTarget_ButTheProviderDefaultGroup()
    {
        var user = NewUser($"victim@{Domain}", emailConfirmed: false);

        await _sut.AssignGroupsAsync(user, Provider());

        await _groups.DidNotReceive().AddMemberUserAsync(_ruleTarget.RtId, Arg.Any<string>());
        await _groups.Received(1).AddMemberUserAsync(_defaultGroup.RtId, user.RtId.ToString());
    }

    /// <summary>Regression A4: a verified e-mail of the rule's domain still joins the rule target.</summary>
    [Fact]
    public async Task ANewUserWithAVerifiedEmailOfTheRuleDomain_JoinsTheRuleTarget()
    {
        var user = NewUser($"person@{Domain}", emailConfirmed: true);

        await _sut.AssignGroupsAsync(user, Provider());

        await _groups.Received(1).AddMemberUserAsync(_ruleTarget.RtId, user.RtId.ToString());
    }

    /// <summary>
    ///     End to end through the verdict: an OIDC login that does not say the e-mail is verified stores it unconfirmed and
    ///     joins no rule target; the same login with <c>email_verified</c> = <c>true</c> joins.
    /// </summary>
    [Theory]
    [InlineData(null, false)]
    [InlineData("false", false)]
    [InlineData("true", true)]
    public async Task TheVerdictOfTheLogin_DecidesTheRuleTarget(string? emailVerified, bool joins)
    {
        var email = $"someone@{Domain}";
        var claims = new List<Claim> { new(ClaimTypes.Email, email) };
        if (emailVerified != null)
        {
            claims.Add(new Claim(ExternalEmailVerification.EmailVerifiedClaimType, emailVerified));
        }

        var provider = new RtGoogleIdentityProvider { RtId = OctoObjectId.GenerateNewId(), Name = "google" };
        var user = NewUser(email, ExternalEmailVerification.IsVerified(provider, claims, email));

        await _sut.AssignGroupsAsync(user, provider);

        user.EmailConfirmed.Should().Be(joins);
        await _groups.Received(joins ? 1 : 0).AddMemberUserAsync(_ruleTarget.RtId, user.RtId.ToString());
    }

    private RtIdentityProvider Provider() => new RtGoogleIdentityProvider
    {
        RtId = OctoObjectId.GenerateNewId(), Name = "google", DefaultGroupRtId = _defaultGroup.RtId.ToString()
    };

    private static RtUser NewUser(string email, bool emailConfirmed) => new()
    {
        RtId = OctoObjectId.GenerateNewId(), UserName = $"Google_{email}", Email = email, EmailConfirmed = emailConfirmed
    };

    private static RtGroup NewGroup(string name) => new()
    {
        RtId = OctoObjectId.GenerateNewId(), GroupName = name, NormalizedGroupName = name.ToUpperInvariant()
    };
}
