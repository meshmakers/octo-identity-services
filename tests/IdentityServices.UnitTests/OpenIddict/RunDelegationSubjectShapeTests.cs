using System.Security.Claims;
using FluentAssertions;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Meshmakers.Octo.Backend.IdentityServices.Services;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServices.UnitTests.OpenIddict;

/// <summary>
///     The shape rules of a delegated agent token as a subject of the agent exchange apply to a run token
///     (<c>octo_run</c>) and to a confirm token (<c>octo_proposal</c>) alike: one flat <c>act</c>, an actor that is not
///     the agent, <c>amr</c> = delegation and no scope but <c>octo_agent</c>.
/// </summary>
public class RunDelegationSubjectShapeTests
{
    private const string Agent = "system-ai-builder-agent";
    private const string Actor = "octo-ai-services";
    private const string RunId = "run-1";
    private static readonly string Proposal = "p1:" + new string('a', 64);

    private static List<Claim> Subject(string? run = RunId, string? proposal = null, string? act = Agent,
        string? actor = Actor, string amr = DelegationConstants.AuthenticationMethod,
        string scope = AgentExchangeConstants.AgentScope, bool nestedAct = false)
    {
        var claims = new List<Claim> { new(Claims.Subject, "user-1"), new(Claims.Scope, scope), new(Claims.AuthenticationMethodReference, amr) };
        if (run != null)
        {
            claims.Add(new Claim(AgentRunConstants.RunParameter, run));
        }

        if (proposal != null)
        {
            claims.Add(new Claim(AgentRunConstants.ProposalParameter, proposal));
        }

        if (act != null)
        {
            claims.Add(nestedAct
                ? new Claim(DelegationConstants.ActClaimType, "{\"sub\":\"" + act + "\",\"act\":{\"sub\":\"other\"}}")
                : new Claim(DelegationConstants.ActClaimType, act));
        }

        if (actor != null)
        {
            claims.Add(new Claim(Claims.ClientId, actor));
        }

        return claims;
    }

    [Fact]
    public void WellFormedRunSubject_IsAccepted()
    {
        var subject = TenantExchangeProcessor.ReadRunDelegation(Subject(), isServiceAccountSubject: false);

        subject!.Refusal.Should().BeNull();
        subject.AgentClientId.Should().Be(Agent);
        subject.RunId.Should().Be(RunId);
        subject.ProposalBinding.Should().BeNull();
    }

    [Fact]
    public void WellFormedConfirmSubject_IsAccepted()
    {
        var subject = TenantExchangeProcessor.ReadRunDelegation(Subject(run: null, proposal: Proposal),
            isServiceAccountSubject: false);

        subject!.Refusal.Should().BeNull();
        subject.AgentClientId.Should().Be(Agent);
        subject.ActorClientId.Should().Be(Actor);
        subject.RunId.Should().BeNull();
        subject.ProposalBinding.Should().Be(Proposal);
    }

    public static TheoryData<string> BrokenShapes => new()
    {
        "no-act", "nested-act", "actor-missing", "actor-is-agent", "foreign-amr", "extra-scope"
    };

    [Theory]
    [MemberData(nameof(BrokenShapes))]
    public void ConfirmSubject_WithBrokenShape_IsRefused(string shape)
    {
        var claims = BrokenSubject(shape, run: null, proposal: Proposal);

        var subject = TenantExchangeProcessor.ReadRunDelegation(claims, isServiceAccountSubject: false);

        subject!.Refusal.Should().NotBeNull();
        subject.AgentClientId.Should().BeNull();
        subject.ProposalBinding.Should().BeNull();
    }

    [Theory]
    [MemberData(nameof(BrokenShapes))]
    public void RunSubject_WithBrokenShape_IsRefused(string shape)
    {
        var claims = BrokenSubject(shape, run: RunId, proposal: null);

        var subject = TenantExchangeProcessor.ReadRunDelegation(claims, isServiceAccountSubject: false);

        subject!.Refusal.Should().NotBeNull();
        subject.AgentClientId.Should().BeNull();
    }

    [Fact]
    public void SubjectWithRunAndProposal_IsRefused()
    {
        var subject = TenantExchangeProcessor.ReadRunDelegation(Subject(run: RunId, proposal: Proposal),
            isServiceAccountSubject: false);

        subject!.Refusal.Should().Be("both octo_run and octo_proposal");
    }

    [Theory]
    [InlineData("run-1\n")]
    [InlineData("run-1\r\n")]
    [InlineData("")]
    [InlineData("-run")]
    public void RunId_NotWellFormed(string value) => AgentRunConstants.IsWellFormed(value).Should().BeFalse();

    [Fact]
    public void ProposalBinding_WithTrailingNewline_IsNotWellFormed()
    {
        AgentRunConstants.IsWellFormedProposal(Proposal).Should().BeTrue();
        AgentRunConstants.IsWellFormedProposal(Proposal + "\n").Should().BeFalse();
    }

    private static List<Claim> BrokenSubject(string shape, string? run, string? proposal) => shape switch
    {
        "no-act" => Subject(run, proposal, act: null),
        "nested-act" => Subject(run, proposal, nestedAct: true),
        "actor-missing" => Subject(run, proposal, actor: null),
        "actor-is-agent" => Subject(run, proposal, actor: Agent),
        "foreign-amr" => Subject(run, proposal, amr: "pwd"),
        "extra-scope" => Subject(run, proposal, scope: AgentExchangeConstants.AgentScope + " octo_api"),
        _ => throw new ArgumentOutOfRangeException(nameof(shape))
    };
}
