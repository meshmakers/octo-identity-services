using FluentAssertions;
using Meshmakers.Octo.Backend.IdentityServices.Services;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServices.UnitTests.OpenIddict;

/// <summary>
///     The grant types that may carry <c>octo_run</c> (client_credentials, on-behalf-of) and <c>octo_proposal</c>
///     (on-behalf-of only). The token endpoint refuses the parameters on every other grant type with
///     <c>invalid_request</c>; refresh token, authorization code and device code requests with an invalid grant never
///     reach the endpoint, so this rule is pinned here.
/// </summary>
public class AgentRunGrantRuleTests
{
    private const string TokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange";
    private const string Impersonate = "urn:meshmakers:params:oauth:grant-type:impersonate";

    [Theory]
    [InlineData(GrantTypes.ClientCredentials, true)]
    [InlineData(DelegationConstants.OnBehalfOfGrantType, true)]
    [InlineData(GrantTypes.RefreshToken, false)]
    [InlineData(GrantTypes.AuthorizationCode, false)]
    [InlineData(GrantTypes.DeviceCode, false)]
    [InlineData(GrantTypes.Password, false)]
    [InlineData(TokenExchange, false)]
    [InlineData(Impersonate, false)]
    [InlineData("CLIENT_CREDENTIALS", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Run_IsAdmittedOnlyOnClientCredentialsAndOnBehalfOf(string? grantType, bool admitted) =>
        AgentRunConstants.GrantMayCarryRun(grantType).Should().Be(admitted);

    [Theory]
    [InlineData(DelegationConstants.OnBehalfOfGrantType, true)]
    [InlineData(GrantTypes.ClientCredentials, false)]
    [InlineData(GrantTypes.RefreshToken, false)]
    [InlineData(GrantTypes.AuthorizationCode, false)]
    [InlineData(GrantTypes.DeviceCode, false)]
    [InlineData(GrantTypes.Password, false)]
    [InlineData(TokenExchange, false)]
    [InlineData(Impersonate, false)]
    [InlineData(null, false)]
    public void Proposal_IsAdmittedOnlyOnOnBehalfOf(string? grantType, bool admitted) =>
        AgentRunConstants.GrantMayCarryProposal(grantType).Should().Be(admitted);
}
