using System.Text.RegularExpressions;

namespace Meshmakers.Octo.Backend.IdentityServices.Services;

/// <summary>
///     Run-scoped agent tokens: the token request parameter and access-token claim <see cref="RunParameter" /> that
///     names the agent run a token belongs to, so the MCP service can bind every tool call to that run.
/// </summary>
/// <remarks>
///     <para>
///         The parameter is accepted on exactly two requests (<c>TokenEndpointController</c>):
///         <list type="bullet">
///             <item><c>client_credentials</c> of an agent client (allowed scopes contain <c>octo_agent</c>), and</item>
///             <item>
///                 on-behalf-of whose <c>requested_client_id</c> names an agent client, presented by an actor that holds
///                 a <c>MayActAs</c> edge to it. Without the parameter (or a confirm binding,
///                 <see cref="ProposalParameter" />) this request stays refused, so a delegated agent token is either
///                 run-scoped or a confirm token. Its only scope is <c>octo_agent</c>.
///             </item>
///         </list>
///         Every other request carrying it (token exchange, refresh token, authorization code, device code,
///         impersonation, ...) is refused (<see cref="GrantMayCarryRun" />): with <c>invalid_request</c>, or with
///         <c>unauthorized_client</c> when it names an agent client or an agent client sends it by any grant type but
///         client_credentials, which the agent-client rule refuses first. A token that
///         carries <c>octo_run</c> or <c>octo_proposal</c> is never accepted as an on-behalf-of <c>subject_token</c>; the
///         one exchange that accepts such a subject is MCP's agent exchange (client
///         <c>octo-mcpServices-agent-exchange</c>), whose 5-minute downstream token is never exchanged again.
///     </para>
/// </remarks>
public static partial class AgentRunConstants
{
    /// <summary>The token request parameter and the access-token claim type.</summary>
    public const string RunParameter = "octo_run";

    /// <summary>
    ///     Lifetime of a run-scoped delegated agent token (on-behalf-of with <see cref="RunParameter" />): the turn
    ///     deadline of the AI service (10 minutes) plus a margin. The token endpoint sets this lifetime on every such
    ///     token; it is fixed, not a cap on a shorter client lifetime. (An agent client's own client_credentials token
    ///     with <c>octo_run</c> keeps the client's configured lifetime.)
    /// </summary>
    public static readonly TimeSpan RunTokenLifetime = TimeSpan.FromMinutes(15);

    /// <summary>The longest run id accepted.</summary>
    public const int MaxRunIdLength = 128;

    /// <summary>
    ///     <c>true</c> when <paramref name="value" /> is a well-formed run id: 1 to <see cref="MaxRunIdLength" />
    ///     characters of letters, digits, <c>.</c>, <c>_</c>, <c>:</c> and <c>-</c>, starting with a letter or digit.
    /// </summary>
    public static bool IsWellFormed(string? value) =>
        !string.IsNullOrEmpty(value) && value.Length <= MaxRunIdLength && RunIdPattern().IsMatch(value);

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._:-]*\\z", RegexOptions.CultureInvariant)]
    private static partial Regex RunIdPattern();

    /// <summary>
    ///     The token request parameter and access-token claim of a confirm token: <c>&lt;proposal id&gt;:&lt;payload
    ///     hash&gt;</c>. It binds a delegated agent token to one stored proposal (an ActionRecord) and the SHA-256 of its
    ///     pinned payload, so the MCP service executes with it exactly that call and nothing else.
    /// </summary>
    /// <remarks>
    ///     Accepted only on on-behalf-of through an agent client by an actor holding a <c>MayActAs</c> edge to it (the AI
    ///     service, which asks for it only in a confirm request of the proposal's owner), never together with
    ///     <see cref="RunParameter" />, never on <c>client_credentials</c>. The token carries only <c>octo_agent</c>,
    ///     lives at most <see cref="ProposalTokenLifetime" />, has no refresh token and is never accepted as an
    ///     on-behalf-of <c>subject_token</c>; MCP's agent exchange keeps the claim on its 5-minute downstream token,
    ///     which is never exchanged again.
    /// </remarks>
    public const string ProposalParameter = "octo_proposal";

    /// <summary>The lifetime of a confirm token (<see cref="ProposalParameter" />); fixed, set on every confirm token.</summary>
    public static readonly TimeSpan ProposalTokenLifetime = TimeSpan.FromMinutes(5);

    /// <summary>
    ///     <c>true</c> when <paramref name="value" /> is a well-formed proposal binding: a proposal id of 1 to 64 letters,
    ///     digits, <c>.</c>, <c>_</c> and <c>-</c> (starting with a letter or digit), a colon and 64 lowercase hex digits.
    /// </summary>
    public static bool IsWellFormedProposal(string? value) =>
        !string.IsNullOrEmpty(value) && value.Length <= 129 && ProposalPattern().IsMatch(value);

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}:[0-9a-f]{64}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex ProposalPattern();

    /// <summary>
    ///     <c>true</c> only for the two grant types whose request may carry <see cref="RunParameter" />:
    ///     <c>client_credentials</c> (of an agent client) and on-behalf-of (through an agent client). Every other grant
    ///     type - token exchange, refresh token, authorization code, device code, impersonation, password - never does.
    /// </summary>
    public static bool GrantMayCarryRun(string? grantType) =>
        string.Equals(grantType, global::OpenIddict.Abstractions.OpenIddictConstants.GrantTypes.ClientCredentials,
            StringComparison.Ordinal) ||
        string.Equals(grantType, DelegationConstants.OnBehalfOfGrantType, StringComparison.Ordinal);

    /// <summary>
    ///     <c>true</c> only for the one grant type whose request may carry <see cref="ProposalParameter" />: on-behalf-of
    ///     (through an agent client). Never client_credentials, token exchange, refresh token, authorization code, device
    ///     code or impersonation.
    /// </summary>
    public static bool GrantMayCarryProposal(string? grantType) =>
        string.Equals(grantType, DelegationConstants.OnBehalfOfGrantType, StringComparison.Ordinal);
}
