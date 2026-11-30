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
///                 a <c>MayActAs</c> edge to it. Without the parameter this request stays refused, so a delegated agent
///                 token is always run-scoped. Its only scope is <c>octo_agent</c>.
///             </item>
///         </list>
///         Every other request carrying it is refused with <c>invalid_request</c>. A token that carries the claim is
///         never accepted as a <c>subject_token</c> again.
///     </para>
/// </remarks>
public static partial class AgentRunConstants
{
    /// <summary>The token request parameter and the access-token claim type.</summary>
    public const string RunParameter = "octo_run";

    /// <summary>
    ///     Lifetime of a run-scoped delegated agent token (on-behalf-of with <see cref="RunParameter" />): the turn
    ///     deadline of the AI service (10 minutes) plus a margin, capped at 15 minutes whatever the presenting client's
    ///     configured access-token lifetime is.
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

    /// <summary>The longest lifetime of a confirm token (<see cref="ProposalParameter" />).</summary>
    public static readonly TimeSpan ProposalTokenLifetime = TimeSpan.FromMinutes(5);

    /// <summary>
    ///     <c>true</c> when <paramref name="value" /> is a well-formed proposal binding: a proposal id of 1 to 64 letters,
    ///     digits, <c>.</c>, <c>_</c> and <c>-</c> (starting with a letter or digit), a colon and 64 lowercase hex digits.
    /// </summary>
    public static bool IsWellFormedProposal(string? value) =>
        !string.IsNullOrEmpty(value) && value.Length <= 129 && ProposalPattern().IsMatch(value);

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}:[0-9a-f]{64}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex ProposalPattern();
}
