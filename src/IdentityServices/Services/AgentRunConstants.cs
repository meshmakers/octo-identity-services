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

    /// <summary>The longest run id accepted.</summary>
    public const int MaxRunIdLength = 128;

    /// <summary>
    ///     <c>true</c> when <paramref name="value" /> is a well-formed run id: 1 to <see cref="MaxRunIdLength" />
    ///     characters of letters, digits, <c>.</c>, <c>_</c>, <c>:</c> and <c>-</c>, starting with a letter or digit.
    /// </summary>
    public static bool IsWellFormed(string? value) =>
        !string.IsNullOrEmpty(value) && value.Length <= MaxRunIdLength && RunIdPattern().IsMatch(value);

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._:-]*$", RegexOptions.CultureInvariant)]
    private static partial Regex RunIdPattern();
}
