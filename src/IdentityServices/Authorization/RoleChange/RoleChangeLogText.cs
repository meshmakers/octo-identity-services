using System.Text.RegularExpressions;
using Meshmakers.Octo.Runtime.Contracts;

namespace Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;

/// <summary>
///     The texts of the role-change log lines: a log line names the caller's client and the event, never the caller's
///     subject (<c>sub</c>) or a user's rtId (in this service a user's rtId is its subject), and caller-derived names
///     (role names, group, client and mapping names) only in a form that cannot break or forge a line
///     (<see cref="RtLoggableCaller" />). The audit records (<c>Identity.RoleChangeRefused</c>, the sole-administrator
///     records) keep the full texts.
/// </summary>
public static partial class RoleChangeLogText
{
    /// <summary>The longest target or path text a log line carries.</summary>
    public const int MaxLength = 256;

    /// <summary>
    ///     The caller for a log line: <c>client &lt;id&gt;</c>, with <c>(user session)</c> when a user signed in through
    ///     that client; never the subject.
    /// </summary>
    public static string Caller(RoleChangeCaller caller)
    {
        var client = $"client {RtLoggableCaller.ClientName(caller.ClientId)}";
        return caller.Subject != null ? $"{client} (user session)" : client;
    }

    /// <summary>
    ///     A target or path text for a log line: every <c>user &lt;rtId&gt;</c> becomes <c>a user</c> and every
    ///     <c>user member &lt;rtId&gt;</c> becomes <c>a user member</c>; group, client, role and mapping names stay, with
    ///     every character outside <see cref="RtLoggableCaller.IsLoggable" />, blank and comma replaced with <c>_</c>, cut
    ///     at <see cref="MaxLength" /> characters.
    /// </summary>
    public static string Target(string? target)
    {
        if (target == null)
        {
            return "-";
        }

        var withoutUserIds = UserRtIdPattern().Replace(target,
            m => m.Groups["member"].Success ? "a user member" : "a user");
        return Sanitize(withoutUserIds, allowBlankAndComma: true);
    }

    /// <summary>
    ///     A request path for a log line: every rtId segment becomes <c>{id}</c>, because a path such as
    ///     <c>/system/v1/Users/&lt;rtId&gt;</c> names a user by its rtId; every other character outside
    ///     <see cref="RtLoggableCaller.IsLoggable" /> becomes <c>_</c>. The rtIds are replaced before the text is
    ///     sanitized and cut, so neither a replaced neighbour character nor the cut can hide one.
    /// </summary>
    public static string Path(string? path)
    {
        if (path == null)
        {
            return "-";
        }

        var withoutIds = RtIdPattern().Replace(path, IdPlaceholder);
        return Sanitize(withoutIds, allowBlankAndComma: false).Replace(IdPlaceholder, "{id}", StringComparison.Ordinal);
    }

    // Only loggable characters, so it survives Sanitize; swapped for "{id}" afterwards.
    private const string IdPlaceholder = "RTIDxPLACEHOLDER";

    /// <summary>The role names for a log line, through <see cref="RtLoggableCaller.Roles" />.</summary>
    public static string Roles(IEnumerable<string>? roleNames) => RtLoggableCaller.Roles(roleNames);

    private static string Sanitize(string value, bool allowBlankAndComma)
    {
        var length = Math.Min(value.Length, MaxLength);
        return string.Create(length, (value, allowBlankAndComma), static (span, state) =>
        {
            for (var i = 0; i < span.Length; i++)
            {
                var c = state.value[i];
                span[i] = RtLoggableCaller.IsLoggable(c) || (state.allowBlankAndComma && c is ' ' or ',') ? c : '_';
            }
        });
    }

    [GeneratedRegex(@"\buser (?<member>member )?[0-9a-fA-F]{24}(?![0-9a-fA-F])")]
    private static partial Regex UserRtIdPattern();

    [GeneratedRegex(@"(?<![0-9a-fA-F])[0-9a-fA-F]{24}(?![0-9a-fA-F])")]
    private static partial Regex RtIdPattern();
}
