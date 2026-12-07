using System.Text.RegularExpressions;
using Meshmakers.Octo.Runtime.Contracts;

namespace Meshmakers.Octo.Backend.IdentityServices.Authorization.RoleChange;

/// <summary>
///     The texts of the role-change log lines (AB#10636): a log line names the caller's client and the event, never the
///     caller's subject (<c>sub</c>) or a user's rtId (in this service a user's rtId is its subject). The audit records
///     (<c>Identity.RoleChangeRefused</c>, the sole-administrator records) keep the full texts.
/// </summary>
public static partial class RoleChangeLogText
{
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
    ///     A target or path text for a log line: every <c>user &lt;rtId&gt;</c> becomes <c>a user</c>; group, client, role
    ///     and mapping names stay.
    /// </summary>
    public static string Target(string? target)
    {
        return target == null ? "-" : UserRtIdPattern().Replace(target, "a user");
    }

    /// <summary>
    ///     A request path for a log line: every rtId segment becomes <c>{id}</c>, because a path such as
    ///     <c>/system/v1/Users/&lt;rtId&gt;</c> names a user by its rtId.
    /// </summary>
    public static string Path(string? path)
    {
        return path == null ? "-" : RtIdPattern().Replace(path, "{id}");
    }

    [GeneratedRegex(@"\buser [0-9a-fA-F]{24}\b")]
    private static partial Regex UserRtIdPattern();

    [GeneratedRegex(@"\b[0-9a-fA-F]{24}\b")]
    private static partial Regex RtIdPattern();
}
