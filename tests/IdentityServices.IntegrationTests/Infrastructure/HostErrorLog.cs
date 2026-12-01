using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Xunit;

namespace IdentityServices.IntegrationTests.Infrastructure;

/// <summary>
///     Makes the server-side errors (log level Error and above) of the in-process test hosts
///     visible. A test that sees an HTTP 500 only sees the status code; the exception stays in the host's own
///     log, and the CI test step neither prints the host's console output nor keeps it in the TRX (two
///     different 500s in one CI run, no way to tell the cause afterwards).
///     <para>
///         Every error of every host (each factory and each <c>WithWebHostBuilder</c> derivative) is written to the
///         standard error stream and, when the directory variable <see cref="DirectoryVariable" /> names one, appended to
///         one file per test process in that directory (the pipeline publishes it as an artifact when the test step fails).
///         An entry carries the time, the host (its system database name), the test that was running (xunit's test context,
///         when the request runs in it), the category, the event id, the message and the exception; messages are cut at
///         <see cref="MaxEntryLength" /> characters and run through <see cref="Redact" />. Request and response bodies,
///         headers and log scopes are never written.
///     </para>
/// </summary>
internal static partial class HostErrorLog
{
    /// <summary>Name of the environment variable that names the directory for the per-process error file.</summary>
    internal const string DirectoryVariable = "OCTO_TEST_HOST_ERROR_LOG_DIR";

    /// <summary>Upper bound of one entry (message plus exception) in characters.</summary>
    internal const int MaxEntryLength = 8000;

    private static readonly object Gate = new();
    private static string? _filePath;
    private static bool _filePathResolved;

    /// <summary>Creates the logger provider of one host.</summary>
    internal static ILoggerProvider CreateProvider(string hostName) => new Provider(hostName);

    /// <summary>
    ///     Removes what must not reach a build log: bearer tokens, credentials inside URLs and values after names such as
    ///     password, secret, token or key.
    /// </summary>
    internal static string Redact(string text)
    {
        var result = BearerPattern().Replace(text, "Bearer [redacted]");
        result = BasicPattern().Replace(result, "Basic [redacted]");
        result = JwtPattern().Replace(result, "[redacted-jwt]");
        result = AspNetCookiePattern().Replace(result, "[redacted-cookie]");
        result = UrlCredentialPattern().Replace(result, "$1[redacted]@");
        result = SecretAssignmentPattern().Replace(result, "$1[redacted]");
        return result;
    }

    internal static string Format(DateTimeOffset time, string hostName, string? testName, string category,
        EventId eventId, LogLevel level, string message, Exception? exception)
    {
        var builder = new StringBuilder();
        builder.Append(time.ToString("HH:mm:ss.fff")).Append(" [HostError] ").Append(level).Append(' ')
            .Append(category).Append('[').Append(eventId.Id).Append("] host=").Append(hostName);
        if (!string.IsNullOrEmpty(testName))
        {
            builder.Append(" test=").Append(testName);
        }

        builder.AppendLine().Append("    ").Append(message);
        if (exception != null)
        {
            builder.AppendLine().Append(exception);
        }

        var text = Redact(builder.ToString());
        return text.Length <= MaxEntryLength ? text : text[..MaxEntryLength] + " ...[cut]";
    }

    /// <summary>When set on the current async flow, entries only reach <see cref="EntryWritten" /> (self-tests).</summary>
    internal static readonly AsyncLocal<bool> Quiet = new();

    /// <summary>Test hook: called with every written entry (the tests of this class look for their own marker).</summary>
    internal static event Action<string>? EntryWritten;

    internal static void Write(string entry)
    {
        EntryWritten?.Invoke(entry);
        if (Quiet.Value)
        {
            return;
        }

        Console.Error.WriteLine(entry);
        Console.Error.Flush();

        var path = ResolveFilePath();
        if (path == null)
        {
            return;
        }

        try
        {
            lock (Gate)
            {
                File.AppendAllText(path, entry + Environment.NewLine);
            }
        }
        catch (IOException)
        {
            // Diagnostics must never fail a test; the standard error line above stays.
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private static string? ResolveFilePath()
    {
        lock (Gate)
        {
            if (_filePathResolved)
            {
                return _filePath;
            }

            _filePathResolved = true;
            var directory = Environment.GetEnvironmentVariable(DirectoryVariable);
            if (string.IsNullOrWhiteSpace(directory))
            {
                return null;
            }

            try
            {
                Directory.CreateDirectory(directory);
                _filePath = Path.Combine(directory, $"identity-host-errors-{Environment.ProcessId}.log");
            }
            catch (IOException)
            {
                _filePath = null;
            }
            catch (UnauthorizedAccessException)
            {
                _filePath = null;
            }

            return _filePath;
        }
    }

    [GeneratedRegex(@"Bearer\s+[A-Za-z0-9\-._~+/]+=*", RegexOptions.IgnoreCase)]
    private static partial Regex BearerPattern();

    [GeneratedRegex(@"(://)[^/\s:@]+:[^/\s@]+@")]
    private static partial Regex UrlCredentialPattern();

    [GeneratedRegex(@"Basic\s+[A-Za-z0-9+/\-_.~]+=*", RegexOptions.IgnoreCase)]
    private static partial Regex BasicPattern();

    [GeneratedRegex(@"eyJ[\w-]+\.[\w-]+\.[\w-]*")]
    private static partial Regex JwtPattern();

    [GeneratedRegex(@"CfDJ8[\w-]+")]
    private static partial Regex AspNetCookiePattern();

    // A quoted value is redacted up to its closing quote (it may hold spaces), an unquoted one up to a delimiter.
    [GeneratedRegex(@"((?:password|passwd|pwd|secret|token|assertion|cookie|[\w.:-]*key|authorization)""?\s*[=:]\s*)(?:""[^""]*""|'[^']*'|[^\s"";,&]+)",
        RegexOptions.IgnoreCase)]
    private static partial Regex SecretAssignmentPattern();

    private sealed class Provider(string hostName) : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) => new HostErrorLogger(hostName, categoryName);

        public void Dispose()
        {
        }
    }

    private sealed class HostErrorLogger(string hostName, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Error;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
            {
                return;
            }

            string message;
            try
            {
                message = formatter(state, exception);
            }
            catch (Exception ex)
            {
                message = $"(message formatter failed: {ex.GetType().Name})";
            }

            string? testName = null;
            try
            {
                testName = TestContext.Current.Test?.TestDisplayName;
            }
            catch (Exception)
            {
                // No xunit context on this thread: the entry just has no test name.
            }

            try
            {
                Write(Format(DateTimeOffset.Now, hostName, testName, category, eventId, logLevel, message, exception));
            }
            catch (Exception)
            {
                // Diagnostics must never change the behaviour of the code that logged (also a throwing Exception.ToString).
            }
        }
    }
}
