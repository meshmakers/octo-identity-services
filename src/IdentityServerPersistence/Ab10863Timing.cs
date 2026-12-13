using System.Diagnostics;
using System.Text.Json;

namespace IdentityServerPersistence;

/// <summary>
///     AB#10863 TEMPORARY spike instrumentation - lane only, never merged. Appends one JSON line per timed step
///     to &lt;temp&gt;/ab10863-timing/&lt;pid&gt;.jsonl (end time, duration, test class, test, scope).
/// </summary>
public static class Ab10863Timing
{
    private static readonly object Gate = new();
    private static readonly string Dir = Path.Combine(Path.GetTempPath(), "ab10863-timing");
    private static readonly string FilePath = Path.Combine(Dir, $"{Environment.ProcessId}.jsonl");
    private static readonly AsyncLocal<string?> CurrentScope = new();

    /// <summary>Set by the test assembly: returns (test class, test display name, pipeline stage).</summary>
    public static Func<(string? Class, string? Test, string? Stage)>? ContextProvider { get; set; }

    public static string? Scope
    {
        get => CurrentScope.Value;
        set => CurrentScope.Value = value;
    }

    public static void Record(string evt, double ms, string? detail = null)
    {
        try
        {
            (string? Class, string? Test, string? Stage) ctx = (null, null, null);
            try
            {
                ctx = ContextProvider?.Invoke() ?? ctx;
            }
            catch
            {
                // context is best effort
            }

            var line = JsonSerializer.Serialize(new
            {
                t = DateTime.UtcNow.ToString("O"),
                evt,
                ms = Math.Round(ms, 1),
                cls = ctx.Class,
                test = ctx.Test,
                stage = ctx.Stage,
                scope = CurrentScope.Value,
                detail
            });
            lock (Gate)
            {
                Directory.CreateDirectory(Dir);
                File.AppendAllText(FilePath, line + "\n");
            }
        }
        catch
        {
            // instrumentation must never fail a test
        }
    }

    public static IDisposable Measure(string evt) => new Measurement(evt);

    private sealed class Measurement(string evt) : IDisposable
    {
        private readonly Stopwatch _sw = Stopwatch.StartNew();

        public void Dispose() => Record(evt, _sw.Elapsed.TotalMilliseconds);
    }

    public static async Task TimeAsync(string evt, Func<Task> action, string? detail = null)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            await action();
        }
        finally
        {
            Record(evt, sw.Elapsed.TotalMilliseconds, detail);
        }
    }

    public static async Task<T> TimeAsync<T>(string evt, Func<Task<T>> action, string? detail = null)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            return await action();
        }
        finally
        {
            Record(evt, sw.Elapsed.TotalMilliseconds, detail);
        }
    }
}
