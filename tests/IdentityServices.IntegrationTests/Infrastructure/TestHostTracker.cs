using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using Xunit;

[assembly: AssemblyFixture<IdentityServices.IntegrationTests.Infrastructure.TestHostTrackerReporter>]

namespace IdentityServices.IntegrationTests.Infrastructure;

/// <summary>Kind of an in-process host the suite builds.</summary>
internal enum TestHostKind
{
    /// <summary>A web host of <see cref="CustomWebApplicationFactory" /> or of one of its <c>WithWebHostBuilder</c> derivatives.</summary>
    WebHost,

    /// <summary>The service provider of a database fixture (<c>ServiceCollectionFixture</c>).</summary>
    FixtureProvider
}

/// <summary>
///     AB#10903: counts every in-process host of the test process and samples its memory, so host creations and the peak
///     memory of a run are measured instead of estimated, and a host that outlives its owner is found.
///     <para>
///         Every host is registered with its owner (the factory or fixture that disposes it) and the test class that built
///         it. <see cref="AssertOwnerReleased" /> fails when a host of a disposed owner is still undisposed; the owners call it
///         at the end of their dispose. A sampler records the managed heap, the GC heap size, the working set, the thread
///         count and the live hosts every <see cref="SampleInterval" />. At the end of the run
///         <see cref="TestHostTrackerReporter" /> writes one summary line to the standard error stream and to
///         <c>identity-test-hosts-&lt;pid&gt;.log</c> (directory <see cref="HostErrorLog.DirectoryVariable" />, else the test
///         output directory); every sample is appended to that file while the run goes on, so an aborted run keeps them.
///     </para>
/// </summary>
internal static class TestHostTracker
{
    internal static readonly TimeSpan SampleInterval = TimeSpan.FromSeconds(10);

    private static readonly ConcurrentDictionary<long, Registration> Live = new();
    private static readonly ConcurrentDictionary<string, int> CreatedPerClass = new();
    private static readonly long[] CreatedPerKind = new long[Enum.GetValues<TestHostKind>().Length];
    private static readonly object FileGate = new();
    private static readonly Stopwatch Clock = Stopwatch.StartNew();
    private static long _nextId;
    private static long _peakWorkingSet;
    private static long _peakManagedHeap;
    private static long _peakGcHeapSize;
    private static int _peakThreads;
    private static int _peakLiveWebHosts;
    private static string _peakLiveWebHostOwners = "";
    private static Timer? _sampler;
    private static Timer? _retentionProbe;
    private static string? _filePath;
    private static readonly ConcurrentQueue<(WeakReference Target, string TestClass)> Disposed = new();
    private static int _peakRetainedDisposedWebHosts;
    private static long _peakRetainedHeap;

    /// <summary>
    ///     Name of the environment variable (or of a file next to the test assembly) that switches the retention probe on: a
    ///     forced full GC every <see cref="RetentionProbeInterval" /> that counts the disposed web hosts still reachable
    ///     (a leak: something roots the host after its dispose) and the heap that survives a full GC. Off by default,
    ///     because the forced collections lower the peak the sampler measures; for leak hunting only.
    /// </summary>
    internal const string RetentionProbeSwitch = "OCTO_TEST_HOST_RETENTION_PROBE";

    internal static readonly TimeSpan RetentionProbeInterval = TimeSpan.FromSeconds(60);

    /// <summary>Hosts created so far, per kind.</summary>
    internal static long Created(TestHostKind kind) => Interlocked.Read(ref CreatedPerKind[(int)kind]);

    /// <summary>Hosts of the kind that are registered and not disposed.</summary>
    internal static int LiveCount(TestHostKind kind) => Live.Values.Count(r => r.Kind == kind);

    /// <summary>Registers a host of <paramref name="owner" />; dispose the result when the host is disposed.</summary>
    internal static Registration Register(TestHostKind kind, object owner, object? host = null)
    {
        EnsureSampler();
        var testClass = TestContext.Current.TestClass?.TestClassName ?? "(no test class)";
        var registration = new Registration(Interlocked.Increment(ref _nextId), kind, owner, testClass,
            host == null ? null : new WeakReference(host));
        Interlocked.Increment(ref CreatedPerKind[(int)kind]);
        CreatedPerClass.AddOrUpdate($"{kind}:{testClass}", 1, (_, n) => n + 1);
        Live[registration.Id] = registration;
        return registration;
    }

    /// <summary>The registered hosts of <paramref name="owner" /> that are not disposed yet.</summary>
    internal static IReadOnlyList<Registration> UndisposedOf(object owner) =>
        Live.Values.Where(r => ReferenceEquals(r.Owner, owner)).OrderBy(r => r.Id).ToList();

    /// <summary>
    ///     How long an owner waits for the disposal of its hosts to finish elsewhere: a web host is also disposed by the
    ///     entry point (Program's <c>app.Run()</c>) on its own thread, and the factory's dispose can return first.
    /// </summary>
    internal static readonly TimeSpan ReleaseWait = TimeSpan.FromSeconds(30);

    /// <summary>
    ///     AB#10903: waits (at most <see cref="ReleaseWait" />) until every host of <paramref name="owner" /> is disposed.
    ///     Returns in any case; <see cref="AssertOwnerReleased" /> reports what is still undisposed.
    /// </summary>
    internal static Task WaitForReleaseAsync(object owner) => WaitForReleaseAsync(UndisposedOf(owner));

    /// <inheritdoc cref="WaitForReleaseAsync(object)" />
    internal static async Task WaitForReleaseAsync(IReadOnlyCollection<Registration> registrations)
    {
        if (registrations.Count == 0)
        {
            return;
        }

        try
        {
            await Task.WhenAll(registrations.Select(r => r.Released)).WaitAsync(ReleaseWait);
        }
        catch (TimeoutException)
        {
            // Reported by the leak guard.
        }
    }

    /// <summary>
    ///     Leak guard: throws when a host of the disposed <paramref name="owner" /> is still undisposed. A host that outlives
    ///     its owner keeps its whole service graph (and the fixtures its test captured) for the rest of the process.
    /// </summary>
    internal static void AssertOwnerReleased(object owner)
    {
        var leaked = UndisposedOf(owner);
        if (leaked.Count == 0)
        {
            return;
        }

        foreach (var registration in leaked)
        {
            Live.TryRemove(registration.Id, out _);
        }

        throw new InvalidOperationException(
            $"AB#10903 host leak: {leaked.Count} host(s) of {owner.GetType().Name} are still alive after it was disposed: " +
            string.Join(", ", leaked.Select(r => $"{r.Kind}#{r.Id} built by {r.TestClass}")) +
            ". Dispose every host (and every WithWebHostBuilder derivative) before its owner ends; see docs/testing.md.");
    }

    /// <summary>The summary line of the run so far.</summary>
    internal static string Summary()
    {
        Sample();
        var top = CreatedPerClass.Where(p => p.Key.StartsWith(nameof(TestHostKind.WebHost), StringComparison.Ordinal))
            .OrderByDescending(p => p.Value).ThenBy(p => p.Key, StringComparer.Ordinal).Take(10)
            .Select(p => $"{ShortName(p.Key[(nameof(TestHostKind.WebHost).Length + 1)..])}={p.Value}");
        return string.Create(CultureInfo.InvariantCulture,
            $"[TestHosts] summary webHosts={Created(TestHostKind.WebHost)} fixtureProviders={Created(TestHostKind.FixtureProvider)} " +
            $"liveWebHosts={LiveCount(TestHostKind.WebHost)} liveFixtureProviders={LiveCount(TestHostKind.FixtureProvider)} " +
            $"peakLiveWebHosts={_peakLiveWebHosts} peakWorkingSetMiB={Mib(_peakWorkingSet)} peakManagedHeapMiB={Mib(_peakManagedHeap)} " +
            $"peakGcHeapSizeMiB={Mib(_peakGcHeapSize)} peakThreads={_peakThreads} elapsed={Clock.Elapsed:hh\\:mm\\:ss} " +
            $"{(_retentionProbe == null ? "" : $"peakHeapAfterFullGcMiB={Mib(_peakRetainedHeap)} peakRetainedDisposedWebHosts={_peakRetainedDisposedWebHosts} ")}" +
            $"topWebHostClasses=[{string.Join(", ", top)}] peakLiveWebHostOwners=[{_peakLiveWebHostOwners}]");
    }

    internal static void WriteSummary()
    {
        var line = Summary();
        Console.Error.WriteLine(line);
        Console.Error.Flush();
        Append(line);
        _sampler?.Dispose();
        _retentionProbe?.Dispose();
    }

    private static void EnsureSampler()
    {
        if (_sampler != null)
        {
            return;
        }

        lock (FileGate)
        {
            _sampler ??= new Timer(_ => Sample(log: true), null, TimeSpan.Zero, SampleInterval);
            if (_retentionProbe == null && RetentionProbeEnabled())
            {
                _retentionProbe = new Timer(_ => ProbeRetention(), null, RetentionProbeInterval, RetentionProbeInterval);
            }
        }
    }

    private static bool RetentionProbeEnabled() =>
        Environment.GetEnvironmentVariable(RetentionProbeSwitch) == "1" ||
        File.Exists(Path.Combine(AppContext.BaseDirectory, RetentionProbeSwitch));

    /// <summary>
    ///     Forces a full GC and returns the disposed hosts that are still reachable, per test class that built them (also
    ///     used by the leak guard's own test).
    /// </summary>
    internal static IReadOnlyDictionary<string, int> RetainedDisposedHosts()
    {
        GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
        GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
        var result = new Dictionary<string, int>(StringComparer.Ordinal);
        var count = Disposed.Count;
        for (var i = 0; i < count && Disposed.TryDequeue(out var entry); i++)
        {
            if (!entry.Target.IsAlive)
            {
                continue;
            }

            Disposed.Enqueue(entry);
            result[entry.TestClass] = result.GetValueOrDefault(entry.TestClass) + 1;
        }

        return result;
    }

    private static void ProbeRetention()
    {
        try
        {
            var retained = RetainedDisposedHosts();
            var heap = GC.GetTotalMemory(false);
            var total = retained.Values.Sum();
            Max(ref _peakRetainedHeap, heap);
            lock (FileGate)
            {
                _peakRetainedDisposedWebHosts = Math.Max(_peakRetainedDisposedWebHosts, total);
            }

            Append(string.Create(CultureInfo.InvariantCulture,
                $"[TestHosts] retention t={Clock.Elapsed:hh\\:mm\\:ss} heapAfterFullGcMiB={Mib(heap)} retainedDisposedWebHosts={total} " +
                $"liveWebHosts={LiveCount(TestHostKind.WebHost)} " +
                $"byClass=[{string.Join(", ", retained.OrderByDescending(p => p.Value).Take(10).Select(p => $"{ShortName(p.Key)}={p.Value}"))}]"));
        }
        catch (Exception)
        {
            // Measuring must never fail a test.
        }
    }

    private static void Sample(bool log = false)
    {
        try
        {
            var process = Process.GetCurrentProcess();
            var workingSet = process.WorkingSet64;
            var threads = process.Threads.Count;
            var managed = GC.GetTotalMemory(false);
            var gcHeap = GC.GetGCMemoryInfo().HeapSizeBytes;
            var liveWeb = LiveCount(TestHostKind.WebHost);
            var liveFixtures = LiveCount(TestHostKind.FixtureProvider);
            Max(ref _peakWorkingSet, workingSet);
            Max(ref _peakManagedHeap, managed);
            Max(ref _peakGcHeapSize, gcHeap);
            lock (FileGate)
            {
                _peakThreads = Math.Max(_peakThreads, threads);
                if (liveWeb > _peakLiveWebHosts)
                {
                    _peakLiveWebHosts = liveWeb;
                    _peakLiveWebHostOwners = string.Join(", ", Live.Values.Where(r => r.Kind == TestHostKind.WebHost)
                        .GroupBy(r => ShortName(r.TestClass)).Select(g => $"{g.Key}={g.Count()}"));
                }
            }

            if (log)
            {
                Append(string.Create(CultureInfo.InvariantCulture,
                    $"[TestHosts] sample t={Clock.Elapsed:hh\\:mm\\:ss} workingSetMiB={Mib(workingSet)} managedHeapMiB={Mib(managed)} " +
                    $"gcHeapSizeMiB={Mib(gcHeap)} threads={threads} liveWebHosts={liveWeb} liveFixtureProviders={liveFixtures} " +
                    $"createdWebHosts={Created(TestHostKind.WebHost)} createdFixtureProviders={Created(TestHostKind.FixtureProvider)}"));
            }
        }
        catch (Exception)
        {
            // Measuring must never fail a test.
        }
    }

    private static void Max(ref long target, long value)
    {
        long current;
        while (value > (current = Interlocked.Read(ref target)) &&
               Interlocked.CompareExchange(ref target, value, current) != current)
        {
        }
    }

    private static void Append(string line)
    {
        try
        {
            lock (FileGate)
            {
                _filePath ??= Path.Combine(
                    Environment.GetEnvironmentVariable(HostErrorLog.DirectoryVariable) is { Length: > 0 } dir
                        ? dir
                        : AppContext.BaseDirectory,
                    $"identity-test-hosts-{Environment.ProcessId}.log");
                Directory.CreateDirectory(Path.GetDirectoryName(_filePath)!);
                File.AppendAllText(_filePath, line + Environment.NewLine, Encoding.UTF8);
            }
        }
        catch (Exception)
        {
            // Measuring must never fail a test.
        }
    }

    private static long Mib(long bytes) => bytes / (1024 * 1024);

    private static string ShortName(string testClass) => testClass[(testClass.LastIndexOf('.') + 1)..];

    /// <summary>One registered host; disposing it marks the host disposed.</summary>
    internal sealed class Registration(long id, TestHostKind kind, object owner, string testClass, WeakReference? host)
        : IDisposable
    {
        internal long Id { get; } = id;
        internal TestHostKind Kind { get; } = kind;
        internal object Owner { get; } = owner;
        internal string TestClass { get; } = testClass;

        private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Completes when the host is disposed.</summary>
        internal Task Released => _released.Task;

        public void Dispose()
        {
            if (Live.TryRemove(Id, out _) && host != null)
            {
                Disposed.Enqueue((host, TestClass));
            }

            _released.TrySetResult();
        }
    }
}

/// <summary>Writes the <see cref="TestHostTracker" /> summary once, after the last test of the assembly.</summary>
public sealed class TestHostTrackerReporter : IDisposable
{
    public void Dispose() => TestHostTracker.WriteSummary();
}

/// <summary>
///     Singleton of every test web host: its container disposes it together with the host, which ends the host's
///     <see cref="TestHostTracker" /> registration, after <paramref name="onHostEnded" /> (releases process-wide references
///     to the host) ran.
/// </summary>
internal sealed class TestHostLifetimeMarker(Action? onHostEnded = null) : IDisposable, IAsyncDisposable
{
    private TestHostTracker.Registration? _registration;

    internal void Attach(TestHostTracker.Registration registration) => _registration = registration;

    public void Dispose()
    {
        onHostEnded?.Invoke();
        _registration?.Dispose();
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }
}
