using Meshmakers.Octo.Backend.IdentityServices.Logging;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;
using MelLogLevel = Microsoft.Extensions.Logging.LogLevel;

namespace IdentityServices.UnitTests.Logging;

/// <summary>
///     AB#10683 abuse case A5: <see cref="CredentialLogRedaction" /> masks one-time password values by name
///     (<c>Code</c>, <c>code</c>, <c>otp</c>, ...) in log states and in scopes, at every level - the second line of
///     defence behind the OTP channels, which never log the code.
/// </summary>
public class OtpCodeLogRedactionTests
{
    // Fake canary value, recognisable in the output; not a code anybody was sent.
    private const string FakeOtp = "918273";

    public static TheoryData<string> OtpValueNames =>
        ["Code", "code", "CODE", "Otp", "otp", "OtpCode", "oneTimeCode", "VerificationCode"];

    public static TheoryData<MelLogLevel> AllLevels =>
    [
        MelLogLevel.Trace, MelLogLevel.Debug, MelLogLevel.Information, MelLogLevel.Warning, MelLogLevel.Error,
        MelLogLevel.Critical
    ];

    [Theory]
    [MemberData(nameof(OtpValueNames))]
    public void OtpNamedValue_IsMaskedInMessageAndValues_AndTheLineStays(string name)
    {
        var capture = new CapturingProvider();
        using var factory = BuildFactory(capture);

        factory.CreateLogger("IdentityServerPersistence.Services.SelfService.Anything")
            .LogWarning("[{TenantId}] one-time code '{" + name + "}' for the user", "acme", FakeOtp);

        var line = Assert.Single(capture.Lines);
        Assert.False(line.AllText.Contains(FakeOtp, StringComparison.Ordinal), $"the {name} value reached the provider");
        Assert.Equal("[acme] one-time code '***' for the user", line.Message);
    }

    [Theory]
    [MemberData(nameof(AllLevels))]
    public void CodeValue_IsMaskedAtEveryLevel(MelLogLevel level)
    {
        var capture = new CapturingProvider();
        using var factory = BuildFactory(capture);

        factory.CreateLogger("Any.Category").Log(level, "code {Code}", FakeOtp);

        var line = Assert.Single(capture.Lines);
        Assert.False(line.AllText.Contains(FakeOtp, StringComparison.Ordinal), $"the code leaked at {level}");
    }

    [Theory]
    [MemberData(nameof(OtpValueNames))]
    public void OtpNamedValue_InAScope_IsMasked(string name)
    {
        var capture = new CapturingProvider();
        using var factory = BuildFactory(capture);
        var logger = factory.CreateLogger("Any.Category");

        using (logger.BeginScope(new Dictionary<string, object?> { [name] = FakeOtp, ["TenantId"] = "acme" }.ToList()))
        {
            logger.LogInformation("inside the scope");
        }

        var scope = Assert.Single(capture.Scopes);
        Assert.False(scope.Contains(FakeOtp, StringComparison.Ordinal), $"the {name} scope value leaked");
        Assert.Contains("TenantId=acme", scope);
    }

    private static ILoggerFactory BuildFactory(CapturingProvider capture)
    {
        var services = new ServiceCollection();
        services.AddLogging(l =>
        {
            l.SetMinimumLevel(MelLogLevel.Trace);
            l.AddProvider(capture);
        });
        services.AddCredentialLogRedaction();
        return services.BuildServiceProvider().GetRequiredService<ILoggerFactory>();
    }

    private sealed record CapturedLine(string Message, IReadOnlyList<KeyValuePair<string, object?>> Values)
    {
        public string AllText => Message + " | " + string.Join("; ", Values.Select(v => $"{v.Key}={v.Value}"));
    }

    private sealed class CapturingProvider : ILoggerProvider
    {
        public List<CapturedLine> Lines { get; } = [];
        public List<string> Scopes { get; } = [];

        public ILogger CreateLogger(string categoryName) => new CapturingLogger(this);

        public void Dispose()
        {
        }

        private sealed class CapturingLogger(CapturingProvider owner) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull
            {
                var text = state is IEnumerable<KeyValuePair<string, object?>> values
                    ? string.Join("; ", values.Select(v => $"{v.Key}={v.Value}"))
                    : state.ToString() ?? string.Empty;
                lock (owner.Scopes)
                {
                    owner.Scopes.Add(text);
                }

                return null;
            }

            public bool IsEnabled(MelLogLevel logLevel) => true;

            public void Log<TState>(MelLogLevel logLevel, EventId eventId, TState state, Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                var values = state as IReadOnlyList<KeyValuePair<string, object?>> ?? [];
                lock (owner.Lines)
                {
                    owner.Lines.Add(new CapturedLine(formatter(state, exception), values.ToList()));
                }
            }
        }
    }
}
