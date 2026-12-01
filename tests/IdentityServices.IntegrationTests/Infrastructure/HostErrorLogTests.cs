using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace IdentityServices.IntegrationTests.Infrastructure;

/// <summary>
///     The errors of the test hosts reach the standard error stream and the CI error file
///     (<see cref="HostErrorLog" />), also those of a <c>WithWebHostBuilder</c> host, without secrets.
/// </summary>
public class HostErrorLogTests(CustomWebApplicationFactory factory) : IntegrationTestBase(factory)
{
    [Fact]
    public void AnErrorLoggedByTheTestHost_IsWrittenWithHostCategoryAndException()
    {
        var marker = $"marker-{Guid.NewGuid():N}";
        var entries = Collect(marker, () =>
        {
            var logger = Factory.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Test.HostError");
            logger.LogError(new InvalidOperationException("boom " + marker), "request failed {Marker}", marker);
        });

        entries.Should().ContainSingle();
        entries[0].Should().Contain("Error Test.HostError").And.Contain("host=identityintegrationtests")
            .And.Contain("request failed " + marker).And.Contain("InvalidOperationException");
        entries[0].Should().Contain(nameof(AnErrorLoggedByTheTestHost_IsWrittenWithHostCategoryAndException),
            "the entry names the test that was running");
    }

    [Fact]
    public void AnErrorLoggedByADerivedHost_IsWritten()
    {
        var marker = $"marker-{Guid.NewGuid():N}";
        using var derived = Factory.WithWebHostBuilder(_ => { });
        var entries = Collect(marker, () =>
            derived.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Test.Derived").LogCritical("down " + marker));

        entries.Should().ContainSingle().Which.Should().Contain("Critical Test.Derived");
    }

    [Fact]
    public void WarningsAndBelow_AreNotWritten()
    {
        var marker = $"marker-{Guid.NewGuid():N}";
        var entries = Collect(marker, () =>
        {
            var logger = Factory.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Test.Quiet");
            logger.LogWarning("warn " + marker);
            logger.LogInformation("info " + marker);
        });

        entries.Should().BeEmpty("only Error and above is written, so a passing run stays quiet");
    }

    [Theory]
    [InlineData("failed with Authorization: Bearer eyJhbGciOi.payload.sig tail", "eyJhbGciOi")]
    [InlineData("mongodb://admin:hunter2@db:27017/x", "hunter2")]
    [InlineData("password=hunter2 next", "hunter2")]
    [InlineData("{\"client_secret\": \"hunter2\"}", "hunter2")]
    [InlineData("api_key:hunter2;", "hunter2")]
    [InlineData("Authorization: Basic aHVudGVyMjpodW50ZXIy", "aHVudGVyMjpodW50ZXIy")]
    [InlineData("SigningKey=hunter2 end", "hunter2")]
    [InlineData("failed id_token_hint=eyJhbGciOi.eyJzdWIi.c2ln here", "eyJhbGciOi")]
    [InlineData("client_assertion=eyJhbGciOi.eyJzdWIi.c2ln", "eyJhbGciOi")]
    [InlineData("password=\"hunter2 and more\" next", "more")]
    [InlineData("cookie .AspNetCore.Identity=CfDJ8Abc-123_xyz end", "CfDJ8Abc")]
    public void Redact_RemovesCredentials(string text, string secret)
    {
        HostErrorLog.Redact(text).Should().NotContain(secret).And.Contain("[redacted]");
    }

    [Fact]
    public void AnExceptionWhoseToStringThrows_DoesNotReachTheCaller()
    {
        var marker = $"marker-{Guid.NewGuid():N}";
        var entries = Collect(marker, () =>
        {
            var logger = Factory.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Test.Throwing");
            logger.LogError(new ThrowingToStringException(), "failed " + marker);
        });

        entries.Should().BeEmpty("the entry is dropped, the logging call must not throw");
    }

    private sealed class ThrowingToStringException : Exception
    {
        public override string ToString() => throw new InvalidOperationException("ToString failed");
    }

    [Fact]
    public void Format_CutsLongEntries_AndKeepsOrdinaryText()
    {
        var entry = HostErrorLog.Format(DateTimeOffset.Now, "h", null, "Cat", new EventId(7), LogLevel.Error,
            new string('x', HostErrorLog.MaxEntryLength * 2), null);

        entry.Length.Should().BeLessThan(HostErrorLog.MaxEntryLength + 20);
        entry.Should().EndWith("...[cut]");
        HostErrorLog.Format(DateTimeOffset.Now, "h", "T", "Cat", new EventId(7), LogLevel.Error, "plain text", null)
            .Should().Contain("Error Cat[7] host=h test=T").And.Contain("plain text");
    }

    private static List<string> Collect(string marker, Action action)
    {
        var entries = new List<string>();
        void Handler(string entry)
        {
            if (entry.Contains(marker, StringComparison.Ordinal))
            {
                lock (entries)
                {
                    entries.Add(entry);
                }
            }
        }

        HostErrorLog.EntryWritten += Handler;
        HostErrorLog.Quiet.Value = true;
        try
        {
            action();
        }
        finally
        {
            HostErrorLog.Quiet.Value = false;
            HostErrorLog.EntryWritten -= Handler;
        }

        lock (entries)
        {
            return [.. entries];
        }
    }
}
