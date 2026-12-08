using System.Net;
using System.Text.Json;
using FluentAssertions;
using IdentityServerPersistence.Configuration.Options;
using IdentityServerPersistence.Services.SelfService;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NSubstitute;
using Xunit;

namespace IdentityServerPersistence.UnitTests.Services.SelfService;

/// <summary>
///     Pins the AB#5134 Signal OTP transport and its AB#5154 per-tenant sender resolution chain:
///     a Registered tenant <c>SignalChannel</c> wins over the env-bound
///     <see cref="SignalBridgeOptions" />; without one the options fallback keeps its unchanged
///     semantics (POST of the signal-cli-rest-api <c>/v2/send</c> contract
///     ({ number, recipients, message }) to <c>{ApiUrl}/v2/send</c>, THROW on a non-success bridge
///     response so the OTP service never tells the user a code was sent when it was not); and with
///     neither source the send fails closed (AB#10683) unless the Development environment opted into the
///     <see cref="DevelopmentOtpOutbox" />. No path writes the code or the destination into a log line.
/// </summary>
public sealed class SignalRestOtpDeliveryChannelTests : IDisposable
{
    private const string ApiUrl = "http://localhost:8080";
    private const string Sender = "+4366012345678";
    private const string TenantApiUrl = "http://signal-bridge.octo:8080";
    private const string TenantSender = "+436770000001";
    private const string Destination = "+436609876543";
    private const string Code = "123456";

    private readonly ITenantSignalChannelResolver _tenantChannelResolver =
        Substitute.For<ITenantSignalChannelResolver>();

    private readonly RecordingLogger<SignalRestOtpDeliveryChannel> _channelLogger = new();
    private readonly RecordingLogger<DevelopmentOtpOutbox> _outboxLogger = new();

    private readonly string _outboxPath =
        Path.Combine(Path.GetTempPath(), "ab10683-otp-outbox-tests", Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_outboxPath))
        {
            Directory.Delete(_outboxPath, recursive: true);
        }
    }

    private static OtpDeliveryContext Context() =>
        new("acme", Destination, Code, TimeSpan.FromMinutes(5), "alice");

    private SignalRestOtpDeliveryChannel CreateChannel(
        CapturingHandler handler, string? apiUrl = ApiUrl, string? number = Sender,
        string environment = "Production", string? outboxPath = null)
    {
        var options = Options.Create(new SignalBridgeOptions
        {
            ApiUrl = apiUrl,
            Number = number,
            TimeoutSeconds = 30,
            DevelopmentOtpOutboxPath = outboxPath
        });
        var hostEnvironment = Substitute.For<IHostEnvironment>();
        hostEnvironment.EnvironmentName.Returns(environment);
        return new SignalRestOtpDeliveryChannel(
            new SingleClientHttpClientFactory(handler),
            options,
            _tenantChannelResolver,
            new DevelopmentOtpOutbox(hostEnvironment, options, TimeProvider.System, _outboxLogger),
            _channelLogger);
    }

    private void GivenTenantChannel(TenantSignalBridgeEndpoint? endpoint)
    {
        _tenantChannelResolver
            .ResolveRegisteredChannelAsync("acme", Arg.Any<CancellationToken>())
            .Returns(endpoint);
    }

    /// <summary>The invariant: neither the code nor the destination is in any recorded log line or value.</summary>
    private void AssertNoCodeOrDestinationLogged()
    {
        foreach (var entry in _channelLogger.Entries.Concat(_outboxLogger.Entries))
        {
            entry.AllText.Should().NotContain(Code, "the one-time code must never reach a log line");
            entry.AllText.Should().NotContain(Destination, "the phone number must not reach a log line");
        }
    }

    [Fact]
    public async Task DeliverAsync_posts_v2_send_with_bridge_contract()
    {
        GivenTenantChannel(null);
        var handler = new CapturingHandler(HttpStatusCode.Created);
        var channel = CreateChannel(handler);

        await channel.DeliverAsync(Context(), TestContext.Current.CancellationToken);

        handler.Request.Should().NotBeNull();
        handler.Request!.Method.Should().Be(HttpMethod.Post);
        handler.Request.RequestUri!.ToString().Should().Be($"{ApiUrl}/v2/send");

        using var doc = JsonDocument.Parse(handler.Body!);
        var root = doc.RootElement;
        root.GetProperty("number").GetString().Should().Be(Sender);
        var recipients = root.GetProperty("recipients").EnumerateArray().Select(e => e.GetString()).ToArray();
        recipients.Should().ContainSingle().Which.Should().Be(Destination);
        root.GetProperty("message").GetString().Should().Contain(Code);
        AssertNoCodeOrDestinationLogged();
    }

    [Fact]
    public async Task DeliverAsync_uses_registered_tenant_channel_over_options()
    {
        // AB#5154: the tenant's Studio-activated SignalChannel wins over the env-bound options —
        // both the sender number and the bridge URL come from the tenant entity.
        GivenTenantChannel(new TenantSignalBridgeEndpoint(TenantApiUrl, TenantSender));
        var handler = new CapturingHandler(HttpStatusCode.Created);
        var channel = CreateChannel(handler);

        await channel.DeliverAsync(Context(), TestContext.Current.CancellationToken);

        handler.Request!.RequestUri!.ToString().Should().Be($"{TenantApiUrl}/v2/send");
        using var doc = JsonDocument.Parse(handler.Body!);
        doc.RootElement.GetProperty("number").GetString().Should().Be(TenantSender);
        _channelLogger.Entries.Should().NotBeEmpty();
        AssertNoCodeOrDestinationLogged();
    }

    [Fact]
    public async Task DeliverAsync_falls_back_to_options_when_no_registered_tenant_channel()
    {
        // A channel present but not Registered resolves to null (resolver contract) — the send
        // falls through to the unchanged SignalBridgeOptions semantics.
        GivenTenantChannel(null);
        var handler = new CapturingHandler(HttpStatusCode.Created);
        var channel = CreateChannel(handler);

        await channel.DeliverAsync(Context(), TestContext.Current.CancellationToken);

        handler.Request!.RequestUri!.ToString().Should().Be($"{ApiUrl}/v2/send");
        using var doc = JsonDocument.Parse(handler.Body!);
        doc.RootElement.GetProperty("number").GetString().Should().Be(Sender);
    }

    [Fact]
    public async Task A1_production_without_any_sender_fails_closed_and_logs_no_code()
    {
        // AB#10683 A1: the shared-cluster case — no registered tenant channel, no SignalBridge:ApiUrl,
        // Production environment. The send fails with the dedicated error; the log names tenant and
        // channel only.
        GivenTenantChannel(null);
        var handler = new CapturingHandler(HttpStatusCode.Created);
        var channel = CreateChannel(handler, apiUrl: null, number: null);

        var act = () => channel.DeliverAsync(Context(), TestContext.Current.CancellationToken);

        var thrown = (await act.Should().ThrowAsync<OtpDeliveryUnavailableException>()).Which;
        thrown.TenantId.Should().Be("acme");
        thrown.Kind.Should().Be(OtpDeliveryChannelKind.Signal);
        thrown.Message.Should().NotContain(Code).And.NotContain(Destination);
        handler.Request.Should().BeNull("no bridge request must be sent when nothing is configured");
        _channelLogger.Entries.Should().ContainSingle(e => e.Level == LogLevel.Warning && e.Message.Contains("not sent"));
        AssertNoCodeOrDestinationLogged();
        Directory.Exists(_outboxPath).Should().BeFalse();
    }

    [Fact]
    public async Task A2_development_without_the_opt_in_fails_closed_and_logs_no_code()
    {
        // AB#10683 A2: Development alone enables nothing; the outbox is opt-in, default off.
        GivenTenantChannel(null);
        var handler = new CapturingHandler(HttpStatusCode.Created);
        var channel = CreateChannel(handler, apiUrl: null, number: null, environment: "Development");

        var act = () => channel.DeliverAsync(Context(), TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<OtpDeliveryUnavailableException>();
        AssertNoCodeOrDestinationLogged();
        Directory.Exists(_outboxPath).Should().BeFalse();
    }

    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    [InlineData("Development-like")]
    public async Task A3_outbox_opt_in_outside_development_is_ignored(string environment)
    {
        // AB#10683 A3: a configured outbox path on a non-Development host never turns into a delivery.
        GivenTenantChannel(null);
        var handler = new CapturingHandler(HttpStatusCode.Created);
        var channel = CreateChannel(handler, apiUrl: null, number: null, environment: environment,
            outboxPath: _outboxPath);

        var act = () => channel.DeliverAsync(Context(), TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<OtpDeliveryUnavailableException>();
        Directory.Exists(_outboxPath).Should().BeFalse("the outbox must stay off outside Development");
        AssertNoCodeOrDestinationLogged();
    }

    [Fact]
    public async Task A4_development_with_the_opt_in_writes_the_code_to_the_outbox_file_only()
    {
        // AB#10683 A4: the local helper — the code lands in a file of the outbox, never in a log line.
        GivenTenantChannel(null);
        var handler = new CapturingHandler(HttpStatusCode.Created);
        var channel = CreateChannel(handler, apiUrl: null, number: null, environment: "Development",
            outboxPath: _outboxPath);

        await channel.DeliverAsync(Context(), TestContext.Current.CancellationToken);

        handler.Request.Should().BeNull();
        var file = Directory.GetFiles(_outboxPath).Should().ContainSingle().Which;
        var content = await File.ReadAllTextAsync(file, TestContext.Current.CancellationToken);
        content.Should().Contain($"Code: {Code}");
        content.Should().NotContain(Destination, "the outbox file masks the phone number");
        _outboxLogger.Entries.Should().ContainSingle(e => e.Level == LogLevel.Warning);
        AssertNoCodeOrDestinationLogged();
    }

    [Fact]
    public async Task DeliverAsync_throws_on_non_success_response()
    {
        GivenTenantChannel(null);
        var handler = new CapturingHandler(HttpStatusCode.BadGateway, "bridge down");
        var channel = CreateChannel(handler);

        var act = () => channel.DeliverAsync(Context(), TestContext.Current.CancellationToken);

        (await act.Should().ThrowAsync<InvalidOperationException>())
            .Which.Message.Should().Contain("502");
    }

    [Fact]
    public async Task Bridge_error_echoing_the_request_does_not_carry_the_code_into_the_exception()
    {
        // AB#10683: exception messages end up in log lines and traces.
        GivenTenantChannel(null);
        var handler = new CapturingHandler(HttpStatusCode.BadRequest,
            $"bad request: recipient {Destination}, message 'code is {Code}'");
        var channel = CreateChannel(handler);

        var act = () => channel.DeliverAsync(Context(), TestContext.Current.CancellationToken);

        var thrown = (await act.Should().ThrowAsync<InvalidOperationException>()).Which;
        thrown.Message.Should().Contain("400").And.NotContain(Code).And.NotContain(Destination);
        AssertNoCodeOrDestinationLogged();
    }

    [Fact]
    public async Task DeliverAsync_throws_when_fallback_sender_number_missing()
    {
        GivenTenantChannel(null);
        var handler = new CapturingHandler(HttpStatusCode.OK);
        var channel = CreateChannel(handler, number: null);

        var act = () => channel.DeliverAsync(Context(), TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<InvalidOperationException>();
        handler.Request.Should().BeNull("no request must be sent when the bridge is misconfigured");
    }

    /// <summary>Captures the single outbound request and returns a canned response.</summary>
    private sealed class CapturingHandler(HttpStatusCode statusCode, string responseBody = "")
        : HttpMessageHandler
    {
        public HttpRequestMessage? Request { get; private set; }
        public string? Body { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Request = request;
            Body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            return new HttpResponseMessage(statusCode) { Content = new StringContent(responseBody) };
        }
    }

    /// <summary>Minimal <see cref="IHttpClientFactory" /> handing back a client over the fake handler.</summary>
    private sealed class SingleClientHttpClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    /// <summary>A recorded log line: level, formatted message and every structured value.</summary>
    private sealed record LogEntry(LogLevel Level, string Message, string Values)
    {
        public string AllText => Message + " | " + Values;
    }

    /// <summary>Records every log line at every level (formatted message and structured values).</summary>
    private sealed class RecordingLogger<T> : ILogger<T>
    {
        public List<LogEntry> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            var values = state is IEnumerable<KeyValuePair<string, object?>> pairs
                ? string.Join("; ", pairs.Select(p => $"{p.Key}={p.Value}"))
                : string.Empty;
            Entries.Add(new LogEntry(logLevel, formatter(state, exception), values));
        }
    }
}
