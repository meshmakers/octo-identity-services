using IdentityServerPersistence.Configuration.Options;
using Meshmakers.Octo.Backend.IdentityServices.Configuration;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NSubstitute;
using Xunit;
using MelLogLevel = Microsoft.Extensions.Logging.LogLevel;

namespace IdentityServices.UnitTests.Configuration;

/// <summary>
///     The bearer message handler of identity's own API logs whether an Authorization header is present and its scheme
///     name, never any part of a credential header value, at any level.
/// </summary>
public class ConfigureJwtBearerOptionsLoggingTests
{
    private const string FakeBearerCredential = "fake-token-not-a-secret-0123456789";
    private const string FakeBasicCredential = "ZmFrZTpmYWtl";
    private const string FakeRawCredential = "fakeRawCredentialWithoutScheme";
    private const string FakeProxyCredential = "fake-proxy-credential-value";
    private const string FakeCookieValue = "fake-session-cookie-value";
    private const string FakeApiKey = "fake-api-key-value";
    private const string FakeTokenSchemeCredential = "fake-token-scheme-credential-value";
    private const string FakeFirstWordCredential = "fakeFirstWordCredential";

    public static TheoryData<string, string> AuthorizationHeaders => new()
    {
        { "Bearer " + FakeBearerCredential, FakeBearerCredential },
        { "Basic " + FakeBasicCredential, FakeBasicCredential },
        { "bearer " + FakeBearerCredential, FakeBearerCredential },
        { FakeRawCredential, FakeRawCredential },
        { "Token " + FakeTokenSchemeCredential, FakeTokenSchemeCredential },
        { FakeFirstWordCredential + " rest", FakeFirstWordCredential }
    };

    [Theory]
    [MemberData(nameof(AuthorizationHeaders))]
    public async Task AuthorizationHeaderValue_NeverReachesTheLog(string headerValue, string credential)
    {
        var capturedLog = await RunMessageReceivedAsync(headers => headers.Authorization = headerValue);

        var credentialStart = credential[..4];
        Assert.DoesNotContain(capturedLog.MessagesWithValues, line => line.Contains(credentialStart, StringComparison.Ordinal));
    }

    [Fact]
    public async Task OtherCredentialHeaders_NeverReachTheLog()
    {
        var capturedLog = await RunMessageReceivedAsync(headers =>
        {
            headers.Authorization = "Bearer " + FakeBearerCredential;
            headers.ProxyAuthorization = "Basic " + FakeProxyCredential;
            headers.Cookie = "session=" + FakeCookieValue;
            headers["X-Api-Key"] = FakeApiKey;
        });

        string[] credentials = [FakeBearerCredential, FakeProxyCredential, FakeCookieValue, FakeApiKey];
        foreach (var credential in credentials)
        {
            var credentialStart = credential[..4];
            Assert.DoesNotContain(capturedLog.MessagesWithValues,
                line => line.Contains(credentialStart, StringComparison.Ordinal));
        }
    }

    [Theory]
    [InlineData("Bearer " + FakeBearerCredential, "Bearer")]
    [InlineData("bearer " + FakeBearerCredential, "Bearer")]
    [InlineData("Basic " + FakeBasicCredential, "Basic")]
    [InlineData(FakeRawCredential, "unrecognized")]
    [InlineData("Token " + FakeTokenSchemeCredential, "unrecognized")]
    [InlineData(FakeFirstWordCredential + " rest", "unrecognized")]
    public async Task PresentHeader_LogsPresenceAndSchemeName(string headerValue, string expectedScheme)
    {
        var capturedLog = await RunMessageReceivedAsync(headers => headers.Authorization = headerValue);

        var line = Assert.Single(capturedLog.Messages);
        Assert.Equal($"JWT OnMessageReceived - Authorization header present: True, scheme: {expectedScheme}", line);
    }

    [Fact]
    public async Task MissingHeader_LogsAbsenceWithoutScheme()
    {
        var capturedLog = await RunMessageReceivedAsync(_ => { });

        var line = Assert.Single(capturedLog.Messages);
        Assert.Equal("JWT OnMessageReceived - Authorization header present: False, scheme: none", line);
    }

    private static async Task<CapturingLoggerProvider> RunMessageReceivedAsync(Action<IHeaderDictionary> setHeaders)
    {
        var capturingProvider = new CapturingLoggerProvider();
        var services = new ServiceCollection();
        services.AddLogging(logging =>
        {
            logging.SetMinimumLevel(MelLogLevel.Trace);
            logging.AddProvider(capturingProvider);
        });

        var httpContext = new DefaultHttpContext { RequestServices = services.BuildServiceProvider() };
        setHeaders(httpContext.Request.Headers);

        var bearerOptions = BuildConfiguredBearerOptions();
        var scheme = new AuthenticationScheme(JwtBearerDefaults.AuthenticationScheme, null, typeof(JwtBearerHandler));
        var messageReceivedContext = new MessageReceivedContext(httpContext, scheme, bearerOptions);

        await bearerOptions.Events.MessageReceived(messageReceivedContext);
        return capturingProvider;
    }

    private static JwtBearerOptions BuildConfiguredBearerOptions()
    {
        var identityOptions = Options.Create(new OctoIdentityServicesOptions { AuthorityUrl = "https://identity.test" });
        var environment = Substitute.For<IWebHostEnvironment>();
        environment.EnvironmentName.Returns(Environments.Production);

        var bearerOptions = new JwtBearerOptions();
        new ConfigureJwtBearerOptions(identityOptions, environment).Configure(bearerOptions);
        return bearerOptions;
    }

    private sealed class CapturingLoggerProvider : ILoggerProvider
    {
        public List<string> Messages { get; } = [];

        public List<string> MessagesWithValues { get; } = [];

        public ILogger CreateLogger(string categoryName) => new CapturingLogger(this);

        public void Dispose()
        {
        }

        private sealed class CapturingLogger(CapturingLoggerProvider owner) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(MelLogLevel logLevel) => true;

            public void Log<TState>(MelLogLevel logLevel, EventId eventId, TState state, Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                var structuredValues = state as IEnumerable<KeyValuePair<string, object?>> ?? [];
                var renderedValues = string.Join("; ", structuredValues.Select(pair => $"{pair.Key}={pair.Value}"));
                var message = formatter(state, exception);
                lock (owner.Messages)
                {
                    owner.Messages.Add(message);
                    owner.MessagesWithValues.Add(message + " | " + renderedValues);
                }
            }
        }
    }
}
