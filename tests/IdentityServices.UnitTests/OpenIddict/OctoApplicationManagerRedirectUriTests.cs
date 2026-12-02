using System.Collections.Immutable;
using FluentAssertions;
using IdentityServerPersistence;
using Meshmakers.Octo.Backend.IdentityServices.OpenIddict;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using OpenIddict.Abstractions;
using OpenIddict.Core;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;
using Shared.TestUtilities.Builders;
using Xunit;

namespace IdentityServices.UnitTests.OpenIddict;

/// <summary>
///     Pins the redirect URI check of the authorize endpoint: loopback redirect URIs stored by dynamic client
///     registration accept any port (RFC 8252 §7.3), every other redirect URI keeps the exact comparison.
/// </summary>
public class OctoApplicationManagerRedirectUriTests
{
    private const string DynamicUri = "http://127.0.0.1:50123/callback";

    private static OctoApplicationManager CreateManager(RtClient client)
    {
        var options = Substitute.For<IOptionsMonitor<OpenIddictCoreOptions>>();
        options.CurrentValue.Returns(new OpenIddictCoreOptions());

        var store = Substitute.For<IOpenIddictApplicationStore<RtClient>>();
        store.GetRedirectUrisAsync(client, Arg.Any<CancellationToken>())
            .Returns(_ => new ValueTask<ImmutableArray<string>>(
                client.RedirectUris.Select(e => e.Uri!).ToImmutableArray()));

        return new OctoApplicationManager(
            Substitute.For<IOpenIddictApplicationCache<RtClient>>(),
            NullLogger<OpenIddictApplicationManager<RtClient>>.Instance,
            options,
            store,
            Substitute.For<IMirrorSecretUsageTelemetry>());
    }

    private static RtClient ClientWith(string uri, string source)
    {
        var client = new RtClientBuilder().WithClientId("octo-dcr-test").Build();
        client.RedirectUris.Add(new RtClientUriEntryRecord { Uri = uri, Source = source });
        return client;
    }

    [Theory]
    [InlineData("http://127.0.0.1:50123/callback")]
    [InlineData("http://127.0.0.1:61999/callback")]
    [InlineData("http://127.0.0.1/callback")]
    public async Task DynamicLoopbackUri_AcceptsAnyPort(string presented)
    {
        var client = ClientWith(DynamicUri, ClientUriSources.Dynamic);

        (await CreateManager(client).ValidateRedirectUriAsync(client, presented, TestContext.Current.CancellationToken))
            .Should().BeTrue();
    }

    [Theory]
    [InlineData("http://127.0.0.1:61999/other")]
    [InlineData("http://127.0.0.1:61999/callback?x=1")]
    [InlineData("http://localhost:61999/callback")]
    [InlineData("http://[::1]:61999/callback")]
    [InlineData("https://127.0.0.1:61999/callback")]
    [InlineData("http://evil.example:50123/callback")]
    [InlineData("http://user@127.0.0.1:61999/callback")]
    public async Task DynamicLoopbackUri_StillRequiresSchemeHostPathAndQuery(string presented)
    {
        var client = ClientWith(DynamicUri, ClientUriSources.Dynamic);

        (await CreateManager(client).ValidateRedirectUriAsync(client, presented, TestContext.Current.CancellationToken))
            .Should().BeFalse();
    }

    [Theory]
    [InlineData(ClientUriSources.Base)]
    [InlineData(ClientUriSources.Api)]
    [InlineData(ClientUriSources.OverlayPrefix + "local-dev")]
    public async Task OtherSources_KeepTheExactComparison(string source)
    {
        var client = ClientWith("http://localhost:4200/auth-callback", source);
        var manager = CreateManager(client);

        (await manager.ValidateRedirectUriAsync(client, "http://localhost:4200/auth-callback",
            TestContext.Current.CancellationToken)).Should().BeTrue();
        (await manager.ValidateRedirectUriAsync(client, "http://localhost:4300/auth-callback",
            TestContext.Current.CancellationToken)).Should().BeFalse();
    }
}
