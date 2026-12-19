using FluentAssertions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace IdentityServices.IntegrationTests.Infrastructure;

/// <summary>
///     AB#10878: a test host reads its Data Protection key ring at start without an error.
/// </summary>
/// <remarks>
///     <see cref="CustomWebApplicationFactory" /> creates the system tenant before the host starts. It used to hold only
///     the System CK model, so every host read the key ring before its own setup imported System.Identity and logged
///     <c>KeyRingProvider[48]</c> with a <c>CkCacheException</c> for <c>System.Identity/DataProtectionKey</c> - about 100
///     errors per suite run, green or red, which hid the real cause of failing runs. Own collection: it builds and
///     disposes its own host, independent of the shared web factory.
/// </remarks>
public class TestHostKeyRingStartTests
{
    [Fact]
    public async Task AStartingHost_ReadsTheKeyRing_WithoutAnError()
    {
        var factory = new CustomWebApplicationFactory();
        var errors = new List<string>();
        string? hostMarker = null;

        void Handler(string entry)
        {
            var marker = hostMarker;
            if (marker != null && entry.Contains(marker, StringComparison.Ordinal))
            {
                lock (errors)
                {
                    errors.Add(entry);
                }
            }
        }

        HostErrorLog.EntryWritten += Handler;
        try
        {
            await factory.InitializeAsync();
            hostMarker = "host=" + factory.SystemDatabaseName;

            // Starts the host (key-ring preload, setup) and uses Data Protection once, which reads the key ring.
            var protector = factory.Services.GetRequiredService<IDataProtectionProvider>()
                .CreateProtector("AB10878.KeyRingStart");
            var payload = Guid.NewGuid().ToString("N");
            protector.Unprotect(protector.Protect(payload)).Should().Be(payload);
        }
        finally
        {
            HostErrorLog.EntryWritten -= Handler;
            await factory.DisposeAsync();
        }

        lock (errors)
        {
            errors.Should().NotContain(e => e.Contains("KeyRingProvider", StringComparison.Ordinal),
                "the system tenant holds System.Identity before the host reads its key ring, as an installed system does");
            errors.Should().NotContain(e => e.Contains("System.Identity/DataProtectionKey", StringComparison.Ordinal));
        }
    }
}
