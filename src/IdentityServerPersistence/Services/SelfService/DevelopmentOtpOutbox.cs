using System.Globalization;
using System.Text;
using IdentityServerPersistence.Configuration.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace IdentityServerPersistence.Services.SelfService;

/// <summary>
///     Local-development helper that makes a phone OTP visible when no Signal transport is configured (AB#10683,
///     replaces the former <c>LoggingOtpDeliveryChannel</c> stub of AB#5123, which wrote the code into the service log).
/// </summary>
/// <remarks>
///     <para>
///         <b>Invariant:</b> an OTP code never reaches a log line, a metric or a trace, in any environment and at any
///         level. This helper therefore writes the code into a file of a local outbox directory, outside the logging
///         pipeline, and logs only that it did so (tenant and file name, never the code or the destination).
///     </para>
///     <para>
///         It is enabled only when <b>both</b> hold: the host runs in the <c>Development</c> environment, and
///         <see cref="SignalBridgeOptions.DevelopmentOtpOutboxPath" /> is set (explicit opt-in, default off). In any
///         other environment the setting is ignored and the Signal channel fails closed with
///         <see cref="OtpDeliveryUnavailableException" />.
///     </para>
/// </remarks>
public sealed class DevelopmentOtpOutbox
{
    private readonly ILogger<DevelopmentOtpOutbox> _logger;
    private readonly string? _outboxPath;
    private readonly TimeProvider _timeProvider;

    public DevelopmentOtpOutbox(IHostEnvironment environment, IOptions<SignalBridgeOptions> options,
        TimeProvider timeProvider, ILogger<DevelopmentOtpOutbox> logger)
    {
        _logger = logger;
        _timeProvider = timeProvider;
        var configured = options.Value.DevelopmentOtpOutboxPath;
        _outboxPath = environment.IsDevelopment() && !string.IsNullOrWhiteSpace(configured) ? configured : null;
    }

    /// <summary>True only in the Development environment with an explicitly configured outbox path.</summary>
    public bool IsEnabled => _outboxPath != null;

    /// <summary>
    ///     Writes the one-time code into a new file of the outbox directory. Throws
    ///     <see cref="OtpDeliveryUnavailableException" /> when the outbox is not enabled.
    /// </summary>
    public async Task WriteAsync(OtpDeliveryContext context, OtpDeliveryChannelKind kind,
        CancellationToken cancellationToken = default)
    {
        if (_outboxPath == null)
        {
            throw new OtpDeliveryUnavailableException(context.TenantId, kind);
        }

        Directory.CreateDirectory(_outboxPath);
        var now = _timeProvider.GetUtcNow();
        var fileName = string.Create(CultureInfo.InvariantCulture,
            $"otp-{SafeFileNamePart(context.TenantId)}-{now:yyyyMMddTHHmmssfff}-{Guid.NewGuid():N}.txt");
        var content = new StringBuilder()
            .AppendLine("OctoMesh development OTP outbox (AB#10683) - local development only, never a production path.")
            .AppendLine(CultureInfo.InvariantCulture, $"Tenant: {context.TenantId}")
            .AppendLine(CultureInfo.InvariantCulture, $"Channel: {kind}")
            .AppendLine(CultureInfo.InvariantCulture, $"Destination: {MaskDestination(context.Destination)}")
            .AppendLine(CultureInfo.InvariantCulture, $"Valid until (UTC): {now + context.Ttl:o}")
            .AppendLine(CultureInfo.InvariantCulture, $"Code: {context.Code}")
            .ToString();
        await File.WriteAllTextAsync(Path.Combine(_outboxPath, fileName), content, cancellationToken);

        // The code and the destination stay out of the log line; the file name tells the developer where to look.
        _logger.LogWarning(
            "[{TenantId}] AB#10683 development OTP outbox: no {Channel} transport is configured, the one-time code " +
            "was written to the local outbox file {OutboxFile} instead of being sent.",
            context.TenantId, kind, fileName);
    }

    private static string SafeFileNamePart(string value)
    {
        var invalid = Path.GetInvalidFileNameChars();
        var chars = value.Select(c => invalid.Contains(c) || c == '.' ? '_' : c).ToArray();
        return chars.Length == 0 ? "tenant" : new string(chars);
    }

    private static string MaskDestination(string destination)
        => destination.Length <= 4 ? "****" : new string('*', destination.Length - 4) + destination[^4..];
}
