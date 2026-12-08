namespace IdentityServerPersistence.Services.SelfService;

/// <summary>
///     Thrown by an <see cref="IOtpDeliveryChannel" /> when no transport exists to deliver the one-time code for the
///     tenant (AB#10683): for the phone modality, no Registered tenant <c>SignalChannel</c>, no
///     <c>SignalBridge:ApiUrl</c> fallback and no enabled <see cref="DevelopmentOtpOutbox" />. The OTP send fails
///     closed; the code is never written anywhere instead.
/// </summary>
/// <remarks>
///     The message names the tenant and the modality only, never the code or the destination, because exception
///     messages end up in log lines and traces.
/// </remarks>
public sealed class OtpDeliveryUnavailableException : InvalidOperationException
{
    public OtpDeliveryUnavailableException(string tenantId, OtpDeliveryChannelKind kind)
        : base($"No {kind} OTP delivery channel is configured for tenant '{tenantId}': register a {kind} channel " +
               "for the tenant. The one-time code was not sent.")
    {
        TenantId = tenantId;
        Kind = kind;
    }

    /// <summary>The tenant the code was meant for.</summary>
    public string TenantId { get; }

    /// <summary>The delivery modality that has no transport.</summary>
    public OtpDeliveryChannelKind Kind { get; }
}
