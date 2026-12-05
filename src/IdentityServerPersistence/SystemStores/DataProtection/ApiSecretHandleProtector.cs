using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;

namespace IdentityServerPersistence.SystemStores.DataProtection;

/// <summary>The owner kinds of a client or API resource secret, as bound into an <see cref="ApiSecretHandleProtector" /> handle.</summary>
public enum ApiSecretOwnerKind
{
    /// <summary>A secret of an OAuth client (<c>Client.Secrets</c>).</summary>
    Client,

    /// <summary>A secret of an API resource (<c>ApiResource.Secrets</c>).</summary>
    ApiResource
}

/// <summary>
///     The opaque handle that names one stored client or API resource secret towards callers, instead of the stored value.
/// </summary>
/// <remarks>
///     <para>
///         Invariant: no stored secret value, and nothing a caller could compute from a guessed clear text, leaves the
///         service. The stored value is an unsalted SHA-256 of the secret, so it and every function of it alone would let
///         a caller test guesses offline. A handle is therefore authenticated encryption under the identity service's Data
///         Protection key ring (shared by every pod through the system tenant): only this service can read or forge one.
///     </para>
///     <para>
///         A handle binds the tenant, the owner kind, the owner's runtime id and a fingerprint of the secret, and expires
///         after <see cref="Lifetime" />. Resolving it in another tenant, for another owner or kind, after its expiry, or
///         when it was altered yields no match; the caller cannot tell those cases apart (no oracle). A handle is not
///         stable: every listing issues new ones; list again to act on a secret.
///     </para>
/// </remarks>
public sealed class ApiSecretHandleProtector
{
    /// <summary>The prefix of every handle; a value without it is no handle.</summary>
    public const string Prefix = "osh1.";

    /// <summary>The Data Protection purpose of the handles (a new version gets a new purpose).</summary>
    public const string Purpose = "Octo.Identity.ApiSecretHandle.v1";

    /// <summary>How long a handle can be used after it was issued.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(1);

    private static readonly byte[] FingerprintLabel = Encoding.UTF8.GetBytes("octo-api-secret-handle-fingerprint:");

    private readonly ITimeLimitedDataProtector _protector;
    private readonly TimeProvider _timeProvider;

    /// <param name="dataProtectionProvider">The Data Protection provider of the identity service (shared key ring)</param>
    /// <param name="timeProvider">Clock of the expiry</param>
    public ApiSecretHandleProtector(IDataProtectionProvider dataProtectionProvider, TimeProvider timeProvider)
    {
        _protector = dataProtectionProvider.CreateProtector(Purpose).ToTimeLimitedDataProtector();
        _timeProvider = timeProvider;
    }

    /// <summary>Whether the value has the form of a handle (it says nothing about its validity).</summary>
    public static bool IsHandle(string? value) =>
        value != null && value.StartsWith(Prefix, StringComparison.Ordinal);

    /// <summary>Issues a handle for the secret with the stored value <paramref name="storedValue" /> of the owner.</summary>
    public string Protect(string tenantId, ApiSecretOwnerKind ownerKind, string ownerRtId, string storedValue)
    {
        ArgumentException.ThrowIfNullOrEmpty(tenantId);
        ArgumentException.ThrowIfNullOrEmpty(ownerRtId);
        ArgumentException.ThrowIfNullOrEmpty(storedValue);

        var payload = new HandlePayload
        {
            TenantId = NormalizeTenant(tenantId),
            OwnerKind = ownerKind,
            OwnerRtId = ownerRtId,
            Fingerprint = Convert.ToBase64String(Fingerprint(storedValue))
        };
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(payload);
        var protectedBytes = _protector.Protect(plaintext, _timeProvider.GetUtcNow().Add(Lifetime));
        return Prefix + Base64UrlEncode(protectedBytes);
    }

    /// <summary>
    ///     Whether <paramref name="handle" /> names the secret with the stored value <paramref name="storedValue" /> of the
    ///     given owner in the given tenant. Any invalid, expired, altered or foreign handle is <c>false</c>; nothing throws.
    /// </summary>
    public bool Matches(string? handle, string tenantId, ApiSecretOwnerKind ownerKind, string ownerRtId,
        string? storedValue)
    {
        if (string.IsNullOrEmpty(storedValue) || !TryRead(handle, tenantId, ownerKind, ownerRtId, out var fingerprint))
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(fingerprint, Fingerprint(storedValue));
    }

    private bool TryRead(string? handle, string tenantId, ApiSecretOwnerKind ownerKind, string ownerRtId,
        out byte[] fingerprint)
    {
        fingerprint = [];
        if (!IsHandle(handle) || string.IsNullOrEmpty(tenantId) || string.IsNullOrEmpty(ownerRtId))
        {
            return false;
        }

        HandlePayload? payload;
        try
        {
            var protectedBytes = Base64UrlDecode(handle!.AsSpan(Prefix.Length));
            if (protectedBytes == null)
            {
                return false;
            }

            var plaintext = _protector.Unprotect(protectedBytes, out var expiration);
            if (expiration < _timeProvider.GetUtcNow())
            {
                return false;
            }

            payload = JsonSerializer.Deserialize<HandlePayload>(plaintext);
        }
        catch (CryptographicException)
        {
            // Altered, foreign key ring, or expired (the time-limited protector checks the system clock itself).
            return false;
        }
        catch (JsonException)
        {
            return false;
        }

        if (payload == null || payload.Fingerprint == null ||
            !string.Equals(payload.TenantId, NormalizeTenant(tenantId), StringComparison.Ordinal) ||
            payload.OwnerKind != ownerKind ||
            !string.Equals(payload.OwnerRtId, ownerRtId, StringComparison.Ordinal))
        {
            return false;
        }

        try
        {
            fingerprint = Convert.FromBase64String(payload.Fingerprint);
        }
        catch (FormatException)
        {
            return false;
        }

        return true;
    }

    /// <summary>
    ///     The fingerprint bound into the handle. It never leaves the service in clear: it is part of the encrypted payload
    ///     only, so its being a function of the stored value gives a caller nothing.
    /// </summary>
    private static byte[] Fingerprint(string storedValue)
    {
        var value = Encoding.UTF8.GetBytes(storedValue);
        var input = new byte[FingerprintLabel.Length + value.Length];
        FingerprintLabel.CopyTo(input, 0);
        value.CopyTo(input, FingerprintLabel.Length);
        return SHA256.HashData(input);
    }

    private static string NormalizeTenant(string tenantId) => tenantId.ToLowerInvariant();

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[]? Base64UrlDecode(ReadOnlySpan<char> value)
    {
        if (value.IsEmpty)
        {
            return null;
        }

        var text = value.ToString().Replace('-', '+').Replace('_', '/');
        text = (text.Length % 4) switch
        {
            2 => text + "==",
            3 => text + "=",
            0 => text,
            _ => null!
        };
        if (text == null)
        {
            return null;
        }

        try
        {
            return Convert.FromBase64String(text);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private sealed class HandlePayload
    {
        [JsonPropertyName("t")] public string? TenantId { get; set; }

        [JsonPropertyName("k")] public ApiSecretOwnerKind OwnerKind { get; set; }

        [JsonPropertyName("o")] public string? OwnerRtId { get; set; }

        [JsonPropertyName("f")] public string? Fingerprint { get; set; }
    }
}
