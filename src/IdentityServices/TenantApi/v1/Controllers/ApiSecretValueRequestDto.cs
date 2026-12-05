namespace Meshmakers.Octo.Backend.IdentityServices.TenantApi.v1.Controllers;

/// <summary>
///     Request body that names one stored client or API resource secret, for
///     <c>POST apiSecrets/{client|apiResource}/{id}/delete</c> and <c>.../lookup</c>. It travels in the body because a URL
///     path ends up in request logs, traces (<c>url.path</c>) and proxy access logs.
/// </summary>
/// <remarks>
///     <para>
///         <see cref="Handle" /> is the way to name a secret: the opaque handle the list endpoints return. Deprecated, for
///         one release: <see cref="ValueEncrypted" /> with the stored value or the clear text of the secret (the list
///         endpoints no longer return the stored value). <see cref="ValueEncrypted" /> also accepts a handle.
///     </para>
///     <para>
///         A class with its own <see cref="ToString" />: ASP.NET Core writes the action arguments with <c>ToString()</c>
///         into its TRACE log, so the text never carries a handle or a value.
///     </para>
/// </remarks>
public sealed class ApiSecretValueRequestDto
{
    /// <summary>The opaque handle of the secret, as returned by the list endpoints.</summary>
    public string? Handle { get; set; }

    /// <summary>Deprecated: the stored value or the clear text of the secret.</summary>
    public string? ValueEncrypted { get; set; }

    /// <summary>The handle if given, else the deprecated value; <c>null</c> when neither is set.</summary>
    internal string? Reference =>
        !string.IsNullOrWhiteSpace(Handle) ? Handle : string.IsNullOrWhiteSpace(ValueEncrypted) ? null : ValueEncrypted;

    /// <summary>Never carries the handle or the value.</summary>
    public override string ToString() => nameof(ApiSecretValueRequestDto);
}

/// <summary>
///     Request body of <c>PUT apiSecrets/{client|apiResource}/{id}</c>: names the secret like
///     <see cref="ApiSecretValueRequestDto" /> and carries the new description and expiration date.
/// </summary>
public sealed class ApiSecretUpdateRequestDto
{
    /// <summary>The opaque handle of the secret, as returned by the list endpoints.</summary>
    public string? Handle { get; set; }

    /// <summary>Deprecated: the stored value or the clear text of the secret.</summary>
    public string? ValueEncrypted { get; set; }

    /// <summary>The new description; omitted clears it.</summary>
    public string? Description { get; set; }

    /// <summary>The new expiration date; omitted clears it.</summary>
    public DateTime? ExpirationDate { get; set; }

    /// <summary>The handle if given, else the deprecated value; <c>null</c> when neither is set.</summary>
    internal string? Reference =>
        !string.IsNullOrWhiteSpace(Handle) ? Handle : string.IsNullOrWhiteSpace(ValueEncrypted) ? null : ValueEncrypted;

    /// <summary>Never carries the handle or the value.</summary>
    public override string ToString() => nameof(ApiSecretUpdateRequestDto);
}

/// <summary>
///     One secret of a client or API resource as the read endpoints return it: metadata and an opaque handle, never the
///     stored value.
/// </summary>
public sealed class ApiSecretInfoDto
{
    /// <summary>
    ///     Opaque handle that names this secret in lookup, update and delete (and in the <c>secretValue</c> parameter of the
    ///     <c>RemoveSecret</c> / <c>UpdateSecret</c> methods). Bound to the tenant and the owner, valid for one hour; list
    ///     again for a new one.
    /// </summary>
    public string Handle { get; set; } = string.Empty;

    /// <summary>The secret type (for example <c>SharedSecret</c>).</summary>
    public string? Type { get; set; }

    /// <summary>Expiration date of the secret.</summary>
    public DateTime? ExpirationDate { get; set; }

    /// <summary>Description of the secret.</summary>
    public string? Description { get; set; }

    /// <summary>Never carries the handle.</summary>
    public override string ToString() => nameof(ApiSecretInfoDto);
}

/// <summary>
///     The answer of a secret create: the clear text, shown exactly once, and the handle of the new secret. Never the
///     stored value.
/// </summary>
public sealed class ApiSecretCreatedDto
{
    /// <summary>The clear text of the new secret; it cannot be read again.</summary>
    public string ValueClearText { get; set; } = string.Empty;

    /// <summary>The handle of the new secret (see <see cref="ApiSecretInfoDto.Handle" />).</summary>
    public string Handle { get; set; } = string.Empty;

    /// <summary>Expiration date of the secret.</summary>
    public DateTime? ExpirationDate { get; set; }

    /// <summary>Description of the secret.</summary>
    public string? Description { get; set; }

    /// <summary>Never carries the clear text or the handle.</summary>
    public override string ToString() => nameof(ApiSecretCreatedDto);
}
