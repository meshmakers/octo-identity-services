using System.Security.Claims;
using IdentityServerPersistence.Services;
using Meshmakers.Common.Shared;
using Meshmakers.Octo.ConstructionKit.Contracts;
using Meshmakers.Octo.Runtime.Contracts;
using Meshmakers.Octo.Runtime.Contracts.MongoDb.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories;
using Meshmakers.Octo.Runtime.Contracts.Repositories.Query;
using Meshmakers.Octo.Runtime.Contracts.RepositoryEntities;
using Meshmakers.Octo.Services.Infrastructure.Services;
using Microsoft.AspNetCore.Identity;
using Persistence.IdentityCkModel.Generated.System.Identity.v3;

namespace IdentityServerPersistence.SystemStores;

public sealed class OctoRoleStore(
    IMultiTenancyResolverService multiTenancyResolverService,
    IdentityErrorDescriber? describer)
    :
        IQueryableRoleStore<RtRole>,
        IRoleClaimStore<RtRole>
{
    private ITenantRepository TenantRepository => multiTenancyResolverService.GetTenantRepository();
    private bool _disposed;

    public IdentityErrorDescriber ErrorDescriber { get; } = describer ?? new IdentityErrorDescriber();

    public async Task<IdentityResult> CreateAsync(RtRole role, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfDisposed();
        ArgumentValidation.Validate(nameof(role), role);

        using var session = await TenantRepository.GetSessionAsync().ConfigureAwait(false);
        session.StartTransaction();

        await TenantRepository.InsertOneRtEntityAsync(session, role).ConfigureAwait(false);

        await session.CommitTransactionAsync();

        return IdentityResult.Success;
    }

    public async Task<IdentityResult> UpdateAsync(RtRole role, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfDisposed();

        using var session = await TenantRepository.GetSessionAsync().ConfigureAwait(false);
        session.StartTransaction();

        try
        {
            await TenantRepository.ReplaceOneRtEntityByIdAsync(session, role.RtId, role).ConfigureAwait(false);
            await session.CommitTransactionAsync();
            return IdentityResult.Success;
        }
        catch (PersistenceException)
        {
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }
    }

    public async Task<IdentityResult> DeleteAsync(RtRole role, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfDisposed();
        ArgumentValidation.Validate(nameof(role), role);

        using var session = await TenantRepository.GetSessionAsync().ConfigureAwait(false);
        session.StartTransaction();

        try
        {
            await TenantRepository.DeleteOneRtEntityByRtIdAsync<RtRole>(session, role.RtId, DeleteOptions.Erase).ConfigureAwait(false);
            await session.CommitTransactionAsync().ConfigureAwait(false);
            return IdentityResult.Success;
        }
        catch (PersistenceException)
        {
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }
    }

    public Task<string> GetRoleIdAsync(RtRole role, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfDisposed();
        return role != null ? Task.FromResult(ConvertIdToString(role.RtId)) : throw new ArgumentNullException(nameof(role));
    }

    public Task<string?> GetRoleNameAsync(RtRole role, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfDisposed();
        return role != null ? Task.FromResult<string?>(role.Name) : throw new ArgumentNullException(nameof(role));
    }

    public Task SetRoleNameAsync(RtRole role, string? roleName, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfDisposed();
        ArgumentValidation.Validate(nameof(role), role);

        if (!string.IsNullOrWhiteSpace(roleName))
        {
            role.Name = roleName;
        }

        return Task.CompletedTask;
    }

    public Task<string?> GetNormalizedRoleNameAsync(RtRole role, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfDisposed();
        return role != null ? Task.FromResult<string?>(role.NormalizedName) : throw new ArgumentNullException(nameof(role));
    }

    public Task SetNormalizedRoleNameAsync(
        RtRole role,
        string? normalizedRoleName,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfDisposed();
        ArgumentValidation.Validate(nameof(role), role);

        if (!string.IsNullOrWhiteSpace(normalizedRoleName))
        {
            role.NormalizedName = normalizedRoleName;
        }
        return Task.CompletedTask;
    }

    public async Task<RtRole?> FindByIdAsync(string roleId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfDisposed();
        if (!OctoObjectId.TryParse(roleId, out var roleRtId))
        {
            return null;
        }

        using var session = await TenantRepository.GetSessionAsync().ConfigureAwait(false);
        session.StartTransaction();

        var result = await TenantRepository.GetRtEntityByRtIdAsync<RtRole>(session, roleRtId).ConfigureAwait(false);
        await session.CommitTransactionAsync().ConfigureAwait(false);
        return result;
    }

    public async Task<RtRole?> FindByNameAsync(string normalizedName, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfDisposed();

        using var session = await TenantRepository.GetSessionAsync().ConfigureAwait(false);
        session.StartTransaction();

        var queryOptions = RtEntityQueryOptions.Create()
            .FieldFilter(nameof(RtRole.NormalizedName), FieldFilterOperator.Equals, normalizedName);

        var result = await TenantRepository.GetRtEntitiesByTypeAsync<RtRole>(session, queryOptions);

        await session.CommitTransactionAsync();
        return result.Items.FirstOrDefault();
    }

    public void Dispose()
    {
        _disposed = true;
    }

    public IQueryable<RtRole> Roles => TenantRepository.AsQueryable<RtRole>();

    public Task<IList<Claim>> GetClaimsAsync(RtRole role, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        ArgumentValidation.Validate(nameof(role), role);

        // This method is performance critical and should not access the database.
        // It is expected that the role object is already loaded with the claims.
        // Especially the userinfo endpoint is called very often and should not trigger too much database queries.

        // Role claims reach every session of the role's users. amr describes a sign-in and is set only by the sign-in
        // itself, as in OctoUserStore.GetClaimsAsync: a stored role must not mint mfa or cross-tenant provenance.
        var roleClaims = role.Claims?
            .Where(storedClaim => !string.Equals(storedClaim.ClaimType,
                SecondFactorEvidence.AuthenticationMethodClaimType, StringComparison.OrdinalIgnoreCase))
            .Select(storedClaim => new Claim(storedClaim.ClaimType, storedClaim.ClaimValue))
            .ToList();

        return Task.FromResult<IList<Claim>>(roleClaims ?? new List<Claim>());
    }

    public async Task AddClaimAsync(RtRole role, Claim claim, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        ArgumentValidation.Validate(nameof(role), role);
        ArgumentValidation.Validate(nameof(claim), claim);

        var rtRoleClaimRecord = new RtRoleClaimRecord
        {
            ClaimType = claim.Type,
            ClaimValue = claim.Value
        };

        role.Claims ??= new AttributeRecordValueList<RtRoleClaimRecord>();
        role.Claims.Add(rtRoleClaimRecord);

        using var session = await TenantRepository.GetSessionAsync().ConfigureAwait(false);
        session.StartTransaction();

        await TenantRepository.ReplaceOneRtEntityByIdAsync(session, role.RtId, role).ConfigureAwait(false);
        await session.CommitTransactionAsync();
    }

    public async Task RemoveClaimAsync(RtRole role, Claim claim, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        ArgumentValidation.Validate(nameof(role), role);
        ArgumentValidation.Validate(nameof(claim), claim);

        role.Claims?.RemoveAll(x => x.ClaimType == claim.Type && x.ClaimValue == claim.Value);

        using var session = await TenantRepository.GetSessionAsync().ConfigureAwait(false);
        session.StartTransaction();

        await TenantRepository.ReplaceOneRtEntityByIdAsync(session, role.RtId, role).ConfigureAwait(false);

        await session.CommitTransactionAsync();
    }

    private void ThrowIfDisposed()
    {
        if (_disposed)
        {
            throw new ObjectDisposedException(GetType().Name);
        }
    }

    private static string ConvertIdToString(OctoObjectId id)
    {
        return id.ToString();
    }
}