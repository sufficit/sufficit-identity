using Microsoft.EntityFrameworkCore;

namespace Sufficit.Identity.Vault;

public sealed partial class VaultBackedSecretStore
{
    /// <summary>
    /// Deletes up to <paramref name="maximum"/> secrets whose expiration is at
    /// or before <paramref name="cutoffUtc"/>, in every context, and returns
    /// what was removed. Each row is deleted with the expiry condition
    /// repeated, so a secret rotated (new expiration) after the scan, or one
    /// another replica already removed, is left alone.
    /// </summary>
    public async Task<IReadOnlyList<VaultSecretMetadata>> PurgeExpiredAsync(
        DateTime cutoffUtc,
        int maximum,
        CancellationToken cancellationToken = default)
    {
        EnsureEnabled();
        await using var database = await databaseFactory.CreateDbContextAsync(
            cancellationToken);
        var candidates = await database.VaultSecrets.AsNoTracking()
            .Where(secret => secret.ExpiresAtUtc != null
                && secret.ExpiresAtUtc <= cutoffUtc)
            .OrderBy(secret => secret.Id)
            .Take(maximum)
            .ToListAsync(cancellationToken);

        var purged = new List<VaultSecretMetadata>();
        foreach (var candidate in candidates)
        {
            var deleted = await database.VaultSecrets
                .Where(secret => secret.Id == candidate.Id
                    && secret.ExpiresAtUtc != null
                    && secret.ExpiresAtUtc <= cutoffUtc)
                .ExecuteDeleteAsync(cancellationToken);
            if (deleted == 0) continue;

            var metadata = ToMetadata(candidate);
            if (snapshots is not null)
            {
                await snapshots.InvalidateSecretAsync(
                    candidate.Name,
                    metadata.ContextId,
                    cancellationToken);
            }
            purged.Add(metadata);
        }
        return purged;
    }
}
