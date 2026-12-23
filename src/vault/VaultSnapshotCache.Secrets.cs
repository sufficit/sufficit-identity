using System.Collections.Concurrent;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;

namespace Sufficit.Identity.Vault;

/// <summary>
/// Named secrets and their listings.
///
/// Every mutation replaces a per-context generation marker in the shared cache.
/// Shared entries carry the marker that was current before their database read
/// and are only accepted while it still matches. This retires all listings of
/// the context (whatever their namespace filter, since the shared cache cannot
/// enumerate keys) and any read that a mutation overtook, on every replica.
/// </summary>
public sealed partial class VaultSnapshotCache
{
    // Same role inside this process: a read that started before a mutation is
    // returned to its caller but does not stay in local memory.
    private long _secretGeneration;

    internal async Task<VaultSecretSnapshotEntry?> GetSecretAsync(
        string name,
        string contextId,
        CancellationToken cancellationToken)
    {
        var cacheKey = new SecretKey(name, contextId);
        if (!_options.Enabled)
        {
            return await LoadSecretAsync(cacheKey, cancellationToken);
        }

        if (TryGetFresh(_secrets, cacheKey, out var local))
        {
            return local.Value;
        }

        var localGeneration = Interlocked.Read(ref _secretGeneration);
        var sharedRead = ReadSharedGenerationAsync(contextId, cancellationToken);
        var distributed = await TryReadDistributedAsync<SecretEnvelope>(
            SecretCacheKey(cacheKey), cancellationToken);
        var shared = await sharedRead;
        if (distributed is not null
            && IsFresh(distributed.CapturedAtUtc)
            && shared.Accepts(distributed.Generation))
        {
            SetLocalUnlessOvertaken(_secrets, cacheKey, new CacheEntry<VaultSecretSnapshotEntry?>(
                distributed.Entry, distributed.CapturedAtUtc), localGeneration);
            return distributed.Entry;
        }

        return await LoadAndStoreSecretAsync(cacheKey, localGeneration, shared, cancellationToken);
    }

    internal async Task<IReadOnlyList<VaultSecretMetadata>> ListSecretsAsync(
        string contextId,
        IReadOnlySet<string>? namespaces,
        CancellationToken cancellationToken)
    {
        var namespaceKey = namespaces is null
            ? "*"
            : string.Join(',', namespaces.Order(StringComparer.Ordinal));
        var cacheKey = $"{contextId}|{namespaceKey}";
        if (!_options.Enabled)
        {
            return await LoadMetadataAsync(contextId, namespaces, cancellationToken);
        }

        if (TryGetFresh(_metadata, cacheKey, out var local))
        {
            return local.Value;
        }

        var localGeneration = Interlocked.Read(ref _secretGeneration);
        var sharedRead = ReadSharedGenerationAsync(contextId, cancellationToken);
        var distributed = await TryReadDistributedAsync<MetadataEnvelope>(
            MetadataCacheKey(cacheKey), cancellationToken);
        var shared = await sharedRead;
        if (distributed is not null
            && IsFresh(distributed.CapturedAtUtc)
            && shared.Accepts(distributed.Generation))
        {
            var value = distributed.Items ?? [];
            SetLocalUnlessOvertaken(_metadata, cacheKey, new CacheEntry<IReadOnlyList<VaultSecretMetadata>>(
                value, distributed.CapturedAtUtc), localGeneration);
            return value;
        }

        return await LoadAndStoreMetadataAsync(
            cacheKey, contextId, namespaces, localGeneration, shared, cancellationToken);
    }

    /// <summary>
    /// Runs after the mutation is committed, so it ignores the caller's
    /// cancellation: an abandoned request must not leave old data behind.
    /// </summary>
    internal async Task InvalidateSecretAsync(string name, string contextId)
    {
        var key = new SecretKey(name, contextId);
        // Shared layer first: a reader that still sees the old shared entry
        // started before the local generation changes and cannot keep it.
        await TryReplaceSharedGenerationAsync(contextId);
        await TryRemoveDistributedAsync(SecretCacheKey(key), CancellationToken.None);
        Interlocked.Increment(ref _secretGeneration);
        _secrets.TryRemove(key, out _);
        InvalidateMetadataForContext(contextId);
        await PublishInvalidationAsync(
            new VaultSnapshotInvalidation(
                "secret",
                SecretCacheKey(key),
                Hash(contextId)),
            CancellationToken.None);
    }

    private async Task<VaultSecretSnapshotEntry?> LoadAndStoreSecretAsync(
        SecretKey cacheKey,
        long localGeneration,
        SharedGeneration shared,
        CancellationToken cancellationToken)
    {
        // Captured before the query: an overtaken entry then always expires
        // before the marker that rejects it.
        var capturedAtUtc = DateTimeOffset.UtcNow;
        var loaded = await LoadSecretAsync(cacheKey, cancellationToken);
        SetLocalUnlessOvertaken(_secrets, cacheKey, new CacheEntry<VaultSecretSnapshotEntry?>(
            loaded, capturedAtUtc), localGeneration);
        if (shared.Available)
        {
            await TryWriteDistributedAsync(
                SecretCacheKey(cacheKey),
                new SecretEnvelope(capturedAtUtc, loaded, shared.Value),
                cancellationToken);
        }
        return loaded;
    }

    private async Task<IReadOnlyList<VaultSecretMetadata>> LoadAndStoreMetadataAsync(
        string cacheKey,
        string contextId,
        IReadOnlySet<string>? namespaces,
        long localGeneration,
        SharedGeneration shared,
        CancellationToken cancellationToken)
    {
        var capturedAtUtc = DateTimeOffset.UtcNow;
        var loaded = await LoadMetadataAsync(contextId, namespaces, cancellationToken);
        SetLocalUnlessOvertaken(_metadata, cacheKey, new CacheEntry<IReadOnlyList<VaultSecretMetadata>>(
            loaded, capturedAtUtc), localGeneration);
        if (shared.Available)
        {
            await TryWriteDistributedAsync(
                MetadataCacheKey(cacheKey),
                new MetadataEnvelope(capturedAtUtc, loaded, shared.Value),
                cancellationToken);
        }
        return loaded;
    }

    /// <summary>
    /// Stores first and checks after: a mutation bumps the generation before
    /// removing entries, so one of the two always drops an overtaken value.
    /// </summary>
    private void SetLocalUnlessOvertaken<TKey, TValue>(
        ConcurrentDictionary<TKey, CacheEntry<TValue>> cache,
        TKey key,
        CacheEntry<TValue> value,
        long generation)
        where TKey : notnull
    {
        if (generation != Interlocked.Read(ref _secretGeneration)) return;
        SetLocal(cache, key, value);
        if (generation != Interlocked.Read(ref _secretGeneration))
        {
            cache.TryRemove(key, out _);
        }
    }

    private async Task<SharedGeneration> ReadSharedGenerationAsync(
        string contextId,
        CancellationToken cancellationToken)
    {
        if (_distributedCache is null) return default;
        try
        {
            return new SharedGeneration(
                true,
                await _distributedCache.GetStringAsync(GenerationCacheKey(contextId), cancellationToken));
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            // Without the marker a shared entry cannot be trusted; use the database.
            _logger.LogDebug(exception, "Vault snapshot generation read failed; bypassing the distributed snapshot.");
            return default;
        }
    }

    private async Task TryReplaceSharedGenerationAsync(string contextId)
    {
        if (_distributedCache is null) return;
        try
        {
            await _distributedCache.SetStringAsync(
                GenerationCacheKey(contextId),
                Guid.NewGuid().ToString("N"),
                new DistributedCacheEntryOptions
                {
                    // Outlives every entry captured before the mutation.
                    AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(_options.DistributedLifetimeSeconds * 2d),
                },
                CancellationToken.None);
        }
        catch (Exception exception)
        {
            _logger.LogWarning(exception, "Vault snapshot generation update failed; replicas will converge through TTL.");
        }
    }

    private static string GenerationCacheKey(string contextId) =>
        CachePrefix + "secret-generation:" + Hash(contextId);

    private readonly record struct SharedGeneration(bool Available, string? Value)
    {
        public bool Accepts(string? generation) =>
            Available && string.Equals(Value, generation, StringComparison.Ordinal);
    }
}
