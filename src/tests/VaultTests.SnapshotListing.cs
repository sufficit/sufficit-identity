using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Sufficit.Identity.Vault;
using Xunit;

namespace Sufficit.Identity.Tests;

public sealed partial class VaultTests
{
    private const string ListingContext = "user-11111111-1111-1111-1111-111111111111";

    private static (VaultBackedSecretStore Store, HookedCache Shared) CreateListingStore()
    {
        var (store, _, shared) = CreateReplicas();
        return (store, shared);
    }

    /// <summary>Two replicas over one database and one shared cache, without Pub/Sub.</summary>
    private static (VaultBackedSecretStore First, VaultBackedSecretStore Second, HookedCache Shared) CreateReplicas(
        VaultSnapshotOptions? secondOptions = null)
    {
        var (vault, dbFactory) = CreateRealVault();
        var shared = new HookedCache();
        VaultBackedSecretStore Replica(VaultSnapshotOptions options) => new(
            dbFactory, vault, new VaultOptions { Enabled = true },
            new VaultSnapshotCache(dbFactory, options, NullLogger<VaultSnapshotCache>.Instance, shared));
        return (Replica(new VaultSnapshotOptions()), Replica(secondOptions ?? new VaultSnapshotOptions()), shared);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_saved_secret_is_listed_immediately(bool byNamespace)
    {
        var (store, _) = CreateListingStore();
        var filter = byNamespace ? new HashSet<string> { "personal" } : null;
        await store.PutAsync("personal/first", "v", "operator-1", ListingContext);
        Assert.Single(await store.ListAsync(ListingContext, filter));

        await store.PutAsync("personal/second", "v", "operator-1", ListingContext);

        Assert.Equal(2, (await store.ListAsync(ListingContext, filter)).Count);
    }

    [Fact]
    public async Task A_deleted_secret_leaves_the_list_immediately()
    {
        var (store, _) = CreateListingStore();
        await store.PutAsync("personal/first", "v", "operator-1", ListingContext);
        Assert.Single(await store.ListAsync(ListingContext, null));

        await store.DeleteAsync("personal/first", ListingContext);

        Assert.Empty(await store.ListAsync(ListingContext, null));
    }

    [Fact]
    public async Task A_read_overtaken_by_a_rotation_does_not_restore_the_old_value()
    {
        var (store, shared) = CreateListingStore();
        await store.PutAsync("personal/first", "old", "operator-1", ListingContext);
        // The rotation completes between the reader's query and its cache write.
        shared.BeforeNextWrite = () => store.PutAsync("personal/first", "new", "operator-1", ListingContext);
        await store.GetSecretAsync("personal/first", ListingContext);

        Assert.Equal("new", await store.GetSecretAsync("personal/first", ListingContext));
    }

    [Fact]
    public async Task A_list_overtaken_by_a_save_does_not_hide_the_new_secret()
    {
        var (store, shared) = CreateListingStore();
        await store.PutAsync("personal/first", "v", "operator-1", ListingContext);
        shared.BeforeNextWrite = () => store.PutAsync("personal/second", "v", "operator-1", ListingContext);
        await store.ListAsync(ListingContext, null);

        Assert.Equal(2, (await store.ListAsync(ListingContext, null)).Count);
    }

    [Fact]
    public async Task A_replica_without_a_local_entry_does_not_accept_a_retired_shared_list()
    {
        var (writer, reader, _) = CreateReplicas();
        await writer.PutAsync("personal/first", "v", "operator-1", ListingContext);
        Assert.Single(await writer.ListAsync(ListingContext, null));
        await writer.PutAsync("personal/second", "v", "operator-1", ListingContext);

        Assert.Equal(2, (await reader.ListAsync(ListingContext, null)).Count);
    }

    [Fact]
    public async Task A_replica_read_overtaken_by_a_rotation_elsewhere_is_not_shared()
    {
        // The slow replica keeps nothing locally, so only the shared cache is observed.
        var (writer, slow, shared) = CreateReplicas(new VaultSnapshotOptions { LocalLifetimeSeconds = -1 });
        await writer.PutAsync("personal/first", "old", "operator-1", ListingContext);
        shared.BeforeNextWrite = () => writer.PutAsync("personal/first", "new", "operator-1", ListingContext);
        await slow.GetSecretAsync("personal/first", ListingContext);

        Assert.Equal("new", await writer.GetSecretAsync("personal/first", ListingContext));
        Assert.Equal("new", await slow.GetSecretAsync("personal/first", ListingContext));
    }

    [Fact]
    public async Task An_unchanged_list_is_still_served_from_the_shared_cache()
    {
        var (writer, reader, shared) = CreateReplicas();
        await writer.PutAsync("personal/first", "v", "operator-1", ListingContext);
        await writer.ListAsync(ListingContext, null);
        var writes = shared.Writes;

        Assert.Single(await reader.ListAsync(ListingContext, null));
        Assert.Equal(writes, shared.Writes);
    }

    [Fact]
    public async Task A_shared_cache_outage_falls_back_to_the_database()
    {
        var (store, shared) = CreateListingStore();
        shared.Down = true;
        await store.PutAsync("personal/first", "old", "operator-1", ListingContext);
        Assert.Equal("old", await store.GetSecretAsync("personal/first", ListingContext));
        await store.PutAsync("personal/first", "new", "operator-1", ListingContext);

        Assert.Equal("new", await store.GetSecretAsync("personal/first", ListingContext));
        Assert.Single(await store.ListAsync(ListingContext, null));
    }

    private sealed class HookedCache : IDistributedCache
    {
        private readonly MemoryDistributedCache _inner = new(Options.Create(new MemoryDistributedCacheOptions()));
        public Func<Task>? BeforeNextWrite { get; set; }
        public bool Down { get; set; }
        public int Writes { get; private set; }

        private void EnsureUp()
        {
            if (Down) throw new InvalidOperationException("shared cache is down");
        }

        public byte[]? Get(string key) => _inner.Get(key);
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) { EnsureUp(); return _inner.GetAsync(key, token); }
        public void Refresh(string key) => _inner.Refresh(key);
        public Task RefreshAsync(string key, CancellationToken token = default) => _inner.RefreshAsync(key, token);
        public void Remove(string key) => _inner.Remove(key);
        public Task RemoveAsync(string key, CancellationToken token = default) { EnsureUp(); return _inner.RemoveAsync(key, token); }
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => _inner.Set(key, value, options);
        public async Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
        {
            if (BeforeNextWrite is { } hook) { BeforeNextWrite = null; await hook(); }
            EnsureUp();
            Writes++;
            await _inner.SetAsync(key, value, options, token);
        }
    }
}
