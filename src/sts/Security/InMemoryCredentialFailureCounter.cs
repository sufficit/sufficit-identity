using System.Collections.Concurrent;

namespace Sufficit.Identity.STS.Security;

/// <summary>Single-process counters, for a host without the shared cache.</summary>
internal sealed class InMemoryCredentialFailureCounter(TimeProvider time) : ICredentialFailureCounter
{
    private const int Capacity = 100_000;
    private readonly ConcurrentDictionary<string, (long Count, DateTimeOffset Expires)> _counters = new(StringComparer.Ordinal);

    public Task<long> GetAsync(string key, CancellationToken cancellationToken) =>
        Task.FromResult(_counters.TryGetValue(key, out var entry) && entry.Expires > time.GetUtcNow() ? entry.Count : 0L);

    public Task<long> IncrementAsync(string key, TimeSpan window, CancellationToken cancellationToken, bool sliding = false)
    {
        var now = time.GetUtcNow();
        if (_counters.Count >= Capacity)
            foreach (var expired in _counters.Where(entry => entry.Value.Expires <= now).Select(entry => entry.Key).ToArray())
                _counters.TryRemove(expired, out _);
        var updated = _counters.AddOrUpdate(key,
            _ => (1, now + window),
            (_, current) => current.Expires > now
                ? (current.Count + 1, sliding ? now + window : current.Expires)
                : (1, now + window));
        return Task.FromResult(updated.Count);
    }

    public Task ResetAsync(string key, CancellationToken cancellationToken)
    {
        _counters.TryRemove(key, out _);
        return Task.CompletedTask;
    }
}
