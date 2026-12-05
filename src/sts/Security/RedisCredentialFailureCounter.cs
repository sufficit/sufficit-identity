using StackExchange.Redis;

namespace Sufficit.Identity.STS.Security;

/// <summary>Counters in the shared Redis, so every replica sees the same attempts.</summary>
internal sealed class RedisCredentialFailureCounter(IConnectionMultiplexer redis) : ICredentialFailureCounter
{
    public async Task<long> GetAsync(string key, CancellationToken cancellationToken)
    {
        var value = await redis.GetDatabase().StringGetAsync(key);
        return value.TryParse(out long count) ? count : 0;
    }

    public async Task<long> IncrementAsync(string key, TimeSpan window, CancellationToken cancellationToken, bool sliding = false)
    {
        var database = redis.GetDatabase();
        var count = await database.StringIncrementAsync(key);
        if (count == 1 || sliding)
            await database.KeyExpireAsync(key, window);
        return count;
    }

    public Task ResetAsync(string key, CancellationToken cancellationToken) =>
        redis.GetDatabase().KeyDeleteAsync(key);
}
