using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Extensions.Caching.Memory;
using Sufficit.Identity.Core.Services;

namespace Sufficit.Identity.STS;

/// <summary>
/// Prioritizes a previously matched credential within the current database result.
/// The hint never replaces checking the current hash, validity window or revocation.
/// </summary>
internal sealed class AdditionalClientSecretVerifier(IClientCredentialSecretHasher hasher) : IDisposable
{
    internal readonly record struct Candidate(Guid Id, string Hash);

    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    private readonly MemoryCache _hints = new(new MemoryCacheOptions { SizeLimit = 4096 });

    public bool Verify(string clientId, string secret, Candidate[] candidates, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (candidates.Length == 0)
            return false;
        if (candidates.Length == 1)
            return hasher.Verify(candidates[0].Hash, secret);

        // Keep only a process-keyed tag and a row ID. No secrets, stored hashes or
        // authentication results are retained. Failed attempts cannot fill the cache.
        var tag = HMACSHA256.HashData(_key, MemoryMarshal.AsBytes(secret.AsSpan()));
        var key = (clientId, Convert.ToHexString(tag));
        if (_hints.TryGetValue(key, out Guid preferred))
        {
            var index = Array.FindIndex(candidates, candidate => candidate.Id == preferred);
            if (index > 0)
                (candidates[0], candidates[index]) = (candidates[index], candidates[0]);
        }

        foreach (var candidate in candidates)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!hasher.Verify(candidate.Hash, secret))
                continue;

            if (candidate.Id != preferred)
            {
                _hints.Set(key, candidate.Id, new MemoryCacheEntryOptions
                {
                    Size = 1,
                    AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(15),
                });
            }
            return true;
        }
        return false;
    }

    public void Dispose()
    {
        _hints.Dispose();
        CryptographicOperations.ZeroMemory(_key);
    }
}
