using Sufficit.Identity.Core.Services;
using Sufficit.Identity.STS;
using Xunit;
using Candidate = Sufficit.Identity.STS.AdditionalClientSecretVerifier.Candidate;

namespace Sufficit.Identity.Tests;

public sealed class AdditionalClientSecretVerifierTests
{
    private sealed class CountingHasher : IClientCredentialSecretHasher
    {
        public int Checks { get; set; }
        public string Hash(string secret) => throw new NotSupportedException();

        public bool Verify(string hash, string secret)
        {
            Checks++;
            return hash == secret;
        }
    }

    [Fact]
    public void Hint_prioritizes_the_match_but_never_skips_verification_or_crosses_clients()
    {
        var hasher = new CountingHasher();
        using var verifier = new AdditionalClientSecretVerifier(hasher);
        var rows = Enumerable.Range(1, 6).Select(i => new Candidate(Guid.NewGuid(), $"value-{i}")).ToArray();

        Assert.True(verifier.Verify("app-a", "value-6", [.. rows], default));
        Assert.Equal(6, hasher.Checks);
        hasher.Checks = 0;
        Assert.True(verifier.Verify("app-a", "value-6", [.. rows], default));
        Assert.Equal(1, hasher.Checks);
        hasher.Checks = 0;
        Assert.True(verifier.Verify("app-b", "value-6", [.. rows], default));
        Assert.Equal(6, hasher.Checks);

        // A changed hash with the same row ID must invalidate the old secret.
        rows[^1] = rows[^1] with { Hash = "replacement" };
        hasher.Checks = 0;
        Assert.False(verifier.Verify("app-a", "value-6", [.. rows], default));
        Assert.Equal(6, hasher.Checks);
        Assert.False(verifier.Verify("app-a", "value-6", rows[..^1], default));
        Assert.True(verifier.Verify("app-a", "replacement", [.. rows], default));
    }
}
