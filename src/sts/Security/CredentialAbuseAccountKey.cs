using System.Security.Cryptography;
using System.Text;

namespace Sufficit.Identity.STS.Security;

/// <summary>Key of the account HMAC, the same on every replica.</summary>
public sealed record CredentialAbuseAccountKey(byte[] Value, bool Derived = false)
{
    public const string SecretName = "identity/abuse-protection/account-key";

    /// <summary>
    /// The deployment secret when present; otherwise one derived from the
    /// issuer, which still keeps names out of the store but is guessable by
    /// whoever knows the issuer.
    /// </summary>
    public static CredentialAbuseAccountKey Create(string? secret, string issuer) =>
        string.IsNullOrWhiteSpace(secret)
            ? new(SHA256.HashData(Encoding.UTF8.GetBytes("sufficit-identity-abuse|" + issuer)), Derived: true)
            : new(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));
}
