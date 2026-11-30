using System.Security.Claims;

namespace Sufficit.Identity.Management.Vault;

public interface IPersonalVaultReveal
{
    Task<PersonalVaultRevealResult> RevealAsync(
        ClaimsPrincipal principal, VaultRevealScope scope, string name, string code, string? grant,
        CancellationToken cancellationToken = default);
}

public enum PersonalVaultRevealStatus
{
    Revealed,
    Challenge,
    InvalidCode,
    AuthenticatorRequired,
    LockedOut,
    Unauthorized,
    Unavailable,
    NotFound,
    Forbidden,
    Expired
}

public sealed record PersonalVaultRevealResult(
    PersonalVaultRevealStatus Status,
    string? Value = null,
    string? Grant = null,
    TimeSpan Remaining = default);
