using System.Security.Claims;

namespace Sufficit.Identity.Application.Accounts;

public sealed record AccountAuthenticatorSetup(
    string SharedKey,
    string ManualKey,
    string AuthenticatorUri);

public sealed record AccountTwoFactorOverview(
    bool IsEnabled,
    int RecoveryCodesRemaining,
    AccountAuthenticatorSetup? AuthenticatorSetup,
    bool RequiresReenrollment = false,
    bool EmailConfirmationRequired = false);

public sealed record AccountTwoFactorResult(
    bool Succeeded,
    IReadOnlyList<AccountSelfServiceError> Errors,
    AccountTwoFactorOverview? State,
    IReadOnlyList<string> RecoveryCodes)
{
    public static AccountTwoFactorResult Success(
        AccountTwoFactorOverview state,
        IReadOnlyList<string>? recoveryCodes = null) =>
        new(
            true,
            [],
            state,
            recoveryCodes ?? []);

    public static AccountTwoFactorResult Failure(
        string code,
        string description,
        AccountTwoFactorOverview? state = null) =>
        new(
            false,
            [new AccountSelfServiceError(code, description)],
            state,
            []);
}

/// <summary>
/// Provider-neutral application boundary for authenticator-app two-factor
/// management. UI adapters never access identity stores or token providers.
/// </summary>
public interface IAccountTwoFactorService
{
    Task<AccountTwoFactorOverview?> GetOverviewAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Begins first-time authenticator enrollment: prepares the authenticator
    /// key and dispatches an e-mail confirmation code that
    /// <see cref="EnableAsync"/> then demands. The account must have a confirmed
    /// e-mail; otherwise enrollment is refused so a stolen password alone cannot
    /// add a second factor.
    /// </summary>
    Task<AccountTwoFactorResult> BeginSetupAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Activates two-factor authentication once BOTH the authenticator code and
    /// the e-mail confirmation code dispatched by <see cref="BeginSetupAsync"/>
    /// are verified. The e-mail proof is what stops a password-only attacker
    /// from enrolling their own authenticator (incident 2026-12-05).
    /// </summary>
    Task<AccountTwoFactorResult> EnableAsync(
        ClaimsPrincipal principal,
        string verificationCode,
        string emailConfirmationCode,
        CancellationToken cancellationToken = default);

    Task<AccountTwoFactorResult> GenerateRecoveryCodesAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken = default);

    Task<AccountTwoFactorResult> ResetAuthenticatorAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken = default);

    Task<AccountTwoFactorResult> DisableAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken = default);
}
