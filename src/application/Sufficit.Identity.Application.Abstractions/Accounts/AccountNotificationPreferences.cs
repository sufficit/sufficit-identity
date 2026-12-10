using System.Security.Claims;

namespace Sufficit.Identity.Application.Accounts;

/// <summary>
/// Kinds of account notice the owner may opt out of. Each kind groups the
/// changes it covers, so the owner decides per subject, not per event.
/// </summary>
public enum AccountNotificationKind
{
    /// <summary>Password changed, reset by link or reset by an operator.</summary>
    Password,

    /// <summary>Account locked or unlocked, manually or after failed sign-ins.</summary>
    Lockout,
}

/// <summary>Delivery channels. Email is the only one today.</summary>
public enum AccountNotificationChannel
{
    Email,
}

public sealed record AccountNotificationPreference(
    AccountNotificationKind Kind,
    AccountNotificationChannel Channel,
    bool Enabled);

/// <summary>
/// What the owner sees. <see cref="Preferences"/> holds the stored choices;
/// <see cref="Effective"/> says whether they apply now. Without two-factor
/// authentication every notice is sent, whatever was stored.
/// </summary>
public sealed record AccountNotificationOverview(
    bool TwoFactorEnabled,
    bool SessionHasMfa,
    IReadOnlyList<AccountNotificationPreference> Preferences)
{
    /// <summary>Stored choices are honored only while two-factor is on.</summary>
    public bool Effective => TwoFactorEnabled;

    /// <summary>Changing a choice also needs a second factor in this session.</summary>
    public bool CanChange => TwoFactorEnabled && SessionHasMfa;
}

/// <summary>
/// Provider-neutral boundary for the owner's notification choices. Every
/// notice is on by default; turning one off requires two-factor
/// authentication on the account and in the current session.
/// </summary>
public interface IAccountNotificationPreferencesService
{
    Task<AccountNotificationOverview?> GetAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken = default);

    Task<AccountSelfServiceResult> SetAsync(
        ClaimsPrincipal principal,
        AccountNotificationKind kind,
        AccountNotificationChannel channel,
        bool enabled,
        CancellationToken cancellationToken = default);

    /// <summary>Saves the supplied preference changes together.</summary>
    Task<AccountSelfServiceResult> SetAsync(
        ClaimsPrincipal principal,
        IReadOnlyList<AccountNotificationPreference> preferences,
        CancellationToken cancellationToken = default);
}
