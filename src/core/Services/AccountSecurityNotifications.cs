using Sufficit.Identity.Core.Entities;

namespace Sufficit.Identity.Core.Services;

/// <summary>
/// Security-relevant changes to an account that its owner must hear about
/// and that the audit trail must answer for ("who, when, how").
/// </summary>
public enum AccountSecurityChange
{
    /// <summary>The owner changed the password while signed in.</summary>
    PasswordChanged,

    /// <summary>The password was replaced through an emailed reset link.</summary>
    PasswordResetByLink,

    /// <summary>An operator set a new password through management.</summary>
    PasswordResetByOperator,

    /// <summary>An operator locked the account through management.</summary>
    LockedByOperator,

    /// <summary>An operator removed the lock through management.</summary>
    UnlockedByOperator,

    /// <summary>The lockout policy locked the account after failed sign-ins.</summary>
    LockedAfterFailedAttempts,
}

/// <summary>Result of the owner notification; never affects the change itself.</summary>
public enum AccountSecurityNotificationOutcome
{
    Queued,
    Failed,

    /// <summary>No confirmed email address to write to.</summary>
    Skipped,

    /// <summary>
    /// The owner turned this kind of notice off, which is honored only while
    /// the account has two-factor authentication on.
    /// </summary>
    OptedOut,
}

/// <summary>
/// Notifies the account owner by email and records the change in the
/// management audit table. Both are best effort and run after the change
/// is committed: a delivery or audit failure is logged and never turns a
/// committed change into an error the caller would retry.
/// </summary>
public interface IAccountSecurityNotifier
{
    /// <summary>Emails the owner about <paramref name="change"/>.</summary>
    Task<AccountSecurityNotificationOutcome> NotifyAsync(
        ApplicationUser user,
        AccountSecurityChange change,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Writes one audit row for a change that no management flow audits
    /// (self-service, reset link, automatic lockout). The actor is the owner
    /// for self-service and a <c>system:</c> subject for policy actions.
    /// </summary>
    Task RecordAsync(
        ApplicationUser user,
        AccountSecurityChange change,
        AccountSecurityNotificationOutcome notification,
        CancellationToken cancellationToken = default);
}
