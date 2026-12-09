using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity.UI.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Localization;
using Microsoft.Extensions.Logging;
using Sufficit.Identity.Application.Accounts;
using Sufficit.Identity.Core.Data;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.Core.Services;
using Sufficit.Identity.STS.Resources;
using Sufficit.Identity.STS.Security;

namespace Sufficit.Identity.STS;

/// <summary>
/// Emails the owner about password and lockout changes and audits the
/// changes no management flow records. No password, token or email body is
/// ever written to the audit row.
/// </summary>
public sealed class AccountSecurityNotifier(
    AppDbContext database,
    IEmailSender emailSender,
    IStringLocalizer<AccountMessages> messages,
    SufficitIdentityOptions options,
    IHttpContextAccessor httpContextAccessor,
    TimeProvider timeProvider,
    ILogger<AccountSecurityNotifier> logger) : IAccountSecurityNotifier
{
    /// <summary>
    /// Audit label only — not a grantable management capability. Follows the
    /// <c>identity.&lt;resource&gt;.&lt;action&gt;</c> naming rule.
    /// </summary>
    public const string Capability = "identity.account.security";

    /// <summary>Actor recorded when the lockout policy, not a person, acted.</summary>
    public const string LockoutPolicyActor = "system:lockout-policy";

    public async Task<AccountSecurityNotificationOutcome> NotifyAsync(
        ApplicationUser user,
        AccountSecurityChange change,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (!user.EmailConfirmed || string.IsNullOrWhiteSpace(user.Email))
        {
            return AccountSecurityNotificationOutcome.Skipped;
        }

        if (await OptedOutAsync(user, change, cancellationToken))
        {
            return AccountSecurityNotificationOutcome.OptedOut;
        }

        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            var when = timeProvider.GetUtcNow().UtcDateTime.ToString(
                "yyyy-MM-dd HH:mm 'UTC'",
                CultureInfo.InvariantCulture);
            var subject = messages["AccountSecurity.Subject",
                options.Branding.ProductName].Value;
            var body = messages[$"AccountSecurity.{EventName(change)}",
                HtmlEncoder.Default.Encode(when)].Value
                + messages["AccountSecurity.Footer"].Value;
            await emailSender.SendEmailAsync(user.Email, subject, body);
            return AccountSecurityNotificationOutcome.Queued;
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            logger.LogError(exception,
                "Account security notice {Change} could not be delivered to user {UserId}.",
                change, user.Id);
            return AccountSecurityNotificationOutcome.Failed;
        }
    }

    public async Task RecordAsync(
        ApplicationUser user,
        AccountSecurityChange change,
        AccountSecurityNotificationOutcome notification,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        var httpContext = httpContextAccessor.HttpContext;
        var policyActed = change is AccountSecurityChange.LockedAfterFailedAttempts;
        var audit = new ManagementAuditEvent
        {
            OccurredAtUtc = timeProvider.GetUtcNow().UtcDateTime,
            OperatorSubject = Truncate(policyActed ? LockoutPolicyActor : user.Id, 255),
            OperatorDisplayName = policyActed ? null : Truncate(user.UserName, 255),
            Capability = Capability,
            ResourceType = "user",
            ResourceId = Truncate(user.Id, 255),
            AuthorizationOutcome = "allowed",
            OperationOutcome = "succeeded",
            ReasonCode = ReasonCode(change),
            CorrelationId = Truncate(
                httpContext?.TraceIdentifier ?? Guid.NewGuid().ToString("N"), 100),
            AfterJson = JsonSerializer.Serialize(new
            {
                change = EventName(change),
                lockoutEnd = policyActed ? user.LockoutEnd : null,
                // The client's network (IPv4 address or IPv6 /64) tells the
                // owner's own action from a stranger's without storing more.
                client = ClientAddressPartition.Of(httpContext?.Connection.RemoteIpAddress),
                notification = notification.ToString().ToLowerInvariant(),
            }),
        };

        try
        {
            database.ManagementAuditEvents.Add(audit);
            await database.SaveChangesAsync(cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            // Detach only the row that failed; the caller's change is
            // already committed and its tracked entities must stay usable.
            database.Entry(audit).State = Microsoft.EntityFrameworkCore.EntityState.Detached;
            logger.LogError(exception,
                "Account security audit {Change} could not be written for user {UserId}.",
                change, user.Id);
        }
    }

    /// <summary>The kind of notice the owner chooses about for <paramref name="change"/>.</summary>
    public static AccountNotificationKind KindOf(AccountSecurityChange change) => change switch
    {
        AccountSecurityChange.ChangedByOwner
            or AccountSecurityChange.RecoveredByLink
            or AccountSecurityChange.ResetByOperator => AccountNotificationKind.Password,
        _ => AccountNotificationKind.Lockout,
    };

    /// <summary>
    /// A stored "off" counts only while the account has two-factor on;
    /// without it every notice is sent. A failed lookup sends the notice.
    /// </summary>
    private async Task<bool> OptedOutAsync(
        ApplicationUser user,
        AccountSecurityChange change,
        CancellationToken cancellationToken)
    {
        var kind = KindOf(change).ToString();
        var channel = AccountNotificationChannel.Email.ToString();
        try
        {
            return await database.AccountNotificationPreferences.AsNoTracking()
                .AnyAsync(p => p.UserId == user.Id && p.Kind == kind
                    && p.Channel == channel && !p.Enabled
                    && database.Users.Any(account => account.Id == p.UserId && account.TwoFactorEnabled),
                    cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            logger.LogError(exception,
                "Notification preference of user {UserId} could not be read; sending.",
                user.Id);
            return false;
        }
    }

    /// <summary>Stable machine code for each change, searchable in the audit.</summary>
    public static string ReasonCode(AccountSecurityChange change) => change switch
    {
        AccountSecurityChange.ChangedByOwner => "user_password_changed",
        AccountSecurityChange.RecoveredByLink => "user_password_reset_by_link",
        AccountSecurityChange.ResetByOperator => "user_password_reset",
        AccountSecurityChange.LockedByOperator => "user_locked",
        AccountSecurityChange.UnlockedByOperator => "user_unlocked",
        AccountSecurityChange.LockedAfterFailedAttempts => "user_locked_failed_attempts",
        _ => throw new ArgumentOutOfRangeException(nameof(change), change, null),
    };

    private static string EventName(AccountSecurityChange change) => change switch
    {
        AccountSecurityChange.ChangedByOwner => "PasswordChanged",
        AccountSecurityChange.RecoveredByLink => "PasswordResetByLink",
        AccountSecurityChange.ResetByOperator => "PasswordResetByOperator",
        AccountSecurityChange.LockedByOperator => "LockedByOperator",
        AccountSecurityChange.UnlockedByOperator => "UnlockedByOperator",
        AccountSecurityChange.LockedAfterFailedAttempts => "LockedAfterFailedAttempts",
        _ => throw new ArgumentOutOfRangeException(nameof(change), change, null),
    };

    private static string Truncate(string? value, int maxLength) =>
        string.IsNullOrEmpty(value)
            ? string.Empty
            : value.Length <= maxLength ? value : value[..maxLength];
}
