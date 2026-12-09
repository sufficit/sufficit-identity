using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Sufficit.Identity.Application.Accounts;
using Sufficit.Identity.Application.Security;
using Sufficit.Identity.Core.Data;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.STS.Security;
using AccountNotificationPreference =
    Sufficit.Identity.Application.Accounts.AccountNotificationPreference;

namespace Sufficit.Identity.STS;

/// <summary>
/// Stores the owner's notification choices. Every notice is on by default;
/// turning one off (or back on) needs two-factor on the account and a second
/// factor in the current session. Each change is audited.
/// </summary>
public sealed class AccountNotificationPreferencesService(
    UserManager<ApplicationUser> userManager,
    AppDbContext database,
    IHttpContextAccessor httpContextAccessor,
    TimeProvider timeProvider,
    ILogger<AccountNotificationPreferencesService> logger)
    : IAccountNotificationPreferencesService
{
    /// <summary>Audit label; follows <c>identity.&lt;resource&gt;.&lt;action&gt;</c>.</summary>
    public const string Capability = "identity.account.notifications";

    public const string ChangedReasonCode = "user_notification_preference_changed";

    public async Task<AccountNotificationOverview?> GetAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken = default)
    {
        var user = await GetUserAsync(principal, cancellationToken);
        if (user is null) return null;

        var stored = await database.AccountNotificationPreferences.AsNoTracking()
            .Where(p => p.UserId == user.Id)
            .ToListAsync(cancellationToken);
        var preferences = new List<AccountNotificationPreference>();
        foreach (var kind in Enum.GetValues<AccountNotificationKind>())
        {
            foreach (var channel in Enum.GetValues<AccountNotificationChannel>())
            {
                var row = stored.FirstOrDefault(p =>
                    p.Kind == kind.ToString() && p.Channel == channel.ToString());
                preferences.Add(new AccountNotificationPreference(
                    kind, channel, row?.Enabled ?? true));
            }
        }

        return new AccountNotificationOverview(
            await userManager.GetTwoFactorEnabledAsync(user),
            MfaEvidencePolicy.HasFreshMfaEvidence(principal),
            preferences);
    }

    public async Task<AccountSelfServiceResult> SetAsync(
        ClaimsPrincipal principal,
        AccountNotificationKind kind,
        AccountNotificationChannel channel,
        bool enabled,
        CancellationToken cancellationToken = default)
    {
        var user = await GetUserAsync(principal, cancellationToken);
        if (user is null)
        {
            return AccountSelfServiceResult.Failure(
                "unauthenticated", "The session is not authenticated.");
        }

        if (!Enum.IsDefined(kind) || !Enum.IsDefined(channel))
        {
            return AccountSelfServiceResult.Failure(
                "notification-unknown", "Unknown notification kind or channel.");
        }

        if (!await userManager.GetTwoFactorEnabledAsync(user))
        {
            return AccountSelfServiceResult.Failure(
                "notification-two-factor-required",
                "Enable two-factor authentication to change notification preferences.");
        }

        if (!MfaEvidencePolicy.HasFreshMfaEvidence(principal))
        {
            return AccountSelfServiceResult.Failure(
                "notification-mfa-session-required",
                "Sign in with your second factor to change notification preferences.");
        }

        var kindName = kind.ToString();
        var channelName = channel.ToString();
        var now = timeProvider.GetUtcNow().UtcDateTime;
        var row = await database.AccountNotificationPreferences.SingleOrDefaultAsync(
            p => p.UserId == user.Id && p.Kind == kindName && p.Channel == channelName,
            cancellationToken);
        var before = row?.Enabled ?? true;
        if (before == enabled) return AccountSelfServiceResult.Success;

        if (row is null)
        {
            row = new Core.Entities.AccountNotificationPreference
            {
                UserId = user.Id,
                Kind = kindName,
                Channel = channelName,
            };
            database.AccountNotificationPreferences.Add(row);
        }

        row.Enabled = enabled;
        row.UpdatedAtUtc = now;
        database.ManagementAuditEvents.Add(Audit(user, kindName, channelName, before, enabled, now));
        await database.SaveChangesAsync(cancellationToken);
        logger.LogInformation(
            "User {UserId} set {Kind}/{Channel} notifications to {Enabled}.",
            user.Id, kindName, channelName, enabled);
        return AccountSelfServiceResult.Success;
    }

    private ManagementAuditEvent Audit(
        ApplicationUser user, string kind, string channel, bool before, bool after, DateTime now)
    {
        var httpContext = httpContextAccessor.HttpContext;
        return new ManagementAuditEvent
        {
            OccurredAtUtc = now,
            OperatorSubject = user.Id,
            OperatorDisplayName = user.UserName,
            Capability = Capability,
            ResourceType = "user",
            ResourceId = user.Id,
            AuthorizationOutcome = "allowed",
            OperationOutcome = "succeeded",
            ReasonCode = ChangedReasonCode,
            CorrelationId = httpContext?.TraceIdentifier ?? Guid.NewGuid().ToString("N"),
            BeforeJson = JsonSerializer.Serialize(new { kind, channel, enabled = before }),
            AfterJson = JsonSerializer.Serialize(new
            {
                kind,
                channel,
                enabled = after,
                client = ClientAddressPartition.Of(httpContext?.Connection.RemoteIpAddress),
            }),
        };
    }

    private async Task<ApplicationUser?> GetUserAsync(
        ClaimsPrincipal principal, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(principal);
        cancellationToken.ThrowIfCancellationRequested();
        return principal.Identity?.IsAuthenticated == true
            ? await userManager.GetUserAsync(principal)
            : null;
    }
}
