using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.UI.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Sufficit.Identity.Application.Accounts;
using Sufficit.Identity.Core.Data;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.Core.Services;
using Sufficit.Identity.STS;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// Every notice is on by default. The owner may turn one off only with
/// two-factor on the account and in the session; without two-factor the
/// stored choice is kept but ignored.
/// </summary>
[Collection(StsCollection.Name)]
public sealed class AccountNotificationPreferencesTests(SufficitIdentityTestFactory factory)
{
    [Fact]
    public async Task Without_two_factor_the_choice_cannot_be_changed()
    {
        using var host = WithEmail(new RecordingEmailSender());
        await using var scope = host.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var service = scope.ServiceProvider.GetRequiredService<IAccountNotificationPreferencesService>();
        var user = await CreateUserAsync(users);

        var result = await service.SetAsync(PrincipalFor(user, mfa: true),
            AccountNotificationKind.Password, AccountNotificationChannel.Email, enabled: false);

        Assert.False(result.Succeeded);
        Assert.Equal("notification-two-factor-required", result.Errors[0].Code);
        var overview = await service.GetAsync(PrincipalFor(user, mfa: true));
        Assert.All(overview!.Preferences, p => Assert.True(p.Enabled));
        Assert.False(overview.CanChange);
    }

    [Fact]
    public async Task Two_factor_account_needs_a_second_factor_in_the_session()
    {
        using var host = WithEmail(new RecordingEmailSender());
        await using var scope = host.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var service = scope.ServiceProvider.GetRequiredService<IAccountNotificationPreferencesService>();
        var user = await CreateUserAsync(users, twoFactor: true);

        var result = await service.SetAsync(PrincipalFor(user, mfa: false),
            AccountNotificationKind.Password, AccountNotificationChannel.Email, enabled: false);

        Assert.False(result.Succeeded);
        Assert.Equal("notification-mfa-session-required", result.Errors[0].Code);
    }

    [Fact]
    public async Task Opt_out_with_two_factor_suppresses_the_email_and_is_audited()
    {
        var email = new RecordingEmailSender();
        using var host = WithEmail(email);
        await using var scope = host.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var service = scope.ServiceProvider.GetRequiredService<IAccountNotificationPreferencesService>();
        var notifier = scope.ServiceProvider.GetRequiredService<IAccountSecurityNotifier>();
        var user = await CreateUserAsync(users, twoFactor: true);

        var result = await service.SetAsync(PrincipalFor(user, mfa: true),
            AccountNotificationKind.Password, AccountNotificationChannel.Email, enabled: false);
        Assert.True(result.Succeeded);

        var password = await notifier.NotifyAsync(user, AccountSecurityChange.PasswordChanged);
        var lockout = await notifier.NotifyAsync(user, AccountSecurityChange.LockedByOperator);

        Assert.Equal(AccountSecurityNotificationOutcome.OptedOut, password);
        Assert.Equal(AccountSecurityNotificationOutcome.Queued, lockout);
        Assert.Single(email.Messages);
        var database = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var audit = await database.ManagementAuditEvents.AsNoTracking().SingleAsync(e =>
            e.ResourceId == user.Id
            && e.ReasonCode == AccountNotificationPreferencesService.ChangedReasonCode);
        Assert.Equal(user.Id, audit.OperatorSubject);
        Assert.Contains("\"enabled\":false", audit.AfterJson, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Stored_opt_out_is_ignored_once_two_factor_is_off()
    {
        var email = new RecordingEmailSender();
        using var host = WithEmail(email);
        await using var scope = host.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var service = scope.ServiceProvider.GetRequiredService<IAccountNotificationPreferencesService>();
        var notifier = scope.ServiceProvider.GetRequiredService<IAccountSecurityNotifier>();
        var user = await CreateUserAsync(users, twoFactor: true);
        await service.SetAsync(PrincipalFor(user, mfa: true),
            AccountNotificationKind.Lockout, AccountNotificationChannel.Email, enabled: false);

        await users.SetTwoFactorEnabledAsync(user, false);
        var outcome = await notifier.NotifyAsync(user, AccountSecurityChange.LockedAfterFailedAttempts);

        Assert.Equal(AccountSecurityNotificationOutcome.Queued, outcome);
        Assert.Single(email.Messages);
        var overview = await service.GetAsync(PrincipalFor(user, mfa: false));
        Assert.False(overview!.Effective);
        Assert.Contains(overview.Preferences, p =>
            p.Kind == AccountNotificationKind.Lockout && !p.Enabled);
    }

    private Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<SufficitIdentityTestFactory> WithEmail(IEmailSender email) =>
        factory.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
            services.Replace(ServiceDescriptor.Singleton(email))));

    private static async Task<ApplicationUser> CreateUserAsync(
        UserManager<ApplicationUser> users, bool twoFactor = false)
    {
        var user = await TestDataSeeder.CreateUserAsync(
            users, $"notification-pref-{Guid.NewGuid():N}", TestDataSeeder.DefaultPassword);
        if (twoFactor) await users.SetTwoFactorEnabledAsync(user, true);
        return user;
    }

    private static ClaimsPrincipal PrincipalFor(ApplicationUser user, bool mfa)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, user.Id),
            new(ClaimTypes.Name, user.UserName!),
            new("amr", "pwd"),
        };
        if (mfa) claims.Add(new Claim("amr", "otp"));
        return new ClaimsPrincipal(new ClaimsIdentity(
            claims, IdentityConstants.ApplicationScheme, ClaimTypes.Name, ClaimTypes.Role));
    }

    private sealed class RecordingEmailSender : IEmailSender
    {
        public List<string> Messages { get; } = [];

        public Task SendEmailAsync(string email, string subject, string htmlMessage)
        {
            lock (Messages) Messages.Add(email);
            return Task.CompletedTask;
        }
    }
}
