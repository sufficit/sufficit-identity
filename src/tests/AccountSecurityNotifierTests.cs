using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.UI.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Sufficit.Identity.Application.Accounts;
using Sufficit.Identity.Core.Data;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.STS;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// Password changes and lockouts must reach the owner by email and leave an
/// audit row that says who acted and when.
/// </summary>
[Collection(StsCollection.Name)]
public sealed class AccountSecurityNotifierTests(SufficitIdentityTestFactory factory)
{
    [Fact]
    public async Task Self_service_password_change_emails_the_owner_and_is_audited()
    {
        var email = new RecordingEmailSender();
        using var host = WithEmail(email);
        await using var scope = host.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var service = scope.ServiceProvider.GetRequiredService<IAccountSelfService>();
        var user = await CreateUserAsync(users);
        const string replacement = "Replacement!Passw0rd#84";

        var result = await service.ChangePasswordAsync(
            PrincipalFor(user),
            new AccountPasswordChange(TestDataSeeder.DefaultPassword, replacement, replacement));

        Assert.True(result.Succeeded);
        var message = Assert.Single(email.Messages, m => m.Recipient == user.Email);
        Assert.DoesNotContain("AccountSecurity.PasswordChanged", message.Body, StringComparison.Ordinal);
        Assert.DoesNotContain(replacement, message.Body, StringComparison.Ordinal);
        var audit = await AuditFor(scope, user.Id, "user_password_changed");
        Assert.Equal(user.Id, audit.OperatorSubject);
        Assert.Equal(AccountSecurityNotifier.Capability, audit.Capability);
        Assert.Contains("\"change\":\"PasswordChanged\"", audit.AfterJson, StringComparison.Ordinal);
        Assert.Contains("\"notification\":\"queued\"", audit.AfterJson, StringComparison.Ordinal);
        Assert.DoesNotContain(replacement, audit.AfterJson!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Automatic_lockout_is_audited_and_notified_once()
    {
        var email = new RecordingEmailSender();
        using var host = WithEmail(email);
        await using var scope = host.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var signIn = scope.ServiceProvider.GetRequiredService<SignInManager<ApplicationUser>>();
        var user = await CreateUserAsync(users);

        var attempts = 0;
        while (!await users.IsLockedOutAsync(user) && attempts++ < 50)
        {
            await signIn.CheckPasswordSignInAsync(user, "Wrong!Passw0rd#00", lockoutOnFailure: true);
        }
        Assert.True(await users.IsLockedOutAsync(user));

        // Attempts against an account that is already locked add nothing.
        await signIn.CheckPasswordSignInAsync(user, "Wrong!Passw0rd#00", lockoutOnFailure: true);

        Assert.Single(email.Messages, m => m.Recipient == user.Email);
        var database = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var rows = await database.ManagementAuditEvents.AsNoTracking()
            .Where(e => e.ResourceId == user.Id && e.ReasonCode == "user_locked_failed_attempts")
            .ToListAsync();
        var audit = Assert.Single(rows);
        Assert.Equal(AccountSecurityNotifier.LockoutPolicyActor, audit.OperatorSubject);
        Assert.Contains("lockoutEnd", audit.AfterJson, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unconfirmed_address_is_not_written_to_but_the_change_is_still_audited()
    {
        var email = new RecordingEmailSender();
        using var host = WithEmail(email);
        await using var scope = host.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var notifier = scope.ServiceProvider.GetRequiredService<Core.Services.IAccountSecurityNotifier>();
        var user = await CreateUserAsync(users);
        user.EmailConfirmed = false;

        var outcome = await notifier.NotifyAsync(user, Core.Services.AccountSecurityChange.RecoveredByLink);
        await notifier.RecordAsync(user, Core.Services.AccountSecurityChange.RecoveredByLink, outcome);

        Assert.Equal(Core.Services.AccountSecurityNotificationOutcome.Skipped, outcome);
        Assert.Empty(email.Messages);
        var audit = await AuditFor(scope, user.Id, "user_password_reset_by_link");
        Assert.Contains("\"notification\":\"skipped\"", audit.AfterJson, StringComparison.Ordinal);
    }

    private Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<SufficitIdentityTestFactory> WithEmail(IEmailSender email) =>
        factory.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
            services.Replace(ServiceDescriptor.Singleton(email))));

    private static async Task<ManagementAuditEvent> AuditFor(
        AsyncServiceScope scope, string userId, string reasonCode)
    {
        var database = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        return await database.ManagementAuditEvents.AsNoTracking()
            .SingleAsync(e => e.ResourceId == userId && e.ReasonCode == reasonCode);
    }

    private static Task<ApplicationUser> CreateUserAsync(UserManager<ApplicationUser> users) =>
        TestDataSeeder.CreateUserAsync(
            users, $"security-notice-{Guid.NewGuid():N}", TestDataSeeder.DefaultPassword);

    private static ClaimsPrincipal PrincipalFor(ApplicationUser user) =>
        new(new ClaimsIdentity(
            [
                new Claim(ClaimTypes.NameIdentifier, user.Id),
                new Claim(ClaimTypes.Name, user.UserName!),
            ],
            IdentityConstants.ApplicationScheme,
            ClaimTypes.Name,
            ClaimTypes.Role));

    private sealed record RecordedEmail(string Recipient, string Subject, string Body);

    private sealed class RecordingEmailSender : IEmailSender
    {
        public List<RecordedEmail> Messages { get; } = [];

        public Task SendEmailAsync(string email, string subject, string htmlMessage)
        {
            lock (Messages) Messages.Add(new RecordedEmail(email, subject, htmlMessage));
            return Task.CompletedTask;
        }
    }
}
