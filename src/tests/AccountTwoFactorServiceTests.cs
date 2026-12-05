using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.UI.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.Application.Accounts;
using Sufficit.Identity.STS;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

[Collection(StsCollection.Name)]
public sealed class AccountTwoFactorServiceTests(
    SufficitIdentityTestFactory factory)
{
    [Fact]
    public async Task Setup_reuses_the_persisted_key_and_builds_an_encoded_uri()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider
            .GetRequiredService<UserManager<ApplicationUser>>();
        var service = scope.ServiceProvider
            .GetRequiredService<IAccountTwoFactorService>();
        var user = await CreateUserAsync(users);
        var principal = PrincipalFor(user);

        var started = await service.BeginSetupAsync(principal);
        var reloaded = await service.GetOverviewAsync(principal);

        Assert.True(started.Succeeded);
        var setup = Assert.IsType<AccountAuthenticatorSetup>(
            started.State?.AuthenticatorSetup);
        var persistedSetup = Assert.IsType<AccountAuthenticatorSetup>(
            reloaded?.AuthenticatorSetup);
        Assert.Equal(setup.SharedKey, persistedSetup.SharedKey);
        Assert.Equal(setup.AuthenticatorUri, persistedSetup.AuthenticatorUri);
        // The issuer is whatever the deployment configured, not a vendor
        // literal: asserting a brand here would pin the generic server to one
        // company's name.
        var issuer = Uri.EscapeDataString(
            scope.ServiceProvider
                .GetRequiredService<ProductBrandingOptions>().ProductName);
        Assert.Contains(
            $"otpauth://totp/{issuer}:",
            setup.AuthenticatorUri,
            StringComparison.Ordinal);
        Assert.Contains("%40tests.local", setup.AuthenticatorUri, StringComparison.Ordinal);
        Assert.Contains(
            $"secret={Uri.EscapeDataString(setup.SharedKey)}",
            setup.AuthenticatorUri,
            StringComparison.Ordinal);
        Assert.Contains(
            $"issuer={issuer}&digits=6",
            setup.AuthenticatorUri,
            StringComparison.Ordinal);
        Assert.Equal(
            setup.SharedKey.Replace(" ", "", StringComparison.Ordinal),
            setup.ManualKey.Replace(" ", "", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Current_authenticator_code_enables_two_factor_and_returns_recovery_codes()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider
            .GetRequiredService<UserManager<ApplicationUser>>();
        var service = scope.ServiceProvider
            .GetRequiredService<IAccountTwoFactorService>();
        var user = await CreateUserAsync(users);
        var principal = PrincipalFor(user);
        var started = await service.BeginSetupAsync(principal);
        var key = Assert.IsType<AccountAuthenticatorSetup>(
            started.State?.AuthenticatorSetup).SharedKey;
        Assert.True(started.State?.EmailConfirmationRequired);
        var code = CurrentAuthenticatorCode(key);
        var emailCode = await EnrollmentEmailCodeAsync(users, user);

        var enabled = await service.EnableAsync(
            principal,
            $"{code[..3]}-{code[3..]}",
            emailCode);

        Assert.True(enabled.Succeeded);
        Assert.True(enabled.State?.IsEnabled);
        Assert.Equal(10, enabled.RecoveryCodes.Count);
        Assert.Equal(10, enabled.RecoveryCodes.Distinct(StringComparer.Ordinal).Count());
        Assert.True(await users.GetTwoFactorEnabledAsync(user));
        Assert.Equal(10, await users.CountRecoveryCodesAsync(user));
    }

    [Fact]
    public async Task Enable_succeeds_after_the_interactive_response_has_started()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var users = services.GetRequiredService<UserManager<ApplicationUser>>();
        var service = services.GetRequiredService<IAccountTwoFactorService>();
        var user = await CreateUserAsync(users);
        var principal = PrincipalFor(user);
        var context = new DefaultHttpContext
        {
            RequestServices = services,
            User = principal,
        };
        context.Features.Set<IHttpResponseFeature>(new StartedHttpResponseFeature());
        services.GetRequiredService<IHttpContextAccessor>().HttpContext = context;
        var started = await service.BeginSetupAsync(principal);
        var key = Assert.IsType<AccountAuthenticatorSetup>(
            started.State?.AuthenticatorSetup).SharedKey;

        var enabled = await service.EnableAsync(
            principal,
            CurrentAuthenticatorCode(key),
            await EnrollmentEmailCodeAsync(users, user));

        Assert.True(context.Response.HasStarted);
        Assert.True(enabled.Succeeded);
        Assert.True(enabled.State?.IsEnabled);
        Assert.Equal(10, enabled.RecoveryCodes.Count);
        Assert.True(await users.GetTwoFactorEnabledAsync(user));
    }

    [Fact]
    public async Task Invalid_code_fails_without_enabling_two_factor()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider
            .GetRequiredService<UserManager<ApplicationUser>>();
        var service = scope.ServiceProvider
            .GetRequiredService<IAccountTwoFactorService>();
        var user = await CreateUserAsync(users);
        var principal = PrincipalFor(user);
        Assert.True((await service.BeginSetupAsync(principal)).Succeeded);

        // A valid e-mail proof so the request reaches (and fails) the
        // authenticator-code check instead of short-circuiting on the e-mail gate.
        var result = await service.EnableAsync(
            principal,
            "12-abcd",
            await EnrollmentEmailCodeAsync(users, user));

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Errors,
            error => error.Code == "authenticator-code-invalid");
        Assert.Contains(
            "automatic date and time",
            Assert.Single(result.Errors).Description,
            StringComparison.OrdinalIgnoreCase);
        Assert.False(await users.GetTwoFactorEnabledAsync(user));
        Assert.Equal(0, await users.CountRecoveryCodesAsync(user));
    }

    [Fact]
    public async Task Repeated_enable_after_success_reports_the_authoritative_enabled_state()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider
            .GetRequiredService<UserManager<ApplicationUser>>();
        var service = scope.ServiceProvider
            .GetRequiredService<IAccountTwoFactorService>();
        var user = await CreateUserAsync(users);
        var principal = PrincipalFor(user);
        var started = await service.BeginSetupAsync(principal);
        var key = Assert.IsType<AccountAuthenticatorSetup>(
            started.State?.AuthenticatorSetup).SharedKey;
        var code = CurrentAuthenticatorCode(key);
        var emailCode = await EnrollmentEmailCodeAsync(users, user);

        Assert.True((await service.EnableAsync(principal, code, emailCode)).Succeeded);

        // The already-enabled guard runs before the e-mail gate, so the second
        // attempt reports the authoritative state regardless of the codes.
        var repeated = await service.EnableAsync(principal, code, emailCode);

        Assert.False(repeated.Succeeded);
        Assert.True(repeated.State?.IsEnabled);
        Assert.Contains(
            repeated.Errors,
            error => error.Code == "two-factor-already-enabled");
    }

    [Fact]
    public async Task Recovery_regeneration_and_authenticator_reset_rotate_credentials()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider
            .GetRequiredService<UserManager<ApplicationUser>>();
        var service = scope.ServiceProvider
            .GetRequiredService<IAccountTwoFactorService>();
        var user = await CreateUserAsync(users);
        var principal = PrincipalFor(user);
        var started = await service.BeginSetupAsync(principal);
        var originalKey = started.State?.AuthenticatorSetup?.SharedKey;
        Assert.False(string.IsNullOrWhiteSpace(originalKey));
        var code = CurrentAuthenticatorCode(originalKey!);
        var enabled = await service.EnableAsync(
            principal, code, await EnrollmentEmailCodeAsync(users, user));
        Assert.True(enabled.Succeeded);

        var regenerated = await service.GenerateRecoveryCodesAsync(principal);
        var disabled = await service.DisableAsync(principal);
        // Turning 2FA off discards the codes; none survives into a new enrollment (plan C3).
        var codesAfterDisable = await users.CountRecoveryCodesAsync(user);
        var reset = await service.ResetAuthenticatorAsync(principal);

        Assert.True(regenerated.Succeeded);
        Assert.Equal(10, regenerated.RecoveryCodes.Count);
        Assert.Empty(
            enabled.RecoveryCodes.Intersect(
                regenerated.RecoveryCodes,
                StringComparer.Ordinal));
        Assert.True(disabled.Succeeded);
        Assert.False(disabled.State?.IsEnabled);
        Assert.Equal(
            originalKey,
            disabled.State?.AuthenticatorSetup?.SharedKey);
        Assert.True(reset.Succeeded);
        Assert.False(reset.State?.IsEnabled);
        Assert.NotNull(reset.State?.AuthenticatorSetup);
        Assert.NotEqual(
            originalKey,
            reset.State!.AuthenticatorSetup!.SharedKey);
        Assert.False(await users.GetTwoFactorEnabledAsync(user));
        Assert.Equal(0, codesAfterDisable);
        Assert.Equal(0, await users.CountRecoveryCodesAsync(user));
    }

    [Fact]
    public async Task First_time_enrollment_emails_a_code_that_enables_two_factor()
    {
        // End-to-end proof the e-mail step is real: BeginSetup dispatches a code
        // to the account address, and THAT code (parsed from the message) is
        // what EnableAsync accepts. A RecordingEmailSender replaces the default
        // logging sender for this host, sharing the collection's SQLite file.
        var email = new RecordingEmailSender();
        using var host = factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services =>
                services.Replace(ServiceDescriptor.Singleton<IEmailSender>(email))));
        await using var scope = host.Services.CreateAsyncScope();
        var users = scope.ServiceProvider
            .GetRequiredService<UserManager<ApplicationUser>>();
        var service = scope.ServiceProvider
            .GetRequiredService<IAccountTwoFactorService>();
        var user = await CreateUserAsync(users);
        var principal = PrincipalFor(user);

        var started = await service.BeginSetupAsync(principal);

        Assert.True(started.Succeeded);
        Assert.True(started.State?.EmailConfirmationRequired);
        var message = Assert.Single(email.Messages);
        Assert.Equal(user.Email, message.Recipient);
        var emailedCode = Assert.Single(
            Regex.Matches(message.Body, @"\d{6}")
                .Select(match => match.Value)
                .Distinct(StringComparer.Ordinal));

        var key = Assert.IsType<AccountAuthenticatorSetup>(
            started.State?.AuthenticatorSetup).SharedKey;
        var enabled = await service.EnableAsync(
            principal,
            CurrentAuthenticatorCode(key),
            emailedCode);

        Assert.True(enabled.Succeeded);
        Assert.True(enabled.State?.IsEnabled);
        Assert.True(await users.GetTwoFactorEnabledAsync(user));
    }

    [Fact]
    public async Task Enable_without_the_email_code_is_rejected_and_leaves_two_factor_off()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider
            .GetRequiredService<UserManager<ApplicationUser>>();
        var service = scope.ServiceProvider
            .GetRequiredService<IAccountTwoFactorService>();
        var user = await CreateUserAsync(users);
        var principal = PrincipalFor(user);
        var started = await service.BeginSetupAsync(principal);
        var key = Assert.IsType<AccountAuthenticatorSetup>(
            started.State?.AuthenticatorSetup).SharedKey;

        // A correct authenticator code alone — exactly what a password-only
        // attacker can produce after scanning the QR — must not be enough.
        var result = await service.EnableAsync(
            principal,
            CurrentAuthenticatorCode(key),
            "   ");

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Errors,
            error => error.Code == "two-factor-email-code-required");
        Assert.False(await users.GetTwoFactorEnabledAsync(user));
    }

    [Fact]
    public async Task Enable_with_a_wrong_email_code_is_rejected_and_leaves_two_factor_off()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider
            .GetRequiredService<UserManager<ApplicationUser>>();
        var service = scope.ServiceProvider
            .GetRequiredService<IAccountTwoFactorService>();
        var user = await CreateUserAsync(users);
        var principal = PrincipalFor(user);
        var started = await service.BeginSetupAsync(principal);
        var key = Assert.IsType<AccountAuthenticatorSetup>(
            started.State?.AuthenticatorSetup).SharedKey;
        var valid = await EnrollmentEmailCodeAsync(users, user);
        var wrong = valid == "000000" ? "111111" : "000000";

        var result = await service.EnableAsync(
            principal,
            CurrentAuthenticatorCode(key),
            wrong);

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Errors,
            error => error.Code == "two-factor-email-code-invalid");
        Assert.False(await users.GetTwoFactorEnabledAsync(user));
    }

    [Fact]
    public async Task Enrollment_requires_a_confirmed_account_email()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider
            .GetRequiredService<UserManager<ApplicationUser>>();
        var service = scope.ServiceProvider
            .GetRequiredService<IAccountTwoFactorService>();
        var user = await CreateUserAsync(users);
        user.EmailConfirmed = false;
        Assert.True((await users.UpdateAsync(user)).Succeeded);
        var principal = PrincipalFor(user);

        var started = await service.BeginSetupAsync(principal);

        Assert.False(started.Succeeded);
        Assert.Contains(
            started.Errors,
            error => error.Code == "two-factor-email-unconfirmed");
        Assert.Null(started.State?.AuthenticatorSetup);
        Assert.False(await users.GetTwoFactorEnabledAsync(user));
    }

    [Fact]
    public async Task Unauthenticated_principals_fail_closed()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var service = scope.ServiceProvider
            .GetRequiredService<IAccountTwoFactorService>();
        var anonymous = new ClaimsPrincipal(new ClaimsIdentity());

        Assert.Null(await service.GetOverviewAsync(anonymous));
        var results = new[]
        {
            await service.BeginSetupAsync(anonymous),
            await service.EnableAsync(anonymous, "123456", "123456"),
            await service.GenerateRecoveryCodesAsync(anonymous),
            await service.ResetAuthenticatorAsync(anonymous),
            await service.DisableAsync(anonymous),
        };

        Assert.All(
            results,
            result =>
            {
                Assert.False(result.Succeeded);
                Assert.Contains(
                    result.Errors,
                    error => error.Code == "unauthenticated");
            });
    }

    [Fact]
    public async Task Administrative_recovery_requires_a_verified_new_code_before_releasing_access()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var service = scope.ServiceProvider.GetRequiredService<IAccountTwoFactorService>();
        var user = await CreateUserAsync(users);
        Assert.True((await Sufficit.Identity.Core.Services.MfaRecoveryState.RequireAsync(users, user)).Succeeded);
        var principal = PrincipalFor(user);
        var started = await service.BeginSetupAsync(principal);
        Assert.True(started.State?.RequiresReenrollment);
        // Valid e-mail proof so the invalid authenticator code is what is
        // rejected: re-enrollment after an admin reset still demands the proof.
        var invalid = await service.EnableAsync(
            principal, "invalid", await EnrollmentEmailCodeAsync(users, user));
        Assert.False(invalid.Succeeded);
        Assert.True(invalid.State?.RequiresReenrollment);
        var disabled = await service.DisableAsync(principal);
        Assert.True(disabled.State?.RequiresReenrollment);
        var key = Assert.IsType<AccountAuthenticatorSetup>(started.State?.AuthenticatorSetup).SharedKey;
        var enabled = await service.EnableAsync(
            principal,
            CurrentAuthenticatorCode(key),
            await EnrollmentEmailCodeAsync(users, user));
        Assert.True(enabled.Succeeded);
        Assert.False(enabled.State?.RequiresReenrollment);
        Assert.Equal(10, enabled.RecoveryCodes.Count);
    }

    private static async Task<ApplicationUser> CreateUserAsync(
        UserManager<ApplicationUser> users) =>
        await TestDataSeeder.CreateUserAsync(
            users,
            $"two-factor-{Guid.NewGuid():N}",
            TestDataSeeder.DefaultPassword);

    // Mirrors how the production service dispatches the enrollment proof: the
    // same ASP.NET Identity e-mail token provider and purpose. Generating it
    // here proves a genuine provider code is accepted (and must be present),
    // the way CurrentAuthenticatorCode proves a genuine TOTP is accepted.
    private static Task<string> EnrollmentEmailCodeAsync(
        UserManager<ApplicationUser> users,
        ApplicationUser user) =>
        users.GenerateUserTokenAsync(
            user,
            TokenOptions.DefaultEmailProvider,
            AspNetCoreIdentityAccountTwoFactorService.EnrollmentEmailPurpose);

    private static ClaimsPrincipal PrincipalFor(ApplicationUser user) =>
        new(
            new ClaimsIdentity(
                [
                    new Claim(ClaimTypes.NameIdentifier, user.Id),
                    new Claim(ClaimTypes.Name, user.UserName!),
                ],
                IdentityConstants.ApplicationScheme,
                ClaimTypes.Name,
                ClaimTypes.Role));

    internal static string CurrentAuthenticatorCode(string sharedKey)
    {
        var key = DecodeBase32(sharedKey);
        var timeStep = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;
        Span<byte> counter = stackalloc byte[8];
        for (var index = counter.Length - 1; index >= 0; index--)
        {
            counter[index] = (byte)(timeStep & 0xff);
            timeStep >>= 8;
        }

        using var hmac = new HMACSHA1(key);
        var hash = hmac.ComputeHash(counter.ToArray());
        var offset = hash[^1] & 0x0f;
        var binaryCode = ((hash[offset] & 0x7f) << 24)
            | ((hash[offset + 1] & 0xff) << 16)
            | ((hash[offset + 2] & 0xff) << 8)
            | (hash[offset + 3] & 0xff);
        return (binaryCode % 1_000_000).ToString("D6");
    }

    private static byte[] DecodeBase32(string value)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var output = new List<byte>((value.Length * 5 + 7) / 8);
        var buffer = 0;
        var bits = 0;
        foreach (var character in value.ToUpperInvariant())
        {
            var digit = alphabet.IndexOf(character, StringComparison.Ordinal);
            if (digit < 0)
            {
                continue;
            }

            buffer = (buffer << 5) | digit;
            bits += 5;
            if (bits < 8)
            {
                continue;
            }

            bits -= 8;
            output.Add((byte)(buffer >> bits));
            buffer &= (1 << bits) - 1;
        }

        return output.ToArray();
    }

    private sealed record RecordedEmail(string Recipient, string Subject, string Body);

    private sealed class RecordingEmailSender : IEmailSender
    {
        public List<RecordedEmail> Messages { get; } = [];

        public Task SendEmailAsync(string email, string subject, string htmlMessage)
        {
            Messages.Add(new RecordedEmail(email, subject, htmlMessage));
            return Task.CompletedTask;
        }
    }

    private sealed class StartedHttpResponseFeature : IHttpResponseFeature
    {
        public int StatusCode { get; set; } = StatusCodes.Status200OK;

        public string? ReasonPhrase { get; set; }

        public IHeaderDictionary Headers { get; set; } = new HeaderDictionary();

        public Stream Body { get; set; } = Stream.Null;

        public bool HasStarted => true;

        public void OnStarting(Func<object, Task> callback, object state)
        {
        }

        public void OnCompleted(Func<object, Task> callback, object state)
        {
        }
    }
}
