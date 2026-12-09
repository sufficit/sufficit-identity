using System.Diagnostics.Metrics;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.UI.Services;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Localization;
using Microsoft.Extensions.Logging;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.Core.Services;
using Sufficit.Identity.Application.Accounts;
using Sufficit.Identity.Application.Security;
using Sufficit.Identity.STS.Resources;

namespace Sufficit.Identity.STS;

/// <summary>
/// ASP.NET Core Identity implementation of the canonical public account
/// onboarding and recovery boundary.
/// </summary>
public sealed class AspNetCoreIdentityAccountOnboardingService(
    UserManager<ApplicationUser> userManager,
    IEmailSender emailSender,
    IHttpContextAccessor httpContextAccessor,
    IConfiguration configuration,
    IPublicOriginResolver publicOrigin,
    IAccountLookupPolicy accountLookup,
    IIdentityUserSessionRevoker sessionRevoker,
    ISecurityEventTrigger securityEvents,
    IStringLocalizer<AccountMessages> messages,
    ILogger<AspNetCoreIdentityAccountOnboardingService> logger,
    Security.CredentialAbuseGuard? abuseGuard = null,
    IAccountSecurityNotifier? securityNotifier = null)
    : IAccountOnboardingService
{
    /// <summary>
    /// Minimum time a public email request takes (plan D6). Without it an
    /// existing account answers slower than a missing one (token generation
    /// and SMTP), which tells who has an account here.
    /// </summary>
    internal static readonly TimeSpan PublicEmailRequestFloor = TimeSpan.FromSeconds(1.5);

    private const int ResetRevocationAttempts = 3;
    private static readonly Meter SecurityMeter = new(
        "Sufficit.Identity.Security",
        "1.0.0");
    private static readonly Counter<long> PasswordResetRevocationCounter =
        SecurityMeter.CreateCounter<long>(
            "identity.security.password_reset_revocation");

    /// <summary>
    /// Product name shown to end users. Read from configuration so the binary
    /// does not announce one company's brand in another's deployment.
    /// </summary>
    private readonly string _productName = configuration.GetValue(
        "Sufficit:Identity:Branding:ProductName",
        "Identity")!;

    private readonly AccountRegistrationPolicy _registrationPolicy = new(
        configuration.GetValue(
            "Sufficit:Identity:Register:Enabled",
            true),
        configuration.GetValue(
            "Sufficit:Identity:Register:RequireUsername",
            false));

    public Task<AccountRegistrationPolicy> GetRegistrationPolicyAsync(
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(_registrationPolicy);
    }

    public async Task<AccountRegistrationResult> RegisterAsync(
        AccountRegistrationCommand command,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        cancellationToken.ThrowIfCancellationRequested();
        if (!_registrationPolicy.Enabled)
        {
            return RegistrationFailure(
                "registration-disabled",
                "New account registration is disabled.");
        }

        // A registration retry must not apply NEW-password rules to an existing
        // password, replace credentials or send another confirmation message.
        // The HTTP sign-in transport will prove the password and issue cookies.
        if (await accountLookup.FindUniqueByEmailAsync(command.Email, cancellationToken) is not null)
        {
            return new AccountRegistrationResult(false, false, [], RequiresSignIn: true);
        }

        var userName = _registrationPolicy.RequiresUserName
            ? command.UserName
            : command.Email;
        var user = new ApplicationUser
        {
            UserName = userName,
            Email = command.Email,
        };

        var creation = await userManager.CreateAsync(user, command.Password);
        cancellationToken.ThrowIfCancellationRequested();
        if (!creation.Succeeded)
        {
            // Another request can create the account after the first lookup.
            // A colliding username with a different email must not sign in.
            if (creation.Errors.Any(error => error.Code is "DuplicateEmail" or "DuplicateUserName")
                && await accountLookup.FindUniqueByEmailAsync(command.Email, cancellationToken) is not null)
            {
                return new AccountRegistrationResult(false, false, [], RequiresSignIn: true);
            }
            return new AccountRegistrationResult(
                false,
                false,
                MapErrors(creation.Errors));
        }

        logger.LogInformation(
            "User {UserId} registered a new account.",
            user.Id);

        var delivered = await SendConfirmationMessageAsync(
            user,
            command.Email,
            command.ReturnUrl,
            cancellationToken);
        return new AccountRegistrationResult(true, delivered, []);
    }

    public async Task<AccountEmailRequestResult>
        RequestEmailConfirmationAsync(
            string email,
            CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        var user = await accountLookup.FindUniqueByEmailAsync(email, cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        if (user is not null && !user.EmailConfirmed
            && await AllowAccountEmailAsync(user, cancellationToken))
        {
            await SendConfirmationMessageAsync(
                user,
                email,
                null,
                cancellationToken);
        }

        await PadToFloorAsync(started, cancellationToken);
        return new AccountEmailRequestResult(true);
    }

    private Task<bool> AllowAccountEmailAsync(ApplicationUser user, CancellationToken cancellationToken) =>
        abuseGuard?.AllowAccountEmailAsync(user.Id, cancellationToken) ?? Task.FromResult(true);

    private static async Task PadToFloorAsync(long started, CancellationToken cancellationToken)
    {
        var remaining = RemainingToFloor(System.Diagnostics.Stopwatch.GetElapsedTime(started));
        if (remaining > TimeSpan.Zero)
            await Task.Delay(remaining, cancellationToken);
    }

    /// <summary>What is left to wait so the request takes at least the floor; nothing once past it.</summary>
    internal static TimeSpan RemainingToFloor(TimeSpan elapsed) =>
        elapsed >= PublicEmailRequestFloor ? TimeSpan.Zero : PublicEmailRequestFloor - elapsed;

    public async Task<AccountEmailConfirmationDispatch>
        SendEmailConfirmationAsync(
            string userId,
            CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(userId);
        cancellationToken.ThrowIfCancellationRequested();
        var user = await userManager.FindByIdAsync(userId);
        cancellationToken.ThrowIfCancellationRequested();
        if (user is null)
            return AccountEmailConfirmationDispatch.NotFound;
        if (string.IsNullOrWhiteSpace(user.Email))
            return AccountEmailConfirmationDispatch.MissingEmail;
        if (user.EmailConfirmed)
            return AccountEmailConfirmationDispatch.AlreadyConfirmed;

        return await SendConfirmationMessageAsync(
                user,
                user.Email,
                null,
                cancellationToken)
            ? AccountEmailConfirmationDispatch.Sent
            : AccountEmailConfirmationDispatch.Failed;
    }

    public async Task<AccountEmailConfirmationResult> ConfirmEmailAsync(
        string? userId,
        string? encodedToken,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(userId)
            || string.IsNullOrWhiteSpace(encodedToken))
        {
            return InvalidConfirmationRequest();
        }

        var user = await userManager.FindByIdAsync(userId);
        cancellationToken.ThrowIfCancellationRequested();
        if (user is null)
        {
            return InvalidConfirmationRequest();
        }

        string token;
        try
        {
            token = DecodeToken(encodedToken);
        }
        catch (FormatException)
        {
            return InvalidConfirmationRequest();
        }

        var wasUnconfirmed = !await userManager.IsEmailConfirmedAsync(user);
        var confirmation = await userManager.ConfirmEmailAsync(user, token);
        cancellationToken.ThrowIfCancellationRequested();
        if (confirmation.Succeeded && wasUnconfirmed)
        {
            await PurgeUnprovenExternalLoginsAsync(user, cancellationToken);
        }

        logger.LogInformation(
            "Email confirmation for {UserId}: {Status}.",
            user.Id,
            confirmation.Succeeded ? "succeeded" : "failed");
        return new AccountEmailConfirmationResult(
            confirmation.Succeeded
                ? AccountEmailConfirmationStatus.Succeeded
                : AccountEmailConfirmationStatus.Failed,
            MapErrors(confirmation.Errors));
    }

    public async Task<AccountEmailRequestResult> RequestPasswordResetAsync(
        string email,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        var user = await accountLookup.FindUniqueByEmailAsync(email, cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        if (user is not null && await userManager.IsEmailConfirmedAsync(user)
            && await AllowAccountEmailAsync(user, cancellationToken))
        {
            await DispatchPasswordResetAsync(user, cancellationToken);
        }

        // Public recovery must not reveal existence, delivery outcome or the
        // email limit: same answer, same minimum time.
        await PadToFloorAsync(started, cancellationToken);
        return new AccountEmailRequestResult(true);
    }

    public async Task<AccountPasswordResetDispatch> SendPasswordResetAsync(
        string userId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var user = await userManager.FindByIdAsync(userId);
        if (user is null) return AccountPasswordResetDispatch.NotFound;
        if (string.IsNullOrWhiteSpace(user.Email)) return AccountPasswordResetDispatch.MissingEmail;
        if (!await userManager.IsEmailConfirmedAsync(user)) return AccountPasswordResetDispatch.EmailUnconfirmed;
        return await DispatchPasswordResetAsync(user, cancellationToken);
    }

    private async Task<AccountPasswordResetDispatch> DispatchPasswordResetAsync(
        ApplicationUser user, CancellationToken cancellationToken)
    {
        try
        {
            var token = await userManager.GeneratePasswordResetTokenAsync(user);
            var callbackUrl = BuildAbsolute(
                "/account/resetpassword",
                new Dictionary<string, string?>
                {
                    ["userId"] = user.Id,
                    ["code"] = EncodeToken(token),
                });
            var body = messages[
                "ResetPassword.Body",
                HtmlEncoder.Default.Encode(callbackUrl)].Value;
            await emailSender.SendEmailAsync(
                user.Email!,
                messages["ResetPassword.Subject", _productName].Value,
                body);
            cancellationToken.ThrowIfCancellationRequested();
            logger.LogInformation(
                "Password reset message accepted for user {UserId}.",
                user.Id);
            return AccountPasswordResetDispatch.Sent;
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            logger.LogError(
                exception,
                "Password reset message delivery failed for user {UserId}.",
                user.Id);
            return AccountPasswordResetDispatch.Failed;
        }

    }

    public async Task<AccountPasswordResetContext>
        GetPasswordResetContextAsync(
            string? userId,
            string? encodedToken,
            CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(userId)
            || string.IsNullOrWhiteSpace(encodedToken))
        {
            return new AccountPasswordResetContext(false, null);
        }

        var user = await userManager.FindByIdAsync(userId);
        cancellationToken.ThrowIfCancellationRequested();
        if (user is null)
        {
            return new AccountPasswordResetContext(false, null);
        }

        string token;
        try
        {
            token = DecodeToken(encodedToken);
        }
        catch (FormatException)
        {
            return new AccountPasswordResetContext(false, null);
        }

        var validToken = await userManager.VerifyUserTokenAsync(
            user,
            userManager.Options.Tokens.PasswordResetTokenProvider,
            UserManager<ApplicationUser>.ResetPasswordTokenPurpose,
            token);
        cancellationToken.ThrowIfCancellationRequested();
        if (!validToken)
        {
            return new AccountPasswordResetContext(false, null);
        }

        var label = await userManager.GetEmailAsync(user) ?? user.UserName;
        return string.IsNullOrWhiteSpace(label)
            ? new AccountPasswordResetContext(false, null)
            : new AccountPasswordResetContext(true, label);
    }

    public async Task<AccountPasswordResetResult> ResetPasswordAsync(
        AccountPasswordResetCommand command,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        cancellationToken.ThrowIfCancellationRequested();
        var user = await userManager.FindByIdAsync(command.UserId);
        cancellationToken.ThrowIfCancellationRequested();
        if (user is null)
        {
            return InvalidPasswordResetRequest();
        }

        string token;
        try
        {
            token = DecodeToken(command.EncodedToken);
        }
        catch (FormatException)
        {
            return InvalidPasswordResetRequest();
        }

        var reset = await userManager.ResetPasswordAsync(
            user,
            token,
            command.NewPassword);
        cancellationToken.ThrowIfCancellationRequested();
        if (reset.Succeeded)
        {
            // A password reset is the flow a victim uses AFTER losing control
            // of the account, so the attacker's existing access must not
            // survive it. ResetPasswordAsync rotates the security stamp
            // (invalidating cookies at the next stamp validation), but it does
            // NOT revoke issued OpenIddict refresh/access tokens, their
            // authorizations, or other browser sessions. Revoke everything —
            // unlike the authenticated change-password path there is no
            // current session to preserve, since this flow is unauthenticated.
            var revocation = await RevokePasswordResetSessionsAsync(
                user.Id,
                cancellationToken);
            if (revocation is not null)
            {
                logger.LogInformation(
                    "Password reset for user {UserId} revoked {TokenCount} tokens, "
                    + "{AuthorizationCount} authorizations and {BrowserSessionCount} browser sessions.",
                    user.Id,
                    revocation.RevokedTokens,
                    revocation.RevokedAuthorizations,
                    revocation.RevokedBrowserSessions);
            }

            // CAEP credential-change so SSF receivers can react (the
            // authenticated change-password path already emits this). Keep it
            // independent from local revocation: even if the database cleanup
            // exhausts its retries, receivers still get a chance to terminate
            // their own sessions.
            try
            {
                await securityEvents.CredentialChangedAsync(
                    user.Id,
                    sessionId: null,
                    new CaepCredentialChange(
                        CaepCredentialType.Password,
                        CaepChangeOperation.Updated),
                    cancellationToken);
            }
            catch (OperationCanceledException)
                when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                logger.LogError(
                    exception,
                    "Password reset for user {UserId} succeeded but the "
                    + "credential-change signal failed.",
                    user.Id);
            }

            logger.LogInformation(
                "Password reset succeeded for user {UserId}.",
                user.Id);
            if (securityNotifier is not null)
            {
                await AccountSelfService.NotifyAndRecordAsync(
                    securityNotifier, user, AccountSecurityChange.PasswordResetByLink, cancellationToken);
            }
        }

        return new AccountPasswordResetResult(
            reset.Succeeded
                ? AccountPasswordResetStatus.Succeeded
                : AccountPasswordResetStatus.Failed,
            MapErrors(reset.Errors));
    }

    private async Task<IdentityUserSessionRevocation?>
        RevokePasswordResetSessionsAsync(
            string userId,
            CancellationToken cancellationToken)
    {
        for (var attempt = 1; attempt <= ResetRevocationAttempts; attempt++)
        {
            try
            {
                var revocation = await sessionRevoker.RevokeAsync(
                    userId,
                    cancellationToken);
                PasswordResetRevocationCounter.Add(
                    1,
                    new KeyValuePair<string, object?>("outcome", "succeeded"),
                    new KeyValuePair<string, object?>("attempt", attempt));
                return revocation;
            }
            catch (OperationCanceledException)
                when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                var finalAttempt = attempt == ResetRevocationAttempts;
                PasswordResetRevocationCounter.Add(
                    1,
                    new KeyValuePair<string, object?>(
                        "outcome",
                        finalAttempt ? "failed" : "retry"),
                    new KeyValuePair<string, object?>("attempt", attempt));

                if (finalAttempt)
                {
                    // ResetPasswordAsync already committed the new password and
                    // rotated the security stamp. Returning a generic failure
                    // would make the user retry with an invalidated reset token,
                    // so retain the successful result while emitting a critical,
                    // metric-backed operational signal.
                    logger.LogCritical(
                        exception,
                        "Password reset for user {UserId} succeeded, but token, "
                        + "authorization and browser-session revocation failed "
                        + "after {AttemptCount} attempts. Existing OAuth sessions "
                        + "may remain valid and require operational intervention.",
                        userId,
                        ResetRevocationAttempts);
                    return null;
                }

                logger.LogWarning(
                    exception,
                    "Password reset session revocation for user {UserId} failed "
                    + "on attempt {Attempt}/{AttemptCount}; retrying.",
                    userId,
                    attempt,
                    ResetRevocationAttempts);
                await Task.Delay(
                    TimeSpan.FromMilliseconds(50 * attempt),
                    cancellationToken);
            }
        }

        return null;
    }

    /// <summary>
    /// Removes external logins bound to an account while its address was still
    /// unproven, at the moment the rightful owner proves it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This is the data-legacy half of the account pre-hijacking fix. The
    /// current external flow never binds before the proof, so nothing it
    /// creates is affected; accounts created by the earlier behaviour still
    /// carry a binding that the attacker would otherwise keep after the victim
    /// confirms the address.
    /// </para>
    /// <para>
    /// Gated on <c>RequireConfirmedEmail</c> because only under that policy is
    /// a legitimate binding on an unconfirmed account impossible: linking a
    /// provider requires an authenticated session, and signing in requires the
    /// confirmed address. Without the policy a user can legitimately sign in
    /// unconfirmed and link a provider, and purging would destroy their work.
    /// </para>
    /// </remarks>
    private async Task PurgeUnprovenExternalLoginsAsync(
        ApplicationUser user,
        CancellationToken cancellationToken)
    {
        if (!configuration.GetValue(
                "Sufficit:Identity:SignIn:RequireConfirmedEmail",
                true))
        {
            return;
        }

        var logins = await userManager.GetLoginsAsync(user);
        cancellationToken.ThrowIfCancellationRequested();
        foreach (var login in logins)
        {
            var removal = await userManager.RemoveLoginAsync(
                user,
                login.LoginProvider,
                login.ProviderKey);
            logger.LogWarning(
                "Removed external login {Provider} bound to {UserId} before the "
                + "address was proven. Removal succeeded: {Succeeded}. The "
                + "provider must be linked again from an authenticated session.",
                login.LoginProvider,
                user.Id,
                removal.Succeeded);
        }
    }

    private async Task<bool> SendConfirmationMessageAsync(
        ApplicationUser user,
        string email,
        string? returnUrl,
        CancellationToken cancellationToken)
    {
        try
        {
            var token = await userManager
                .GenerateEmailConfirmationTokenAsync(user);
            var callbackUrl = BuildAbsolute(
                "/account/confirmemail",
                new Dictionary<string, string?>
                {
                    ["userId"] = user.Id,
                    ["code"] = EncodeToken(token),
                    ["returnUrl"] = LocalUrlValidator.EnsureLocal(returnUrl),
                });
            var body = messages[
                "ConfirmEmail.Body",
                HtmlEncoder.Default.Encode(callbackUrl)].Value;
            await emailSender.SendEmailAsync(
                email,
                messages["ConfirmEmail.Subject", _productName].Value,
                body);
            cancellationToken.ThrowIfCancellationRequested();
            return true;
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            logger.LogError(
                exception,
                "Confirmation message delivery failed for user {UserId}.",
                user.Id);
            return false;
        }
    }

    private string BuildAbsolute(
        string relativePath,
        IEnumerable<KeyValuePair<string, string?>> query)
    {
        var pathWithQuery = QueryHelpers.AddQueryString(relativePath, query);
        var request = httpContextAccessor.HttpContext?.Request
            ?? throw new InvalidOperationException(
                "An HTTP request is required to build an account callback URL.");
        return publicOrigin.BuildAbsolute(request, pathWithQuery);
    }

    private static AccountRegistrationResult RegistrationFailure(
        string code,
        string description) =>
        new(false, false, [new AccountLifecycleError(code, description)]);

    private static AccountEmailConfirmationResult
        InvalidConfirmationRequest() =>
        new(AccountEmailConfirmationStatus.InvalidRequest, []);

    private static AccountPasswordResetResult InvalidPasswordResetRequest() =>
        new(AccountPasswordResetStatus.InvalidRequest, []);

    private static IReadOnlyList<AccountLifecycleError> MapErrors(
        IEnumerable<IdentityError> errors) =>
        errors
            .Select(error =>
            {
                // Finding #17 (anti-enumeration): collapse duplicate-username/
                // duplicate-email errors into a generic message so the
                // registration form does not reveal whether a specific
                // username or email is already taken.
                var description = error.Code switch
                {
                    "DuplicateUserName" => "The account could not be created. Check the information provided.",
                    "DuplicateEmail" => "The account could not be created. Check the information provided.",
                    _ => error.Description,
                };
                return new AccountLifecycleError(error.Code, description);
            })
            .ToArray();

    private static string EncodeToken(string token) =>
        WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(token));

    private static string DecodeToken(string encodedToken) =>
        Encoding.UTF8.GetString(
            WebEncoders.Base64UrlDecode(encodedToken));
}
