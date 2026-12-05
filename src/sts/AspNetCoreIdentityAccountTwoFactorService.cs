using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.UI.Services;
using Microsoft.Extensions.Localization;
using Microsoft.Extensions.Logging;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.Core.Services;
using Sufficit.Identity.Application.Accounts;
using Sufficit.Identity.Application.Security;
using Sufficit.Identity.STS.Resources;

namespace Sufficit.Identity.STS;

/// <summary>
/// ASP.NET Identity adapter for authenticator-app two-factor management.
/// </summary>
public sealed class AspNetCoreIdentityAccountTwoFactorService(
    UserManager<ApplicationUser> userManager,
    ISecurityEventTrigger securityEvents,
    ICredentialMutationSecurityCoordinator credentialSecurity,
    IAssuranceLevelResolver assuranceLevelResolver,
    TwoFactorOptions options,
    ProductBrandingOptions branding,
    IEmailSender emailSender,
    IStringLocalizer<AccountMessages> messages,
    ILogger<AspNetCoreIdentityAccountTwoFactorService> logger)
    : IAccountTwoFactorService
{
    /// <summary>
    /// Purpose bound to the e-mail confirmation code that gates first-time
    /// authenticator enrollment. The code is produced by ASP.NET Identity's
    /// e-mail token provider (<see cref="TokenOptions.DefaultEmailProvider"/>),
    /// a short security-stamp-bound TOTP valid for a few minutes.
    /// </summary>
    internal const string EnrollmentEmailPurpose = "enable-two-factor";

    public async Task<AccountTwoFactorOverview?> GetOverviewAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken = default)
    {
        var user = await GetAuthenticatedUserAsync(principal, cancellationToken);
        return user is null
            ? null
            : await BuildOverviewAsync(user, cancellationToken);
    }

    public async Task<AccountTwoFactorResult> BeginSetupAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken = default)
    {
        var user = await GetAuthenticatedUserAsync(principal, cancellationToken);
        if (user is null)
        {
            return Unauthenticated();
        }

        var authorization = await credentialSecurity.AuthorizeAsync(
            principal,
            "two-factor-setup",
            cancellationToken: cancellationToken);
        if (!authorization.Allowed)
        {
            return AccountTwoFactorResult.Failure(
                authorization.ErrorCode!,
                authorization.ErrorDescription!,
                await BuildOverviewAsync(user, cancellationToken));
        }

        if (await userManager.GetTwoFactorEnabledAsync(user))
        {
            return AccountTwoFactorResult.Failure(
                "two-factor-already-enabled",
                "Two-factor authentication is already enabled.",
                await BuildOverviewAsync(user, cancellationToken));
        }

        // A stolen password must not be enough to enroll a second factor
        // (incident 2026-12-05). Enrollment proves control of the account's
        // e-mail; without a confirmed address there is nothing to prove it
        // against, so refuse and point the user at e-mail confirmation first.
        if (!await userManager.IsEmailConfirmedAsync(user))
        {
            return AccountTwoFactorResult.Failure(
                "two-factor-email-unconfirmed",
                "Confirm your account e-mail before enabling two-factor authentication.",
                await BuildOverviewAsync(user, cancellationToken));
        }

        var key = await userManager.GetAuthenticatorKeyAsync(user);
        if (string.IsNullOrWhiteSpace(key))
        {
            var reset = await userManager.ResetAuthenticatorKeyAsync(user);
            if (!reset.Succeeded)
            {
                return await FromIdentityResultAsync(
                    reset,
                    user,
                    cancellationToken);
            }

            key = await userManager.GetAuthenticatorKeyAsync(user);
        }

        if (string.IsNullOrWhiteSpace(key))
        {
            return AccountTwoFactorResult.Failure(
                "authenticator-key-unavailable",
                "The authenticator key could not be prepared.");
        }

        // Dispatch the e-mail proof AFTER the key is ready (its security stamp
        // is stable from here until EnableAsync verifies the code). A delivery
        // failure is surfaced so the user can retry rather than reach a confirm
        // screen with no code in their inbox.
        if (!await SendEnrollmentConfirmationAsync(user, cancellationToken))
        {
            return AccountTwoFactorResult.Failure(
                "two-factor-email-send-failed",
                "The confirmation code could not be sent to your e-mail. Try again.",
                await BuildOverviewAsync(user, cancellationToken));
        }

        var state = await BuildOverviewAsync(user, cancellationToken);
        logger.LogInformation(
            "User {UserId} began authenticator setup and was sent an e-mail confirmation code.",
            user.Id);
        return AccountTwoFactorResult.Success(state);
    }

    public async Task<AccountTwoFactorResult> EnableAsync(
        ClaimsPrincipal principal,
        string verificationCode,
        string emailConfirmationCode,
        CancellationToken cancellationToken = default)
    {
        var user = await GetAuthenticatedUserAsync(principal, cancellationToken);
        if (user is null)
        {
            return Unauthenticated();
        }

        var state = await BuildOverviewAsync(user, cancellationToken);
        var authorization = await credentialSecurity.AuthorizeAsync(
            principal,
            "two-factor-enable",
            cancellationToken: cancellationToken);
        if (!authorization.Allowed)
        {
            return AccountTwoFactorResult.Failure(
                authorization.ErrorCode!,
                authorization.ErrorDescription!,
                state);
        }

        if (state.IsEnabled)
        {
            return AccountTwoFactorResult.Failure(
                "two-factor-already-enabled",
                "Two-factor authentication is already enabled.",
                state);
        }

        if (state.AuthenticatorSetup is null)
        {
            return AccountTwoFactorResult.Failure(
                "authenticator-setup-required",
                "Start authenticator app setup before confirming the code.",
                state);
        }

        // Prove control of the account's e-mail BEFORE the authenticator key is
        // accepted. This is the gate that stops a password-only attacker from
        // enrolling their own second factor (incident 2026-12-05).
        if (!await userManager.IsEmailConfirmedAsync(user))
        {
            return AccountTwoFactorResult.Failure(
                "two-factor-email-unconfirmed",
                "Confirm your account e-mail before enabling two-factor authentication.",
                state);
        }

        var emailCode = NormalizeVerificationCode(emailConfirmationCode);
        if (emailCode.Length == 0)
        {
            return AccountTwoFactorResult.Failure(
                "two-factor-email-code-required",
                "Enter the confirmation code sent to your e-mail.",
                state);
        }

        cancellationToken.ThrowIfCancellationRequested();
        var emailProven = await userManager.VerifyUserTokenAsync(
            user,
            TokenOptions.DefaultEmailProvider,
            EnrollmentEmailPurpose,
            emailCode);
        if (!emailProven)
        {
            return AccountTwoFactorResult.Failure(
                "two-factor-email-code-invalid",
                "The e-mail confirmation code is invalid or has expired. Request a new code and try again.",
                state);
        }

        var code = NormalizeVerificationCode(verificationCode);
        if (code.Length != 6 || code.Any(character => character is < '0' or > '9'))
        {
            return AccountTwoFactorResult.Failure(
                "authenticator-code-invalid",
                "Enter the current six-digit code from the authenticator app. If it still fails, turn on automatic date and time on the phone and wait for the next code.",
                state);
        }

        cancellationToken.ThrowIfCancellationRequested();
        var valid = await userManager.VerifyTwoFactorTokenAsync(
            user,
            userManager.Options.Tokens.AuthenticatorTokenProvider,
            code);
        if (!valid)
        {
            return AccountTwoFactorResult.Failure(
                "authenticator-code-invalid",
                "The code is invalid or has expired. Turn on automatic date and time on the phone, wait for the next code and try again.",
                state);
        }

        var enabled = await userManager.SetTwoFactorEnabledAsync(user, true);
        if (!enabled.Succeeded)
        {
            return await FromIdentityResultAsync(
                enabled,
                user,
                cancellationToken);
        }

        var recoveryCodes = await GenerateRecoveryCodesInternalAsync(
            user,
            cancellationToken);
        if (recoveryCodes is not null)
        {
            var recoveryCompleted = await MfaRecoveryState.CompleteAsync(userManager, user);
            if (!recoveryCompleted.Succeeded)
                return await FromIdentityResultAsync(recoveryCompleted, user, cancellationToken);
        }
        var enabledState = await BuildOverviewAsync(user, cancellationToken);

        // Capture the pre-step-up AAL before the coordinator refreshes the
        // cookie principal. Enabling 2FA raises the session from Loa1 → Loa2.
        var previousLevel = assuranceLevelResolver.Resolve(principal);

        await credentialSecurity.CompleteAsync(
            user,
            principal,
            new CaepCredentialChange(
                CaepCredentialType.Otp,
                CaepChangeOperation.Created),
            cancellationToken);
        if (recoveryCodes is null)
        {
            return AccountTwoFactorResult.Failure(
                "recovery-codes-generation-failed",
                "Two-factor authentication was enabled, but recovery codes could not be generated. Generate new codes before leaving.",
                enabledState);
        }

        logger.LogInformation(
            "User {UserId} enabled authenticator two-factor authentication.",
            user.Id);

        // CAEP assurance-level-change: enabling 2FA stepped the session up
        // from Loa1 (password-only) to Loa2 (password + OTP).
        await securityEvents.AssuranceLevelChangedAsync(
            principal,
            user.Id,
            new CaepAssuranceLevelChange(
                CurrentLevel: CaepAssuranceLevel.Loa2,
                PreviousLevel: previousLevel),
            cancellationToken);

        return AccountTwoFactorResult.Success(enabledState, recoveryCodes);
    }

    public async Task<AccountTwoFactorResult> GenerateRecoveryCodesAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken = default)
    {
        var user = await GetAuthenticatedUserAsync(principal, cancellationToken);
        if (user is null)
        {
            return Unauthenticated();
        }

        if (!await userManager.GetTwoFactorEnabledAsync(user))
        {
            return AccountTwoFactorResult.Failure(
                "two-factor-not-enabled",
                "Enable two-factor authentication before generating recovery codes.",
                await BuildOverviewAsync(user, cancellationToken));
        }

        var authorization = await credentialSecurity.AuthorizeAsync(
            principal,
            "two-factor-recovery-code-regeneration",
            cancellationToken: cancellationToken);
        if (!authorization.Allowed)
        {
            return AccountTwoFactorResult.Failure(
                authorization.ErrorCode!,
                authorization.ErrorDescription!,
                await BuildOverviewAsync(user, cancellationToken));
        }

        var recoveryCodes = await GenerateRecoveryCodesInternalAsync(
            user,
            cancellationToken);
        var state = await BuildOverviewAsync(user, cancellationToken);
        if (recoveryCodes is null)
        {
            return AccountTwoFactorResult.Failure(
                "recovery-codes-generation-failed",
                "New recovery codes could not be generated.",
                state);
        }

        var recoveryCompleted = await MfaRecoveryState.CompleteAsync(userManager, user);
        if (!recoveryCompleted.Succeeded)
            return await FromIdentityResultAsync(recoveryCompleted, user, cancellationToken);
        state = await BuildOverviewAsync(user, cancellationToken);

        logger.LogInformation(
            "User {UserId} regenerated two-factor recovery codes.",
            user.Id);

        await credentialSecurity.CompleteAsync(
            user,
            principal,
            new CaepCredentialChange(
                CaepCredentialType.Otp,
                CaepChangeOperation.Updated),
            cancellationToken);

        return AccountTwoFactorResult.Success(state, recoveryCodes);
    }

    public async Task<AccountTwoFactorResult> ResetAuthenticatorAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken = default)
    {
        var user = await GetAuthenticatedUserAsync(principal, cancellationToken);
        if (user is null)
        {
            return Unauthenticated();
        }

        var authorization = await credentialSecurity.AuthorizeAsync(
            principal,
            "two-factor-authenticator-reset",
            cancellationToken: cancellationToken);
        if (!authorization.Allowed)
        {
            return AccountTwoFactorResult.Failure(
                authorization.ErrorCode!,
                authorization.ErrorDescription!,
                await BuildOverviewAsync(user, cancellationToken));
        }

        var disabled = await userManager.SetTwoFactorEnabledAsync(user, false);
        if (!disabled.Succeeded)
        {
            return await FromIdentityResultAsync(
                disabled,
                user,
                cancellationToken);
        }

        var reset = await userManager.ResetAuthenticatorKeyAsync(user);
        if (!reset.Succeeded)
        {
            return await FromIdentityResultAsync(
                reset,
                user,
                cancellationToken);
        }

        await DiscardRecoveryCodesAsync(user);
        await credentialSecurity.CompleteAsync(
            user,
            principal,
            new CaepCredentialChange(
                CaepCredentialType.Otp,
                CaepChangeOperation.Deleted),
            cancellationToken);
        var state = await BuildOverviewAsync(user, cancellationToken);
        logger.LogInformation(
            "User {UserId} reset their authenticator key.",
            user.Id);

        return AccountTwoFactorResult.Success(state);
    }

    public async Task<AccountTwoFactorResult> DisableAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken = default)
    {
        var user = await GetAuthenticatedUserAsync(principal, cancellationToken);
        if (user is null)
        {
            return Unauthenticated();
        }

        var authorization = await credentialSecurity.AuthorizeAsync(
            principal,
            "two-factor-disable",
            cancellationToken: cancellationToken);
        if (!authorization.Allowed)
        {
            return AccountTwoFactorResult.Failure(
                authorization.ErrorCode!,
                authorization.ErrorDescription!,
                await BuildOverviewAsync(user, cancellationToken));
        }

        var result = await userManager.SetTwoFactorEnabledAsync(user, false);
        if (result.Succeeded)
            await DiscardRecoveryCodesAsync(user);
        if (!result.Succeeded)
        {
            return await FromIdentityResultAsync(
                result,
                user,
                cancellationToken);
        }

        await credentialSecurity.CompleteAsync(
            user,
            principal,
            new CaepCredentialChange(
                CaepCredentialType.Otp,
                CaepChangeOperation.Deleted),
            cancellationToken);
        var state = await BuildOverviewAsync(user, cancellationToken);
        logger.LogInformation(
            "User {UserId} disabled authenticator two-factor authentication.",
            user.Id);

        return AccountTwoFactorResult.Success(state);
    }

    private async Task<AccountTwoFactorOverview> BuildOverviewAsync(
        ApplicationUser user,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var enabled = await userManager.GetTwoFactorEnabledAsync(user);
        var recoveryCodes = await userManager.CountRecoveryCodesAsync(user);
        AccountAuthenticatorSetup? setup = null;
        if (!enabled)
        {
            var key = await userManager.GetAuthenticatorKeyAsync(user);
            if (!string.IsNullOrWhiteSpace(key))
            {
                var accountName = await userManager.GetEmailAsync(user)
                    ?? await userManager.GetUserNameAsync(user)
                    ?? user.Id;
                setup = new AccountAuthenticatorSetup(
                    key,
                    FormatManualKey(key),
                    BuildAuthenticatorUri(accountName, key));
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        return new AccountTwoFactorOverview(enabled, recoveryCodes, setup,
            await MfaRecoveryState.IsRequiredAsync(userManager, user),
            // An enrollment in progress (key prepared, 2FA not yet on) demands
            // the e-mail confirmation code, so the UI must collect it.
            EmailConfirmationRequired: setup is not null);
    }

    /// <summary>
    /// Generates an e-mail confirmation code with ASP.NET Identity's e-mail
    /// token provider and sends it to the account address. Returns whether the
    /// message was accepted for delivery.
    /// </summary>
    private async Task<bool> SendEnrollmentConfirmationAsync(
        ApplicationUser user,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var email = await userManager.GetEmailAsync(user);
        if (string.IsNullOrWhiteSpace(email))
        {
            return false;
        }

        var code = await userManager.GenerateUserTokenAsync(
            user,
            TokenOptions.DefaultEmailProvider,
            EnrollmentEmailPurpose);
        var issuer = string.IsNullOrWhiteSpace(options.AuthenticatorIssuer)
            ? branding.ProductName
            : options.AuthenticatorIssuer.Trim();
        try
        {
            await emailSender.SendEmailAsync(
                email,
                messages["EnableTwoFactor.Subject", issuer].Value,
                messages["EnableTwoFactor.Body", code].Value);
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
                "Two-factor enrollment confirmation e-mail failed for user {UserId}.",
                user.Id);
            return false;
        }
    }

    /// <summary>
    /// Identity keeps the recovery codes when the key changes or 2FA is turned
    /// off. They are useless until a new enrollment replaces them, but stay
    /// stored; discard them, as the administrator reset already does (plan C3).
    /// </summary>
    private async Task DiscardRecoveryCodesAsync(ApplicationUser user)
    {
        if (await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 0) is null)
            logger.LogWarning("Recovery codes of user {UserId} could not be discarded.", user.Id);
    }

    private async Task<IReadOnlyList<string>?> GenerateRecoveryCodesInternalAsync(
        ApplicationUser user,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var count = Math.Clamp(options.RecoveryCodeCount, 1, 20);
        var codes = await userManager.GenerateNewTwoFactorRecoveryCodesAsync(
            user,
            count);
        cancellationToken.ThrowIfCancellationRequested();
        return codes?.ToArray();
    }

    private async Task<AccountTwoFactorResult> FromIdentityResultAsync(
        IdentityResult result,
        ApplicationUser user,
        CancellationToken cancellationToken) =>
        new(
            result.Succeeded,
            result.Errors
                .Select(error => new AccountSelfServiceError(
                    error.Code,
                    error.Description))
                .ToArray(),
            await BuildOverviewAsync(user, cancellationToken),
            []);

    private async Task<ApplicationUser?> GetAuthenticatedUserAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(principal);
        cancellationToken.ThrowIfCancellationRequested();
        if (principal.Identity?.IsAuthenticated != true)
        {
            return null;
        }

        var user = await userManager.GetUserAsync(principal);
        cancellationToken.ThrowIfCancellationRequested();
        return user;
    }

    private string BuildAuthenticatorUri(string accountName, string key)
    {
        // The issuer is what the user sees in their authenticator app, so it
        // names the deployment, not the software vendor.
        var issuer = string.IsNullOrWhiteSpace(options.AuthenticatorIssuer)
            ? branding.ProductName
            : options.AuthenticatorIssuer.Trim();
        return $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(accountName)}"
            + $"?secret={Uri.EscapeDataString(key)}"
            + $"&issuer={Uri.EscapeDataString(issuer)}&digits=6";
    }

    private static string FormatManualKey(string key) =>
        string.Join(
            ' ',
            Enumerable.Range(0, (key.Length + 3) / 4)
                .Select(index => key.Substring(
                    index * 4,
                    Math.Min(4, key.Length - index * 4))));

    private static string NormalizeVerificationCode(string? value) =>
        (value ?? "")
            .Replace(" ", "", StringComparison.Ordinal)
            .Replace("-", "", StringComparison.Ordinal);

    private static AccountTwoFactorResult Unauthenticated() =>
        AccountTwoFactorResult.Failure(
            "unauthenticated",
            "The session is not authenticated.");
}
