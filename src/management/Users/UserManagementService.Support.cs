using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Sufficit.Identity.Core.Data;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.Core.Services;
using Sufficit.Identity.Application.Accounts;
using Sufficit.Identity.Application.Security;
using Sufficit.Identity.Management.Audit;
using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;
using Sufficit.Identity.Management.Authorization;

namespace Sufficit.Identity.Management.Users;

internal sealed partial class UserManagementService
{
    private static void EnsureProfileChangeSucceeded(
        IdentityResult result)
    {
        if (!result.Succeeded)
        {
            throw new ProfileIdentityException(result);
        }
    }

    private static string IdentityReasonCode(
        IdentityResult result,
        string fallback) =>
        result.Errors
            .Select(error => error.Code switch
            {
                "DuplicateUserName" => "user_name_conflict",
                "DuplicateEmail" => "user_email_conflict",
                "InvalidUserName" => "user_name_invalid",
                "InvalidEmail" => "user_email_invalid",
                "InvalidToken" => "user_password_reset_token_invalid",
                var code when code.StartsWith(
                    "Password",
                    StringComparison.Ordinal) =>
                    "user_password_invalid",
                _ => fallback
            })
            .FirstOrDefault() ?? fallback;

    private static void ThrowIdentityFailure(
        IdentityResult result,
        bool creatingUser)
    {
        var reasonCode = IdentityReasonCode(
            result,
            creatingUser
                ? "user_create_rejected"
                : "user_password_reset_rejected");
        if (reasonCode is "user_name_conflict" or "user_email_conflict")
        {
            throw new ManagementConflictException(
                reasonCode,
                reasonCode == "user_name_conflict"
                    ? "A user with this name already exists."
                    : "A user with this email already exists.");
        }

        var field = reasonCode switch
        {
            "user_name_invalid" => "userName",
            "user_email_invalid" => "email",
            _ => creatingUser ? "initialPassword" : "newPassword"
        };
        var messages = result.Errors
            .Select(error => error.Code switch
            {
                "PasswordTooShort" =>
                    "The password does not meet the configured minimum length.",
                "PasswordRequiresNonAlphanumeric" =>
                    "The password must contain a special character.",
                "PasswordRequiresDigit" =>
                    "The password must contain a digit.",
                "PasswordRequiresLower" =>
                    "The password must contain a lowercase letter.",
                "PasswordRequiresUpper" =>
                    "The password must contain an uppercase letter.",
                "PasswordRequiresUniqueChars" =>
                    "The password must contain more distinct characters.",
                "InvalidUserName" =>
                    "The user name contains characters that are not allowed.",
                "InvalidEmail" =>
                    "Provide a valid email address.",
                _ => "Review the information provided and try again."
            })
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        throw new ManagementValidationException(
            reasonCode,
            string.Join(' ', messages),
            field);
    }

    private static Exception ProfileIdentityFailure(
        IdentityResult result)
    {
        var reasonCode = IdentityReasonCode(
            result,
            "user_profile_update_rejected");
        if (reasonCode is "user_name_conflict" or "user_email_conflict")
        {
            return new ManagementConflictException(
                reasonCode,
                reasonCode == "user_name_conflict"
                    ? "A user with this name already exists."
                    : "A user with this email already exists.");
        }

        var field = reasonCode switch
        {
            "user_name_invalid" => "userName",
            "user_email_invalid" => "email",
            _ => null
        };
        var message = reasonCode switch
        {
            "user_name_invalid" =>
                "The user name contains characters that are not allowed.",
            "user_email_invalid" =>
                "Provide a valid email address.",
            _ => "Review the information provided and try again."
        };

        return new ManagementValidationException(
            reasonCode,
            message,
            field);
    }

    private sealed class ProfileIdentityException(
        IdentityResult result) : Exception
    {
        public IdentityResult Result { get; } = result;
    }

    private Task<ManagementAuthorizationDecision> DemandAsync(
        ManagementRequestContext context,
        string capability,
        ManagementResource resource,
        CancellationToken cancellationToken) =>
        operations.DemandAsync(context, capability, resource, cancellationToken, auditDenial: true);

    private Task WriteAuditAsync(
        ManagementRequestContext context,
        string capability,
        ManagementResource resource,
        ManagementAuthorizationDecision decision,
        string operationOutcome,
        string reasonCode,
        CancellationToken cancellationToken) =>
        operations.TryWriteAuditAsync(context, capability, resource, decision, operationOutcome, reasonCode, cancellationToken);

    private Task TryWriteAuditAsync(
        ManagementRequestContext context,
        string capability,
        ManagementResource resource,
        ManagementAuthorizationDecision decision,
        string operationOutcome,
        string reasonCode,
        CancellationToken cancellationToken) =>
        WriteAuditAsync(
            context,
            capability,
            resource,
            decision,
            operationOutcome,
            reasonCode,
            cancellationToken);

    /// <summary>
    /// Emails the owner after a committed password or lockout change and
    /// audits the delivery under the operator who made the change. The change
    /// itself is already audited; a delivery failure never fails it.
    /// </summary>
    private async Task NotifyOwnerAsync(
        ApplicationUser user,
        AccountSecurityChange change,
        ManagementRequestContext context,
        string capability,
        ManagementResource resource,
        ManagementAuthorizationDecision decision)
    {
        if (securityNotifier is null) return;
        var outcome = await securityNotifier.NotifyAsync(user, change, CancellationToken.None);
        if (outcome is AccountSecurityNotificationOutcome.Skipped) return;
        var queued = outcome is AccountSecurityNotificationOutcome.Queued;
        var optedOut = outcome is AccountSecurityNotificationOutcome.OptedOut;
        var prefix = change switch
        {
            AccountSecurityChange.PasswordResetByOperator => "user_password_reset",
            AccountSecurityChange.LockedByOperator => "user_locked",
            _ => "user_unlocked",
        };
        await TryWriteAuditAsync(
            context,
            capability,
            resource,
            decision,
            queued || optedOut ? "succeeded" : "failed",
            prefix + (queued ? "_notification_queued"
                : optedOut ? "_notification_opted_out"
                : "_notification_failed"),
            CancellationToken.None);
    }
}
