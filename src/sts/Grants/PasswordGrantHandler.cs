using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.STS.Security;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sufficit.Identity.STS.Grants;

/// <summary>
/// grant_type=password (legacy, default-off compatibility flag). CheckPasswordSignInAsync
/// enforces lockout; wrong-password, locked-out, not-allowed, unknown-user,
/// two-factor and throttled attempts all collapse into the SAME generic error
/// (no enumeration).
/// </summary>
/// <remarks>
/// The grant has no second step, and <see cref="SignInManager{TUser}.CheckPasswordSignInAsync"/>
/// verifies only the password: it never returns <c>RequiresTwoFactor</c>. An
/// account with two-factor authentication is therefore refused here, or the
/// grant would be a password-only way around its second factor. The same
/// shared <see cref="CredentialAbuseGuard"/> as the interactive login throttles
/// it per account and per IP; there is no human verification to offer a
/// machine client, so a verification decision is a refusal.
/// </remarks>
public sealed class PasswordGrantHandler(
    CredentialAbuseGuard abuseGuard,
    ILogger<PasswordGrantHandler> logger) : ITokenGrantHandler
{
    private const string GenericError = "Invalid username or password.";
    private static readonly ApplicationUser UnknownUser = new();
    private static string? unknownUserPasswordHash;

    public IReadOnlyCollection<string> HandledGrantTypes { get; } =
        [GrantTypes.Password];

    /// <summary>
    /// A hash produced by the configured hasher, so verifying against it runs
    /// the same algorithm and iteration count as a real account.
    /// </summary>
    private static string UnknownUserPasswordHash(UserManager<ApplicationUser> users) =>
        unknownUserPasswordHash ??= users.PasswordHasher.HashPassword(
            UnknownUser, Guid.NewGuid().ToString("N"));

    public async Task<IActionResult> HandleAsync(TokenGrantContext context)
    {
        var (httpContext, request, proof, ops) =
            (context.HttpContext, context.Request, context.Proof, context.Operations);
        var cancellationToken = httpContext.RequestAborted;
        var account = request.Username ?? string.Empty;
        var ip = ClientAddressPartition.Of(httpContext.Connection.RemoteIpAddress);

        var decision = await abuseGuard.EvaluateAsync(account, ip, cancellationToken);
        switch (decision.Action)
        {
            case CredentialAbuseAction.Block or CredentialAbuseAction.RequireVerification:
                await abuseGuard.RecordRefusalAsync(ip, cancellationToken);
                LogOutcome(decision.Action.ToString(), account, ip);
                return TokenGrantDispatcher.ForbidError(Errors.InvalidGrant, GenericError);
            case CredentialAbuseAction.Delay:
                await Task.Delay(decision.Delay, cancellationToken);
                break;
        }

        var user = await ops.UserManager.FindByNameAsync(account);

        Microsoft.AspNetCore.Identity.SignInResult result;
        if (user is not null)
        {
            result = await ops.SignInManager.CheckPasswordSignInAsync(
                user, request.Password!, lockoutOnFailure: true);
        }
        else
        {
            // Hash the submitted password anyway, so an unknown username costs
            // the same key derivation as a wrong password and response time
            // does not reveal which accounts exist.
            ops.UserManager.PasswordHasher.VerifyHashedPassword(
                UnknownUser, UnknownUserPasswordHash(ops.UserManager), request.Password!);
            result = Microsoft.AspNetCore.Identity.SignInResult.Failed;
        }

        await abuseGuard.RecordAttemptAsync(account, ip, cancellationToken);
        if (user is null || !result.Succeeded)
        {
            if (!result.IsLockedOut && !result.IsNotAllowed)
                await abuseGuard.RecordFailureAsync(account, ip, cancellationToken);
            LogOutcome("Failed", account, ip);
            return TokenGrantDispatcher.ForbidError(Errors.InvalidGrant, GenericError);
        }

        await abuseGuard.RecordSuccessAsync(account, cancellationToken);
        if (await ops.UserManager.GetTwoFactorEnabledAsync(user))
        {
            logger.LogWarning(
                "Password grant refused for user {UserId}: the account requires a second factor. Ip={Ip}.",
                user.Id, ip);
            return TokenGrantDispatcher.ForbidError(Errors.InvalidGrant, GenericError);
        }

        if (!await ops.SignInManager.CanSignInAsync(user))
        {
            LogOutcome("NotAllowed", account, ip);
            return TokenGrantDispatcher.ForbidError(Errors.InvalidGrant, GenericError);
        }

        var identity = await ops.BuildIdentityAsync(
            user,
            GrantOperations.CreateAuthenticationContextPrincipal(
                ["pwd"],
                ops.AuthenticationContextClasses.Map(
                    Sufficit.Identity.Application.Security.CaepAssuranceLevel.Loa1)),
            httpContext.User);
        identity.SetScopes(request.GetScopes());
        identity.SetResources(await ops.ResolveResourcesAsync(identity, request));
        GrantOperations.ApplyDpopBinding(identity, proof);

        LogOutcome("Succeeded", account, ip);
        return ops.SignIn(identity, request);
    }

    private void LogOutcome(string outcome, string account, string? ip) =>
        logger.LogInformation(
            "Password grant attempt. Outcome={Outcome}; AccountRef={AccountRef}; Ip={Ip}.",
            outcome,
            abuseGuard.AccountReference(account),
            ip);
}
