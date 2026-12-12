using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using Sufficit.Identity.Core.Data;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.Core.Services;
using Sufficit.Identity.Application.Accounts;
using Sufficit.Identity.Management.Audit;
using Sufficit.Identity.Management.Users;
using Sufficit.Identity.Management.Authorization;
using Sufficit.Identity.Application.Diagnostics;

namespace Sufficit.Identity.Management.Sessions;

internal sealed class SessionManagementService(
    AppDbContext database,
    ManagementOperationExecutor operations,
    UserManager<ApplicationUser> userManager,
    IOpenIddictTokenManager tokenManager,
    IIdentityUserSessionRevoker sessionRevoker,
    ILogger<SessionManagementService> logger) : ISessionManagementService
{
    public async Task<ManagementSessionPage> SearchAsync(
        ManagementSessionSearch query,
        ManagementRequestContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);

        var page = Math.Max(query.Page, 1);
        var pageSize = Math.Clamp(query.PageSize, 1, 100);
        var userId = NullIfWhiteSpace(query.UserId);
        var clientId = NullIfWhiteSpace(query.ClientId);
        var resource = new ManagementResource(
            ManagementResourceTypes.SessionCollection,
            userId);
        var decision = await DemandAsync(
            context,
            ManagementCapabilities.SessionsRead,
            resource,
            cancellationToken);

        var tokens =
            from token in database
                .Set<OpenIddictEntityFrameworkCoreToken>()
                .AsNoTracking()
            join application in database
                .Set<OpenIddictEntityFrameworkCoreApplication>()
                .AsNoTracking()
                on EF.Property<string?>(token, "ApplicationId")
                equals application.Id
                into applications
            from application in applications.DefaultIfEmpty()
            join user in database.Users.AsNoTracking()
                on token.Subject equals user.Id
                into users
            from user in users.DefaultIfEmpty()
            select new
            {
                token.Id,
                token.Subject,
                // Client-credentials tokens use the client subject and are
                // not Identity users. Keep the raw subject for filtering, but
                // expose a user ID only when the join resolved a real user.
                UserId = user == null ? null : token.Subject,
                UserName = user == null ? null : user.UserName,
                Email = user == null ? null : user.Email,
                ClientApplicationId = application == null ? null : application.Id,
                ClientId = application == null ? null : application.ClientId,
                ClientDisplayName =
                    application == null ? null : application.DisplayName,
                AuthorizationId =
                    EF.Property<string?>(token, "AuthorizationId"),
                token.Type,
                token.Status,
                token.CreationDate,
                token.ExpirationDate,
                token.RedemptionDate
            };

        if (userId is not null)
        {
            tokens = tokens.Where(token => token.Subject == userId);
        }
        if (clientId is not null)
        {
            tokens = tokens.Where(token => token.ClientId == clientId);
        }
        if (query.ActiveOnly)
        {
            tokens = tokens.Where(token =>
                token.Status == OpenIddictConstants.Statuses.Valid);
        }

        var search = NullIfWhiteSpace(query.Search);
        if (search is not null)
        {
            tokens = tokens.Where(token =>
                token.Subject != null && token.Subject.Contains(search)
                || token.UserName != null && token.UserName.Contains(search)
                || token.Email != null && token.Email.Contains(search)
                || token.ClientId != null && token.ClientId.Contains(search)
                || token.ClientDisplayName != null
                    && token.ClientDisplayName.Contains(search)
                || token.Type != null && token.Type.Contains(search)
                || token.Status != null && token.Status.Contains(search));
        }

        var totalCount = await tokens.CountAsync(cancellationToken);
        var rows = await tokens
            .OrderByDescending(token => token.CreationDate)
            .ThenBy(token => token.Id)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToArrayAsync(cancellationToken);
        var items = rows
            .Select(token => new ManagementSessionSummary(
                token.Id,
                token.UserId,
                token.UserName,
                token.Email,
                token.ClientId,
                token.ClientDisplayName,
                token.AuthorizationId,
                token.Type ?? "unknown",
                token.Status ?? "unknown",
                ToOffset(token.CreationDate),
                ToOffset(token.ExpirationDate),
                ToOffset(token.RedemptionDate),
                string.Equals(
                    token.Status,
                    OpenIddictConstants.Statuses.Valid,
                    StringComparison.Ordinal),
                token.ClientApplicationId))
            .ToArray();

        // L3 fix (eval): no audit row on read paths.

        return new ManagementSessionPage(
            items,
            page,
            pageSize,
            totalCount,
            userId,
            clientId,
            query.ActiveOnly);
    }

    public async Task RevokeAsync(
        string id,
        ManagementRequestContext context,
        CancellationToken cancellationToken = default)
    {
        id = RequiredId(id);
        var resource = new ManagementResource(
            ManagementResourceTypes.Session,
            id);
        var decision = await DemandAsync(
            context,
            ManagementCapabilities.SessionsRevoke,
            resource,
            cancellationToken);
        var token = await tokenManager.FindByIdAsync(id, cancellationToken);
        if (token is null)
        {
            throw new ManagementNotFoundException(
                "session_not_found",
                "The issued credential was not found.");
        }

        // Revoking a credential signs its owner out. Decide on the owner once
        // it is known; the first demand ran before the lookup so an operator
        // without the capability cannot probe which ids exist.
        var subject = await tokenManager.GetSubjectAsync(token, cancellationToken);
        if (!string.IsNullOrWhiteSpace(subject))
        {
            decision = await DemandAsync(
                context,
                ManagementCapabilities.SessionsRevoke,
                resource with { SubjectId = subject },
                cancellationToken);
        }

        if (!await tokenManager.TryRevokeAsync(token, cancellationToken) &&
            !await database.Set<OpenIddictEntityFrameworkCoreToken>().AnyAsync(
                credential => credential.Id == id && credential.Status == OpenIddictConstants.Statuses.Revoked,
                cancellationToken))
        {
            throw new ManagementConflictException(
                "session_revoke_failed",
                "The issued credential could not be revoked.");
        }

        database.ManagementAuditEvents.Add(
            ManagementAuditEventFactory.Create(
                context,
                ManagementCapabilities.SessionsRevoke,
                resource,
                decision,
                "succeeded",
                "session_revoked"));
        await database.SaveChangesAsync(cancellationToken);
        logger.LogInformation(
            "Revoked provider-issued credential {SessionId}. CorrelationId={CorrelationId}",
            LogValue.Sanitize(id),
            context.CorrelationId);
    }

    public async Task<ManagementUserSessionRevocation> RevokeAllForUserAsync(
        string userId,
        ManagementRequestContext context,
        CancellationToken cancellationToken = default)
    {
        userId = RequiredId(userId);
        var resource = new ManagementResource(
            ManagementResourceTypes.SessionCollection,
            userId,
            SubjectId: userId);
        var decision = await DemandAsync(
            context,
            ManagementCapabilities.SessionsRevoke,
            resource,
            cancellationToken);
        var user = await userManager.FindByIdAsync(userId);
        if (user is null)
        {
            throw new ManagementNotFoundException(
                "session_user_not_found",
                "The account was not found.");
        }

        var stampResult = await userManager.UpdateSecurityStampAsync(user);
        if (!stampResult.Succeeded)
        {
            throw new ManagementConflictException(
                "session_cookie_revoke_failed",
                "The account's sessions could not be invalidated.");
        }

        var result = await sessionRevoker.RevokeAsync(
            userId,
            cancellationToken);
        database.ManagementAuditEvents.Add(
            ManagementAuditEventFactory.Create(
                context,
                ManagementCapabilities.SessionsRevoke,
                resource,
                decision,
                "succeeded",
                "user_sessions_revoked"));
        await database.SaveChangesAsync(cancellationToken);
        logger.LogInformation(
            "Invalidated account sessions for {UserId}; revoked {TokenCount} credentials, {AuthorizationCount} authorizations and {SessionCount} browser sessions. CorrelationId={CorrelationId}",
            LogValue.Sanitize(userId),
            result.RevokedTokens,
            result.RevokedAuthorizations,
            result.RevokedBrowserSessions,
            context.CorrelationId);
        return new ManagementUserSessionRevocation(
            result.RevokedTokens,
            result.RevokedAuthorizations,
            result.RevokedBrowserSessions);
    }

    private Task<ManagementAuthorizationDecision> DemandAsync(
        ManagementRequestContext context,
        string capability,
        ManagementResource resource,
        CancellationToken cancellationToken) =>
        operations.DemandAsync(context, capability, resource, cancellationToken, auditDenial: false);

    private static string RequiredId(string? value)
    {
        var id = NullIfWhiteSpace(value);
        if (id is null)
        {
            throw new ManagementValidationException(
                "session_id_required",
                "Provide the session.",
                "id");
        }

        return id;
    }

    private static string? NullIfWhiteSpace(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static DateTimeOffset? ToOffset(DateTime? value) =>
        value is null
            ? null
            : new DateTimeOffset(
                DateTime.SpecifyKind(value.Value, DateTimeKind.Utc));
}
