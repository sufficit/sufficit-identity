using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using Sufficit.Identity.Core.Data;
using Sufficit.Identity.Management.Audit;
using Sufficit.Identity.Management.Authorization;
using Sufficit.Identity.Application.Diagnostics;

namespace Sufficit.Identity.Management.Authorizations;

internal sealed class AuthorizationManagementService(
    AppDbContext database,
    ManagementOperationExecutor operations,
    IOpenIddictAuthorizationManager authorizationManager,
    IOpenIddictTokenManager tokenManager,
    ILogger<AuthorizationManagementService> logger)
    : IAuthorizationManagementService
{
    public async Task<ManagementAuthorizationPage> SearchAsync(
        ManagementAuthorizationSearch query,
        ManagementRequestContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);

        var page = Math.Max(query.Page, 1);
        var pageSize = Math.Clamp(query.PageSize, 1, 100);
        var userId = NullIfWhiteSpace(query.UserId);
        var clientId = NullIfWhiteSpace(query.ClientId);
        var resource = new ManagementResource(
            ManagementResourceTypes.AuthorizationCollection,
            userId);
        var decision = await DemandAsync(
            context,
            ManagementCapabilities.AuthorizationsRead,
            resource,
            cancellationToken);

        var authorizations =
            from grant in database
                .Set<OpenIddictEntityFrameworkCoreAuthorization>()
                .AsNoTracking()
            join application in database
                .Set<OpenIddictEntityFrameworkCoreApplication>()
                .AsNoTracking()
                on EF.Property<string?>(grant, "ApplicationId")
                equals application.Id
                into applications
            from application in applications.DefaultIfEmpty()
            join user in database.Users.AsNoTracking()
                on grant.Subject equals user.Id
                into users
            from user in users.DefaultIfEmpty()
            select new
            {
                grant.Id,
                grant.Subject,
                // A client-credentials authorization uses the client subject
                // as its OpenIddict subject. It is not an Identity user and
                // must never be projected as a user-management resource ID.
                UserId = user == null ? null : grant.Subject,
                UserName = user == null ? null : user.UserName,
                Email = user == null ? null : user.Email,
                ClientId = application == null ? null : application.ClientId,
                ClientDisplayName =
                    application == null ? null : application.DisplayName,
                grant.Type,
                grant.Status,
                grant.CreationDate,
                grant.Scopes,
                CredentialCount = database
                    .Set<OpenIddictEntityFrameworkCoreToken>()
                    .Count(token =>
                        EF.Property<string?>(token, "AuthorizationId")
                            == grant.Id)
            };

        if (userId is not null)
        {
            authorizations = authorizations.Where(
                grant => grant.Subject == userId);
        }
        if (clientId is not null)
        {
            authorizations = authorizations.Where(
                grant => grant.ClientId == clientId);
        }
        if (query.ActiveOnly)
        {
            authorizations = authorizations.Where(grant =>
                grant.Status == OpenIddictConstants.Statuses.Valid);
        }

        var search = NullIfWhiteSpace(query.Search);
        if (search is not null)
        {
            authorizations = authorizations.Where(grant =>
                grant.Subject != null && grant.Subject.Contains(search)
                || grant.UserName != null && grant.UserName.Contains(search)
                || grant.Email != null && grant.Email.Contains(search)
                || grant.ClientId != null && grant.ClientId.Contains(search)
                || grant.ClientDisplayName != null
                    && grant.ClientDisplayName.Contains(search)
                || grant.Type != null && grant.Type.Contains(search)
                || grant.Status != null && grant.Status.Contains(search));
        }

        var totalCount = await authorizations.CountAsync(cancellationToken);
        var rows = await authorizations
            .OrderByDescending(grant => grant.CreationDate)
            .ThenBy(grant => grant.Id)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToArrayAsync(cancellationToken);
        var items = rows
            .Select(grant => new ManagementAuthorizationSummary(
                grant.Id,
                grant.UserId,
                grant.UserName,
                grant.Email,
                grant.ClientId,
                grant.ClientDisplayName,
                grant.Type ?? "unknown",
                grant.Status ?? "unknown",
                ToOffset(grant.CreationDate),
                ParseScopes(grant.Scopes),
                grant.CredentialCount,
                string.Equals(
                    grant.Status,
                    OpenIddictConstants.Statuses.Valid,
                    StringComparison.Ordinal)))
            .ToArray();

        // L3 fix (eval): no audit row on read paths.

        return new ManagementAuthorizationPage(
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
            ManagementResourceTypes.Authorization,
            id);
        var decision = await DemandAsync(
            context,
            ManagementCapabilities.AuthorizationsRevoke,
            resource,
            cancellationToken);
        var grant = await authorizationManager.FindByIdAsync(
            id,
            cancellationToken);
        if (grant is null)
        {
            throw new ManagementNotFoundException(
                "authorization_not_found",
                "The authorization was not found.");
        }

        // An authorization belongs to the user who granted it, and revoking it
        // revokes every credential it issued. Decide on that user now that the
        // grant is loaded.
        var subject = await authorizationManager.GetSubjectAsync(
            grant,
            cancellationToken);
        if (!string.IsNullOrWhiteSpace(subject))
        {
            decision = await DemandAsync(
                context,
                ManagementCapabilities.AuthorizationsRevoke,
                resource with { SubjectId = subject },
                cancellationToken);
        }

        var revokedCredentials = await tokenManager.RevokeByAuthorizationIdAsync(
            id,
            cancellationToken);
        // A bulk revocation can win while the manager still holds an older
        // instance. Confirm the persisted status before reporting a conflict.
        if (!await authorizationManager.TryRevokeAsync(grant, cancellationToken) &&
            !await database.Set<OpenIddictEntityFrameworkCoreAuthorization>().AnyAsync(
                authorization => authorization.Id == id && authorization.Status == OpenIddictConstants.Statuses.Revoked,
                cancellationToken))
        {
            throw new ManagementConflictException(
                "authorization_revoke_failed",
                "Could not revoke the authorization.");
        }

        database.ManagementAuditEvents.Add(
            ManagementAuditEventFactory.Create(
                context,
                ManagementCapabilities.AuthorizationsRevoke,
                resource,
                decision,
                "succeeded",
                "authorization_revoked"));
        await database.SaveChangesAsync(cancellationToken);
        logger.LogInformation(
            "Revoked authorization {AuthorizationId} and {TokenCount} related credentials. CorrelationId={CorrelationId}",
            LogValue.Sanitize(id),
            revokedCredentials,
            context.CorrelationId);
    }

    private Task<ManagementAuthorizationDecision> DemandAsync(
        ManagementRequestContext context,
        string capability,
        ManagementResource resource,
        CancellationToken cancellationToken) =>
        operations.DemandAsync(context, capability, resource, cancellationToken, auditDenial: false);

    private static IReadOnlyList<string> ParseScopes(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return [];
        }

        try
        {
            return JsonSerializer.Deserialize<string[]>(value) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static string RequiredId(string? value)
    {
        var id = NullIfWhiteSpace(value);
        if (id is null)
        {
            throw new ManagementValidationException(
                "authorization_id_required",
                "Provide the authorization.",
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
