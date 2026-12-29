using System.Security.Claims;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using OpenIddict.Server;
using Sufficit.Identity.Core.Data;
using Sufficit.Identity.Management.Audit;
using OidcClaims = OpenIddict.Abstractions.OpenIddictConstants.Claims;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;
using Sufficit.Identity.Management.Authorization;
using Sufficit.Identity.Application.Security;
using Sufficit.Identity.Application.Diagnostics;

namespace Sufficit.Identity.Management.OperatorTokens;

internal sealed partial class OperatorTokenManagementService(
    AppDbContext database,
    ManagementOperationExecutor operations,
    IOpenIddictTokenManager tokenManager,
    Sufficit.Identity.Application.Security.IPrivilegedTokenMintingService minting,
    IManagementEntitlementResolver entitlements,
    IOptions<ManagementOptions> options,
    IConfiguration configuration,
    TimeProvider timeProvider,
    ILogger<OperatorTokenManagementService> logger,
    ManagementOperationGuard guard)
    : IOperatorTokenManagementService
{
    internal const string TemporaryTokenMarker =
        "identity:temporary-operator-token";
    internal const string TemporaryClientId =
        "identity-operator-temporary";

    private const string PermissionClaimType = "permission";
    // Tokens issued before the vocabulary became product-neutral carry the
    // legacy prefix; readers resolve either (see ResolvePropertyKey).
    private const string TemporaryTokenPropertyPrefix =
        "urn:identity:temporary-token:";
    private const string LegacyTemporaryTokenPropertyPrefix =
        "urn:sufficit:identity:temporary-token:";
    private const string KindProperty = TemporaryTokenPropertyPrefix + "kind";
    private const string PurposeProperty = TemporaryTokenPropertyPrefix + "purpose";
    private const string CapabilitiesProperty =
        TemporaryTokenPropertyPrefix + "capabilities";
    private const string OperatorKind = "operator";

    private static readonly ManagementResource CollectionResource =
        new(ManagementResourceTypes.OperatorTokenCollection);

    private static readonly HashSet<string> NonDelegableCapabilities =
        new(StringComparer.Ordinal)
        {
            ManagementCapabilities.TokensIssue,
            ManagementCapabilities.TokensRevoke,
        };

    public async Task<OperatorTokenWorkspace> GetWorkspaceAsync(
        ManagementRequestContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        await guard.DemandAsync(
            context,
            ManagementCapabilities.TokensRead,
            CollectionResource,
            cancellationToken);

        var policy = options.Value.TemporaryOperatorToken;
        var grants = await entitlements.ResolveAsync(
            context.Operator,
            cancellationToken);
        var available = grants.Capabilities
            .Where(ManagementCapabilities.All.Contains)
            .Where(capability => !NonDelegableCapabilities.Contains(capability))
            .Order(StringComparer.Ordinal)
            .ToArray();
        var active = await ListActiveAsync(
            database,
            context.OperatorSubject,
            timeProvider.GetUtcNow(),
            cancellationToken);

        logger.LogDebug(
            "Temporary operator-token workspace read for subject {Subject}: active={ActiveCount}; availableCapabilities={CapabilityCount}; correlation={CorrelationId}.",
            context.OperatorSubject,
            active.Count,
            available.Length,
            context.CorrelationId);

        return new OperatorTokenWorkspace(
            policy.Enabled,
            options.Value.RequireMfa,
            HasMfaEvidence(context.Operator),
            ResolveDefaultLifetime(policy),
            ResolveMaximumLifetime(policy),
            ResolveMaximumCapabilities(policy),
            available,
            active);
    }

    public async Task<OperatorTokenIssueResult> IssueAsync(
        IssueOperatorTokenCommand command,
        ManagementRequestContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(context);

        var issueDecision = await guard.DemandAsync(
            context,
            ManagementCapabilities.TokensIssue,
            CollectionResource,
            cancellationToken,
            auditDenial: true,
            mintsCredential: true);

        if (context.Operator.FindFirst(TemporaryTokenMarker)?.Value is "true"
            || context.Operator.FindFirst(
                "identity:temporary-provisioning-token")?.Value is "true")
        {
            var nested = ManagementAuthorizationDecision.Denied(
                "temporary_token_cannot_mint");
            await TryWriteAuditAsync(
                context,
                ManagementCapabilities.TokensIssue,
                CollectionResource,
                nested,
                "denied",
                nested.ReasonCode,
                cancellationToken);
            throw new ManagementAccessException(nested);
        }

        TemporaryOperatorTokenOptions policy;
        string purpose;
        int lifetimeSeconds;
        IReadOnlyList<string> capabilities;
        try
        {
            policy = options.Value.TemporaryOperatorToken;
            if (!policy.Enabled)
            {
                throw new ManagementConflictException(
                    "temporary_operator_token_disabled",
                    "Issuing temporary Management tokens is disabled in this environment.");
            }

            purpose = NormalizePurpose(command.Purpose);
            lifetimeSeconds = ResolveLifetime(
                command.LifetimeSeconds,
                policy);
            capabilities = await ResolveCapabilitiesAsync(
                command.Capabilities,
                context,
                policy,
                cancellationToken);
        }
        catch (ManagementValidationException exception)
        {
            await RecordRejectedIssueAsync(
                context,
                issueDecision,
                "rejected",
                exception.ReasonCode,
                cancellationToken);
            throw;
        }
        catch (ManagementConflictException exception)
        {
            await RecordRejectedIssueAsync(
                context,
                issueDecision,
                "rejected",
                exception.ReasonCode,
                cancellationToken);
            throw;
        }
        catch (ManagementAccessException exception)
        {
            await RecordRejectedIssueAsync(
                context,
                exception.Decision,
                "denied",
                exception.Decision.ReasonCode,
                cancellationToken);
            throw;
        }

        var now = timeProvider.GetUtcNow();
        var expiration = now.AddSeconds(lifetimeSeconds);
        var scopes = new[] { options.Value.RequiredScope };

        await using var transaction = await database.Database
            .BeginTransactionAsync(cancellationToken);
        try
        {
            // A3 (eval 2026-08-14): minting mechanics (identity scaffolding,
            // resources-from-scopes, reference+persist dispatch) live in the
            // shared minting service; this issuer keeps its POLICY and its
            // missing-issuer error contract.
            var mint = await minting.MintAsync(
                new Sufficit.Identity.Application.Security.PrivilegedTokenMintRequest(
                    AuthenticationType: "TemporaryOperatorToken",
                    Subject: context.OperatorSubject,
                    ClientId: TemporaryClientId,
                    DisplayName: context.OperatorDisplayName ?? context.OperatorSubject,
                    CreatedAtUtc: now,
                    ExpiresAtUtc: expiration,
                    Scopes: scopes,
                    Resources: null,
                    StringClaims: new Dictionary<string, string>(StringComparer.Ordinal)
                    {
                        [TemporaryTokenMarker] = "true",
                        [PermissionClaimType] = string.Join(' ', capabilities),
                    },
                    EvidenceClaims: EvidenceClaims(context),
                    Issuer: ResolveIssuer()),
                cancellationToken);
            var tokenId = mint.TokenId;
            var token = await tokenManager.FindByIdAsync(
                    tokenId,
                    cancellationToken)
                ?? throw new InvalidOperationException(
                    "The temporary token record was not found.");

            var descriptor = new OpenIddictTokenDescriptor();
            await tokenManager.PopulateAsync(
                descriptor,
                token,
                cancellationToken);
            descriptor.Properties[KindProperty] =
                JsonSerializer.SerializeToElement(OperatorKind);
            descriptor.Properties[PurposeProperty] =
                JsonSerializer.SerializeToElement(purpose);
            descriptor.Properties[CapabilitiesProperty] =
                JsonSerializer.SerializeToElement(capabilities);
            await tokenManager.UpdateAsync(
                token,
                descriptor,
                cancellationToken);
            await PersistPropertiesAsync(
                tokenId,
                descriptor.Properties,
                cancellationToken);

            var resource = new ManagementResource(
                ManagementResourceTypes.OperatorToken,
                tokenId);
            database.ManagementAuditEvents.Add(
                ManagementAuditEventFactory.Create(
                    context,
                    ManagementCapabilities.TokensIssue,
                    resource,
                    issueDecision,
                    "succeeded",
                    "temporary_operator_token_issued"));
            await database.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);

            logger.LogInformation(
                "Temporary operator token issued for subject {Subject}: tokenId={TokenId}; expiresAt={ExpiresAtUtc}; capabilities={Capabilities}; correlation={CorrelationId}.",
                context.OperatorSubject,
                tokenId,
                expiration,
                string.Join(',', capabilities),
                context.CorrelationId);

            var summary = new OperatorTokenSummary(
                tokenId,
                purpose,
                now,
                expiration,
                Statuses.Valid,
                capabilities);
            return new OperatorTokenIssueResult(
                mint.Token!,
                "Bearer",
                expiration,
                scopes,
                capabilities,
                summary);
        }
        catch (OperationCanceledException)
        {
            await transaction.RollbackAsync(CancellationToken.None);
            database.ChangeTracker.Clear();
            throw;
        }
        catch (Exception exception)
        {
            await transaction.RollbackAsync(CancellationToken.None);
            database.ChangeTracker.Clear();
            logger.LogError(
                exception,
                "Temporary operator-token issuance failed for subject {Subject}; correlation={CorrelationId}.",
                context.OperatorSubject,
                context.CorrelationId);
            await TryWriteAuditAsync(
                context,
                ManagementCapabilities.TokensIssue,
                CollectionResource,
                issueDecision,
                "failed",
                "temporary_operator_token_failed",
                cancellationToken);
            throw;
        }
    }

    public async Task RevokeAsync(
        string id,
        ManagementRequestContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        var normalizedId = id?.Trim();
        if (string.IsNullOrWhiteSpace(normalizedId))
        {
            throw new ManagementValidationException(
                "operator_token_id_required",
                "The token identifier is required.",
                "id");
        }

        var resource = new ManagementResource(
            ManagementResourceTypes.OperatorToken,
            normalizedId);
        var decision = await guard.DemandAsync(
            context,
            ManagementCapabilities.TokensRevoke,
            resource,
            cancellationToken,
            auditDenial: true);
        var token = await FindOwnedAsync(
            normalizedId,
            context.OperatorSubject,
            cancellationToken);
        if (token is null)
        {
            throw new ManagementNotFoundException(
                "operator_token_not_found",
                "The temporary token does not exist or does not belong to the current operator.");
        }

        await using var transaction = await database.Database
            .BeginTransactionAsync(cancellationToken);
        try
        {
            if (!await tokenManager.TryRevokeAsync(token, cancellationToken))
            {
                throw new ManagementConflictException(
                    "operator_token_revoke_failed",
                    "The temporary token could not be revoked.");
            }

            database.ManagementAuditEvents.Add(
                ManagementAuditEventFactory.Create(
                    context,
                    ManagementCapabilities.TokensRevoke,
                    resource,
                    decision,
                    "succeeded",
                    "temporary_operator_token_revoked"));
            await database.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
            logger.LogInformation(
                "Temporary operator token revoked for subject {Subject}: tokenId={TokenId}; correlation={CorrelationId}.",
                context.OperatorSubject,
                LogValue.Sanitize(normalizedId),
                context.CorrelationId);
        }
        catch
        {
            await transaction.RollbackAsync(CancellationToken.None);
            database.ChangeTracker.Clear();
            throw;
        }
    }

    /// <summary>
    /// Filters in the database and leaves the payload there: the account's
    /// expired and revoked history is orders of magnitude larger than its live
    /// tokens.
    /// </summary>
    internal static async Task<IReadOnlyList<OperatorTokenSummary>> ListActiveAsync(
        AppDbContext database,
        string subject,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var nowUtc = now.UtcDateTime;
        var rows = await database
            .Set<OpenIddictEntityFrameworkCoreToken>()
            .AsNoTracking()
            .Where(token => token.Subject == subject
                && token.Status == Statuses.Valid
                && token.Type == TokenTypeIdentifiers.AccessToken
                && token.ExpirationDate > nowUtc
                && token.Properties != null)
            .Select(token => new
            {
                token.Id,
                token.CreationDate,
                token.ExpirationDate,
                token.Status,
                token.Properties,
            })
            .ToListAsync(cancellationToken);

        var result = new List<OperatorTokenSummary>();
        foreach (var row in rows)
        {
            var properties = JsonSerializer
                .Deserialize<Dictionary<string, JsonElement>>(row.Properties!) ?? [];
            if (!string.Equals(
                    GetStringProperty(properties, KindProperty),
                    OperatorKind,
                    StringComparison.Ordinal))
            {
                continue;
            }

            result.Add(new OperatorTokenSummary(
                row.Id!,
                GetStringProperty(properties, PurposeProperty)
                    ?? "Temporary operation",
                row.CreationDate is { } created
                    ? AsUtc(created)
                    : DateTimeOffset.MinValue,
                AsUtc(row.ExpirationDate!.Value),
                row.Status!,
                // Tokens issued before a capability rename store the retired
                // spelling; list them under the canonical name.
                GetStringArrayProperty(properties, CapabilitiesProperty)
                    .Select(ManagementCapabilities.Normalize)
                    .Distinct(StringComparer.Ordinal)
                    .Order(StringComparer.Ordinal)
                    .ToArray()));
        }

        return result
            .OrderByDescending(token => token.CreatedAtUtc)
            .Take(100)
            .ToArray();

        static DateTimeOffset AsUtc(DateTime value) =>
            new(DateTime.SpecifyKind(value, DateTimeKind.Utc));
    }

}
