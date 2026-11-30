using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Net.Http.Headers;

namespace Sufficit.Identity.Management.Authorization;

/// <summary>
/// Adds an actionable, non-sensitive Problem Details body when the management
/// policy rejects an already authenticated token before a controller runs,
/// together with the Bearer challenge RFC 6750 requires on that response.
/// Other policies and authentication challenges retain the framework's
/// standard behavior and headers.
/// </summary>
public sealed class ManagementAuthorizationMiddlewareResultHandler
    : IAuthorizationMiddlewareResultHandler
{
    private static readonly JsonSerializerOptions SerializerOptions =
        new(JsonSerializerDefaults.Web);
    private readonly AuthorizationMiddlewareResultHandler defaultHandler = new();

    public async Task HandleAsync(
        RequestDelegate next,
        HttpContext context,
        AuthorizationPolicy policy,
        PolicyAuthorizationResult authorizeResult)
    {
        if (!authorizeResult.Forbidden)
        {
            await defaultHandler.HandleAsync(
                next,
                context,
                policy,
                authorizeResult);

            // MCP clients bootstrap their OAuth flow from the 401 challenge;
            // point them at the Protected Resource Metadata document the
            // authentication handler's challenge does not mention
            // (RFC 9728 §5.1). Headers are still buffered at this point.
            if (authorizeResult.Challenged
                && context.Response.StatusCode
                    is StatusCodes.Status401Unauthorized
                && !context.Response.HasStarted
                && Mcp.McpResourceMetadataChallenge.TargetsMcpEndpoint(context))
            {
                Mcp.McpResourceMetadataChallenge.Advertise(
                    context,
                    policy.Requirements.OfType<ScopeRequirement>().FirstOrDefault()?.Scope);
            }

            return;
        }

        var failedRequirements = authorizeResult.AuthorizationFailure?
            .FailedRequirements ?? [];
        var missingScope = failedRequirements
            .OfType<ScopeRequirement>()
            .FirstOrDefault();
        var requiresMfa = failedRequirements.Any(
            requirement => requirement is MfaRequirement);

        if (missingScope is null && !requiresMfa)
        {
            await defaultHandler.HandleAsync(
                next,
                context,
                policy,
                authorizeResult);
            return;
        }

        var details = missingScope is not null
            ? CreateMissingScopeDetails(context, missingScope.Scope)
            : CreateMfaDetails(context);

        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        // RFC 6750 section 3: a response to a token that does not enable
        // access carries a Bearer challenge. The Problem Details body stays
        // for people; the header is what an OAuth client acts on.
        context.Response.Headers[HeaderNames.WWWAuthenticate] = missingScope is not null
            ? InsufficientScopeChallenge(missingScope.Scope)
            : InsufficientAuthenticationChallenge;
        if (Mcp.McpResourceMetadataChallenge.TargetsMcpEndpoint(context))
        {
            Mcp.McpResourceMetadataChallenge.Advertise(context);
        }

        context.Response.ContentType = "application/problem+json; charset=utf-8";
        await JsonSerializer.SerializeAsync(
            context.Response.Body,
            details,
            SerializerOptions,
            context.RequestAborted);
    }

    /// <summary>RFC 9470 section 3: the token lacks the required authentication strength.</summary>
    private const string InsufficientAuthenticationChallenge =
        "Bearer error=\"insufficient_user_authentication\", "
        + "error_description=\"A second authentication factor is required.\"";

    /// <summary>
    /// RFC 6750 section 3.1. The <c>scope</c> attribute is added only when
    /// the configured name fits the scope-token grammar of RFC 6749 section
    /// 3.3, which also keeps it from breaking out of the quoted string.
    /// </summary>
    internal static string InsufficientScopeChallenge(string requiredScope)
    {
        const string challenge =
            "Bearer error=\"insufficient_scope\", "
            + "error_description=\"The access token does not carry the required scope.\"";
        return Mcp.McpResourceMetadataChallenge.IsScopeToken(requiredScope)
            ? $"{challenge}, scope=\"{requiredScope}\""
            : challenge;
    }

    private static ProblemDetails CreateMissingScopeDetails(
        HttpContext context,
        string requiredScope)
    {
        var details = new ProblemDetails
        {
            Status = StatusCodes.Status403Forbidden,
            Title = "Missing required OAuth permission",
            Detail =
                "The session is authenticated, but the token does not contain the required OAuth permission. Renew the session and try again.",
            Instance = context.Request.Path
        };
        details.Extensions["reasonCode"] = "scope_required";
        details.Extensions["requiredPermission"] = requiredScope;
        details.Extensions["correlationId"] = context.TraceIdentifier;
        return details;
    }

    private static ProblemDetails CreateMfaDetails(HttpContext context)
    {
        var details = new ProblemDetails
        {
            Status = StatusCodes.Status403Forbidden,
            Title = "MFA required to continue",
            Detail =
                "The session is authenticated, but the token does not contain valid evidence of the second factor. Renew the session by completing MFA and try again.",
            Instance = context.Request.Path
        };
        details.Extensions["reasonCode"] = "mfa_required";
        details.Extensions["correlationId"] = context.TraceIdentifier;
        return details;
    }
}
