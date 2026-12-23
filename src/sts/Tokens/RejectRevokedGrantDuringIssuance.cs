using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;
using static OpenIddict.Server.OpenIddictServerHandlerFilters;
using static OpenIddict.Server.OpenIddictServerHandlers;

namespace Sufficit.Identity.STS.Tokens;

/// <summary>
/// Answers <c>invalid_grant</c> when a grant is revoked while its tokens are
/// being issued.
///
/// OpenIddict stores a token in two steps: it creates the entry, then attaches
/// the payload. A competing request that reuses the same device code or refresh
/// token revokes the whole authorization, and that bulk update can land between
/// both steps. The second write then fails its concurrency check, as it must
/// (it would otherwise undo the revocation), but the exception escaped as a 500.
/// The revocation itself is untouched.
/// </summary>
internal sealed class RejectRevokedGrantDuringIssuance(
    IOpenIddictTokenManager tokens,
    ILogger<RejectRevokedGrantDuringIssuance> logger) : IOpenIddictServerHandler<GenerateTokenContext>
{
    private readonly Protection.AttachTokenPayload _inner = new(tokens);

    /// <summary>Built-in handler this one wraps; it must be removed.</summary>
    public static OpenIddictServerHandlerDescriptor Replaced => Protection.AttachTokenPayload.Descriptor;

    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<GenerateTokenContext>()
            .AddFilter<RequireDegradedModeDisabled>()
            .AddFilter<RequireTokenStorageEnabled>()
            .AddFilter<RequireTokenPayloadPersisted>()
            .UseScopedHandler<RejectRevokedGrantDuringIssuance>()
            .SetOrder(Replaced.Order)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public async ValueTask HandleAsync(GenerateTokenContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        try
        {
            await _inner.HandleAsync(context);
        }
        // invalid_grant only exists at the token endpoint.
        catch (OpenIddictExceptions.ConcurrencyException)
            when (context.EndpointType is OpenIddictServerEndpointType.Token)
        {
            logger.LogInformation(
                "Token issuance stopped: the {TokenType} entry changed before its payload was stored, usually because the grant was revoked by a competing request.",
                context.TokenType);
            context.Reject(
                error: Errors.InvalidGrant,
                description: "The grant was revoked while its tokens were being issued.");
        }
    }
}
