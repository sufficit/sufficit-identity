using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;
using static OpenIddict.Server.OpenIddictServerHandlers;

namespace Sufficit.Identity.STS.Tokens;

/// <summary>
/// Announces a <c>request_uri</c> lifetime that never ends before the
/// <c>request_uri</c> does (RFC 9126 section 2.2).
/// </summary>
/// <remarks>
/// Expiration dates are whole seconds while the request arrives at any
/// fraction of one. OpenIddict rounds the difference to the nearest second,
/// so up to half a second of validity went unannounced and a client that
/// waited <c>expires_in</c> could still use the value. Only the announced
/// number changes; the expiration date does not.
/// </remarks>
internal sealed class RoundUpRequestUriLifetime : IOpenIddictServerHandler<ProcessSignInContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ProcessSignInContext>()
            .UseSingletonHandler<RoundUpRequestUriLifetime>()
            .SetOrder(AttachSignInParameters.Descriptor.Order + 1)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public ValueTask HandleAsync(ProcessSignInContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (context.EndpointType is OpenIddictServerEndpointType.PushedAuthorization
            && context.Response.ExpiresIn is not null
            && context.RequestTokenPrincipal?.GetExpirationDate() is { } expiration)
        {
            var remaining = expiration - context.Options.TimeProvider.GetUtcNow();
            context.Response.ExpiresIn = (long)Math.Ceiling(Math.Max(0, remaining.TotalSeconds));
        }

        return default;
    }
}
