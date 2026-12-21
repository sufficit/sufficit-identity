using Microsoft.Extensions.Logging;
using OpenIddict.Server;
using Sufficit.Identity.Application.Diagnostics;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;
using static OpenIddict.Server.OpenIddictServerHandlers;

namespace Sufficit.Identity.STS.Grants;

/// <summary>
/// Compares explicit key filters with the access token after claim destinations and
/// scope policies have run. A missing key does not make token issuance an error.
/// </summary>
internal sealed class EntitlementKeyAudit(ILogger<EntitlementKeyAudit> logger)
    : IOpenIddictServerHandler<ProcessSignInContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ProcessSignInContext>()
            .UseSingletonHandler<EntitlementKeyAudit>()
            .SetOrder(AttachSignInParameters.Descriptor.Order + 1_500)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public ValueTask HandleAsync(ProcessSignInContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.EndpointType != OpenIddictServerEndpointType.Token
            || context.Request is not { GrantType: GrantTypes.ClientCredentials or GrantTypes.TokenExchange } request
            || string.IsNullOrEmpty(request.ClientId)
            || !request.HasParameter(EntitlementContextRestriction.KeysParameter)
            || string.IsNullOrEmpty(context.Response.AccessToken))
            return ValueTask.CompletedTask;

        var principal = context.AccessTokenPrincipal ??
            (context.IssuedTokenType is TokenTypeIdentifiers.AccessToken ? context.IssuedTokenPrincipal : null);
        if (principal is null || !EntitlementContextRestriction.TryRead(request, out _, out var keys, out _)
            || keys is null)
            return ValueTask.CompletedTask;

        try
        {
            if (!logger.IsEnabled(LogLevel.Information))
                return ValueTask.CompletedTask;

            // Only report names the caller requested, never claim values or context identifiers.
            var granted = EntitlementContextRestriction.GrantedKeys(principal);
            var requested = keys.Order(StringComparer.OrdinalIgnoreCase).ToArray();
            logger.LogInformation(
                "Entitlement key audit client_id={client_id} grant_type={grant_type} " +
                "requested_keys=[{requested_keys}] granted_keys=[{granted_keys}] unmatched_keys=[{unmatched_keys}]",
                LogValue.Sanitize(request.ClientId), LogValue.Sanitize(request.GrantType),
                requested.Select(LogValue.Sanitize).ToArray(),
                requested.Where(granted.Contains).Select(LogValue.Sanitize).ToArray(),
                requested.Where(key => !granted.Contains(key)).Select(LogValue.Sanitize).ToArray());
        }
        catch (Exception)
        {
            // A failing logging provider must not turn a successful grant into a failed request.
        }

        return ValueTask.CompletedTask;
    }
}
