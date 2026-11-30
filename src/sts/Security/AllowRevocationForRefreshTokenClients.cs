using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;
using static OpenIddict.Server.OpenIddictServerHandlerFilters;
using static OpenIddict.Server.OpenIddictServerHandlers;

namespace Sufficit.Identity.STS.Security;

/// <summary>
/// Decides which clients may call the revocation endpoint (RFC 7009).
/// Replaces OpenIddict's permission check, which admits only clients holding
/// the explicit revocation permission: no registration path grants that
/// permission, so no client could revoke anything.
/// </summary>
/// <remarks>
/// A client allowed to hold refresh tokens is allowed to revoke them, as RFC
/// 7009 section 2 expects of an authorization server that issues them. Any
/// other client still needs the explicit permission. Which tokens a caller
/// may revoke is unchanged: only its own.
/// </remarks>
internal sealed class AllowRevocationForRefreshTokenClients(IOpenIddictApplicationManager applications)
    : IOpenIddictServerHandler<ValidateRevocationRequestContext>
{
    internal const string Description =
        "This client application is not allowed to use the revocation endpoint.";

    /// <summary>The built-in check this handler stands in for.</summary>
    public static OpenIddictServerHandlerDescriptor Replaced =>
        Revocation.ValidateEndpointPermissions.Descriptor;

    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRevocationRequestContext>()
            .AddFilter<RequireClientIdParameter>()
            .AddFilter<RequireDegradedModeDisabled>()
            .AddFilter<RequireEndpointPermissionsEnabled>()
            .UseScopedHandler<AllowRevocationForRefreshTokenClients>()
            .SetOrder(Replaced.Order)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public async ValueTask HandleAsync(ValidateRevocationRequestContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var application = await applications.FindByClientIdAsync(context.ClientId!, context.CancellationToken)
            ?? throw new InvalidOperationException("The client application cannot be found.");

        if (await IsAllowedAsync(applications, application, context.CancellationToken))
        {
            return;
        }

        context.Reject(
            error: OpenIddictConstants.Errors.UnauthorizedClient,
            description: Description);
    }

    private static async ValueTask<bool> IsAllowedAsync(
        IOpenIddictApplicationManager applications,
        object application,
        CancellationToken cancellationToken) =>
        await applications.HasPermissionAsync(
            application, OpenIddictConstants.Permissions.Endpoints.Revocation, cancellationToken)
        || await applications.HasPermissionAsync(
            application, OpenIddictConstants.Permissions.GrantTypes.RefreshToken, cancellationToken);
}
