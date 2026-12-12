using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Sufficit.Identity.Management.Vault;

namespace Sufficit.Identity.UI.Vault.Data;

internal static class PersonalVaultRevealEndpoint
{
    private const string Path = "/vault/reveal";
    private const string CookieName = "__Secure-Sufficit.Vault.Reveal";

    internal static void MapPersonalVaultReveal(this IEndpointRouteBuilder endpoints) =>
        endpoints.MapPost(Path, RevealAsync)
            .ExcludeFromDescription()
            .WithMetadata(new RequestSizeLimitAttribute(4096))
            .AddEndpointFilter(ValidateFormAsync)
            .RequireAuthorization(new AuthorizeAttribute(VaultUiPolicies.User)
            {
                AuthenticationSchemes = IdentityConstants.ApplicationScheme
            });

    private static async ValueTask<object?> ValidateFormAsync(
        EndpointFilterInvocationContext invocation, EndpointFilterDelegate next)
    {
        var context = invocation.HttpContext;
        context.Response.Headers.CacheControl = "no-store";
        if (!context.Request.HasFormContentType)
            return Results.BadRequest();
        var antiforgery = context.RequestServices.GetRequiredService<IAntiforgery>();
        if (!await antiforgery.IsRequestValidAsync(context))
            return Results.BadRequest();
        return await next(invocation);
    }

    private static async Task<IResult> RevealAsync(HttpContext context, IAuthorizationService authorization)
    {
        var service = context.RequestServices.GetService<IPersonalVaultReveal>();
        if (service is null)
            return Results.Json(new { status = nameof(PersonalVaultRevealStatus.Unavailable) });

        var form = await context.Request.ReadFormAsync(context.RequestAborted);
        // Older personal clients omit the scope. Never reinterpret malformed
        // or repeated scopes as a request for a different namespace.
        var scope = form["scope"] switch
        {
            [] or ["personal"] => VaultRevealScope.Personal,
            ["global"] => VaultRevealScope.Global,
            _ => (VaultRevealScope?)null
        };
        if (scope is null)
            return Results.BadRequest();
        // Refuse before the authenticator code is spent; the management
        // service still re-checks the capability and namespace grant.
        if (scope == VaultRevealScope.Global
            && !(await authorization.AuthorizeAsync(context.User, VaultUiPolicies.AdminResolve)).Succeeded)
            return Results.Json(new
            {
                status = nameof(PersonalVaultRevealStatus.Forbidden),
                value = (string?)null,
                remainingMs = 0L
            });

        var result = await service.RevealAsync(context.User, scope.Value, form["name"].ToString(),
            form["code"].ToString(), context.Request.Cookies[CookieName], context.RequestAborted);
        if (result.Grant is { } grant)
        {
            context.Response.Cookies.Append(CookieName, grant, new CookieOptions
            {
                Path = Path,
                MaxAge = result.Remaining,
                HttpOnly = true,
                Secure = true,
                SameSite = SameSiteMode.Strict
            });
        }

        return Results.Json(new
        {
            status = result.Status.ToString(),
            value = result.Value,
            remainingMs = (long)result.Remaining.TotalMilliseconds
        });
    }
}
