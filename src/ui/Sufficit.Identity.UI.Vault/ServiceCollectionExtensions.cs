using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Sufficit.Blazor.UI;
using Sufficit.Identity.Management.Authorization;
using Sufficit.Identity.UI.Abstractions.Hosting;
using Sufficit.Identity.UI.Vault.Data;

namespace Sufficit.Identity.UI.Vault;

public static class VaultUiPolicies
{
    public const string User = "sufficit-identity-vault-user";
    public const string Admin = "sufficit-identity-vault-admin";
    public const string AdminManage = "sufficit-identity-vault-admin-manage";
    public const string AdminResolve = "sufficit-identity-vault-admin-resolve";
}

public sealed class VaultCapabilityRequirement(string capability)
    : IAuthorizationRequirement
{
    public string Capability { get; } = capability;
}

/// <summary>
/// Keeps the personal Vault UI composable when the optional management API is
/// disabled. The host replaces this deny-by-default resolver when management
/// is enabled, so the operator surface remains capability protected.
/// </summary>
internal sealed class DenyManagementEntitlementResolver : IManagementEntitlementResolver
{
    public ValueTask<ManagementEntitlements> ResolveAsync(
        System.Security.Claims.ClaimsPrincipal principal,
        CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(new ManagementEntitlements(
            new HashSet<string>(StringComparer.Ordinal)));
}

internal sealed class VaultCapabilityAuthorizationHandler(
    IManagementEntitlementResolver entitlements)
    : AuthorizationHandler<VaultCapabilityRequirement>
{
    protected override async Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        VaultCapabilityRequirement requirement)
    {
        var resolved = await entitlements.ResolveAsync(context.User);
        if (resolved.Contains(requirement.Capability))
            context.Succeed(requirement);
    }
}

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddSufficitIdentityVaultUI(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        var section = configuration.GetSection(VaultUiOptions.SectionName);
        services.AddOptions<VaultUiOptions>().Bind(section);
        services.TryAddSingleton<UiModuleRegistry>();
        services.TryAddSingleton<IUiModuleRegistry>(sp =>
            sp.GetRequiredService<UiModuleRegistry>());
        services.TryAddScoped<IManagementEntitlementResolver,
            DenyManagementEntitlementResolver>();
        services.AddSingleton(new UiModuleDescriptor(
            "sufficit-identity-vault-ui",
            UiSurface.Vault,
            new Version(0, 4, 0),
            new Version(0, 4, 0)));
        services.AddAuthorization(options =>
        {
            options.AddPolicy(VaultUiPolicies.User, policy =>
                policy.RequireAuthenticatedUser());
            options.AddPolicy(VaultUiPolicies.Admin, policy =>
            {
                policy.RequireAuthenticatedUser();
                policy.AddRequirements(new VaultCapabilityRequirement(
                    ManagementCapabilities.SecretsRead));
            });
            options.AddPolicy(VaultUiPolicies.AdminManage, policy =>
            {
                policy.RequireAuthenticatedUser();
                policy.AddRequirements(new VaultCapabilityRequirement(
                    ManagementCapabilities.SecretsManage));
            });
            options.AddPolicy(VaultUiPolicies.AdminResolve, policy =>
            {
                policy.RequireAuthenticatedUser();
                policy.AddRequirements(new VaultCapabilityRequirement(
                    ManagementCapabilities.SecretsResolve));
            });
        });
        services.AddScoped<IAuthorizationHandler,
            VaultCapabilityAuthorizationHandler>();
        services.AddCascadingAuthenticationState();
        services.AddLocalization();
        services.TryAddScoped<VaultDataSource>();
        services.AddRazorComponents().AddInteractiveServerComponents();
        // SUI component library — default theme (blue #2563eb). Vault has no
        // distinct brand color of its own; the library default is used.
        services.AddSufficitUI();
        return services;
    }

    public static IApplicationBuilder UseSufficitIdentityVaultUI(
        this WebApplication app,
        bool mapEndpoints = true)
    {
        MapEmbeddedAsset(app, "/_content/Sufficit.Identity.UI.Vault/vault.css",
            "Sufficit.Identity.UI.Vault.Assets.vault.css",
            "text/css; charset=utf-8");

        MapEmbeddedAsset(app, "/_content/Sufficit.Identity.UI.Vault/vault-entry.js",
            "Sufficit.Identity.UI.Vault.Assets.vault-entry.js",
            "text/javascript; charset=utf-8");

        app.MapPersonalVaultReveal();

        // When the public UI is embedded, it owns the single root Razor
        // component endpoint and adds this assembly as an additional route
        // assembly. Registering a second root map here creates duplicate
        // /_blazor/initializers and hub endpoints, which ASP.NET Core rejects
        // with AmbiguousMatchException during every interactive page load.
        if (mapEndpoints)
        {
            MapEmbeddedAsset(app, "/_content/Sufficit.Identity.UI.Vault/_framework/blazor.web.js",
                "Sufficit.Identity.UI.Vault.Assets.blazor.web.js", "text/javascript; charset=utf-8");
            app.UseAntiforgery();
            app.UseStaticFiles();
            app.MapRazorComponents<Components.App>()
                .AddInteractiveServerRenderMode();
        }

        return app;
    }

    private static void MapEmbeddedAsset(
        WebApplication app, string path, string resource, string contentType)
    {
        app.MapGet(path, (IWebHostEnvironment environment) =>
        {
            var assembly = typeof(ServiceCollectionExtensions).Assembly;
            var stream = assembly.GetManifestResourceStream(resource);
            return stream is null
                ? Results.NotFound()
                : Results.Stream(stream, contentType);
        }).AllowAnonymous();
    }
}
