using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Sufficit.Identity.STS.Integrations;
using Sufficit.Identity.STS.Integrations.Plugins;

namespace Sufficit.Identity.STS;

public static partial class ServiceCollectionExtensions
{
    /// <summary>
    /// Wires the broker-only integration providers. Such a scheme has no display name, so it is
    /// never offered as a sign-in method: it exists to run the provider's consent for the
    /// integration broker, which keeps the resulting grant in the person's Vault.
    /// <para>
    /// The schemes the node's configuration and environment already describe are registered here,
    /// at startup. From then on <see cref="IntegrationProviderRuntime"/> adds, rebuilds and removes
    /// schemes as the provider set changes, through the same options setup.
    /// </para>
    /// </summary>
    private static void AddBrokerOnlyProviders(
        AuthenticationBuilder builder,
        IntegrationOAuthProviderRegistry registry)
    {
        var services = builder.Services;
        // What AddOAuth registers once per handler type; needed even when no scheme exists yet.
        services.TryAddTransient<OAuthHandler<OAuthOptions>>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<
            IPostConfigureOptions<OAuthOptions>,
            OAuthPostConfigureOptions<OAuthOptions, OAuthHandler<OAuthOptions>>>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<
            IConfigureOptions<OAuthOptions>, IntegrationBrokerSchemeOptionsSetup>());

        services.TryAddSingleton<IntegrationProviderPluginLoader>();
        services.TryAddSingleton<IntegrationProviderVaultSource>();
        services.TryAddSingleton<IntegrationProviderRuntime>();
        services.AddHostedService<IntegrationProviderRefreshWorker>();

        var startupSchemes = registry.Current.BrokerSchemes.Keys.ToArray();
        services.Configure<AuthenticationOptions>(options =>
        {
            foreach (var scheme in startupSchemes)
                options.AddScheme<OAuthHandler<OAuthOptions>>(scheme, displayName: null);
        });
    }
}
