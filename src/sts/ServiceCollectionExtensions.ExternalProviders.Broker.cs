using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Sufficit.Identity.STS.Integrations;
using Sufficit.Identity.Vault;

namespace Sufficit.Identity.STS;

public static partial class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers the authentication scheme of every broker-only integration provider from its
    /// descriptor. Such a scheme has no display name, so it is never offered as a sign-in method:
    /// it exists to run the provider's consent for the integration broker, which keeps the
    /// resulting grant in the person's Vault. Sign-in providers register their own scheme.
    /// </summary>
    private static void AddBrokerOnlyProviders(
        AuthenticationBuilder builder,
        IConfiguration configuration,
        ISecretStore secretStore)
    {
        foreach (var descriptor in IntegrationOAuthProviderCatalog.All(configuration))
        {
            if (descriptor.SignInProvider) continue;
            var clientId = ResolveSecret(secretStore, descriptor.ClientIdSecretName);
            var clientSecret = ResolveSecret(secretStore, descriptor.ClientSecretSecretName);
            if (!descriptor.Section(configuration).GetValue<bool>("Enabled")
                || string.IsNullOrWhiteSpace(clientId)
                || string.IsNullOrWhiteSpace(clientSecret))
                continue;

            var settings = IntegrationOAuthProviderSettings.Read(descriptor, configuration);
            builder.AddOAuth(descriptor.Scheme, string.Empty, options =>
            {
                ConfigureExternalProvider(options);
                options.ClientId = clientId!;
                options.ClientSecret = clientSecret!;
                options.CallbackPath = descriptor.CallbackPath;
                options.AuthorizationEndpoint = descriptor.AuthorizationEndpoint;
                options.TokenEndpoint = descriptor.TokenEndpoint;
                if (descriptor.UserInformationEndpoint is not null)
                    options.UserInformationEndpoint = descriptor.UserInformationEndpoint;
                options.UsePkce = descriptor.UsePkce;
                options.Events.OnRedirectToAuthorizationEndpoint = context =>
                {
                    context.Response.Redirect(
                        IntegrationAuthorizationRedirect.Append(context.RedirectUri, settings));
                    return Task.CompletedTask;
                };
            });
        }
    }
}
