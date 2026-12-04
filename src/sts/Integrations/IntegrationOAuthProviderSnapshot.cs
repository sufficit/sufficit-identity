using Microsoft.Extensions.Configuration;
using Sufficit.Identity.Application.Integrations;

namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// The providers of a deployment at one moment: what the broker offers and which broker-only
/// schemes must exist. Immutable; the registry swaps one snapshot for the next.
/// </summary>
public sealed class IntegrationOAuthProviderSnapshot
{
    public IReadOnlyDictionary<string, IntegrationOAuthProvider> Providers { get; }

    /// <summary>Scheme name to its definition, for available broker-only providers.</summary>
    public IReadOnlyDictionary<string, IntegrationBrokerScheme> BrokerSchemes { get; }

    private IntegrationOAuthProviderSnapshot(
        IReadOnlyDictionary<string, IntegrationOAuthProvider> providers,
        IReadOnlyDictionary<string, IntegrationBrokerScheme> brokerSchemes)
    {
        Providers = providers;
        BrokerSchemes = brokerSchemes;
    }

    /// <param name="secret">Resolves a secret by its logical name; null when it is not set.</param>
    public static IntegrationOAuthProviderSnapshot Compute(
        IConfiguration configuration,
        Func<string, string?> secret,
        IEnumerable<IIntegrationProviderPlugin>? plugins = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(secret);
        var providers = new Dictionary<string, IntegrationOAuthProvider>(StringComparer.Ordinal);
        var schemes = new Dictionary<string, IntegrationBrokerScheme>(StringComparer.Ordinal);
        foreach (var descriptor in IntegrationOAuthProviderCatalog.All(configuration, plugins))
        {
            var clientId = secret(descriptor.ClientIdSecretName);
            var clientSecret = secret(descriptor.ClientSecretSecretName);
            var settings = IntegrationOAuthProviderSettings.Read(descriptor, configuration);
            var available = descriptor.Section(configuration).GetValue<bool>("Enabled")
                && !string.IsNullOrWhiteSpace(clientId)
                && !string.IsNullOrWhiteSpace(clientSecret);
            providers[descriptor.Id] = new IntegrationOAuthProvider(
                descriptor.Id,
                descriptor.DisplayName,
                descriptor.Scheme,
                new Uri(descriptor.AuthorizationEndpoint),
                new Uri(descriptor.TokenEndpoint),
                RegistrationEndpoint: null,
                descriptor.Scopes,
                clientId,
                clientSecret,
                available)
            {
                AccessHeaders = settings.AccessHeaders,
                OfflineConsent = descriptor.OfflineConsent,
                Source = descriptor.Source,
            };
            if (available && !descriptor.SignInProvider)
                schemes[descriptor.Scheme] = new IntegrationBrokerScheme(descriptor, clientId!, clientSecret!, settings);
        }
        return new IntegrationOAuthProviderSnapshot(providers, schemes);
    }
}
