using Microsoft.Extensions.Configuration;
using Sufficit.Identity.Vault;

namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// Server-owned OAuth applications that can authorize the optional third-party
/// integrations an MCP client offers. Provider credentials never leave
/// Identity; device clients only receive short-lived user access tokens after
/// proving identity.mcp.
/// </summary>
public sealed class IntegrationOAuthProviderRegistry
{
    private readonly IReadOnlyDictionary<string, IntegrationOAuthProvider> providers;

    public IntegrationOAuthProviderRegistry(
        IConfiguration configuration,
        ISecretStore secretStore)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(secretStore);

        providers = IntegrationOAuthProviderCatalog.All(configuration)
            .Select(descriptor => Build(descriptor, configuration, secretStore))
            .ToDictionary(value => value.Id, StringComparer.Ordinal);
    }

    public IReadOnlyCollection<IntegrationOAuthProvider> Providers =>
        providers.Values.ToArray();

    public IntegrationOAuthProvider? Find(string id) =>
        string.IsNullOrWhiteSpace(id)
            ? null
            : providers.GetValueOrDefault(id.Trim().ToLowerInvariant());

    private static IntegrationOAuthProvider Build(
        IntegrationOAuthProviderDescriptor descriptor,
        IConfiguration configuration,
        ISecretStore secretStore)
    {
        var clientId = ResolveSecret(secretStore, descriptor.ClientIdSecretName);
        var clientSecret = ResolveSecret(secretStore, descriptor.ClientSecretSecretName);
        var settings = IntegrationOAuthProviderSettings.Read(descriptor, configuration);
        return new IntegrationOAuthProvider(
            descriptor.Id,
            descriptor.DisplayName,
            descriptor.Scheme,
            new Uri(descriptor.AuthorizationEndpoint),
            new Uri(descriptor.TokenEndpoint),
            RegistrationEndpoint: null,
            descriptor.Scopes,
            clientId,
            clientSecret,
            descriptor.Section(configuration).GetValue<bool>("Enabled")
                && !string.IsNullOrWhiteSpace(clientId)
                && !string.IsNullOrWhiteSpace(clientSecret))
        {
            AccessHeaders = settings.AccessHeaders,
            OfflineConsent = descriptor.OfflineConsent,
        };
    }

    private static string? ResolveSecret(ISecretStore store, string name) =>
        store.GetSecretAsync(name).GetAwaiter().GetResult();
}

public sealed record IntegrationOAuthProvider(
    string Id,
    string DisplayName,
    string? Scheme,
    Uri AuthorizationEndpoint,
    Uri TokenEndpoint,
    Uri? RegistrationEndpoint,
    IReadOnlyList<string> Scopes,
    string? ClientId,
    string? ClientSecret,
    bool Available,
    Uri? Resource = null)
{
    /// <summary>Headers handed out with the access token (deployment settings).</summary>
    public IReadOnlyDictionary<string, string> AccessHeaders { get; init; } =
        new Dictionary<string, string>();

    /// <summary>The consent must ask for offline access to obtain a refresh token.</summary>
    public bool OfflineConsent { get; init; }
}
