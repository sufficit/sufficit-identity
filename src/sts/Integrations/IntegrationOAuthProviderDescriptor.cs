using Microsoft.Extensions.Configuration;

namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// Everything the server needs to know about one integration provider, in one place. The provider
/// registry, the authentication scheme and the names of its secrets are all derived from it, so
/// adding a provider is adding one descriptor (or, for a plain OAuth 2.0 provider, one
/// configuration section: see <see cref="IntegrationOAuthProviderCatalog"/>).
/// </summary>
/// <param name="Id">Public id used in the broker's routes and by clients.</param>
/// <param name="ConfigurationName">Child of <c>ExternalProviders</c> holding its settings.</param>
/// <param name="Scheme">ASP.NET Core authentication scheme that runs the consent.</param>
public sealed record IntegrationOAuthProviderDescriptor(
    string Id,
    string DisplayName,
    string ConfigurationName,
    string Scheme,
    string AuthorizationEndpoint,
    string TokenEndpoint,
    IReadOnlyList<string> Scopes)
{
    /// <summary>
    /// True when a sign-in package registers the scheme elsewhere (the provider is also a way to
    /// sign in). False for a broker-only provider: its scheme is registered from this descriptor
    /// with no display name, so it is never offered on the sign-in page.
    /// </summary>
    public bool SignInProvider { get; init; }

    public string? UserInformationEndpoint { get; init; }

    public bool UsePkce { get; init; } = true;

    /// <summary>
    /// The provider only returns a refresh token when the consent explicitly asks for offline
    /// access and is shown again (Google's rule).
    /// </summary>
    public bool OfflineConsent { get; init; }

    /// <summary>Where the descriptor comes from, for operators: <c>built-in</c>,
    /// <c>plugin:&lt;name&gt;</c> or <c>configuration</c>.</summary>
    public string Source { get; init; } = "built-in";

    /// <summary>
    /// Turns provider-specific settings of earlier deployments into the common ones, so a
    /// descriptor can keep an existing configuration key working.
    /// </summary>
    public Func<IConfigurationSection, IntegrationOAuthProviderSettings, IntegrationOAuthProviderSettings>? AdaptSettings { get; init; }

    private string LogicalName => ConfigurationName.ToLowerInvariant();

    /// <summary>Redirect path registered at the provider for a broker-only scheme.</summary>
    public string CallbackPath => "/signin-" + LogicalName;

    public string ClientIdSecretName => $"identity/external-providers/{LogicalName}/client-id";

    public string ClientSecretSecretName => $"identity/external-providers/{LogicalName}/client-secret";

    public const string ConfigurationRoot = "Sufficit:Identity:ExternalProviders";

    public IConfigurationSection Section(IConfiguration configuration) =>
        configuration.GetSection($"{ConfigurationRoot}:{ConfigurationName}");
}
