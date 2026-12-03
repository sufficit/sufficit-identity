using Microsoft.Extensions.Configuration;

namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// Deployment settings every provider accepts, read from its configuration section.
/// </summary>
/// <param name="AdditionalScopes">
/// Scopes added to the browser redirect only. They are not part of the scopes a stored grant must
/// carry, so a provider that does not echo them back still yields a complete authorization.
/// </param>
/// <param name="AuthorizationParameters">Extra query parameters of the authorization request.</param>
/// <param name="AccessHeaders">Headers the broker hands out with the access token.</param>
public sealed record IntegrationOAuthProviderSettings(
    IReadOnlyList<string> AdditionalScopes,
    IReadOnlyDictionary<string, string> AuthorizationParameters,
    IReadOnlyDictionary<string, string> AccessHeaders)
{
    public static IntegrationOAuthProviderSettings Empty { get; } = new(
        [], new Dictionary<string, string>(), new Dictionary<string, string>());

    public static IntegrationOAuthProviderSettings Read(
        IntegrationOAuthProviderDescriptor descriptor,
        IConfiguration configuration)
    {
        var section = descriptor.Section(configuration);
        var settings = new IntegrationOAuthProviderSettings(
            Values(section.GetSection("AdditionalScopes")),
            Pairs(section.GetSection("AuthorizationParameters")),
            Pairs(section.GetSection("AccessHeaders")));
        return descriptor.AdaptSettings?.Invoke(section, settings) ?? settings;
    }

    public IntegrationOAuthProviderSettings WithScope(string scope) =>
        AdditionalScopes.Contains(scope, StringComparer.Ordinal)
            ? this
            : this with { AdditionalScopes = [.. AdditionalScopes, scope] };

    public IntegrationOAuthProviderSettings WithParameter(string name, string value) =>
        this with { AuthorizationParameters = With(AuthorizationParameters, name, value) };

    public IntegrationOAuthProviderSettings WithHeader(string name, string value) =>
        this with { AccessHeaders = With(AccessHeaders, name, value) };

    private static Dictionary<string, string> With(
        IReadOnlyDictionary<string, string> source, string name, string value) =>
        new(source, StringComparer.Ordinal) { [name] = value };

    private static string[] Values(IConfigurationSection section) =>
        section.GetChildren()
            .Select(child => child.Value?.Trim())
            .Where(value => !string.IsNullOrEmpty(value))
            .Select(value => value!)
            .Distinct(StringComparer.Ordinal)
            .ToArray();

    private static Dictionary<string, string> Pairs(IConfigurationSection section) =>
        section.GetChildren()
            .Where(child => !string.IsNullOrWhiteSpace(child.Value))
            .ToDictionary(child => child.Key, child => child.Value!.Trim(), StringComparer.Ordinal);
}
