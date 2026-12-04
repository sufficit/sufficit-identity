using System.Security.Cryptography;
using System.Text;

namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// Everything the authentication scheme of one available broker-only provider is built from.
/// </summary>
public sealed record IntegrationBrokerScheme(
    IntegrationOAuthProviderDescriptor Descriptor,
    string ClientId,
    string ClientSecret,
    IntegrationOAuthProviderSettings Settings)
{
    /// <summary>
    /// Changes whenever anything the scheme's options depend on changes, so the runtime knows a
    /// scheme must be rebuilt. It is a digest: the secret cannot be read back from it.
    /// </summary>
    public string Fingerprint { get; } = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n',
        Descriptor.Scheme, Descriptor.AuthorizationEndpoint, Descriptor.TokenEndpoint,
        Descriptor.UserInformationEndpoint, Descriptor.CallbackPath, Descriptor.UsePkce,
        string.Join(' ', Descriptor.Scopes), ClientId, ClientSecret,
        string.Join(' ', Settings.AdditionalScopes),
        string.Join('&', Settings.AuthorizationParameters.OrderBy(pair => pair.Key, StringComparer.Ordinal)
            .Select(pair => pair.Key + "=" + pair.Value))))));
}
