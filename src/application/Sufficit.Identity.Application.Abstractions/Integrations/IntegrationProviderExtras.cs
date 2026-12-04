namespace Sufficit.Identity.Application.Integrations;

/// <summary>Additions a provider derives from its deployment settings.</summary>
/// <param name="AdditionalScopes">Scopes added to the browser redirect only.</param>
/// <param name="AuthorizationParameters">Extra query parameters of the authorization request.</param>
/// <param name="AccessHeaders">Headers handed out with the access token.</param>
public sealed record IntegrationProviderExtras(
    IReadOnlyList<string>? AdditionalScopes = null,
    IReadOnlyDictionary<string, string>? AuthorizationParameters = null,
    IReadOnlyDictionary<string, string>? AccessHeaders = null);
