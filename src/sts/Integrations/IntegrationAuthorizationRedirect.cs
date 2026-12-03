using Microsoft.AspNetCore.WebUtilities;

namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// Applies a provider's <see cref="IntegrationOAuthProviderSettings"/> to the authorization
/// redirect the OAuth handler built. Parameters the protocol itself owns can never be replaced
/// from configuration.
/// </summary>
public static class IntegrationAuthorizationRedirect
{
    private static readonly HashSet<string> Protected = new(StringComparer.OrdinalIgnoreCase)
    {
        "client_id", "redirect_uri", "response_type", "scope", "state",
        "code_challenge", "code_challenge_method",
    };

    public static string Append(string authorizationUri, IntegrationOAuthProviderSettings settings)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(authorizationUri);
        ArgumentNullException.ThrowIfNull(settings);
        if (settings.AdditionalScopes.Count == 0 && settings.AuthorizationParameters.Count == 0)
            return authorizationUri;

        var uri = new Uri(authorizationUri);
        var query = QueryHelpers.ParseQuery(uri.Query)
            .ToDictionary(pair => pair.Key, pair => pair.Value.ToString(), StringComparer.Ordinal);
        if (settings.AdditionalScopes.Count > 0)
        {
            var scopes = (query.GetValueOrDefault("scope") ?? string.Empty)
                .Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
            foreach (var scope in settings.AdditionalScopes)
                if (!scopes.Contains(scope, StringComparer.Ordinal)) scopes.Add(scope);
            query["scope"] = string.Join(' ', scopes);
        }
        foreach (var parameter in settings.AuthorizationParameters)
            if (!Protected.Contains(parameter.Key)) query[parameter.Key] = parameter.Value;
        return QueryHelpers.AddQueryString(uri.GetLeftPart(UriPartial.Path), query!);
    }
}
