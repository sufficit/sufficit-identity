using Microsoft.AspNetCore.WebUtilities;

namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// Discord lets one consent both authorize the person and add the application's bot to a server
/// they choose: the <c>bot</c> scope plus a <c>permissions</c> bit set on the authorization
/// request. The broker's required scopes stay the person's own (<c>identify guilds</c>); the bot
/// part is added only to the browser redirect, so a consent that grants the person's scopes is
/// complete whether or not Discord echoes <c>bot</c> back.
/// </summary>
public static class DiscordBotInstall
{
    /// <summary>
    /// Returns <paramref name="authorizationUri"/> with the bot install added, or unchanged when
    /// <paramref name="permissions"/> is not a non-negative integer (the feature is then off).
    /// </summary>
    public static string Append(string authorizationUri, string? permissions)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(authorizationUri);
        if (string.IsNullOrWhiteSpace(permissions) || !ulong.TryParse(permissions.Trim(), out _))
            return authorizationUri;

        var uri = new Uri(authorizationUri);
        var query = QueryHelpers.ParseQuery(uri.Query)
            .ToDictionary(pair => pair.Key, pair => pair.Value.ToString(), StringComparer.Ordinal);
        var scopes = (query.GetValueOrDefault("scope") ?? string.Empty)
            .Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
        if (!scopes.Contains("bot", StringComparer.Ordinal)) scopes.Add("bot");
        query["scope"] = string.Join(' ', scopes);
        query["permissions"] = permissions.Trim();
        return QueryHelpers.AddQueryString(uri.GetLeftPart(UriPartial.Path), query!);
    }
}
