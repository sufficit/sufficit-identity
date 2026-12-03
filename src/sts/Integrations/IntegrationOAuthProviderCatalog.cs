using Microsoft.Extensions.Configuration;

namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// The integration providers of a deployment: the ones this server ships a descriptor for, plus
/// any plain OAuth 2.0 provider declared only in configuration.
/// <para>
/// A configuration-only provider is a child of <c>ExternalProviders</c> that names both an
/// <c>AuthorizationEndpoint</c> and a <c>TokenEndpoint</c>:
/// </para>
/// <code>
/// "ExternalProviders": {
///   "Example": {
///     "Enabled": true,
///     "DisplayName": "Example",
///     "AuthorizationEndpoint": "https://auth.example.com/oauth/authorize",
///     "TokenEndpoint": "https://auth.example.com/oauth/token",
///     "Scopes": [ "read" ]
///   }
/// }
/// </code>
/// It is broker-only, its id is the lowercase section name, its redirect is
/// <c>/signin-&lt;id&gt;</c>, and its credentials are the secrets
/// <c>identity/external-providers/&lt;id&gt;/client-id</c> and <c>…/client-secret</c>.
/// </summary>
public static class IntegrationOAuthProviderCatalog
{
    public static IReadOnlyList<IntegrationOAuthProviderDescriptor> BuiltIn { get; } =
    [
        new("google-workspace", "Google Workspace", "Google", "Google",
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://oauth2.googleapis.com/token",
            [
                "openid",
                "profile",
                "email",
                "https://www.googleapis.com/auth/gmail.modify",
                "https://www.googleapis.com/auth/gmail.compose",
                "https://www.googleapis.com/auth/gmail.settings.basic",
                "https://www.googleapis.com/auth/drive",
                "https://www.googleapis.com/auth/documents",
                "https://www.googleapis.com/auth/spreadsheets",
                "https://www.googleapis.com/auth/presentations",
                "https://www.googleapis.com/auth/calendar.calendarlist.readonly",
                "https://www.googleapis.com/auth/calendar.events",
                "https://www.googleapis.com/auth/calendar.events.freebusy",
                "https://www.googleapis.com/auth/chat.spaces.readonly",
                "https://www.googleapis.com/auth/chat.memberships.readonly",
                "https://www.googleapis.com/auth/chat.messages.readonly",
                "https://www.googleapis.com/auth/chat.messages.create",
                "https://www.googleapis.com/auth/chat.users.readstate.readonly",
                "https://www.googleapis.com/auth/directory.readonly",
                "https://www.googleapis.com/auth/contacts.readonly",
            ])
        {
            SignInProvider = true,
            OfflineConsent = true,
            // ProjectId predates AccessHeaders: it is the quota project of the provider's APIs.
            AdaptSettings = (section, settings) => section["ProjectId"]?.Trim() is { Length: > 0 } project
                ? settings.WithHeader("X-Goog-User-Project", project)
                : settings,
        },
        new("github", "GitHub", "GitHub", "GitHub",
            "https://github.com/login/oauth/authorize",
            "https://github.com/login/oauth/access_token",
            ["repo", "read:org", "read:user", "user:email", "workflow"])
        {
            SignInProvider = true,
        },
        // Broker-only: GitLab's dynamic registration creates an MCP-only application even when
        // the requested registration scope is `api`, so a central confidential client is used.
        new("gitlab", "GitLab", "GitLab", "GitLabIntegration",
            "https://gitlab.com/oauth/authorize",
            "https://gitlab.com/oauth/token",
            ["api"])
        {
            UserInformationEndpoint = "https://gitlab.com/api/v4/user",
        },
        new("discord", "Discord", "Discord", "DiscordIntegration",
            "https://discord.com/oauth2/authorize",
            "https://discord.com/api/oauth2/token",
            ["identify", "guilds"])
        {
            UserInformationEndpoint = "https://discord.com/api/users/@me",
            // BotPermissions predates the common settings: one consent that also adds the
            // application's bot to a server the person chooses.
            AdaptSettings = (section, settings) =>
                section["BotPermissions"]?.Trim() is { Length: > 0 } permissions && ulong.TryParse(permissions, out _)
                    ? settings.WithScope("bot").WithParameter("permissions", permissions)
                    : settings,
        },
    ];

    /// <summary>Built-in descriptors followed by the configuration-only ones.</summary>
    public static IReadOnlyList<IntegrationOAuthProviderDescriptor> All(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var all = BuiltIn.ToList();
        foreach (var section in configuration.GetSection(IntegrationOAuthProviderDescriptor.ConfigurationRoot).GetChildren())
        {
            if (FromConfiguration(section) is not { } descriptor) continue;
            // A section can never redefine a built-in provider, whatever its casing.
            if (all.Any(existing => string.Equals(existing.Id, descriptor.Id, StringComparison.Ordinal)
                    || string.Equals(existing.ConfigurationName, descriptor.ConfigurationName, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(existing.Scheme, descriptor.Scheme, StringComparison.OrdinalIgnoreCase)))
                continue;
            all.Add(descriptor);
        }
        return all;
    }

    private static IntegrationOAuthProviderDescriptor? FromConfiguration(IConfigurationSection section)
    {
        var name = section.Key;
        // The name becomes an id, a route segment, a scheme and part of a secret name.
        if (name.Length is 0 or > 32 || !name.All(char.IsAsciiLetterOrDigit)) return null;
        if (!IsHttps(section["AuthorizationEndpoint"], out var authorization)
            || !IsHttps(section["TokenEndpoint"], out var token))
            return null;
        var scopes = section.GetSection("Scopes").GetChildren()
            .Select(child => child.Value?.Trim())
            .Where(value => !string.IsNullOrEmpty(value))
            .Select(value => value!)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        return new IntegrationOAuthProviderDescriptor(
            name.ToLowerInvariant(),
            section["DisplayName"]?.Trim() is { Length: > 0 } display ? display : name,
            name,
            name + "Integration",
            authorization,
            token,
            scopes)
        {
            UserInformationEndpoint = IsHttps(section["UserInformationEndpoint"], out var userInformation) ? userInformation : null,
            UsePkce = section.GetValue("UsePkce", true),
        };
    }

    private static bool IsHttps(string? value, out string endpoint)
    {
        endpoint = value?.Trim() ?? string.Empty;
        return Uri.TryCreate(endpoint, UriKind.Absolute, out var uri)
            && uri.Scheme == Uri.UriSchemeHttps
            && string.IsNullOrEmpty(uri.Fragment);
    }
}
