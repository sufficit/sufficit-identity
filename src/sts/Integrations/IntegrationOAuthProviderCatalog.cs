using Microsoft.Extensions.Configuration;
using Sufficit.Identity.Application.Integrations;

namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// The integration providers of a deployment: the sign-in providers this server describes, the
/// providers contributed by plugins (<see cref="IIntegrationProviderPlugin"/>), and any plain
/// OAuth 2.0 provider declared only in configuration.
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
    ];

    /// <summary>Plugins compiled into the server; a directory plugin can never replace them.</summary>
    public static IReadOnlyList<IIntegrationProviderPlugin> BuiltInPlugins { get; } =
    [
        new Plugins.GitLabIntegrationPlugin(),
        new Plugins.DiscordIntegrationPlugin(),
    ];

    /// <summary>
    /// Every provider of a deployment, in precedence order: the sign-in providers, the compiled-in
    /// plugins, the given directory plugins, then the configuration-only ones. A later source
    /// never redefines a provider an earlier one already describes.
    /// </summary>
    public static IReadOnlyList<IntegrationOAuthProviderDescriptor> All(
        IConfiguration configuration,
        IEnumerable<IIntegrationProviderPlugin>? plugins = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var all = BuiltIn.ToList();
        foreach (var plugin in BuiltInPlugins.Concat(plugins ?? []))
        {
            IReadOnlyList<IntegrationProviderDefinition> definitions;
            try
            {
                definitions = plugin.Providers ?? [];
            }
            catch (Exception)
            {
                continue; // a faulty plugin contributes nothing; it must not stop the others
            }
            foreach (var definition in definitions)
                if (FromDefinition(plugin, definition) is { } descriptor) TryAdd(all, descriptor);
        }
        foreach (var section in configuration.GetSection(IntegrationOAuthProviderDescriptor.ConfigurationRoot).GetChildren())
            if (FromConfiguration(section) is { } descriptor) TryAdd(all, descriptor);
        return all;
    }

    private static void TryAdd(List<IntegrationOAuthProviderDescriptor> all, IntegrationOAuthProviderDescriptor descriptor)
    {
        if (all.Any(existing => string.Equals(existing.Id, descriptor.Id, StringComparison.Ordinal)
                || string.Equals(existing.ConfigurationName, descriptor.ConfigurationName, StringComparison.OrdinalIgnoreCase)
                || string.Equals(existing.Scheme, descriptor.Scheme, StringComparison.OrdinalIgnoreCase)))
            return;
        all.Add(descriptor);
    }

    private static IntegrationOAuthProviderDescriptor? FromDefinition(
        IIntegrationProviderPlugin plugin,
        IntegrationProviderDefinition? definition)
    {
        if (definition is null || !IsSafeName(definition.Name)
            || !IsHttps(definition.AuthorizationEndpoint, out var authorization)
            || !IsHttps(definition.TokenEndpoint, out var token))
            return null;
        var adapt = definition.Adapt;
        return new IntegrationOAuthProviderDescriptor(
            definition.Name.ToLowerInvariant(),
            string.IsNullOrWhiteSpace(definition.DisplayName) ? definition.Name : definition.DisplayName.Trim(),
            definition.Name,
            definition.Name + "Integration",
            authorization,
            token,
            (definition.Scopes ?? []).Where(scope => !string.IsNullOrWhiteSpace(scope)).Distinct(StringComparer.Ordinal).ToArray())
        {
            UserInformationEndpoint = IsHttps(definition.UserInformationEndpoint, out var userInformation) ? userInformation : null,
            UsePkce = definition.UsePkce,
            Source = "plugin:" + (string.IsNullOrWhiteSpace(plugin.Name) ? plugin.GetType().Name : plugin.Name.Trim()),
            AdaptSettings = adapt is null ? null : (section, settings) => Merge(settings, SafeAdapt(adapt, section)),
        };
    }

    private static IntegrationProviderExtras? SafeAdapt(
        Func<Func<string, string?>, IntegrationProviderExtras> adapt,
        IConfigurationSection section)
    {
        try
        {
            return adapt(key => section[key]);
        }
        catch (Exception)
        {
            return null; // a plugin's own settings rule failing leaves the common settings as read
        }
    }

    private static IntegrationOAuthProviderSettings Merge(
        IntegrationOAuthProviderSettings settings,
        IntegrationProviderExtras? extras)
    {
        if (extras is null) return settings;
        foreach (var scope in extras.AdditionalScopes ?? [])
            if (!string.IsNullOrWhiteSpace(scope)) settings = settings.WithScope(scope.Trim());
        foreach (var parameter in extras.AuthorizationParameters ?? new Dictionary<string, string>())
            settings = settings.WithParameter(parameter.Key, parameter.Value);
        foreach (var header in extras.AccessHeaders ?? new Dictionary<string, string>())
            settings = settings.WithHeader(header.Key, header.Value);
        return settings;
    }

    /// <summary>
    /// Sign-in providers that are not integration providers. Their names stay reserved: a provider
    /// called the same would claim the redirect path (<c>/signin-&lt;name&gt;</c>) their sign-in
    /// handler already answers.
    /// </summary>
    private static readonly string[] ReservedNames = ["Facebook", "Microsoft", "Apple", "Twitter", "OpenIdConnect"];

    // The name becomes an id, a route segment, a scheme and part of a secret name.
    private static bool IsSafeName(string? name) =>
        name is { Length: > 0 and <= 32 } && name.All(char.IsAsciiLetterOrDigit)
        && !ReservedNames.Contains(name, StringComparer.OrdinalIgnoreCase);

    private static IntegrationOAuthProviderDescriptor? FromConfiguration(IConfigurationSection section)
    {
        var name = section.Key;
        if (!IsSafeName(name)) return null;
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
            Source = "configuration",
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
