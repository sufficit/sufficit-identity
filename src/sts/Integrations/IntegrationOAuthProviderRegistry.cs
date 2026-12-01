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

        var google = StaticProvider(
            configuration,
            secretStore,
            id: "google-workspace",
            displayName: "Google Workspace",
            scheme: "Google",
            configurationName: "Google",
            authorizationEndpoint: "https://accounts.google.com/o/oauth2/v2/auth",
            tokenEndpoint: "https://oauth2.googleapis.com/token",
            scopes:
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
            ]);
        var github = StaticProvider(
            configuration,
            secretStore,
            id: "github",
            displayName: "GitHub",
            scheme: "GitHub",
            configurationName: "GitHub",
            authorizationEndpoint: "https://github.com/login/oauth/authorize",
            tokenEndpoint: "https://github.com/login/oauth/access_token",
            scopes:
            [
                "repo",
                "read:org",
                "read:user",
                "user:email",
                "workflow",
            ]);
        var gitlab = StaticProvider(
            configuration,
            secretStore,
            id: "gitlab",
            displayName: "GitLab",
            scheme: "GitLabIntegration",
            configurationName: "GitLab",
            authorizationEndpoint: "https://gitlab.com/oauth/authorize",
            tokenEndpoint: "https://gitlab.com/oauth/token",
            scopes: ["api"]);
        var discord = StaticProvider(
            configuration,
            secretStore,
            id: "discord",
            displayName: "Discord",
            scheme: "DiscordIntegration",
            configurationName: "Discord",
            authorizationEndpoint: "https://discord.com/oauth2/authorize",
            tokenEndpoint: "https://discord.com/api/oauth2/token",
            scopes: ["identify", "guilds"]);

        providers = new[] { google, github, gitlab, discord }
            .ToDictionary(value => value.Id, StringComparer.Ordinal);
    }

    public IReadOnlyCollection<IntegrationOAuthProvider> Providers =>
        providers.Values.ToArray();

    public IntegrationOAuthProvider? Find(string id) =>
        string.IsNullOrWhiteSpace(id)
            ? null
            : providers.GetValueOrDefault(id.Trim().ToLowerInvariant());

    private static IntegrationOAuthProvider StaticProvider(
        IConfiguration configuration,
        ISecretStore secretStore,
        string id,
        string displayName,
        string scheme,
        string configurationName,
        string authorizationEndpoint,
        string tokenEndpoint,
        IReadOnlyList<string> scopes)
    {
        var section = configuration.GetSection(
            $"Sufficit:Identity:ExternalProviders:{configurationName}");
        var logicalPrefix = configurationName.ToLowerInvariant();
        var clientId = ResolveSecret(
            secretStore,
            $"identity/external-providers/{logicalPrefix}/client-id");
        var clientSecret = ResolveSecret(
            secretStore,
            $"identity/external-providers/{logicalPrefix}/client-secret");
        return new IntegrationOAuthProvider(
            id,
            displayName,
            scheme,
            new Uri(authorizationEndpoint),
            new Uri(tokenEndpoint),
            RegistrationEndpoint: null,
            scopes,
            clientId,
            clientSecret,
            section["ProjectId"]?.Trim(),
            section.GetValue<bool>("Enabled")
                && !string.IsNullOrWhiteSpace(clientId)
                && !string.IsNullOrWhiteSpace(clientSecret));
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
    string? ProjectId,
    bool Available,
    Uri? Resource = null);
