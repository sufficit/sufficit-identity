using Sufficit.Identity.Application.Integrations;

namespace Sufficit.Identity.STS.Integrations.Plugins;

/// <summary>
/// Discord through a central application asking only the person's own scopes. When the deployment
/// sets <c>BotPermissions</c>, the same consent also adds the application's bot to a server the
/// person chooses; the bot's own token is never handled here.
/// </summary>
public sealed class DiscordIntegrationPlugin : IIntegrationProviderPlugin
{
    public string Name => "Discord";

    public IReadOnlyList<IntegrationProviderDefinition> Providers { get; } =
    [
        new("Discord", "Discord",
            "https://discord.com/oauth2/authorize",
            "https://discord.com/api/oauth2/token",
            ["identify", "guilds"])
        {
            UserInformationEndpoint = "https://discord.com/api/users/@me",
            Adapt = setting => setting("BotPermissions")?.Trim() is { Length: > 0 } permissions
                    && ulong.TryParse(permissions, out _)
                ? new IntegrationProviderExtras(
                    AdditionalScopes: ["bot"],
                    AuthorizationParameters: new Dictionary<string, string> { ["permissions"] = permissions })
                : new IntegrationProviderExtras(),
        },
    ];
}
