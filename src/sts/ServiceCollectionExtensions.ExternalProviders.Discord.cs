using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Sufficit.Identity.STS.Integrations;
using Sufficit.Identity.Vault;

namespace Sufficit.Identity.STS;

public static partial class ServiceCollectionExtensions
{
    /// <summary>
    /// Discord is broker-only, like GitLab: no display name, so it is not offered as a sign-in
    /// method. The central application gives each integration user an <c>identify guilds</c>
    /// grant that Identity keeps in their personal Vault. When <c>BotPermissions</c> is set, the
    /// same consent also adds the application's bot to a server the person chooses.
    /// </summary>
    private static void AddDiscordIntegrationProvider(
        AuthenticationBuilder builder,
        IConfigurationSection section,
        ISecretStore secretStore)
    {
        var discord = section.GetSection("Discord");
        var clientId = ResolveSecret(secretStore, "identity/external-providers/discord/client-id");
        var clientSecret = ResolveSecret(secretStore, "identity/external-providers/discord/client-secret");
        if (!discord.GetValue<bool>("Enabled")
            || string.IsNullOrWhiteSpace(clientId)
            || string.IsNullOrWhiteSpace(clientSecret))
            return;

        var botPermissions = discord["BotPermissions"];
        builder.AddOAuth("DiscordIntegration", string.Empty, options =>
        {
            ConfigureExternalProvider(options);
            options.ClientId = clientId!;
            options.ClientSecret = clientSecret!;
            options.CallbackPath = "/signin-discord";
            options.AuthorizationEndpoint = "https://discord.com/oauth2/authorize";
            options.TokenEndpoint = "https://discord.com/api/oauth2/token";
            options.UserInformationEndpoint = "https://discord.com/api/users/@me";
            options.UsePkce = true;
            options.Events.OnRedirectToAuthorizationEndpoint = context =>
            {
                context.Response.Redirect(DiscordBotInstall.Append(context.RedirectUri, botPermissions));
                return Task.CompletedTask;
            };
        });
    }
}
