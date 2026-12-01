using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Sufficit.Identity.STS.Integrations;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

public sealed class DiscordIntegrationProviderTests
{
    private static IntegrationOAuthProviderRegistry Registry(bool enabled)
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Sufficit:Identity:ExternalProviders:Discord:Enabled"] = enabled ? "true" : "false",
                ["Sufficit:Identity:ExternalProviders:Discord:ClientId"] = "discord-client",
                ["Sufficit:Identity:ExternalProviders:Discord:ClientSecret"] = "discord-secret",
            })
            .Build();
        return new IntegrationOAuthProviderRegistry(configuration, new TestSecretStore(configuration));
    }

    [Fact]
    public void Discord_uses_a_central_confidential_client_for_the_persons_own_scopes()
    {
        var discord = Assert.IsType<IntegrationOAuthProvider>(Registry(enabled: true).Find("discord"));

        Assert.True(discord.Available);
        Assert.Equal("DiscordIntegration", discord.Scheme);
        Assert.Null(discord.RegistrationEndpoint);
        // The bot install is added to the browser redirect only: it is not a scope the person's
        // grant must carry, so it never makes a valid consent look incomplete.
        Assert.Equal(["identify", "guilds"], discord.Scopes);
        Assert.Equal("https://discord.com/api/oauth2/token", discord.TokenEndpoint.ToString());
    }

    [Fact]
    public void Discord_stays_unavailable_until_the_deployment_enables_it()
    {
        Assert.False(Registry(enabled: false).Find("discord")!.Available);
    }

    [Fact]
    public void Bot_install_adds_the_bot_scope_and_permissions_and_keeps_the_rest()
    {
        var original = "https://discord.com/oauth2/authorize?client_id=discord-client&scope=identify%20guilds"
            + "&response_type=code&redirect_uri=https%3A%2F%2Fidentity.example.test%2Fsignin-discord"
            + "&code_challenge=abc&code_challenge_method=S256&state=opaque";

        var changed = new Uri(DiscordBotInstall.Append(original, "274877975552"));
        var query = QueryHelpers.ParseQuery(changed.Query);

        Assert.Equal("https://discord.com/oauth2/authorize", changed.GetLeftPart(UriPartial.Path));
        Assert.Equal("identify guilds bot", query["scope"].ToString());
        Assert.Equal("274877975552", query["permissions"].ToString());
        Assert.Equal("discord-client", query["client_id"].ToString());
        Assert.Equal("https://identity.example.test/signin-discord", query["redirect_uri"].ToString());
        Assert.Equal("abc", query["code_challenge"].ToString());
        Assert.Equal("opaque", query["state"].ToString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("administrator")]
    [InlineData("-1")]
    public void Bot_install_is_off_without_a_numeric_permission_set(string? permissions)
    {
        const string original = "https://discord.com/oauth2/authorize?client_id=c&scope=identify%20guilds";
        Assert.Equal(original, DiscordBotInstall.Append(original, permissions));
    }

    [Fact]
    public void Bot_install_does_not_duplicate_the_scope()
    {
        var changed = DiscordBotInstall.Append("https://discord.com/oauth2/authorize?scope=identify%20bot", "8");
        Assert.Equal("identify bot", QueryHelpers.ParseQuery(new Uri(changed).Query)["scope"].ToString());
    }
}
