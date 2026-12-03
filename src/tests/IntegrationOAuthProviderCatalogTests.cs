using System.Net;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Sufficit.Identity.STS.Integrations;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// One descriptor per provider drives the registry, the scheme and the secret names, and a plain
/// OAuth 2.0 provider can be added from configuration alone.
/// </summary>
public sealed class IntegrationOAuthProviderCatalogTests
{
    private const string Root = "Sufficit:Identity:ExternalProviders";

    private static IConfiguration Configuration(params (string Key, string Value)[] values) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.ToDictionary(pair => $"{Root}:{pair.Key}", pair => (string?)pair.Value))
            .Build();

    private static IntegrationOAuthProviderRegistry Registry(IConfiguration configuration) =>
        new(configuration, new TestSecretStore(configuration));

    private static (string Key, string Value)[] Enabled(string name) =>
    [
        ($"{name}:Enabled", "true"), ($"{name}:ClientId", "client"), ($"{name}:ClientSecret", "secret"),
    ];

    [Fact]
    public void Built_in_ids_schemes_and_secret_names_are_a_stable_contract()
    {
        var contract = IntegrationOAuthProviderCatalog.BuiltIn.Select(descriptor =>
            $"{descriptor.Id}|{descriptor.Scheme}|{descriptor.SignInProvider}|{descriptor.ClientSecretSecretName}");
        Assert.Equal(
        [
            "google-workspace|Google|True|identity/external-providers/google/client-secret",
            "github|GitHub|True|identity/external-providers/github/client-secret",
            "gitlab|GitLabIntegration|False|identity/external-providers/gitlab/client-secret",
            "discord|DiscordIntegration|False|identity/external-providers/discord/client-secret",
        ], contract);
        // Redirects already registered at the providers.
        Assert.Equal("/signin-gitlab", IntegrationOAuthProviderCatalog.BuiltIn[2].CallbackPath);
        Assert.Equal("/signin-discord", IntegrationOAuthProviderCatalog.BuiltIn[3].CallbackPath);
    }

    [Fact]
    public void Discord_asks_only_the_persons_scopes_and_stays_off_until_enabled()
    {
        var discord = Registry(Configuration(Enabled("Discord"))).Find("discord")!;
        Assert.True(discord.Available);
        Assert.Equal("DiscordIntegration", discord.Scheme);
        Assert.Equal(["identify", "guilds"], discord.Scopes);
        Assert.Equal("https://discord.com/api/oauth2/token", discord.TokenEndpoint.ToString());
        Assert.False(Registry(Configuration(("Discord:Enabled", "false"), ("Discord:ClientId", "c"), ("Discord:ClientSecret", "s")))
            .Find("discord")!.Available);
    }

    [Fact]
    public void Earlier_provider_specific_keys_keep_working_through_the_common_settings()
    {
        var configuration = Configuration(
            ("Discord:BotPermissions", "274877975552"), ("Google:ProjectId", "project-1"), ("GitLab:Enabled", "true"));
        var byId = IntegrationOAuthProviderCatalog.BuiltIn.ToDictionary(descriptor => descriptor.Id);

        var discord = IntegrationOAuthProviderSettings.Read(byId["discord"], configuration);
        Assert.Equal(["bot"], discord.AdditionalScopes);
        Assert.Equal("274877975552", discord.AuthorizationParameters["permissions"]);

        var google = IntegrationOAuthProviderSettings.Read(byId["google-workspace"], configuration);
        Assert.Equal("project-1", google.AccessHeaders["X-Goog-User-Project"]);
        Assert.Equal("project-1", Registry(configuration).Find("google-workspace")!.AccessHeaders["X-Goog-User-Project"]);
        Assert.True(Registry(configuration).Find("google-workspace")!.OfflineConsent);

        var gitlab = IntegrationOAuthProviderSettings.Read(byId["gitlab"], configuration);
        Assert.Empty(gitlab.AdditionalScopes);
        Assert.Empty(gitlab.AuthorizationParameters);
        Assert.Empty(IntegrationOAuthProviderSettings.Read(byId["discord"], Configuration(("Discord:BotPermissions", "administrator"))).AdditionalScopes);
    }

    [Fact]
    public void Redirect_gains_the_extra_scopes_and_parameters_and_keeps_the_protocol_ones()
    {
        const string original = "https://discord.com/oauth2/authorize?client_id=app&scope=identify%20guilds"
            + "&response_type=code&redirect_uri=https%3A%2F%2Fidentity.example.test%2Fsignin-discord"
            + "&code_challenge=abc&code_challenge_method=S256&state=opaque";
        var settings = IntegrationOAuthProviderSettings.Empty
            .WithScope("bot").WithScope("bot").WithParameter("permissions", "8")
            .WithParameter("client_id", "attacker").WithParameter("redirect_uri", "https://evil.example")
            .WithParameter("state", "forged").WithParameter("scope", "everything");

        var changed = new Uri(IntegrationAuthorizationRedirect.Append(original, settings));
        var query = QueryHelpers.ParseQuery(changed.Query);

        Assert.Equal("https://discord.com/oauth2/authorize", changed.GetLeftPart(UriPartial.Path));
        Assert.Equal("identify guilds bot", query["scope"].ToString());
        Assert.Equal("8", query["permissions"].ToString());
        Assert.Equal("app", query["client_id"].ToString());
        Assert.Equal("https://identity.example.test/signin-discord", query["redirect_uri"].ToString());
        Assert.Equal("opaque", query["state"].ToString());
        Assert.Equal("abc", query["code_challenge"].ToString());
        Assert.Equal(original, IntegrationAuthorizationRedirect.Append(original, IntegrationOAuthProviderSettings.Empty));
    }

    private static (string Key, string Value)[] Example(string name = "Example") =>
    [
        .. Enabled(name),
        ($"{name}:DisplayName", "Example Service"),
        ($"{name}:AuthorizationEndpoint", "https://auth.example.test/oauth/authorize"),
        ($"{name}:TokenEndpoint", "https://auth.example.test/oauth/token"),
        ($"{name}:Scopes:0", "read"), ($"{name}:Scopes:1", "write"),
        ($"{name}:AdditionalScopes:0", "offline"),
        ($"{name}:AuthorizationParameters:prompt", "consent"),
        ($"{name}:AccessHeaders:X-Example-Tenant", "t1"),
    ];

    [Fact]
    public void A_plain_oauth_provider_is_added_from_configuration_alone()
    {
        var configuration = Configuration(Example());
        var descriptor = IntegrationOAuthProviderCatalog.All(configuration).Single(item => item.Id == "example");
        Assert.False(descriptor.SignInProvider);
        Assert.Equal("ExampleIntegration", descriptor.Scheme);
        Assert.Equal("/signin-example", descriptor.CallbackPath);
        Assert.Equal("identity/external-providers/example/client-id", descriptor.ClientIdSecretName);

        var provider = Registry(configuration).Find("example")!;
        Assert.True(provider.Available);
        Assert.Equal("Example Service", provider.DisplayName);
        Assert.Equal(["read", "write"], provider.Scopes);
        Assert.Equal("t1", provider.AccessHeaders["X-Example-Tenant"]);
        var settings = IntegrationOAuthProviderSettings.Read(descriptor, configuration);
        Assert.Equal(["offline"], settings.AdditionalScopes);
        Assert.Equal("consent", settings.AuthorizationParameters["prompt"]);
    }

    [Theory]
    [InlineData("AuthorizationEndpoint", "http://auth.example.test/authorize")] // not https
    [InlineData("TokenEndpoint", "")]
    [InlineData("TokenEndpoint", "not a url")]
    public void A_section_without_two_https_endpoints_is_not_a_provider(string key, string value)
    {
        var values = Example().Where(pair => pair.Key != $"Example:{key}").Append(($"Example:{key}", value)).ToArray();
        Assert.DoesNotContain(IntegrationOAuthProviderCatalog.All(Configuration(values)), item => item.Id == "example");
    }

    [Theory]
    [InlineData("discord")]   // a section cannot redefine a built-in provider, whatever its casing
    [InlineData("GITLAB")]
    [InlineData("Bad-Name")]  // the name becomes an id, a route segment and a secret name
    public void Configuration_cannot_redefine_a_built_in_provider_nor_use_an_unsafe_name(string name)
    {
        var all = IntegrationOAuthProviderCatalog.All(Configuration(Example(name)));
        Assert.Equal(IntegrationOAuthProviderCatalog.BuiltIn.Count, all.Count);
        Assert.Equal("https://discord.com/oauth2/authorize", all.Single(item => item.Id == "discord").AuthorizationEndpoint);
    }

    [Fact]
    public async Task The_server_registers_the_scheme_of_a_configured_provider_and_the_broker_offers_it()
    {
        await using var factory = new ManagementTestFactory(
            extraConfiguration: Example().ToDictionary(pair => $"{Root}:{pair.Key}", pair => (string?)pair.Value));
        await ((IAsyncLifetime)factory).InitializeAsync();

        var schemes = factory.Services.GetRequiredService<IAuthenticationSchemeProvider>();
        var scheme = await schemes.GetSchemeAsync("ExampleIntegration");
        Assert.NotNull(scheme);
        Assert.True(string.IsNullOrEmpty(scheme!.DisplayName)); // never offered on the sign-in page

        // An unusable ticket is refused as expired only for a provider the broker knows and offers.
        using var client = factory.CreateClient();
        Assert.Equal(HttpStatusCode.BadRequest,
            (await client.GetAsync("/api/integrations/oauth/example/start?ticket=invalid")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound,
            (await client.GetAsync("/api/integrations/oauth/unknown/start?ticket=invalid")).StatusCode);
    }
}
