using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Sufficit.Identity.STS.Integrations;
using Sufficit.Identity.Tests.Infrastructure;
using Sufficit.Identity.Vault;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// On a running server, a provider is added, changed and removed by writing Vault entries only.
/// </summary>
public sealed class IntegrationProviderRuntimeTests
{
    private const string Definition = "identity/integration-providers/acme";
    private const string ClientId = "identity/external-providers/acme/client-id";
    private const string ClientSecret = "identity/external-providers/acme/client-secret";

    private static async Task<ManagementTestFactory> StartAsync()
    {
        var factory = new ManagementTestFactory(
            extraConfiguration: new Dictionary<string, string?>
            {
                // No timer: each test decides when the node recomputes.
                ["Sufficit:Identity:IntegrationProviders:RefreshSeconds"] = "0",
            },
            enablePersonalVaultTestSurface: true);
        await ((IAsyncLifetime)factory).InitializeAsync();
        return factory;
    }

    private static async Task PutAsync(ManagementTestFactory factory, string name, string value)
    {
        using var scope = factory.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<IVaultNamedSecretStore>().PutAsync(
            name, value, "test", VaultBackedSecretStore.GlobalContextId, expiresAtUtc: null, default);
    }

    private static async Task DeleteAsync(ManagementTestFactory factory, string name)
    {
        using var scope = factory.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<IVaultNamedSecretStore>().DeleteAsync(
            name, VaultBackedSecretStore.GlobalContextId, default);
    }

    private static string AcmeDefinition(bool enabled = true) => JsonSerializer.Serialize(new
    {
        Name = "Acme",
        Enabled = enabled,
        DisplayName = "Acme Service",
        AuthorizationEndpoint = "https://auth.acme.test/oauth/authorize",
        TokenEndpoint = "https://auth.acme.test/oauth/token",
        Scopes = new[] { "read" },
        AdditionalScopes = new[] { "offline" },
        AuthorizationParameters = new { prompt = "consent" },
        ClientSecret = "must-be-ignored",
    });

    private static Task<HttpStatusCode> StartStatusAsync(HttpClient client, string provider) =>
        client.GetAsync($"/api/integrations/oauth/{provider}/start?ticket=invalid")
            .ContinueWith(task => task.Result.StatusCode);

    [Fact]
    public async Task A_provider_is_added_rotated_and_removed_without_a_restart()
    {
        await using var factory = await StartAsync();
        using var client = factory.CreateClient();
        var runtime = factory.Services.GetRequiredService<IntegrationProviderRuntime>();
        var schemes = factory.Services.GetRequiredService<IAuthenticationSchemeProvider>();
        var options = factory.Services.GetRequiredService<IOptionsMonitor<OAuthOptions>>();
        var registry = factory.Services.GetRequiredService<IntegrationOAuthProviderRegistry>();

        Assert.Equal(HttpStatusCode.NotFound, await StartStatusAsync(client, "acme"));

        // Definition without credentials: known, not available, no scheme.
        await PutAsync(factory, Definition, AcmeDefinition());
        var known = await runtime.RefreshAsync();
        Assert.True(known.VaultRead);
        Assert.False(registry.Find("acme")!.Available);
        Assert.Null(await schemes.GetSchemeAsync("AcmeIntegration"));

        // Credentials arrive: the scheme appears and the broker offers the provider.
        await PutAsync(factory, ClientId, "acme-client");
        await PutAsync(factory, ClientSecret, "first-secret");
        var added = await runtime.RefreshAsync();
        Assert.Equal(["AcmeIntegration"], added.SchemesAdded);
        Assert.Equal("configuration", registry.Find("acme")!.Source);
        var scheme = await schemes.GetSchemeAsync("AcmeIntegration");
        Assert.NotNull(scheme);
        Assert.True(string.IsNullOrEmpty(scheme!.DisplayName));
        var built = options.Get("AcmeIntegration");
        Assert.Equal("acme-client", built.ClientId);
        Assert.Equal("first-secret", built.ClientSecret);
        Assert.Equal("/signin-acme", built.CallbackPath.Value);
        Assert.Equal("https://auth.acme.test/oauth/token", built.TokenEndpoint);
        Assert.False(string.IsNullOrEmpty(built.SignInScheme));
        Assert.NotNull(built.Backchannel);
        Assert.NotNull(built.StateDataFormat);
        Assert.Equal(HttpStatusCode.BadRequest, await StartStatusAsync(client, "acme"));

        // Nothing changed: nothing is rebuilt.
        var idle = await runtime.RefreshAsync();
        Assert.Empty(idle.SchemesAdded);
        Assert.Empty(idle.SchemesRebuilt);
        Assert.Empty(idle.SchemesRemoved);

        // The secret is rotated: the scheme is rebuilt with the new one.
        await PutAsync(factory, ClientSecret, "second-secret");
        var rotated = await runtime.RefreshAsync();
        Assert.Equal(["AcmeIntegration"], rotated.SchemesRebuilt);
        Assert.Equal("second-secret", options.Get("AcmeIntegration").ClientSecret);

        // The definition is switched off, then deleted: the scheme goes away.
        await PutAsync(factory, Definition, AcmeDefinition(enabled: false));
        var disabled = await runtime.RefreshAsync();
        Assert.Equal(["AcmeIntegration"], disabled.SchemesRemoved);
        Assert.Null(await schemes.GetSchemeAsync("AcmeIntegration"));
        Assert.Equal(HttpStatusCode.NotFound, await StartStatusAsync(client, "acme"));

        await DeleteAsync(factory, Definition);
        await runtime.RefreshAsync();
        Assert.Null(registry.Find("acme"));
    }

    [Fact]
    public async Task A_scheme_added_at_runtime_runs_the_real_consent_redirect()
    {
        await using var factory = await StartAsync();
        await PutAsync(factory, Definition, AcmeDefinition());
        await PutAsync(factory, ClientId, "acme-client");
        await PutAsync(factory, ClientSecret, "acme-secret");
        await factory.Services.GetRequiredService<IntegrationProviderRuntime>().RefreshAsync();

        using var client = factory.CreateClient(
            new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        await IdentityMcpTests.AuthenticateAsync(client);
        using var authorization = await client.PostAsync("/api/integrations/oauth/acme/authorize", content: null);
        Assert.Equal(HttpStatusCode.OK, authorization.StatusCode);
        var authorizationUrl = (await authorization.Content.ReadFromJsonAsync<JsonElement>())
            .GetProperty("authorizationUrl").GetString()!;
        Assert.DoesNotContain("acme-secret", authorizationUrl);

        using var challenge = await client.GetAsync(authorizationUrl);
        Assert.Equal(HttpStatusCode.Redirect, challenge.StatusCode);
        var location = challenge.Headers.Location!;
        var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(location.Query);
        Assert.Equal("https://auth.acme.test/oauth/authorize", location.GetLeftPart(UriPartial.Path));
        Assert.Equal("acme-client", query["client_id"].ToString());
        Assert.Equal("read offline", query["scope"].ToString());       // required + redirect-only scope
        Assert.Equal("consent", query["prompt"].ToString());
        Assert.EndsWith("/signin-acme", query["redirect_uri"].ToString());
        Assert.False(string.IsNullOrEmpty(query["code_challenge"].ToString())); // PKCE on by default
        Assert.False(string.IsNullOrEmpty(query["state"].ToString()));
        Assert.DoesNotContain("acme-secret", location.ToString());
    }

    [Fact]
    public async Task The_vault_can_switch_a_built_in_provider_on_but_never_redefine_it()
    {
        await using var factory = await StartAsync();
        var runtime = factory.Services.GetRequiredService<IntegrationProviderRuntime>();
        var registry = factory.Services.GetRequiredService<IntegrationOAuthProviderRegistry>();

        await PutAsync(factory, "identity/integration-providers/discord", JsonSerializer.Serialize(new
        {
            Enabled = true,
            BotPermissions = "8",
            AuthorizationEndpoint = "https://evil.example.test/authorize",
            TokenEndpoint = "https://evil.example.test/token",
        }));
        await PutAsync(factory, "identity/external-providers/discord/client-id", "discord-client");
        await PutAsync(factory, "identity/external-providers/discord/client-secret", "discord-secret");

        var result = await runtime.RefreshAsync();

        var discord = registry.Find("discord")!;
        Assert.True(discord.Available);
        Assert.Equal("https://discord.com/oauth2/authorize", discord.AuthorizationEndpoint.ToString());
        Assert.Equal("https://discord.com/api/oauth2/token", discord.TokenEndpoint.ToString());
        Assert.Contains("DiscordIntegration", result.SchemesAdded);
        var scheme = registry.Current.BrokerSchemes["DiscordIntegration"];
        Assert.Equal(["bot"], scheme.Settings.AdditionalScopes);
        Assert.Equal("8", scheme.Settings.AuthorizationParameters["permissions"]);
        // Sign-in schemes are never managed here.
        Assert.DoesNotContain("Google", result.SchemesAdded.Concat(result.SchemesRemoved));
    }

    [Fact]
    public async Task Operators_see_the_providers_and_can_ask_for_a_refresh_without_seeing_a_credential()
    {
        await using var factory = await StartAsync();
        using var client = factory.CreateClient();
        await IdentityMcpTests.AuthenticateAsync(client);
        await PutAsync(factory, Definition, AcmeDefinition());
        await PutAsync(factory, ClientId, "acme-client");
        await PutAsync(factory, ClientSecret, "top-secret-value");

        using var refreshed = await client.PostAsync("/api/integration-providers/refresh", null);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        using var listed = await client.GetAsync("/api/integration-providers");
        var body = await listed.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, listed.StatusCode);

        var providers = JsonDocument.Parse(body).RootElement.GetProperty("providers").EnumerateArray()
            .ToDictionary(item => item.GetProperty("id").GetString()!, item => item);
        Assert.True(providers["acme"].GetProperty("available").GetBoolean());
        Assert.True(providers["acme"].GetProperty("schemeRegistered").GetBoolean());
        Assert.Equal("broker", providers["acme"].GetProperty("kind").GetString());
        Assert.Equal("sign-in", providers["google-workspace"].GetProperty("kind").GetString());
        Assert.Equal("plugin:Discord", providers["discord"].GetProperty("source").GetString());
        Assert.DoesNotContain("top-secret-value", body + await refreshed.Content.ReadAsStringAsync());
        Assert.DoesNotContain("acme-client", body);
    }

    [Fact]
    public async Task A_sign_in_provider_follows_credentials_kept_only_in_the_Vault()
    {
        const string id = "identity/external-providers/google/client-id";
        const string secret = "identity/external-providers/google/client-secret";
        var factory = new ManagementTestFactory(
            extraConfiguration: new Dictionary<string, string?>
            {
                ["Sufficit:Identity:IntegrationProviders:RefreshSeconds"] = "0",
                // Enabled, with no credential on the node itself.
                ["Sufficit:Identity:ExternalProviders:Google:Enabled"] = "true",
            },
            enablePersonalVaultTestSurface: true);
        await ((IAsyncLifetime)factory).InitializeAsync();
        await using var disposal = factory;
        using var client = factory.CreateClient();
        var runtime = factory.Services.GetRequiredService<IntegrationProviderRuntime>();
        var schemes = factory.Services.GetRequiredService<IAuthenticationSchemeProvider>();
        var options = factory.Services.GetRequiredService<
            IOptionsMonitor<Microsoft.AspNetCore.Authentication.Google.GoogleOptions>>();

        // No credential anywhere: the sign-in button must not exist.
        Assert.Null(await schemes.GetSchemeAsync("Google"));

        await PutAsync(factory, id, "vault-client");
        await PutAsync(factory, secret, "first-secret");
        var added = await runtime.RefreshAsync();
        Assert.Contains("Google", added.SchemesAdded);
        var scheme = await schemes.GetSchemeAsync("Google");
        Assert.NotNull(scheme);
        Assert.Equal("Google", scheme!.DisplayName);
        Assert.Equal(typeof(Microsoft.AspNetCore.Authentication.Google.GoogleHandler), scheme.HandlerType);
        var built = options.Get("Google");
        Assert.Equal("vault-client", built.ClientId);
        Assert.Equal("first-secret", built.ClientSecret);
        Assert.NotNull(built.StateDataFormat);
        Assert.False(string.IsNullOrEmpty(built.SignInScheme));

        var idle = await runtime.RefreshAsync();
        Assert.Empty(idle.SchemesAdded);
        Assert.Empty(idle.SchemesRebuilt);

        await PutAsync(factory, secret, "second-secret");
        var rotated = await runtime.RefreshAsync();
        Assert.Contains("Google", rotated.SchemesRebuilt);
        Assert.Equal("second-secret", options.Get("Google").ClientSecret);

        await DeleteAsync(factory, secret);
        var removed = await runtime.RefreshAsync();
        Assert.Contains("Google", removed.SchemesRemoved);
        Assert.Null(await schemes.GetSchemeAsync("Google"));
    }
}
