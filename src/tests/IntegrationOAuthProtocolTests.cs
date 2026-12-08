using System.Text.Json;
using System.Net;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.Extensions.Configuration;
using Sufficit.Identity.STS.Integrations;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

public sealed class IntegrationOAuthProtocolTests
{
    [Fact]
    public void Google_workspace_grant_includes_all_eight_mcp_services_without_manual_tokens()
    {
        var registry = Registry();

        var google = Assert.IsType<IntegrationOAuthProvider>(
            registry.Find("google-workspace"));

        Assert.True(google.Available);
        Assert.Contains(
            "https://www.googleapis.com/auth/calendar.calendarlist.readonly",
            google.Scopes);
        Assert.Contains(
            "https://www.googleapis.com/auth/calendar.events",
            google.Scopes);
        Assert.Contains(
            "https://www.googleapis.com/auth/calendar.events.freebusy",
            google.Scopes);
        Assert.Contains("https://www.googleapis.com/auth/gmail.compose", google.Scopes);
        Assert.Contains(
            "https://www.googleapis.com/auth/gmail.settings.basic",
            google.Scopes);
        Assert.DoesNotContain(
            "https://www.googleapis.com/auth/gmail.settings.sharing",
            google.Scopes);
        Assert.Contains("https://www.googleapis.com/auth/drive", google.Scopes);
        Assert.Contains("https://www.googleapis.com/auth/documents", google.Scopes);
        Assert.Contains("https://www.googleapis.com/auth/spreadsheets", google.Scopes);
        Assert.Contains("https://www.googleapis.com/auth/presentations", google.Scopes);
        Assert.Contains("https://www.googleapis.com/auth/chat.spaces.readonly", google.Scopes);
        Assert.Contains("https://www.googleapis.com/auth/chat.memberships.readonly", google.Scopes);
        Assert.Contains("https://www.googleapis.com/auth/chat.messages.readonly", google.Scopes);
        Assert.Contains("https://www.googleapis.com/auth/chat.messages.create", google.Scopes);
        Assert.Contains(
            "https://www.googleapis.com/auth/chat.users.readstate.readonly",
            google.Scopes);
        Assert.Contains("https://www.googleapis.com/auth/directory.readonly", google.Scopes);
        Assert.Contains("https://www.googleapis.com/auth/contacts.readonly", google.Scopes);
    }

    [Fact]
    public void Gitlab_uses_a_central_confidential_api_client()
    {
        var gitlab = Assert.IsType<IntegrationOAuthProvider>(
            Registry().Find("gitlab"));

        var exchange = IntegrationOAuthProtocol.AuthorizationCodeFields(
            gitlab,
            "code-1",
            "https://identity.example.test/api/integrations/oauth/callback/gitlab",
            "gitlab-client",
            clientSecret: "gitlab-secret",
            codeVerifier: "verifier-1");

        Assert.True(gitlab.Available);
        Assert.Equal("GitLabIntegration", gitlab.Scheme);
        Assert.Null(gitlab.RegistrationEndpoint);
        Assert.Equal(["api"], gitlab.Scopes);
        Assert.Equal("gitlab-client", exchange["client_id"]);
        Assert.Equal("gitlab-secret", exchange["client_secret"]);
        Assert.Equal("verifier-1", exchange["code_verifier"]);
        Assert.False(exchange.ContainsKey("resource"));
    }

    [Fact]
    public void Missing_new_scope_requires_a_fresh_provider_grant()
    {
        var required = new[] { "openid", "calendar.events" };

        Assert.False(IntegrationOAuthProtocol.HasRequiredScopes(
            required,
            "openid profile"));
        Assert.True(IntegrationOAuthProtocol.HasRequiredScopes(
            required,
            "profile,calendar.events openid"));
        Assert.False(IntegrationOAuthProtocol.HasRequiredScopes(required, null));
    }

    [Fact]
    public void Google_canonical_and_superset_scopes_satisfy_the_requested_grant()
    {
        var required = new[]
        {
            "openid",
            "profile",
            "email",
            "https://www.googleapis.com/auth/gmail.modify",
            "https://www.googleapis.com/auth/drive",
            "https://www.googleapis.com/auth/documents",
            "https://www.googleapis.com/auth/calendar.calendarlist.readonly",
            "https://www.googleapis.com/auth/calendar.events",
            "https://www.googleapis.com/auth/calendar.events.freebusy",
        };
        var granted = string.Join(' ',
            "openid",
            "https://www.googleapis.com/auth/userinfo.profile",
            "https://www.googleapis.com/auth/userinfo.email",
            "https://www.googleapis.com/auth/gmail.modify",
            "https://www.googleapis.com/auth/drive",
            "https://www.googleapis.com/auth/documents",
            "https://www.googleapis.com/auth/calendar");

        Assert.True(IntegrationOAuthProtocol.HasRequiredScopes(required, granted));
    }

    [Fact]
    public void Granted_scope_from_static_provider_token_response_is_persisted()
    {
        var properties = new AuthenticationProperties();
        properties.StoreTokens(
        [
            new AuthenticationToken { Name = "access_token", Value = "access-1" },
            new AuthenticationToken { Name = "scope", Value = "stale.scope" },
        ]);
        using var payload = JsonDocument.Parse(
            """{"access_token":"access-1","scope":"openid calendar.events"}""");
        using var response = OAuthTokenResponse.Success(payload);

        IntegrationOAuthProtocol.StoreGrantedScope(properties, response);

        Assert.Equal(
            "openid calendar.events",
            properties.GetTokenValue("scope"));
        Assert.Equal("access-1", properties.GetTokenValue("access_token"));
        Assert.Single(properties.GetTokens(), token => token.Name == "scope");
    }

    [Fact]
    public void Confidential_clients_keep_their_secret_in_token_requests()
    {
        var github = Assert.IsType<IntegrationOAuthProvider>(Registry().Find("github"));

        var fields = IntegrationOAuthProtocol.RefreshFields(
            github,
            "refresh-1",
            "github-client",
            "github-secret");

        Assert.Equal("github-secret", fields["client_secret"]);
    }

    [Theory]
    [InlineData("{\"error\":\"invalid_grant\",\"error_description\":\"private\"}", true)]
    [InlineData("{\"error\":\"temporarily_unavailable\"}", false)]
    [InlineData("not-json", false)]
    [InlineData("", false)]
    public void Provider_refresh_failure_only_requires_reauthorization_for_invalid_grants(
        string payload,
        bool requiresReauthorization)
    {
        var failure = IntegrationOAuthProviderFailure.Parse(
            HttpStatusCode.BadRequest,
            payload);

        Assert.Equal(requiresReauthorization, failure.RequiresReauthorization);
        Assert.DoesNotContain("private", failure.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, "{\"error\":\"unauthorized_client\",\"error_description\":\"Unauthorized\"}", true)]
    [InlineData(HttpStatusCode.BadRequest, "{\"error\":\"unauthorized_client\"}", true)]
    [InlineData(HttpStatusCode.Unauthorized, "{\"error\":\"invalid_client\"}", false)]
    [InlineData(HttpStatusCode.Unauthorized, "{\"error\":\"invalid_grant\"}", false)]
    public void Grant_from_a_replaced_oauth_client_requires_reauthorization(
        HttpStatusCode status,
        string payload,
        bool requiresReauthorization)
    {
        var failure = IntegrationOAuthProviderFailure.Parse(status, payload);

        Assert.Equal(requiresReauthorization, failure.RequiresReauthorization);
    }

    private static IntegrationOAuthProviderRegistry Registry()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Sufficit:Identity:ExternalProviders:Google:Enabled"] = "true",
                ["Sufficit:Identity:ExternalProviders:Google:ClientId"] = "google-client",
                ["Sufficit:Identity:ExternalProviders:Google:ClientSecret"] = "google-secret",
                ["Sufficit:Identity:ExternalProviders:GitHub:Enabled"] = "true",
                ["Sufficit:Identity:ExternalProviders:GitHub:ClientId"] = "github-client",
                ["Sufficit:Identity:ExternalProviders:GitHub:ClientSecret"] = "github-secret",
                ["Sufficit:Identity:ExternalProviders:GitLab:Enabled"] = "true",
                ["Sufficit:Identity:ExternalProviders:GitLab:ClientId"] = "gitlab-client",
                ["Sufficit:Identity:ExternalProviders:GitLab:ClientSecret"] = "gitlab-secret",
                ["Sufficit:Identity:ExternalProviders:Discord:Enabled"] = "true",
                ["Sufficit:Identity:ExternalProviders:Discord:ClientId"] = "discord-client",
                ["Sufficit:Identity:ExternalProviders:Discord:ClientSecret"] = "discord-secret",
            })
            .Build();
        return new IntegrationOAuthProviderRegistry(
            configuration,
            new TestSecretStore(configuration));
    }
}
