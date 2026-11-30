using System.Net;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>Pins docs/rfc/RFC-8252-NATIVE-APPS.md at the authorization endpoint.</summary>
public sealed class Rfc8252NativeAppsTests
{
    private const string ClientId = "example-native-app";

    private static async Task<ConformanceSession> StartAsync()
    {
        var session = await ConformanceSession.StartAsync();
        await using var scope = session.Factory.Services.CreateAsyncScope();
        await scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>().CreateAsync(
            new OpenIddictApplicationDescriptor
            {
                ClientId = ClientId,
                ClientType = OpenIddictConstants.ClientTypes.Public,
                ConsentType = OpenIddictConstants.ConsentTypes.Implicit,
                RedirectUris =
                {
                    new Uri("http://127.0.0.1/callback"),
                    new Uri("http://[::1]:51234/cb"),
                    new Uri("http://localhost:51234/cb"),
                    new Uri("com.example.app:/oauth2redirect"),
                },
                Permissions = { "ept:authorization", "ept:token", "gt:authorization_code", "rst:code", "scp:openid" },
                Requirements = { "ft:pkce" },
            });
        return session;
    }

    /// <summary>
    /// Section 7.3: any port is accepted on a loopback IP redirect URI.
    /// Section 7.1: a private-use scheme is accepted as registered.
    /// </summary>
    [Theory]
    [InlineData("http://127.0.0.1/callback")]
    [InlineData("http://127.0.0.1:60123/callback")]
    [InlineData("http://[::1]:51234/cb")]
    [InlineData("http://[::1]:60123/cb")]
    [InlineData("http://localhost:51234/cb")]
    [InlineData("com.example.app:/oauth2redirect")]
    public async Task A_registered_native_redirect_is_accepted_on_any_loopback_port(string redirectUri)
    {
        await using var session = await StartAsync();
        using var response = await session.AuthorizeAsync(
            session.Browser, ("client_id", ClientId), ("redirect_uri", redirectUri));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(redirectUri + "?", response.Headers.Location!.OriginalString);

        // The code is redeemed with the same URI, port included.
        var (status, tokens) = await session.Anonymous.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = QueryHelpers.ParseQuery(response.Headers.Location.Query)["code"].ToString(),
            ["redirect_uri"] = redirectUri,
            ["client_id"] = ClientId,
            ["code_verifier"] = session.CodeVerifier,
        });
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.True(tokens.TryGetProperty("access_token", out var _));
    }

    /// <summary>
    /// Only the port of a loopback IP literal is free. Another path, another
    /// loopback address, https, the name localhost (section 8.3) and a
    /// private-use URI that was not registered are all refused.
    /// </summary>
    [Theory]
    [InlineData("http://127.0.0.1:60123/other")]
    [InlineData("http://127.0.0.1:60123/callback?x=1")]
    [InlineData("http://127.0.0.2:60123/callback")]
    [InlineData("https://127.0.0.1:60123/callback")]
    [InlineData("http://[::1]:60123/callback")]
    [InlineData("http://localhost:60123/cb")]
    [InlineData("http://127.0.0.1.attacker.example:60123/callback")]
    [InlineData("com.example.app:/other")]
    public async Task Anything_beyond_the_loopback_port_must_match_exactly(string redirectUri)
    {
        await using var session = await StartAsync();
        using var response = await session.AuthorizeAsync(
            session.Browser, ("client_id", ClientId), ("redirect_uri", redirectUri));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }
}
