using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// Pins docs/rfc/RFC-7591-DYNAMIC-CLIENT-REGISTRATION.md on the wire: the
/// request and the response use the metadata names of RFC 7591 section 2.
/// The requests here are literal JSON on purpose, so the test cannot agree
/// with the server by sharing its types.
/// </summary>
public sealed class Rfc7591DynamicRegistrationTests
{
    private const string Loopback = "http://127.0.0.1:33418/callback";

    private static Task<ConformanceSession> StartAsync() =>
        ConformanceSession.StartAsync(new Dictionary<string, string?>
        {
            ["Sufficit:Identity:Mcp:Dcr:Enabled"] = "true",
            ["Sufficit:Identity:Mcp:Dcr:RequireInitialAccessToken"] = "false",
        });

    /// <summary>Sections 2, 3.1 and 3.2.1.</summary>
    [Fact]
    public async Task A_client_registered_with_the_standard_metadata_names_can_sign_users_in()
    {
        await using var session = await StartAsync();
        var (status, body) = await Register(session, $$"""
            {
              "client_name": "Example Agent",
              "redirect_uris": ["{{Loopback}}"],
              "grant_types": ["authorization_code", "refresh_token"],
              "response_types": ["code"],
              "scope": "openid profile",
              "token_endpoint_auth_method": "none",
              "logo_uri": "https://agent.example/logo.png",
              "made_up_member": true
            }
            """);

        Assert.Equal(HttpStatusCode.Created, status);
        var clientId = body.GetProperty("client_id").GetString()!;
        Assert.True(body.GetProperty("client_id_issued_at").GetInt64() > 0);
        Assert.Equal("Example Agent", body.GetProperty("client_name").GetString());
        Assert.Equal("none", body.GetProperty("token_endpoint_auth_method").GetString());
        Assert.Equal("openid profile", body.GetProperty("scope").GetString());
        Assert.Equal([Loopback], Strings(body, "redirect_uris"));
        Assert.Equal(["authorization_code", "refresh_token"], Strings(body, "grant_types"));
        Assert.Equal(["code"], Strings(body, "response_types"));
        // A public client receives no secret, and nothing about one.
        Assert.False(body.TryGetProperty("client_secret", out var _));
        Assert.False(body.TryGetProperty("client_secret_expires_at", out var _));

        // The registration is usable: explicit consent is asked, not an error.
        using var authorization = await session.AuthorizeAsync(
            session.Browser, ("client_id", clientId), ("redirect_uri", Loopback));
        Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
        Assert.StartsWith("/consent", authorization.Headers.Location!.OriginalString);
    }

    /// <summary>Section 2: grant_types defaults to authorization_code.</summary>
    [Fact]
    public async Task Omitted_grant_types_default_to_the_authorization_code_grant()
    {
        await using var session = await StartAsync();
        var (status, body) = await Register(session, $$"""{"redirect_uris": ["{{Loopback}}"]}""");

        Assert.Equal(HttpStatusCode.Created, status);
        Assert.Equal(["authorization_code"], Strings(body, "grant_types"));
        Assert.Equal(["code"], Strings(body, "response_types"));
    }

    /// <summary>Section 3.2.2: the two error codes of a refused registration.</summary>
    [Theory]
    [InlineData("""{"client_name": "No redirect"}""", "invalid_redirect_uri")]
    [InlineData("""{"redirect_uris": ["http://attacker.example/cb"]}""", "invalid_redirect_uri")]
    [InlineData("""{"redirect_uris": ["http://127.0.0.1:1/cb"], "response_types": ["token"]}""", "invalid_client_metadata")]
    [InlineData("""{"redirect_uris": ["http://127.0.0.1:1/cb"], "grant_types": ["implicit"]}""", "invalid_client_metadata")]
    [InlineData("""{"redirect_uris": ["http://127.0.0.1:1/cb"], "scope": "identity.management"}""", "invalid_client_metadata")]
    public async Task A_refused_registration_names_its_error(string metadata, string error)
    {
        await using var session = await StartAsync();
        var (status, body) = await Register(session, metadata);

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(error, body.GetProperty("error").GetString());
        Assert.False(string.IsNullOrEmpty(body.GetProperty("error_description").GetString()));
    }

    private static IEnumerable<string?> Strings(JsonElement body, string name) =>
        body.GetProperty(name).EnumerateArray().Select(value => value.GetString()).ToArray();

    private static async Task<(HttpStatusCode Status, JsonElement Body)> Register(
        ConformanceSession session, string metadata)
    {
        using var response = await session.Anonymous.PostAsync(
            "/connect/register", new StringContent(metadata, Encoding.UTF8, "application/json"));
        return (response.StatusCode,
            JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.Clone());
    }
}
