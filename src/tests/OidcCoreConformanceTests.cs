using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>Pins docs/rfc/SPEC-OIDC-CORE.md against real requests.</summary>
public sealed class OidcCoreConformanceTests
{
    private const string ClientId = "example-oidc-app";

    private static async Task<ConformanceSession> StartAsync()
    {
        var session = await ConformanceSession.StartAsync();
        await session.CreatePublicClientAsync(
            ClientId, "openid", "profile", "email", "offline_access", TestDataSeeder.ScopeName);
        return session;
    }

    /// <summary>Sections 2, 3.1.3.3, 3.1.3.6 and 5.3.2.</summary>
    [Fact]
    public async Task The_id_token_and_UserInfo_describe_the_same_subject_by_scope()
    {
        await using var session = await StartAsync();
        var tokens = await session.TokensAsync(
            ClientId, ("scope", "openid profile email offline_access"), ("nonce", "example-nonce"));

        Assert.Equal("Bearer", tokens.GetProperty("token_type").GetString());
        var idToken = tokens.GetProperty("id_token").GetString()!;
        var header = ConformanceSession.JwtPart(idToken, 0);
        var claims = ConformanceSession.JwtPart(idToken, 1);
        var metadata = await session.Anonymous.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration");

        Assert.Equal("RS256", header.GetProperty("alg").GetString());
        Assert.Equal(metadata.GetProperty("issuer").GetString(), claims.GetProperty("iss").GetString());
        Assert.Equal(ClientId, claims.GetProperty("aud").GetString());
        Assert.Equal(ClientId, claims.GetProperty("azp").GetString());
        Assert.Equal("example-nonce", claims.GetProperty("nonce").GetString());
        Assert.True(claims.GetProperty("exp").GetInt64() > claims.GetProperty("iat").GetInt64());
        foreach (var name in new[] { "sub", "auth_time", "acr", "sid", "at_hash", "name", "preferred_username", "email" })
            Assert.True(claims.TryGetProperty(name, out _), name);

        // email_verified is answered by UserInfo from the account's current
        // state; the id_token does not carry it.
        Assert.False(claims.TryGetProperty("email_verified", out _));
        // ASP.NET Identity's security stamp never leaves the server.
        Assert.DoesNotContain("SecurityStamp", claims.GetRawText());

        // Section 10.1: the signing key is published, without private material.
        var keys = (await session.Anonymous.GetFromJsonAsync<JsonElement>(
            metadata.GetProperty("jwks_uri").GetString())).GetProperty("keys").EnumerateArray().ToArray();
        Assert.Contains(keys, key => key.GetProperty("kid").GetString() == header.GetProperty("kid").GetString());
        Assert.All(keys, key => Assert.False(key.TryGetProperty("d", out _)));

        using var userInfo = await UserInfo(session, HttpMethod.Get, tokens);
        Assert.Equal(HttpStatusCode.OK, userInfo.StatusCode);
        var profile = await userInfo.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(claims.GetProperty("sub").GetString(), profile.GetProperty("sub").GetString());
        Assert.Equal(claims.GetProperty("email").GetString(), profile.GetProperty("email").GetString());
        Assert.True(profile.GetProperty("email_verified").GetBoolean());
        Assert.True(profile.TryGetProperty("name", out _));

        // Section 12.2: a refreshed id_token names the same subject and session.
        var (status, refreshed) = await session.Anonymous.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = tokens.GetProperty("refresh_token").GetString()!,
            ["client_id"] = ClientId,
        });
        Assert.Equal(HttpStatusCode.OK, status);
        var again = ConformanceSession.JwtPart(refreshed.GetProperty("id_token").GetString()!, 1);
        foreach (var name in new[] { "iss", "sub", "aud", "auth_time", "nonce" })
            Assert.Equal(claims.GetProperty(name).GetRawText(), again.GetProperty(name).GetRawText());
    }

    /// <summary>
    /// Section 5.3: UserInfo supports GET and POST. A POST that carries only
    /// the Authorization header has no body and therefore no Content-Type.
    /// </summary>
    [Fact]
    public async Task UserInfo_answers_POST_with_and_without_a_body()
    {
        await using var session = await StartAsync();
        var tokens = await session.TokensAsync(ClientId);

        using var bodiless = await UserInfo(session, HttpMethod.Post, tokens);
        Assert.Equal(HttpStatusCode.OK, bodiless.StatusCode);

        using var emptyForm = await UserInfo(
            session, HttpMethod.Post, tokens, new FormUrlEncodedContent(new Dictionary<string, string>()));
        Assert.Equal(HttpStatusCode.OK, emptyForm.StatusCode);

        // A body in another media type is still refused.
        using var json = await UserInfo(
            session, HttpMethod.Post, tokens, new StringContent("{}", System.Text.Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.BadRequest, json.StatusCode);
    }

    /// <summary>Section 3.1.2.1: openid makes the request an OpenID Connect request.</summary>
    [Fact]
    public async Task Without_the_openid_scope_no_id_token_is_issued()
    {
        await using var session = await StartAsync();
        var tokens = await session.TokensAsync(ClientId, ("scope", TestDataSeeder.ScopeName));

        Assert.True(tokens.TryGetProperty("access_token", out _));
        Assert.False(tokens.TryGetProperty("id_token", out _));
    }

    /// <summary>
    /// Section 3.1.2.1: parameters the server does not act on are ignored,
    /// max_age puts auth_time in the id_token, and acr_values is honored.
    /// </summary>
    [Fact]
    public async Task Optional_request_parameters_never_fail_the_request()
    {
        await using var session = await StartAsync();
        var tokens = await session.TokensAsync(ClientId,
            ("max_age", "3600"), ("display", "page"), ("ui_locales", "pt-BR"),
            ("login_hint", "someone@example.invalid"), ("made_up_parameter", "x"));
        Assert.True(ConformanceSession.JwtPart(tokens.GetProperty("id_token").GetString()!, 1)
            .TryGetProperty("auth_time", out _));

        // A class this server does not know is ignored.
        var unknown = await session.TokensAsync(ClientId, ("acr_values", "urn:example:acr:unknown"));
        Assert.True(unknown.TryGetProperty("id_token", out _));

        // A known class above the session's is acted on: the user is sent to
        // the sign-in ceremony on this server instead of receiving a code.
        var metadata = await session.Anonymous.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration");
        var classes = metadata.GetProperty("acr_values_supported").EnumerateArray()
            .Select(value => value.GetString()!).ToArray();
        using var stepUp = await session.AuthorizeAsync(
            session.Browser, ("client_id", ClientId), ("acr_values", classes[1]));
        Assert.Equal(HttpStatusCode.Redirect, stepUp.StatusCode);
        Assert.False(stepUp.Headers.Location!.IsAbsoluteUri);
    }

    /// <summary>Section 3.1.2.1 (GET and POST) and OAuth 2.0 Form Post Response Mode.</summary>
    [Fact]
    public async Task The_authorization_endpoint_accepts_POST_and_answers_form_post()
    {
        await using var session = await StartAsync();
        using var posted = await session.Browser.PostAsync("/connect/authorize", new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["response_type"] = "code",
                ["client_id"] = ClientId,
                ["redirect_uri"] = TestDataSeeder.AuthorizationCodeRedirectUri,
                ["scope"] = "openid",
                ["state"] = "conformance-state",
                ["code_challenge"] = session.CodeChallenge,
                ["code_challenge_method"] = "S256",
            }));
        Assert.Equal(HttpStatusCode.Redirect, posted.StatusCode);
        Assert.Contains("code=", posted.Headers.Location!.Query);

        using var formPost = await session.AuthorizeAsync(
            session.Browser, ("client_id", ClientId), ("response_mode", "form_post"));
        Assert.Equal(HttpStatusCode.OK, formPost.StatusCode);
        var page = await formPost.Content.ReadAsStringAsync();
        Assert.Contains($"action=\"{TestDataSeeder.AuthorizationCodeRedirectUri}\"", page);
        Assert.Contains("name=\"code\"", page);
    }

    private static Task<HttpResponseMessage> UserInfo(
        ConformanceSession session, HttpMethod method, JsonElement tokens, HttpContent? content = null)
    {
        var request = new HttpRequestMessage(method, "/connect/userinfo") { Content = content };
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer", tokens.GetProperty("access_token").GetString());
        return session.Anonymous.SendAsync(request);
    }
}
