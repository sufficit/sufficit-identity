using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>Pins the recommendations docs/rfc/RFC-9700-OAUTH-SECURITY-BCP.md lists as met.</summary>
public sealed class Rfc9700SecurityBcpTests
{
    private const string Registered = TestDataSeeder.AuthorizationCodeRedirectUri;

    /// <summary>Sections 2.1 and 4.1.3: exact string comparison of the redirect URI.</summary>
    [Theory]
    [InlineData(Registered + "/")]
    [InlineData(Registered + "/extra")]
    [InlineData(Registered + "?x=1")]
    [InlineData(Registered + "#fragment")]
    [InlineData("http://client.tests.local/callback")]
    [InlineData("https://CLIENT.tests.local/callback")]
    [InlineData("https://attacker.example/callback")]
    public async Task A_redirect_uri_that_is_not_the_registered_string_is_refused(string redirectUri)
    {
        await using var session = await ConformanceSession.StartAsync();
        using var response = await session.AuthorizeAsync(session.Browser, ("redirect_uri", redirectUri));

        // Refused on the server's page: nothing is sent to the unregistered URI.
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    /// <summary>Section 2.1.2: no implicit grant, and no hybrid response type either.</summary>
    [Theory]
    [InlineData("token")]
    [InlineData("id_token")]
    [InlineData("code id_token")]
    [InlineData("code token")]
    public async Task Response_types_that_return_tokens_from_the_authorization_endpoint_are_refused(string responseType)
    {
        await using var session = await ConformanceSession.StartAsync();
        using var response = await session.AuthorizeAsync(session.Browser, ("response_type", responseType));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("unsupported_response_type", await response.Content.ReadAsStringAsync());
    }

    /// <summary>
    /// Section 2.1.1 and RFC 6749 section 4.1.2: a code is used once, is bound
    /// to the redirect URI, and replaying it revokes what it had issued.
    /// </summary>
    [Fact]
    public async Task An_authorization_code_is_single_use_and_bound_to_its_redirect_uri()
    {
        await using var session = await ConformanceSession.StartAsync();

        var first = await Redeem(session, await Code(session));
        Assert.Equal(HttpStatusCode.OK, first.Status);
        var accessToken = first.Body.GetProperty("access_token").GetString()!;
        Assert.Equal(HttpStatusCode.OK, await UserInfo(session, accessToken));

        var replayedCode = await Code(session);
        Assert.Equal(HttpStatusCode.OK, (await Redeem(session, replayedCode)).Status);
        var replay = await Redeem(session, replayedCode);
        Assert.Equal(HttpStatusCode.BadRequest, replay.Status);
        Assert.Equal("invalid_grant", replay.Body.GetProperty("error").GetString());

        var elsewhere = await Redeem(session, await Code(session), Registered + "/other");
        Assert.Equal(HttpStatusCode.BadRequest, elsewhere.Status);
        Assert.Equal("invalid_grant", elsewhere.Body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Replaying_a_code_revokes_the_tokens_it_issued()
    {
        await using var session = await ConformanceSession.StartAsync();
        var code = await Code(session);
        var issued = await Redeem(session, code);
        var accessToken = issued.Body.GetProperty("access_token").GetString()!;
        Assert.Equal(HttpStatusCode.OK, await UserInfo(session, accessToken));

        Assert.Equal(HttpStatusCode.BadRequest, (await Redeem(session, code)).Status);

        Assert.Equal(HttpStatusCode.Unauthorized, await UserInfo(session, accessToken));
    }

    /// <summary>Section 4.3 and RFC 6749 section 3.2: credentials never travel in the URL of the token endpoint.</summary>
    [Fact]
    public async Task The_token_endpoint_refuses_GET_and_marks_its_responses_as_not_storable()
    {
        await using var session = await ConformanceSession.StartAsync();
        using var viaQuery = await session.Anonymous.GetAsync(
            "/connect/token?grant_type=client_credentials"
            + $"&client_id={TestDataSeeder.ClientCredentialsClientId}"
            + $"&client_secret={TestDataSeeder.ClientCredentialsClientSecret}");
        Assert.Equal(HttpStatusCode.BadRequest, viaQuery.StatusCode);
        Assert.DoesNotContain("access_token", await viaQuery.Content.ReadAsStringAsync());

        // RFC 6749 section 5.1.
        using var issued = await session.Anonymous.PostAsync("/connect/token", new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = TestDataSeeder.ClientCredentialsClientId,
                ["client_secret"] = TestDataSeeder.ClientCredentialsClientSecret,
            }));
        Assert.Equal(HttpStatusCode.OK, issued.StatusCode);
        Assert.True(issued.Headers.CacheControl?.NoStore);
        Assert.Contains(issued.Headers.Pragma, value => value.Name == "no-cache");
    }

    /// <summary>Section 2.4: the password grant is off unless a deployment turns it on.</summary>
    [Fact]
    public async Task The_password_grant_is_absent_by_default()
    {
        await using var session = await ConformanceSession.StartAsync(new Dictionary<string, string?>
        {
            ["Sufficit:Identity:LegacyGrants:Password"] = "false",
        });
        var metadata = await session.Anonymous.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration");
        Assert.DoesNotContain("password", metadata.GetProperty("grant_types_supported")
            .EnumerateArray().Select(value => value.GetString()));

        var (status, body) = await session.Anonymous.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "password",
            ["username"] = "someone",
            ["password"] = "irrelevant",
            ["client_id"] = TestDataSeeder.PasswordClientId,
            ["client_secret"] = TestDataSeeder.PasswordClientSecret,
        });
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("unsupported_grant_type", body.GetProperty("error").GetString());
    }

    /// <summary>
    /// Section 4.8.2: where PKCE is optional, a verifier presented for a code
    /// that was requested without a challenge is refused.
    /// </summary>
    [Fact]
    public async Task A_code_verifier_without_a_code_challenge_is_refused()
    {
        await using var session = await ConformanceSession.StartAsync(new Dictionary<string, string?>
        {
            ["Sufficit:Identity:Pkce:RequireForAllClients"] = "false",
        });
        const string clientId = "example-confidential-app";
        const string secret = "example-confidential-app-secret-0123";
        await using (var scope = session.Factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>().CreateAsync(
                new OpenIddictApplicationDescriptor
                {
                    ClientId = clientId,
                    ClientSecret = secret,
                    ClientType = OpenIddictConstants.ClientTypes.Confidential,
                    ConsentType = OpenIddictConstants.ConsentTypes.Implicit,
                    RedirectUris = { new Uri(Registered) },
                    Permissions = { "ept:authorization", "ept:token", "gt:authorization_code", "rst:code", "scp:openid" },
                });
        }

        using var authorization = await session.AuthorizeAsync(session.Browser,
            ("client_id", clientId), ("code_challenge", null), ("code_challenge_method", null));
        Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
        var code = QueryHelpers.ParseQuery(authorization.Headers.Location!.Query)["code"].ToString();

        var (status, body) = await session.Anonymous.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = Registered,
            ["client_id"] = clientId,
            ["client_secret"] = secret,
            ["code_verifier"] = session.CodeVerifier,
        });
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_request", body.GetProperty("error").GetString());
    }

    /// <summary>Section 4.16: the authorization endpoint is not framable and offers no CORS.</summary>
    [Fact]
    public async Task The_authorization_endpoint_forbids_framing_and_cross_origin_reads()
    {
        await using var session = await ConformanceSession.StartAsync();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/authorize");
        request.Headers.Add("Origin", "https://attacker.example");
        using var response = await session.Anonymous.SendAsync(request);

        Assert.Equal("DENY", Assert.Single(response.Headers.GetValues("X-Frame-Options")));
        Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
    }

    private static async Task<string> Code(ConformanceSession session)
    {
        using var response = await session.AuthorizeAsync(session.Browser);
        return QueryHelpers.ParseQuery(response.Headers.Location!.Query)["code"].ToString();
    }

    private static async Task<(HttpStatusCode Status, JsonElement Body)> Redeem(
        ConformanceSession session, string code, string redirectUri = Registered) =>
        await session.Anonymous.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
            ["client_id"] = TestDataSeeder.AuthorizationCodeClientId,
            ["code_verifier"] = session.CodeVerifier,
        });

    private static async Task<HttpStatusCode> UserInfo(ConformanceSession session, string accessToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        using var response = await session.Anonymous.SendAsync(request);
        return response.StatusCode;
    }
}
