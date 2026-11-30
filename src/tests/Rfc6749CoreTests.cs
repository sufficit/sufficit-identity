using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>Pins docs/rfc/RFC-6749-OAUTH2-CORE.md at the token and authorization endpoints.</summary>
public sealed class Rfc6749CoreTests
{
    private const string ClientId = TestDataSeeder.ClientCredentialsClientId;
    private const string Secret = TestDataSeeder.ClientCredentialsClientSecret;

    /// <summary>Sections 2.3.1 and 5.2: both secret transports, never both at once, 401 with a challenge on failure.</summary>
    [Fact]
    public async Task A_confidential_client_authenticates_by_body_or_by_header_but_not_both()
    {
        await using var session = await ConformanceSession.StartAsync();

        var inBody = await Token(session, $"grant_type=client_credentials&client_id={ClientId}&client_secret={Secret}");
        Assert.Equal(HttpStatusCode.OK, inBody.Status);
        Assert.Equal("application/json", inBody.MediaType);
        Assert.Equal("Bearer", inBody.Body.GetProperty("token_type").GetString());
        Assert.True(inBody.Body.GetProperty("expires_in").GetInt32() > 0);
        // Section 4.4.3: no refresh token for the client credentials grant.
        Assert.False(inBody.Body.TryGetProperty("refresh_token", out _));

        var inHeader = await Token(session, "grant_type=client_credentials", basic: $"{ClientId}:{Secret}");
        Assert.Equal(HttpStatusCode.OK, inHeader.Status);

        var both = await Token(
            session, $"grant_type=client_credentials&client_id={ClientId}&client_secret={Secret}", basic: $"{ClientId}:{Secret}");
        Assert.Equal(HttpStatusCode.BadRequest, both.Status);
        Assert.Equal("invalid_request", Error(both));

        foreach (var failure in new[]
                 {
                     await Token(session, $"grant_type=client_credentials&client_id={ClientId}&client_secret=wrong"),
                     await Token(session, "grant_type=client_credentials", basic: $"{ClientId}:wrong"),
                     await Token(session, "grant_type=client_credentials&client_id=nobody&client_secret=x"),
                 })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, failure.Status);
            Assert.Equal("invalid_client", Error(failure));
            Assert.StartsWith("Basic", failure.Challenge);
        }
    }

    /// <summary>Sections 3.2 and 5.2: the error codes of a malformed or unsupported token request.</summary>
    [Theory]
    [InlineData("grant_type=made_up", "unsupported_grant_type")]
    [InlineData("", "invalid_request")]
    [InlineData("grant_type=client_credentials&scope=nonexistent.scope", "invalid_scope")]
    // The parameter is repeated (section 3.2).
    [InlineData("grant_type=client_credentials&grant_type=client_credentials", "invalid_request")]
    // A scope the client may not request is reported as invalid_request by
    // OpenIddict rather than invalid_scope.
    [InlineData("grant_type=client_credentials&scope=identity.management", "invalid_request")]
    public async Task A_bad_token_request_is_refused_with_its_error_code(string parameters, string error)
    {
        await using var session = await ConformanceSession.StartAsync();
        var response = await Token(session, $"{parameters}&client_id={ClientId}&client_secret={Secret}");

        Assert.Equal(HttpStatusCode.BadRequest, response.Status);
        Assert.Equal("application/json", response.MediaType);
        Assert.Equal(error, Error(response));
    }

    /// <summary>Section 3.2: a parameter the server does not know is ignored; a body that is not a form is refused.</summary>
    [Fact]
    public async Task Unknown_parameters_are_ignored_and_only_form_bodies_are_read()
    {
        await using var session = await ConformanceSession.StartAsync();
        var extra = await Token(
            session, $"grant_type=client_credentials&client_id={ClientId}&client_secret={Secret}&made_up=1");
        Assert.Equal(HttpStatusCode.OK, extra.Status);

        using var json = await session.Anonymous.PostAsync("/connect/token",
            new StringContent("{\"grant_type\":\"client_credentials\"}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.BadRequest, json.StatusCode);
    }

    /// <summary>Sections 4.1.1 and 4.1.2: state comes back unchanged; the required parameters are required.</summary>
    [Fact]
    public async Task The_authorization_endpoint_returns_state_untouched_and_demands_its_required_parameters()
    {
        await using var session = await ConformanceSession.StartAsync();
        const string state = "a b&c=d/é%20+";
        using var withState = await session.AuthorizeAsync(session.Browser, ("state", state));
        Assert.Equal(state, QueryHelpers.ParseQuery(withState.Headers.Location!.Query)["state"].ToString());

        using var withoutState = await session.AuthorizeAsync(session.Browser, ("state", null));
        Assert.Equal(HttpStatusCode.Redirect, withoutState.StatusCode);
        Assert.False(QueryHelpers.ParseQuery(withoutState.Headers.Location!.Query).ContainsKey("state"));

        // scope is optional (section 3.3).
        using var withoutScope = await session.AuthorizeAsync(session.Browser, ("scope", null));
        Assert.Equal(HttpStatusCode.Redirect, withoutScope.StatusCode);

        // redirect_uri is demanded even though one URI is registered, which
        // is stricter than section 3.1.2.3 and what OAuth 2.1 asks.
        foreach (var required in new[] { "response_type", "client_id", "redirect_uri" })
        {
            using var missing = await session.AuthorizeAsync(session.Browser, (required, null));
            Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
            Assert.Contains("invalid_request", await missing.Content.ReadAsStringAsync());
        }
    }

    /// <summary>Section 6: a refresh token belongs to its client and never widens the grant.</summary>
    [Fact]
    public async Task A_refresh_token_is_bound_to_its_client_and_cannot_widen_the_scope()
    {
        await using var session = await ConformanceSession.StartAsync();
        await session.CreatePublicClientAsync("example-app", "openid", "offline_access", TestDataSeeder.ScopeName);
        await session.CreatePublicClientAsync("example-other-app", "openid", "offline_access");

        var stolen = await RefreshToken(session, "openid offline_access");
        var byAnother = await Token(session, $"grant_type=refresh_token&client_id=example-other-app&refresh_token={stolen}");
        Assert.Equal(HttpStatusCode.BadRequest, byAnother.Status);
        Assert.Equal("invalid_grant", Error(byAnother));

        var narrow = await RefreshToken(session, "openid offline_access");
        var widened = await Token(session,
            $"grant_type=refresh_token&client_id=example-app&refresh_token={narrow}"
            + $"&scope=openid%20offline_access%20{TestDataSeeder.ScopeName}");
        Assert.Equal(HttpStatusCode.BadRequest, widened.Status);
        // OpenIddict answers invalid_grant where section 5.2 names invalid_scope.
        Assert.Equal("invalid_grant", Error(widened));

        var wide = await RefreshToken(session, $"openid offline_access {TestDataSeeder.ScopeName}");
        var narrowed = await Token(session,
            $"grant_type=refresh_token&client_id=example-app&refresh_token={wide}&scope=openid");
        Assert.Equal(HttpStatusCode.OK, narrowed.Status);
    }

    private static async Task<string> RefreshToken(ConformanceSession session, string scope) =>
        (await session.TokensAsync("example-app", ("scope", scope))).GetProperty("refresh_token").GetString()!;

    private static string? Error((HttpStatusCode Status, string? MediaType, string Challenge, JsonElement Body) response) =>
        response.Body.GetProperty("error").GetString();

    private static async Task<(HttpStatusCode Status, string? MediaType, string Challenge, JsonElement Body)> Token(
        ConformanceSession session, string form, string? basic = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token")
        {
            Content = new StringContent(form, Encoding.UTF8, "application/x-www-form-urlencoded"),
        };
        if (basic is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue(
                "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(basic)));
        }

        using var response = await session.Anonymous.SendAsync(request);
        return (
            response.StatusCode,
            response.Content.Headers.ContentType?.MediaType,
            string.Join(", ", response.Headers.WwwAuthenticate.Select(value => value.ToString())),
            JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.Clone());
    }
}
