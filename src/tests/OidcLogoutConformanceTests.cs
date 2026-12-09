using System.Net;
using Microsoft.AspNetCore.WebUtilities;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>Pins docs/rfc/SPEC-OIDC-LOGOUT.md for RP-Initiated Logout at the end-session endpoint.</summary>
public sealed class OidcLogoutConformanceTests
{
    private const string Registered = TestDataSeeder.AuthorizationCodePostLogoutRedirectUri;

    /// <summary>
    /// Section 2: the endpoint supports GET and POST. Either way the user
    /// lands on the confirmation page, which receives the validated
    /// post-logout target and the state and never the id_token_hint.
    /// </summary>
    [Theory]
    [InlineData("GET", HttpStatusCode.Redirect)]
    [InlineData("POST", HttpStatusCode.SeeOther)]
    public async Task A_relying_party_starts_the_logout_with_either_method(string method, HttpStatusCode status)
    {
        await using var session = await ConformanceSession.StartAsync();
        var idToken = (await session.TokensAsync(TestDataSeeder.AuthorizationCodeClientId))
            .GetProperty("id_token").GetString()!;
        var parameters = new Dictionary<string, string?>
        {
            ["id_token_hint"] = idToken,
            ["post_logout_redirect_uri"] = Registered,
            ["state"] = "example state",
        };

        using var request = method == "GET"
            ? new HttpRequestMessage(HttpMethod.Get, QueryHelpers.AddQueryString("/connect/endsession", parameters))
            : new HttpRequestMessage(HttpMethod.Post, "/connect/endsession")
            {
                Content = new FormUrlEncodedContent(parameters.ToDictionary(pair => pair.Key, pair => pair.Value!)),
            };
        using var response = await session.Browser.SendAsync(request);

        Assert.Equal(status, response.StatusCode);
        var location = response.Headers.Location!.OriginalString;
        Assert.StartsWith("/account/logout?", location);
        var query = QueryHelpers.ParseQuery(location[location.IndexOf('?')..]);
        Assert.Equal(Registered, query["post_logout_redirect_uri"].ToString());
        Assert.Equal("example state", query["state"].ToString());
        Assert.False(query.ContainsKey("id_token_hint"));

        // Nothing was signed out yet: the session still authorizes.
        using var stillSignedIn = await session.AuthorizeAsync(session.Browser);
        Assert.Contains("code=", stillSignedIn.Headers.Location!.Query);
    }

    /// <summary>Section 3: only a registered post-logout redirect URI is honored.</summary>
    [Fact]
    public async Task An_unregistered_post_logout_redirect_is_refused()
    {
        await using var session = await ConformanceSession.StartAsync();
        using var response = await session.Browser.GetAsync(QueryHelpers.AddQueryString(
            "/connect/endsession",
            new Dictionary<string, string?> { ["post_logout_redirect_uri"] = "https://attacker.example/out" }));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    [Theory]
    [InlineData("notifications", "/manage/notifications")]
    [InlineData("unknown", "/management/")]
    public async Task Mfa_sign_out_returns_to_a_known_location_after_login(string destination, string expected)
    {
        await using var session = await ConformanceSession.StartAsync();
        var csrf = await TestOnlyEndpoints.GetAntiforgeryTokenAsync(session.Browser);
        using var response = await session.Browser.PostAsync("/connect/endsession", new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = csrf,
                ["force_mfa"] = "true",
                ["mfa_return"] = destination,
            }));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!.OriginalString;
        Assert.StartsWith("/account/login?", location);
        Assert.Equal(expected, QueryHelpers.ParseQuery(location[location.IndexOf('?')..])["returnUrl"].ToString());
    }
}
