using System.Net;
using System.Net.Http.Headers;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>Pins docs/rfc/RFC-6750-BEARER-TOKEN.md at the UserInfo endpoint.</summary>
public sealed class Rfc6750BearerTokenTests
{
    [Fact]
    public async Task UserInfo_follows_the_bearer_token_rules()
    {
        await using var session = await ConformanceSession.StartAsync();
        var token = await session.AccessTokenAsync();

        // Section 2.1: Authorization header.
        using var header = await Send(session, HttpMethod.Get, "/connect/userinfo", token);
        Assert.Equal(HttpStatusCode.OK, header.StatusCode);

        // Section 2.2: form-encoded body parameter.
        using var form = await Send(session, HttpMethod.Post, "/connect/userinfo", bearer: null,
            new FormUrlEncodedContent(new Dictionary<string, string> { ["access_token"] = token }));
        Assert.Equal(HttpStatusCode.OK, form.StatusCode);

        // Section 2.3: not accepted in the query string.
        using var query = await Send(session, HttpMethod.Get,
            "/connect/userinfo?access_token=" + Uri.EscapeDataString(token), bearer: null);
        Assert.Equal(HttpStatusCode.BadRequest, query.StatusCode);
        Assert.Contains("error=\"invalid_request\"", Challenge(query));

        // Section 3: no credentials, a bare challenge without an error code.
        using var none = await Send(session, HttpMethod.Get, "/connect/userinfo", bearer: null);
        Assert.Equal(HttpStatusCode.Unauthorized, none.StatusCode);
        Assert.Equal("Bearer", Challenge(none));

        // Section 3.1: invalid_token.
        using var invalid = await Send(session, HttpMethod.Get, "/connect/userinfo", "not-a-token");
        Assert.Equal(HttpStatusCode.Unauthorized, invalid.StatusCode);
        Assert.StartsWith("Bearer error=\"invalid_token\"", Challenge(invalid));
    }

    private static string Challenge(HttpResponseMessage response) =>
        string.Join(", ", response.Headers.WwwAuthenticate.Select(value => value.ToString()));

    private static Task<HttpResponseMessage> Send(
        ConformanceSession session, HttpMethod method, string url, string? bearer, HttpContent? content = null)
    {
        var request = new HttpRequestMessage(method, url) { Content = content };
        if (bearer is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        return session.Anonymous.SendAsync(request);
    }
}
