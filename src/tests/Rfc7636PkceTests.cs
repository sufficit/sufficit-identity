using System.Net;
using System.Text.Json;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// Pins the refusals docs/rfc/RFC-7636-PKCE.md states and
/// <see cref="AuthorizationCodeFlowTests"/> does not cover.
/// </summary>
public sealed class Rfc7636PkceTests
{
    /// <summary>Section 7.2: <c>plain</c> is not accepted by default.</summary>
    [Fact]
    public async Task The_plain_challenge_method_is_refused()
    {
        await using var session = await ConformanceSession.StartAsync();
        using var response = await session.AuthorizeAsync(session.Browser, ("code_challenge_method", "plain"));
        await AssertInvalidRequest(response, "code_challenge_method");
    }

    /// <summary>Section 4.4.1: a client required to use PKCE cannot omit the challenge.</summary>
    [Fact]
    public async Task A_request_without_a_challenge_is_refused()
    {
        await using var session = await ConformanceSession.StartAsync();
        using var response = await session.AuthorizeAsync(
            session.Browser, ("code_challenge", null), ("code_challenge_method", null));
        await AssertInvalidRequest(response, "code_challenge");
    }

    private static async Task AssertInvalidRequest(HttpResponseMessage response, string parameter)
    {
        // No code is issued. The server answers on its own page; see the
        // deviation recorded in docs/rfc/RFC-6749-OAUTH2-CORE.md.
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("invalid_request", body);
        Assert.Contains(parameter, body);
    }
}
