using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>Pins docs/rfc/RFC-9207-ISSUER-IDENTIFICATION.md.</summary>
public sealed class Rfc9207IssuerIdentificationTests
{
    /// <summary>Section 2: <c>iss</c> accompanies success and error responses alike.</summary>
    [Fact]
    public async Task Authorization_responses_carry_the_issuer_on_success_and_on_error()
    {
        await using var session = await ConformanceSession.StartAsync();
        var issuer = (await session.Anonymous.GetFromJsonAsync<JsonElement>(
            "/.well-known/openid-configuration")).GetProperty("issuer").GetString();

        using var success = await session.AuthorizeAsync(session.Browser);
        Assert.Equal(HttpStatusCode.Redirect, success.StatusCode);
        var granted = QueryHelpers.ParseQuery(success.Headers.Location!.Query);
        Assert.True(granted.ContainsKey("code"));
        Assert.Equal(issuer, granted["iss"].ToString());

        // No session and no interaction allowed: the error goes to the client.
        using var failure = await session.AuthorizeAsync(session.Anonymous, ("prompt", "none"));
        Assert.Equal(HttpStatusCode.Redirect, failure.StatusCode);
        var refused = QueryHelpers.ParseQuery(failure.Headers.Location!.Query);
        Assert.Equal("login_required", refused["error"].ToString());
        Assert.Equal(issuer, refused["iss"].ToString());
    }
}
