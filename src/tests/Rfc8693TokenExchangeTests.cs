using System.Net;
using System.Text.Json;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// Pins the request and response shape docs/rfc/RFC-8693-TOKEN-EXCHANGE.md
/// states; the policies of the exchange itself are in
/// <see cref="TokenExchangeTests"/> and its siblings.
/// </summary>
public sealed class Rfc8693TokenExchangeTests
{
    private const string AccessTokenType = "urn:ietf:params:oauth:token-type:access_token";

    /// <summary>Section 2.2.1: the members of a successful response.</summary>
    [Fact]
    public async Task An_exchange_of_a_user_token_names_the_type_of_what_it_issued()
    {
        await using var session = await ConformanceSession.StartAsync();
        var subject = (await session.TokensAsync(
            TestDataSeeder.AuthorizationCodeClientId, ("scope", $"openid {TestDataSeeder.ScopeName}")))
            .GetProperty("access_token").GetString()!;

        var (status, body) = await Exchange(session, ("subject_token", subject), ("subject_token_type", AccessTokenType));

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.False(string.IsNullOrEmpty(body.GetProperty("access_token").GetString()));
        Assert.Equal(AccessTokenType, body.GetProperty("issued_token_type").GetString());
        Assert.Equal("Bearer", body.GetProperty("token_type").GetString());
        Assert.True(body.GetProperty("expires_in").GetInt32() > 0);
    }

    /// <summary>Sections 2.1 and 2.2.2: required parameters and the types this server exchanges.</summary>
    [Theory]
    [InlineData(false, AccessTokenType, null, null, "invalid_request")]
    [InlineData(true, null, null, null, "invalid_request")]
    [InlineData(true, "urn:example:token-type:made-up", null, null, "invalid_request")]
    [InlineData(true, AccessTokenType, "urn:ietf:params:oauth:token-type:id_token", null, "invalid_request")]
    [InlineData(true, AccessTokenType, null, "actor-without-type", "invalid_request")]
    public async Task A_malformed_exchange_is_refused(
        bool sendSubject, string? subjectType, string? requestedType, string? actorToken, string error)
    {
        await using var session = await ConformanceSession.StartAsync();
        var parameters = new List<(string, string)>();
        if (sendSubject) parameters.Add(("subject_token", "not-a-token"));
        if (subjectType is not null) parameters.Add(("subject_token_type", subjectType));
        if (requestedType is not null) parameters.Add(("requested_token_type", requestedType));
        if (actorToken is not null) parameters.Add(("actor_token", actorToken));

        var (status, body) = await Exchange(session, [.. parameters]);

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(error, body.GetProperty("error").GetString());
    }

    /// <summary>A subject token that is not one, and a client's own token while client subjects are off.</summary>
    [Fact]
    public async Task A_subject_token_this_server_will_not_exchange_is_invalid_grant()
    {
        await using var session = await ConformanceSession.StartAsync();
        var (garbageStatus, garbage) = await Exchange(
            session, ("subject_token", "not-a-token"), ("subject_token_type", AccessTokenType));
        Assert.Equal(HttpStatusCode.BadRequest, garbageStatus);
        Assert.Equal("invalid_grant", garbage.GetProperty("error").GetString());

        var (_, issued) = await session.Anonymous.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = TestDataSeeder.ClientCredentialsClientId,
            ["client_secret"] = TestDataSeeder.ClientCredentialsClientSecret,
            ["scope"] = TestDataSeeder.ScopeName,
        });
        var (clientStatus, clientSubject) = await Exchange(session,
            ("subject_token", issued.GetProperty("access_token").GetString()!), ("subject_token_type", AccessTokenType));
        Assert.Equal(HttpStatusCode.BadRequest, clientStatus);
        Assert.Equal("invalid_grant", clientSubject.GetProperty("error").GetString());
    }

    private static Task<(HttpStatusCode, JsonElement)> Exchange(
        ConformanceSession session, params (string Name, string Value)[] parameters)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
            ["client_id"] = TestDataSeeder.TokenExchangeClientId,
            ["client_secret"] = TestDataSeeder.TokenExchangeClientSecret,
        };
        foreach (var (name, value) in parameters)
            form[name] = value;
        return session.Anonymous.PostFormAsync("/connect/token", form);
    }
}
