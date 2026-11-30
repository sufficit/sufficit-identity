using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>Pins docs/rfc/RFC-9068-JWT-ACCESS-TOKEN.md for a client configured to receive JWTs.</summary>
public sealed class Rfc9068JwtAccessTokenTests
{
    private const string ClientId = "example-jwt-app";

    [Fact]
    public async Task A_jwt_access_token_carries_the_profile_claims_and_verifies()
    {
        await using var session = await ConformanceSession.StartAsync(new Dictionary<string, string?>
        {
            [$"Sufficit:Identity:Tokens:AccessTokenFormatsByClient:{ClientId}"] = "Jwt",
        });
        await session.CreatePublicClientAsync(ClientId, "openid", "profile", TestDataSeeder.ScopeName);
        var tokens = await session.TokensAsync(ClientId, ("scope", $"openid profile {TestDataSeeder.ScopeName}"));
        var accessToken = tokens.GetProperty("access_token").GetString()!;
        var header = ConformanceSession.JwtPart(accessToken, 0);
        var claims = ConformanceSession.JwtPart(accessToken, 1);
        var metadata = await session.Anonymous.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration");

        // Section 2.1.
        Assert.Equal("at+jwt", header.GetProperty("typ").GetString());
        Assert.NotEqual("none", header.GetProperty("alg").GetString());

        // Section 2.2.
        Assert.Equal(metadata.GetProperty("issuer").GetString(), claims.GetProperty("iss").GetString());
        Assert.Equal(ClientId, claims.GetProperty("client_id").GetString());
        Assert.Equal(
            ConformanceSession.JwtPart(tokens.GetProperty("id_token").GetString()!, 1).GetProperty("sub").GetString(),
            claims.GetProperty("sub").GetString());
        foreach (var name in new[] { "aud", "exp", "iat", "jti" })
            Assert.True(claims.TryGetProperty(name, out _), name);

        // Section 2.2.3: the granted scope, and identity claims only for it.
        Assert.Equal($"openid profile {TestDataSeeder.ScopeName}", claims.GetProperty("scope").GetString());
        Assert.True(claims.TryGetProperty("name", out _));
        Assert.False(claims.TryGetProperty("email", out _));

        // Section 4: verifiable with the published keys.
        var keys = new JsonWebKeySet(await session.Anonymous.GetStringAsync(
            metadata.GetProperty("jwks_uri").GetString()));
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(accessToken, new TokenValidationParameters
        {
            ValidIssuer = metadata.GetProperty("issuer").GetString(),
            ValidAudiences = claims.GetProperty("aud").ValueKind == JsonValueKind.Array
                ? claims.GetProperty("aud").EnumerateArray().Select(value => value.GetString())
                : [claims.GetProperty("aud").GetString()],
            IssuerSigningKeys = keys.Keys,
            ValidTypes = ["at+jwt"],
        });
        Assert.True(result.IsValid, result.Exception?.Message);

    }

    [Fact]
    public async Task Without_the_setting_the_access_token_is_a_reference()
    {
        await using var session = await ConformanceSession.StartAsync();
        await session.CreatePublicClientAsync(ClientId, "openid");
        var tokens = await session.TokensAsync(ClientId);

        Assert.DoesNotContain('.', tokens.GetProperty("access_token").GetString()!);
    }
}
