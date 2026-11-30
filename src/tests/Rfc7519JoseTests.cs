using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>Pins docs/rfc/RFC-7519-JWT-AND-JOSE.md: what the server signs verifies with what it publishes.</summary>
public sealed class Rfc7519JoseTests
{
    [Fact]
    public async Task An_id_token_verifies_against_the_published_key_set_and_nothing_else()
    {
        await using var session = await ConformanceSession.StartAsync();
        var metadata = await session.Anonymous.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration");
        var keySet = new JsonWebKeySet(await session.Anonymous.GetStringAsync(metadata.GetProperty("jwks_uri").GetString()));
        var idToken = (await session.TokensAsync(TestDataSeeder.AuthorizationCodeClientId))
            .GetProperty("id_token").GetString()!;

        // Every published key is public, meant for signatures and named.
        Assert.NotEmpty(keySet.Keys);
        Assert.All(keySet.Keys, key =>
        {
            Assert.False(key.HasPrivateKey);
            Assert.Equal("sig", key.Use);
            Assert.False(string.IsNullOrEmpty(key.Kid));
        });

        var parameters = new TokenValidationParameters
        {
            ValidIssuer = metadata.GetProperty("issuer").GetString(),
            ValidAudience = TestDataSeeder.AuthorizationCodeClientId,
            IssuerSigningKeys = keySet.Keys,
            ValidAlgorithms = metadata.GetProperty("id_token_signing_alg_values_supported")
                .EnumerateArray().Select(value => value.GetString()!).ToArray(),
        };
        var handler = new JsonWebTokenHandler();
        Assert.True((await handler.ValidateTokenAsync(idToken, parameters)).IsValid);

        // RFC 8725 section 3.1: an unsigned copy of the same claims is not a token.
        var parts = idToken.Split('.');
        var unsigned = Base64UrlEncoder.Encode("{\"alg\":\"none\",\"typ\":\"JWT\"}") + "." + parts[1] + ".";
        Assert.False((await handler.ValidateTokenAsync(unsigned, parameters)).IsValid);
        var tampered = parts[0] + "." + parts[1] + "." + new string('A', parts[2].Length);
        Assert.False((await handler.ValidateTokenAsync(tampered, parameters)).IsValid);
    }
}
