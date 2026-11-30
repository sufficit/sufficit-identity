using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sufficit.Identity.Management.Controllers;
using Sufficit.Identity.STS;
using Sufficit.Identity.STS.ClientAuthentication;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sufficit.Identity.Tests;

/// <summary>
/// The measurement of RFC 7523 section 3 (items 4 and 7): reuse and long
/// lifetimes of client assertions are counted and never refused.
/// </summary>
public sealed class ClientAssertionObservationTests
{
    [Fact]
    public async Task Reuse_and_long_lifetime_are_recorded_and_the_token_is_still_issued()
    {
        var recorded = new RecordingTelemetry();
        using var parent = new ManagementTestFactory();
        await ((IAsyncLifetime)parent).InitializeAsync();
        using var factory = parent.WithWebHostBuilder(builder => builder.ConfigureTestServices(
            services => services.AddSingleton<ISecurityDecisionTelemetry>(recorded)));
        var client = factory.CreateClient();
        var key = new ECDsaSecurityKey(ECDsa.Create(ECCurve.NamedCurves.nistP256)) { KeyId = Guid.NewGuid().ToString("N") };
        var jwk = JsonWebKeyConverter.ConvertFromECDsaSecurityKey(key);
        var clientId = $"example-service-{Guid.NewGuid():N}";
        using var created = await client.PostAsJsonAsync("/api/clients", new CreateClientRequest
        {
            ClientId = clientId,
            JwksJson = JsonSerializer.Serialize(
                new { keys = new[] { new { jwk.Kty, jwk.Kid, Use = "sig", Alg = "ES256", jwk.Crv, jwk.X, jwk.Y } } },
                new JsonSerializerOptions(JsonSerializerDefaults.Web)),
            GrantTypes = [Permissions.GrantTypes.ClientCredentials],
            Scopes = [TestDataSeeder.ScopeName],
        });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);

        // A short assertion used once is neither reason.
        Assert.Equal(HttpStatusCode.OK, await Present(client, clientId, Assertion(clientId, key, TimeSpan.FromMinutes(2))));
        Assert.Equal([[]], recorded.Reasons());

        // The same assertion again: reuse.
        var repeated = Assertion(clientId, key, TimeSpan.FromMinutes(2));
        Assert.Equal(HttpStatusCode.OK, await Present(client, clientId, repeated));
        Assert.Equal(HttpStatusCode.OK, await Present(client, clientId, repeated));
        Assert.Equal([ObserveClientAssertionUse.ReasonReused], recorded.Reasons()[^1]);

        // A day-long assertion: long-lived.
        Assert.Equal(HttpStatusCode.OK, await Present(client, clientId, Assertion(clientId, key, TimeSpan.FromDays(1))));
        Assert.Equal([ObserveClientAssertionUse.ReasonLongLived], recorded.Reasons()[^1]);

        Assert.All(recorded.Decisions, decision => Assert.False(decision.Rejected));
    }

    private static async Task<HttpStatusCode> Present(HttpClient client, string clientId, string assertion) =>
        (await client.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["client_assertion_type"] = ClientAssertionTypes.JwtBearer,
            ["client_assertion"] = assertion,
            ["scope"] = TestDataSeeder.ScopeName,
        })).Item1;

    private static string Assertion(string clientId, ECDsaSecurityKey key, TimeSpan lifetime)
    {
        var now = DateTime.UtcNow;
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = clientId,
            Audience = "https://sts.tests.local/",
            Subject = new ClaimsIdentity([
                new Claim(Claims.Subject, clientId),
                new Claim(Claims.JwtId, Guid.NewGuid().ToString("N")),
            ]),
            IssuedAt = now,
            NotBefore = now,
            Expires = now.Add(lifetime),
            SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.EcdsaSha256),
        });
    }

    private sealed class RecordingTelemetry : ISecurityDecisionTelemetry
    {
        public ConcurrentQueue<(bool Rejected, string[] Reasons)> Decisions { get; } = new();

        public void Record(string policy, string mode, bool wouldReject, bool rejected, IEnumerable<string>? reasonCodes = null)
        {
            if (policy == ObserveClientAssertionUse.Policy)
                Decisions.Enqueue((rejected, (reasonCodes ?? []).ToArray()));
        }

        public string[][] Reasons() => Decisions.Select(decision => decision.Reasons).ToArray();
    }
}
