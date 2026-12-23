using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>Pins docs/rfc/RFC-9126-PAR.md for a client outside the FAPI profile.</summary>
public sealed class Rfc9126PushedAuthorizationTests
{
    private const string RedirectUri = "https://par.tests.local/callback";

    [Fact]
    public async Task A_pushed_request_is_authenticated_bound_to_its_client_and_single_use()
    {
        await using var session = await ConformanceSession.StartAsync();
        await RegisterClientsAsync(session);

        // Section 2: the client authenticates as it does at the token endpoint.
        var unauthenticated = Push(session, "example-par-owner");
        unauthenticated.Remove("client_secret");
        var (refusedStatus, refused) = await session.Anonymous.PostFormAsync("/connect/par", unauthenticated);
        Assert.Equal(HttpStatusCode.Unauthorized, refusedStatus);
        Assert.Equal("invalid_client", refused.GetProperty("error").GetString());

        // Section 2.2: 201 with an opaque request_uri and its lifetime.
        var (pushedStatus, pushed) = await session.Anonymous.PostFormAsync(
            "/connect/par", Push(session, "example-par-owner"));
        Assert.Equal(HttpStatusCode.Created, pushedStatus);
        var requestUri = pushed.GetProperty("request_uri").GetString()!;
        Assert.StartsWith("urn:ietf:params:oauth:request_uri:", requestUri);
        Assert.True(pushed.GetProperty("expires_in").GetInt32() > 0);

        // Section 4: the request_uri belongs to the client that pushed it.
        using var foreign = await Authorize(session, "example-par-other", requestUri);
        Assert.Equal(HttpStatusCode.BadRequest, foreign.StatusCode);
        Assert.Contains("invalid_request", await foreign.Content.ReadAsStringAsync());

        using var owner = await Authorize(session, "example-par-owner", requestUri);
        Assert.Equal(HttpStatusCode.Redirect, owner.StatusCode);
        Assert.True(QueryHelpers.ParseQuery(owner.Headers.Location!.Query).ContainsKey("code"));

        // Section 2.2 and 7.3: single use.
        using var replay = await Authorize(session, "example-par-owner", requestUri);
        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
        Assert.Null(replay.Headers.Location);
    }

    /// <summary>The fraction of a second at which the request arrives must not matter.</summary>
    [Theory]
    [InlineData(0)]
    [InlineData(220)]
    [InlineData(549)]
    [InlineData(744)]
    [InlineData(999)]
    public async Task The_announced_lifetime_covers_the_whole_validity_of_the_request_uri(int milliseconds)
    {
        await using var session = await ConformanceSession.StartAsync();
        await RegisterClientsAsync(session);
        var clock = new AdjustableClock(DateTimeOffset.FromUnixTimeSeconds(
            DateTimeOffset.UtcNow.ToUnixTimeSeconds()).AddMilliseconds(milliseconds));
        using var factory = session.Factory.WithWebHostBuilder(host => host.ConfigureServices(services =>
            services.PostConfigure<OpenIddictServerOptions>(options => options.TimeProvider = clock)));
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        var (status, pushed) = await client.PostFormAsync("/connect/par", Push(session, "example-par-owner"));
        Assert.Equal(HttpStatusCode.Created, status);
        var url = AuthorizeUrl("example-par-owner", pushed.GetProperty("request_uri").GetString()!);
        var issued = clock.Now;
        var lifetime = pushed.GetProperty("expires_in").GetInt64();

        // Still valid a second earlier: the announced value is not padded.
        clock.Now = issued.AddSeconds(lifetime - 1).AddMilliseconds(-1);
        using var valid = await client.GetAsync(url);
        Assert.Equal(HttpStatusCode.Redirect, valid.StatusCode);

        clock.Now = issued.AddSeconds(lifetime).AddMilliseconds(1);
        using var expired = await client.GetAsync(url);
        Assert.Equal(HttpStatusCode.BadRequest, expired.StatusCode);
    }

    private sealed class AdjustableClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static async Task RegisterClientsAsync(ConformanceSession session)
    {
        await using (var scope = session.Factory.Services.CreateAsyncScope())
        {
            var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            foreach (var clientId in new[] { "example-par-owner", "example-par-other" })
            {
                await applications.CreateAsync(new OpenIddictApplicationDescriptor
                {
                    ClientId = clientId,
                    ClientSecret = Secret(clientId),
                    ClientType = OpenIddictConstants.ClientTypes.Confidential,
                    ConsentType = OpenIddictConstants.ConsentTypes.Implicit,
                    RedirectUris = { new Uri(RedirectUri) },
                    Permissions =
                    {
                        OpenIddictConstants.Permissions.Endpoints.Authorization,
                        OpenIddictConstants.Permissions.Endpoints.PushedAuthorization,
                        OpenIddictConstants.Permissions.Endpoints.Token,
                        OpenIddictConstants.Permissions.GrantTypes.AuthorizationCode,
                        OpenIddictConstants.Permissions.ResponseTypes.Code,
                        OpenIddictConstants.Permissions.Prefixes.Scope + OpenIddictConstants.Scopes.OpenId,
                    },
                    Requirements = { OpenIddictConstants.Requirements.Features.ProofKeyForCodeExchange },
                });
            }
        }
    }

    private static string Secret(string clientId) => clientId + "-secret-0123456789";

    private static Dictionary<string, string> Push(ConformanceSession session, string clientId) => new()
    {
        ["client_id"] = clientId,
        ["client_secret"] = Secret(clientId),
        ["response_type"] = "code",
        ["redirect_uri"] = RedirectUri,
        ["scope"] = "openid",
        ["state"] = "conformance-state",
        ["code_challenge"] = session.CodeChallenge,
        ["code_challenge_method"] = "S256",
    };

    private static Task<HttpResponseMessage> Authorize(ConformanceSession session, string clientId, string requestUri) =>
        session.Browser.GetAsync(AuthorizeUrl(clientId, requestUri));

    private static string AuthorizeUrl(string clientId, string requestUri) =>
        QueryHelpers.AddQueryString("/connect/authorize", new Dictionary<string, string?>
        {
            ["client_id"] = clientId,
            ["request_uri"] = requestUri,
        });
}
