using System.Net;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Sufficit.Identity.Core.Entities;

namespace Sufficit.Identity.Tests.Infrastructure;

/// <summary>
/// An isolated server with one signed-in user, for tests that pin what a
/// conformance document under <c>docs/rfc</c> states about the wire.
/// </summary>
internal sealed class ConformanceSession : IAsyncDisposable
{
    private ConformanceSession(SufficitIdentityTestFactory factory, HttpClient browser, HttpClient anonymous)
    {
        Factory = factory;
        Browser = browser;
        Anonymous = anonymous;
        (CodeVerifier, CodeChallenge) = Pkce.CreatePair();
    }

    public SufficitIdentityTestFactory Factory { get; }

    /// <summary>Carries the user's session cookie; does not follow redirects.</summary>
    public HttpClient Browser { get; }

    /// <summary>No cookie and no token; does not follow redirects.</summary>
    public HttpClient Anonymous { get; }

    public string CodeVerifier { get; }

    public string CodeChallenge { get; }

    public static async Task<ConformanceSession> StartAsync()
    {
        var factory = SufficitIdentityTestFactory.CreateIsolated(new Dictionary<string, string?>());
        await ((Xunit.IAsyncLifetime)factory).InitializeAsync();
        var username = $"conformance-{Guid.NewGuid():N}";
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            await TestDataSeeder.CreateUserAsync(
                scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>(),
                username,
                "Str0ng!Passw0rd#Conformance");
        }

        var options = new WebApplicationFactoryClientOptions { AllowAutoRedirect = false };
        var browser = factory.CreateClient(options);
        await TestOnlyEndpoints.SignInAsync(browser, username);
        return new ConformanceSession(factory, browser, factory.CreateClient(options));
    }

    /// <summary>
    /// Sends a valid authorization request for the seeded public client, with
    /// the given parameters replaced (or removed when the value is null).
    /// </summary>
    public Task<HttpResponseMessage> AuthorizeAsync(
        HttpClient client,
        params (string Name, string? Value)[] overrides)
    {
        var query = new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = TestDataSeeder.AuthorizationCodeClientId,
            ["redirect_uri"] = TestDataSeeder.AuthorizationCodeRedirectUri,
            ["scope"] = "openid",
            ["state"] = "conformance-state",
            ["code_challenge"] = CodeChallenge,
            ["code_challenge_method"] = "S256",
        };
        foreach (var (name, value) in overrides)
        {
            if (value is null) query.Remove(name);
            else query[name] = value;
        }

        return client.GetAsync(QueryHelpers.AddQueryString("/connect/authorize", query));
    }

    /// <summary>Completes the code flow and returns the access token.</summary>
    public async Task<string> AccessTokenAsync()
    {
        using var response = await AuthorizeAsync(Browser);
        var code = QueryHelpers.ParseQuery(response.Headers.Location!.Query)["code"].ToString();
        var (status, tokens) = await Browser.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = TestDataSeeder.AuthorizationCodeRedirectUri,
            ["client_id"] = TestDataSeeder.AuthorizationCodeClientId,
            ["code_verifier"] = CodeVerifier,
        });
        if (status != HttpStatusCode.OK)
            throw new InvalidOperationException($"Token request failed: {tokens}");
        return tokens.GetProperty("access_token").GetString()!;
    }

    public async ValueTask DisposeAsync()
    {
        Browser.Dispose();
        Anonymous.Dispose();
        await Factory.DisposeAsync();
    }
}
