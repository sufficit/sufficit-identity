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

    /// <param name="configuration">Settings that differ from the test host's defaults.</param>
    public static async Task<ConformanceSession> StartAsync(
        IReadOnlyDictionary<string, string?>? configuration = null)
    {
        var factory = SufficitIdentityTestFactory.CreateIsolated(
            configuration ?? new Dictionary<string, string?>());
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

    /// <summary>
    /// Registers a public PKCE client with implicit consent that may request
    /// the given scopes and refresh tokens.
    /// </summary>
    public async Task CreatePublicClientAsync(string clientId, params string[] scopes)
    {
        var descriptor = new OpenIddict.Abstractions.OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = OpenIddict.Abstractions.OpenIddictConstants.ClientTypes.Public,
            ConsentType = OpenIddict.Abstractions.OpenIddictConstants.ConsentTypes.Implicit,
            RedirectUris = { new Uri(TestDataSeeder.AuthorizationCodeRedirectUri) },
            Permissions = { "ept:authorization", "ept:token", "gt:authorization_code", "gt:refresh_token", "rst:code" },
            Requirements = { "ft:pkce" },
        };
        foreach (var scope in scopes)
            descriptor.Permissions.Add("scp:" + scope);
        await using var services = Factory.Services.CreateAsyncScope();
        await services.ServiceProvider
            .GetRequiredService<OpenIddict.Abstractions.IOpenIddictApplicationManager>()
            .CreateAsync(descriptor);
    }

    /// <summary>
    /// Runs the code flow for a public client and returns the token response.
    /// </summary>
    public async Task<System.Text.Json.JsonElement> TokensAsync(
        string clientId,
        params (string Name, string? Value)[] overrides)
    {
        using var response = await AuthorizeAsync(Browser, [("client_id", clientId), .. overrides]);
        if (response.Headers.Location is null)
            throw new InvalidOperationException(
                $"Authorization failed with {(int)response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
        var code = QueryHelpers.ParseQuery(response.Headers.Location.Query)["code"].ToString();
        var (status, tokens) = await Anonymous.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = TestDataSeeder.AuthorizationCodeRedirectUri,
            ["client_id"] = clientId,
            ["code_verifier"] = CodeVerifier,
        });
        if (status != HttpStatusCode.OK)
            throw new InvalidOperationException($"Token request failed: {tokens}");
        return tokens;
    }

    /// <summary>Decodes one part of a JWT (0 header, 1 payload).</summary>
    public static System.Text.Json.JsonElement JwtPart(string jwt, int index) =>
        System.Text.Json.JsonDocument.Parse(
            Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Decode(jwt.Split('.')[index])).RootElement;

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
