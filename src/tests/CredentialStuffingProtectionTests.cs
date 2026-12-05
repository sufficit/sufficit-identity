using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Sufficit.Identity.Application.Security;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// End to end, on both password paths: one IP signing in to many accounts with
/// the right passwords is stopped once it reaches the distinct-account limit,
/// while other clients are not (incident of 2026-12-05).
/// </summary>
public sealed class CredentialStuffingProtectionTests
{
    private const string ClientIpHeader = "X-Test-Client-Ip";
    private const string AttackerIp = "203.0.113.53";
    private const string OtherIp = "198.51.100.20";

    [Fact]
    public async Task One_ip_signing_in_to_many_accounts_needs_verification_on_both_password_paths()
    {
        using var isolated = SufficitIdentityTestFactory.CreateIsolated(new Dictionary<string, string?>
        {
            ["Sufficit:Identity:AbuseProtection:Mode"] = "Enforce",
            ["Sufficit:Identity:AbuseProtection:IpAccountsVerificationAfter"] = "3",
            ["Sufficit:Identity:HumanVerification:Enabled"] = "true",
            ["Sufficit:Identity:HumanVerification:SiteKey"] = "test-site-key",
        });
        await ((IAsyncLifetime)isolated).InitializeAsync();
        using var factory = isolated.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.Replace(ServiceDescriptor.Singleton<IHumanVerificationService, AcceptsOnlyOk>());
            services.AddSingleton<IStartupFilter, ClientIpFromTestHeader>();
        }));

        var victims = new List<string>();
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            for (var i = 0; i < 5; i++)
                victims.Add((await TestDataSeeder.CreateUserAsync(
                    users, $"stuffing-{i}-{Guid.NewGuid():N}", TestDataSeeder.DefaultPassword)).UserName!);
        }

        // Three right passwords for three accounts from one IP: all succeed.
        for (var i = 0; i < 3; i++)
            Assert.True(SignedIn(await LoginAsync(factory, AttackerIp, victims[i])), $"account {i} should sign in");

        // The fourth account, right password, same IP: refused before the
        // password is checked, and the page asks for verification.
        using (var refused = await LoginAsync(factory, AttackerIp, victims[3]))
        {
            Assert.False(SignedIn(refused));
            var query = Query(refused);
            Assert.Equal("verification_required", query["error"].ToString());
            Assert.Equal("1", query["verify"].ToString());
        }

        // A person who passes verification still gets in from that IP.
        Assert.True(SignedIn(await LoginAsync(factory, AttackerIp, victims[3], verification: "ok")));

        // The same account from another client is unaffected.
        Assert.True(SignedIn(await LoginAsync(factory, OtherIp, victims[4])));

        // The password grant has nothing to verify with: refused, generically.
        using var grantClient = factory.CreateClient();
        grantClient.DefaultRequestHeaders.Add(ClientIpHeader, AttackerIp);
        var (status, body) = await grantClient.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "password",
            ["username"] = victims[4],
            ["password"] = TestDataSeeder.DefaultPassword,
            ["client_id"] = TestDataSeeder.PasswordClientId,
            ["client_secret"] = TestDataSeeder.PasswordClientSecret,
        });
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
        Assert.Equal("Invalid username or password.", body.GetProperty("error_description").GetString());
        Assert.False(body.TryGetProperty("access_token", out _));
    }

    private static async Task<HttpResponseMessage> LoginAsync(
        WebApplicationFactory<SufficitIdentityTestFactory> factory, string ip, string userName, string? verification = null)
    {
        // A fresh browser each time: one attacker session per stolen account.
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Add(ClientIpHeader, ip);
        var antiforgery = await TestOnlyEndpoints.GetAntiforgeryTokenAsync(client);
        var values = new Dictionary<string, string>
        {
            ["UserName"] = userName,
            ["Password"] = TestDataSeeder.DefaultPassword,
            ["ReturnUrl"] = "/",
            ["__RequestVerificationToken"] = antiforgery,
        };
        if (verification is not null) values["human-verification-response"] = verification;
        return await client.PostAsync("/account/login/password", new FormUrlEncodedContent(values));
    }

    private static bool SignedIn(HttpResponseMessage response) =>
        response.Headers.TryGetValues("Set-Cookie", out var cookies)
        && cookies.Any(value => value.Contains(".AspNetCore.Identity.Application=", StringComparison.Ordinal));

    private static Dictionary<string, Microsoft.Extensions.Primitives.StringValues> Query(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var absolute = new Uri(new Uri("https://identity.tests.local"), response.Headers.Location!);
        return Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(absolute.Query);
    }

    /// <summary>TestServer has no remote address; the test names the client explicitly.</summary>
    private sealed class ClientIpFromTestHeader : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, nextMiddleware) =>
            {
                if (context.Request.Headers.TryGetValue(ClientIpHeader, out var value)
                    && IPAddress.TryParse(value.ToString(), out var address))
                    context.Connection.RemoteIpAddress = address;
                return nextMiddleware();
            });
            next(app);
        };
    }

    private sealed class AcceptsOnlyOk : IHumanVerificationService
    {
        public HumanVerificationWidget GetWidget(HumanVerificationFlow flow) =>
            new(true, HumanVerificationProvider.GoogleRecaptchaV2, "test-site-key", "login");

        public Task<HumanVerificationResult> VerifyAsync(HumanVerificationFlow flow, string? responseToken,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(responseToken == "ok" ? HumanVerificationResult.Success : new HumanVerificationResult(false, "invalid"));
    }
}
