using System.Net;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// Regression for the 2026-12-05 credential-stuffing incident: an account with
/// two-factor authentication and an enrolled authenticator must never get a
/// session or a token from its password alone, on any password path.
/// </summary>
/// <remarks>
/// The incident's password-only sign-ins of 2FA accounts all happened before
/// the authenticator was enrolled (see the incident activity record); these
/// tests pin the behavior the production store must keep: the encrypted
/// authenticator key is readable, so the authenticator counts as a valid
/// provider and Identity demands the second factor.
/// </remarks>
[Collection(StsCollection.Name)]
public sealed class TwoFactorSignInEnforcementTests(SufficitIdentityTestFactory factory)
{
    [Fact]
    public async Task Encrypted_authenticator_key_is_a_valid_second_factor_provider()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var user = await CreateTwoFactorUserAsync(users);

        var providers = await users.GetValidTwoFactorProvidersAsync(user);

        Assert.Contains(users.Options.Tokens.AuthenticatorTokenProvider, providers);
    }

    [Fact]
    public async Task Interactive_password_login_of_a_two_factor_account_demands_the_second_factor()
    {
        string userName;
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            userName = (await CreateTwoFactorUserAsync(users)).UserName!;
        }

        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var antiforgery = await TestOnlyEndpoints.GetAntiforgeryTokenAsync(client);
        foreach (var rememberMe in new[] { false, true })
        {
            using var response = await client.PostAsync("/account/login/password", new FormUrlEncodedContent(
                new Dictionary<string, string>
                {
                    ["UserName"] = userName,
                    ["Password"] = TestDataSeeder.DefaultPassword,
                    ["RememberMe"] = rememberMe.ToString(),
                    ["ReturnUrl"] = "/",
                    ["__RequestVerificationToken"] = antiforgery,
                }));

            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            Assert.StartsWith("/account/loginwith2fa?", response.Headers.Location!.OriginalString, StringComparison.Ordinal);
            Assert.False(
                response.Headers.TryGetValues("Set-Cookie", out var cookies)
                && cookies.Any(value => value.Contains(".AspNetCore.Identity.Application=", StringComparison.Ordinal)),
                "A password alone must not issue the application cookie of a two-factor account.");
        }
    }

    [Fact]
    public async Task Password_grant_never_issues_a_token_for_a_two_factor_account()
    {
        string userName;
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            userName = (await CreateTwoFactorUserAsync(users)).UserName!;
        }

        var client = factory.CreateClient();
        var (status, body) = await client.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "password",
            ["username"] = userName,
            ["password"] = TestDataSeeder.DefaultPassword,
            ["client_id"] = TestDataSeeder.PasswordClientId,
            ["client_secret"] = TestDataSeeder.PasswordClientSecret,
        });

        // The same generic answer as a wrong password: the grant cannot carry
        // a second factor, and must not tell who has one.
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
        Assert.Equal("Invalid username or password.", body.GetProperty("error_description").GetString());
        Assert.False(body.TryGetProperty("access_token", out _));
    }

    private static async Task<ApplicationUser> CreateTwoFactorUserAsync(UserManager<ApplicationUser> users)
    {
        var user = await TestDataSeeder.CreateUserAsync(
            users, $"two-factor-{Guid.NewGuid():N}", TestDataSeeder.DefaultPassword);
        Assert.True((await users.ResetAuthenticatorKeyAsync(user)).Succeeded);
        Assert.False(string.IsNullOrWhiteSpace(await users.GetAuthenticatorKeyAsync(user)));
        Assert.True((await users.SetTwoFactorEnabledAsync(user, true)).Succeeded);
        return user;
    }
}
