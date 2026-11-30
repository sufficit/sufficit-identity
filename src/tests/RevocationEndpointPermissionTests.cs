using System.Net;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// RFC 7009 as this server applies it: a client that may hold refresh tokens
/// may revoke them, any other client needs the revocation endpoint
/// permission, and a caller only ever reaches its own tokens.
/// </summary>
public sealed class RevocationEndpointPermissionTests
{
    [Fact]
    public async Task Revocation_needs_the_endpoint_permission_and_only_reaches_the_callers_own_token()
    {
        await using var factory = SufficitIdentityTestFactory.CreateIsolated(new Dictionary<string, string?>());
        await ((IAsyncLifetime)factory).InitializeAsync();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var (_, issued) = await client.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = TestDataSeeder.ClientCredentialsClientId,
            ["client_secret"] = TestDataSeeder.ClientCredentialsClientSecret,
            ["scope"] = TestDataSeeder.ScopeName,
        });
        var token = issued.GetProperty("access_token").GetString()!;
        var owner = new Dictionary<string, string>
        {
            ["token"] = token,
            ["client_id"] = TestDataSeeder.ClientCredentialsClientId,
            ["client_secret"] = TestDataSeeder.ClientCredentialsClientSecret,
        };
        const string otherSecret = "example-other-api-secret-0123456789";
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            await applications.CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = "example-other-api",
                ClientSecret = otherSecret,
                ClientType = OpenIddictConstants.ClientTypes.Confidential,
                Permissions = { OpenIddictConstants.Permissions.Endpoints.Revocation },
            });
        }

        var (anonymousStatus, anonymous) = await client.PostFormAsync("/connect/revocation",
            new Dictionary<string, string> { ["token"] = token });
        Assert.Equal(HttpStatusCode.Unauthorized, anonymousStatus);
        Assert.Equal("invalid_client", anonymous.GetProperty("error").GetString());

        // The owner has neither the refresh_token grant nor the permission:
        // refused, token untouched.
        var (refusedStatus, refused) = await client.PostFormAsync("/connect/revocation", owner);
        Assert.Equal(HttpStatusCode.BadRequest, refusedStatus);
        Assert.Equal("unauthorized_client", refused.GetProperty("error").GetString());
        Assert.True(await IsActive(client, token));

        // Another client holding the permission gets 200 and changes nothing.
        var (foreignStatus, _) = await client.PostFormAsync("/connect/revocation",
            new Dictionary<string, string>
            {
                ["token"] = token, ["client_id"] = "example-other-api", ["client_secret"] = otherSecret,
            });
        Assert.Equal(HttpStatusCode.OK, foreignStatus);
        Assert.True(await IsActive(client, token));

        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var application = await applications.FindByClientIdAsync(TestDataSeeder.ClientCredentialsClientId);
            var descriptor = new OpenIddictApplicationDescriptor();
            await applications.PopulateAsync(descriptor, application!);
            descriptor.Permissions.Add(OpenIddictConstants.Permissions.Endpoints.Revocation);
            await applications.UpdateAsync(application!, descriptor);
        }

        var (revokedStatus, _) = await client.PostFormAsync("/connect/revocation", owner);
        Assert.Equal(HttpStatusCode.OK, revokedStatus);
        Assert.False(await IsActive(client, token));
    }

    /// <summary>
    /// RFC 7009 section 2: revocation of refresh tokens must be supported. A
    /// public client holding only the refresh_token grant revokes its own.
    /// </summary>
    [Fact]
    public async Task A_refresh_token_client_revokes_its_own_refresh_token_without_an_explicit_permission()
    {
        await using var factory = SufficitIdentityTestFactory.CreateIsolated(new Dictionary<string, string?>());
        await ((IAsyncLifetime)factory).InitializeAsync();
        var username = $"revocation-{Guid.NewGuid():N}";
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var application = await applications.FindByClientIdAsync(TestDataSeeder.AuthorizationCodeClientId);
            Assert.True(await applications.HasPermissionAsync(
                application!, OpenIddictConstants.Permissions.GrantTypes.RefreshToken));
            Assert.False(await applications.HasPermissionAsync(
                application!, OpenIddictConstants.Permissions.Endpoints.Revocation));
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            await TestDataSeeder.CreateUserAsync(users, username, "Str0ng!Passw0rd#Revoke");
        }

        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        await TestOnlyEndpoints.SignInAsync(client, username);
        var (verifier, challenge) = Pkce.CreatePair();
        var code = await AuthorizationCodeFlowTests.AuthorizeAsync(client, challenge, scope: "openid offline_access");
        var (issuedStatus, issued) = await client.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = code,
            ["redirect_uri"] = TestDataSeeder.AuthorizationCodeRedirectUri,
            ["client_id"] = TestDataSeeder.AuthorizationCodeClientId, ["code_verifier"] = verifier,
        });
        Assert.Equal(HttpStatusCode.OK, issuedStatus);
        var refreshToken = issued.GetProperty("refresh_token").GetString()!;

        var (revokedStatus, _) = await client.PostFormAsync("/connect/revocation", new Dictionary<string, string>
        {
            ["token"] = refreshToken, ["token_type_hint"] = "refresh_token",
            ["client_id"] = TestDataSeeder.AuthorizationCodeClientId,
        });
        Assert.Equal(HttpStatusCode.OK, revokedStatus);

        var (redeemStatus, redeem) = await client.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token", ["refresh_token"] = refreshToken,
            ["client_id"] = TestDataSeeder.AuthorizationCodeClientId,
        });
        Assert.Equal(HttpStatusCode.BadRequest, redeemStatus);
        Assert.Equal("invalid_grant", redeem.GetProperty("error").GetString());
    }

    private static async Task<bool> IsActive(HttpClient client, string token)
    {
        var (status, body) = await client.PostFormAsync("/connect/introspect", new Dictionary<string, string>
        {
            ["token"] = token,
            ["client_id"] = TestDataSeeder.IntrospectionClientId,
            ["client_secret"] = TestDataSeeder.IntrospectionClientSecret,
        });
        Assert.Equal(HttpStatusCode.OK, status);
        return body.GetProperty("active").GetBoolean();
    }
}
