using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// RFC 7009 section 2.1 as this server applies it: a client revokes only its
/// own tokens, and only once it holds the revocation endpoint permission.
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

        // The owner does not hold the permission yet: refused, token untouched.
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
