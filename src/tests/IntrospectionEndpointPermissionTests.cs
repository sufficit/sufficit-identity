using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// The permission the management API grants is what the protocol server
/// checks: without it a correctly authenticated resource server cannot
/// introspect a valid token issued for it.
/// </summary>
public sealed class IntrospectionEndpointPermissionTests
{
    [Fact]
    public async Task Introspection_of_a_valid_token_requires_the_endpoint_permission()
    {
        await using var factory = SufficitIdentityTestFactory.CreateIsolated(new Dictionary<string, string?>());
        await ((IAsyncLifetime)factory).InitializeAsync();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var (issuedStatus, issued) = await client.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = TestDataSeeder.ClientCredentialsClientId,
            ["client_secret"] = TestDataSeeder.ClientCredentialsClientSecret,
            ["scope"] = TestDataSeeder.ScopeName,
        });
        Assert.Equal(HttpStatusCode.OK, issuedStatus);
        var token = issued.GetProperty("access_token").GetString()!;

        var (activeStatus, active) = await Introspect(client, token);
        Assert.Equal(HttpStatusCode.OK, activeStatus);
        Assert.True(active.GetProperty("active").GetBoolean());

        await SetPermission(factory, allowed: false);
        var (refusedStatus, refused) = await Introspect(client, token);
        Assert.Equal(HttpStatusCode.BadRequest, refusedStatus);
        Assert.Equal("unauthorized_client", refused.GetProperty("error").GetString());

        // A value that is not a token is resolved before the permission is
        // checked: the caller learns nothing beyond "inactive".
        var (unknownStatus, unknown) = await Introspect(client, "not-a-token");
        Assert.Equal(HttpStatusCode.OK, unknownStatus);
        Assert.Equal("{\"active\":false}", unknown.GetRawText());

        await SetPermission(factory, allowed: true);
        var (restoredStatus, restored) = await Introspect(client, token);
        Assert.Equal(HttpStatusCode.OK, restoredStatus);
        Assert.True(restored.GetProperty("active").GetBoolean());
    }

    /// <summary>
    /// RFC 7662 section 2.1 (caller authorization) and section 2.2 (a token
    /// the caller may not learn about is reported as inactive, never described).
    /// </summary>
    [Fact]
    public async Task Introspection_discloses_a_valid_token_only_to_its_authenticated_audience()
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
        const string otherSecret = "example-other-api-secret-0123456789";
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            await applications.CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = "example-portal",
                ClientType = OpenIddictConstants.ClientTypes.Public,
                Permissions = { OpenIddictConstants.Permissions.Endpoints.Introspection },
            });
            await applications.CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = "example-other-api",
                ClientSecret = otherSecret,
                ClientType = OpenIddictConstants.ClientTypes.Confidential,
                Permissions = { OpenIddictConstants.Permissions.Endpoints.Introspection },
            });
        }

        var (anonymousStatus, anonymous) = await client.PostFormAsync("/connect/introspect",
            new Dictionary<string, string> { ["token"] = token });
        Assert.Equal(HttpStatusCode.Unauthorized, anonymousStatus);
        Assert.Equal("invalid_client", anonymous.GetProperty("error").GetString());

        var (unprovenStatus, unproven) = await client.PostFormAsync("/connect/introspect",
            new Dictionary<string, string> { ["token"] = token, ["client_id"] = TestDataSeeder.IntrospectionClientId });
        Assert.Equal(HttpStatusCode.Unauthorized, unprovenStatus);
        Assert.Equal("invalid_client", unproven.GetProperty("error").GetString());

        var (publicStatus, publicCaller) = await client.PostFormAsync("/connect/introspect",
            new Dictionary<string, string> { ["token"] = token, ["client_id"] = "example-portal" });
        Assert.Equal(HttpStatusCode.OK, publicStatus);
        Assert.Equal("{\"active\":false}", publicCaller.GetRawText());

        var (otherStatus, other) = await client.PostFormAsync("/connect/introspect",
            new Dictionary<string, string>
            {
                ["token"] = token, ["client_id"] = "example-other-api", ["client_secret"] = otherSecret,
            });
        Assert.Equal(HttpStatusCode.OK, otherStatus);
        Assert.Equal("{\"active\":false}", other.GetRawText());

        var (audienceStatus, audience) = await Introspect(client, token);
        Assert.Equal(HttpStatusCode.OK, audienceStatus);
        Assert.True(audience.GetProperty("active").GetBoolean());
    }

    private static Task<(HttpStatusCode, JsonElement)> Introspect(HttpClient client, string token) =>
        client.PostFormAsync("/connect/introspect", new Dictionary<string, string>
        {
            ["token"] = token,
            ["client_id"] = TestDataSeeder.IntrospectionClientId,
            ["client_secret"] = TestDataSeeder.IntrospectionClientSecret,
        });

    private static async Task SetPermission(SufficitIdentityTestFactory factory, bool allowed)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var application = await applications.FindByClientIdAsync(TestDataSeeder.IntrospectionClientId);
        var descriptor = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(descriptor, application!);
        if (allowed)
            descriptor.Permissions.Add(OpenIddictConstants.Permissions.Endpoints.Introspection);
        else
            descriptor.Permissions.Remove(OpenIddictConstants.Permissions.Endpoints.Introspection);
        await applications.UpdateAsync(application!, descriptor);
    }
}
