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
        Assert.True(refusedStatus != HttpStatusCode.OK, refused.ToString());
        Assert.Equal("unauthorized_client", refused.GetProperty("error").GetString());

        await SetPermission(factory, allowed: true);
        var (restoredStatus, restored) = await Introspect(client, token);
        Assert.Equal(HttpStatusCode.OK, restoredStatus);
        Assert.True(restored.GetProperty("active").GetBoolean());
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
