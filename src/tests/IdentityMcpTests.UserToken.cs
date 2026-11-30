using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using Sufficit.Identity.Management.Mcp;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sufficit.Identity.Tests;

public sealed partial class IdentityMcpTests
{
    private const string PublicDeviceClientId = "test-public-device";

    [Fact]
    public async Task User_token_request_runs_the_device_grant_and_poll_reports_pending()
    {
        await using var parent = new ManagementTestFactory(bypassAuthz: false, extraConfiguration:
            new Dictionary<string, string?> { [UserTokenMcpTools.ClientIdSetting] = PublicDeviceClientId });
        await ((IAsyncLifetime)parent).InitializeAsync();
        WebApplicationFactory<ManagementTestFactory>? factory = null;
        factory = parent.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddHttpClient(UserTokenMcpTools.HttpClientName)
                .ConfigurePrimaryHttpMessageHandler(() => factory!.Server.CreateHandler())));
        await SeedPublicDeviceClientAsync(factory.Services);
        using var client = factory.CreateClient();
        await AuthenticateAsync(client);

        var requested = await CallToolAsync(client, "user_token_request", new
        {
            scopes = new[] { TestDataSeeder.ScopeName },
            purpose = "Read the test API",
        });
        Assert.False(requested.TryGetProperty("isError", out var failed) && failed.GetBoolean(), requested.GetRawText());
        var result = ReadToolJson(requested);
        Assert.Contains("user_code=", result.GetProperty("url").GetString());
        Assert.Equal(new[] { Scopes.OpenId, TestDataSeeder.ScopeName },
            result.GetProperty("scopes").EnumerateArray().Select(item => item.GetString()!).ToArray());

        var polled = ReadToolJson(await CallToolAsync(client, "user_token_poll", new
        {
            requestId = result.GetProperty("requestId").GetString(),
        }));
        Assert.Equal("pending", polled.GetProperty("status").GetString());

        var tampered = await CallToolAsync(client, "user_token_poll", new { requestId = "not-a-request" });
        Assert.True(tampered.GetProperty("isError").GetBoolean());
    }

    [Fact]
    public async Task User_token_request_lists_allowed_scopes_and_refuses_confidential_clients()
    {
        await using var factory = new ManagementTestFactory(bypassAuthz: false, extraConfiguration:
            new Dictionary<string, string?> { [UserTokenMcpTools.ClientIdSetting] = PublicDeviceClientId });
        await ((IAsyncLifetime)factory).InitializeAsync();
        await SeedPublicDeviceClientAsync(factory.Services);
        using var client = factory.CreateClient();
        await AuthenticateAsync(client);

        var unknown = await CallToolAsync(client, "user_token_request", new { scopes = new[] { "role" } });
        Assert.True(unknown.GetProperty("isError").GetBoolean());
        var unknownText = unknown.GetProperty("content")[0].GetProperty("text").GetString()!;
        Assert.Contains("Use 'roles', not 'role'", unknownText);
        Assert.Contains(TestDataSeeder.ScopeName, unknownText);

        var confidential = await CallToolAsync(client, "user_token_request", new
        {
            scopes = new[] { TestDataSeeder.ScopeName },
            clientId = TestDataSeeder.DeviceClientId,
        });
        Assert.True(confidential.GetProperty("isError").GetBoolean());
        Assert.Contains("not public", confidential.GetRawText());
    }

    private static async Task SeedPublicDeviceClientAsync(IServiceProvider services)
    {
        using var scope = services.CreateScope();
        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        if (await applications.FindByClientIdAsync(PublicDeviceClientId) is not null) return;
        await applications.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = PublicDeviceClientId,
            ClientType = ClientTypes.Public,
            DisplayName = "Public device test client",
            Permissions =
            {
                Permissions.Endpoints.DeviceAuthorization,
                Permissions.Endpoints.Token,
                Permissions.GrantTypes.DeviceCode,
                Permissions.Prefixes.Scope + TestDataSeeder.ScopeName,
                Permissions.Prefixes.Scope + "roles",
            },
        });
    }
}
