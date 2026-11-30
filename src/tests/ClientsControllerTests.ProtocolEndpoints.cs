using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using Sufficit.Identity.Core.Data;
using Sufficit.Identity.Management.Clients;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

public sealed partial class ClientsControllerTests
{
    [Fact]
    public async Task Protocol_endpoint_grant_preserves_the_client_and_can_be_revoked()
    {
        using var factory = new ManagementTestFactory();
        await ((IAsyncLifetime)factory).InitializeAsync();
        using var client = factory.CreateClient();
        await using var setup = factory.Services.CreateAsyncScope();
        var applications = setup.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var clientId = $"example-reports-api-{Guid.NewGuid():N}";
        await applications.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = "confidential",
            ClientSecret = "example-secret-" + Guid.NewGuid().ToString("N"),
            Permissions = { "gt:client_credentials", "ept:token", "scp:identity.management" },
        });

        var path = $"/api/clients/{clientId}";
        var before = await client.GetFromJsonAsync<ManagementClientDetail>(path);
        Assert.NotNull(before);
        var family = $"/api/client-protocol-endpoints?clientId={Uri.EscapeDataString(clientId)}";
        var endpointPath = $"{family}&endpoint=introspection";

        using var unsupported = await client.PutAsJsonAsync(
            $"{family}&endpoint=token", new { expectedVersion = before.Version });
        Assert.Equal(HttpStatusCode.BadRequest, unsupported.StatusCode);
        using var unnamed = await client.PutAsJsonAsync(family, new { expectedVersion = before.Version });
        Assert.Equal(HttpStatusCode.BadRequest, unnamed.StatusCode);
        using var stale = await client.PutAsJsonAsync(endpointPath, new { expectedVersion = "stale" });
        Assert.Equal(HttpStatusCode.Conflict, stale.StatusCode);

        using var granted = await client.PutAsJsonAsync(endpointPath, new { expectedVersion = before.Version });
        Assert.Equal(HttpStatusCode.NoContent, granted.StatusCode);
        var after = await client.GetFromJsonAsync<ManagementClientDetail>(path);
        Assert.NotNull(after);
        Assert.Equal(before.Permissions.Append("ept:introspection").Order(), after.Permissions.Order());
        Assert.NotEqual(before.Version, after.Version);

        using var replay = await client.PutAsJsonAsync(endpointPath, new { expectedVersion = before.Version });
        Assert.Equal(HttpStatusCode.NoContent, replay.StatusCode);
        var database = setup.ServiceProvider.GetRequiredService<AppDbContext>();
        var audit = await database.ManagementAuditEvents.AsNoTracking()
            .SingleAsync(row => row.ResourceId == clientId && row.ReasonCode == "client_protocol_endpoint_granted");
        Assert.Contains("introspection", audit.AfterJson);

        using var revoked = await client.DeleteAsync(
            $"{endpointPath}&expectedVersion={Uri.EscapeDataString(after.Version!)}");
        Assert.Equal(HttpStatusCode.NoContent, revoked.StatusCode);
        var restored = await client.GetFromJsonAsync<ManagementClientDetail>(path);
        Assert.NotNull(restored);
        Assert.Equal(before.Permissions.Order(), restored.Permissions.Order());
        Assert.True(await database.ManagementAuditEvents.AsNoTracking()
            .AnyAsync(row => row.ResourceId == clientId && row.ReasonCode == "client_protocol_endpoint_revoked"));
    }

    [Fact]
    public async Task Revocation_cannot_be_taken_from_a_refresh_token_client()
    {
        using var factory = new ManagementTestFactory();
        await ((IAsyncLifetime)factory).InitializeAsync();
        using var client = factory.CreateClient();
        await using var setup = factory.Services.CreateAsyncScope();
        var applications = setup.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var clientId = $"ExamplePortal-{Guid.NewGuid():N}";
        await applications.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = "public",
            RedirectUris = { new Uri("https://client.example.invalid/signin") },
            Permissions = { "gt:authorization_code", "gt:refresh_token", "ept:authorization", "ept:token", "rst:code" },
            Requirements = { "ft:pkce" },
        });
        var before = await client.GetFromJsonAsync<ManagementClientDetail>($"/api/clients/{clientId}");
        var revocation = $"/api/client-protocol-endpoints?clientId={Uri.EscapeDataString(clientId)}&endpoint=revocation";

        using var refused = await client.DeleteAsync(
            $"{revocation}&expectedVersion={Uri.EscapeDataString(before!.Version!)}");
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains("protocol_endpoint_implied", await refused.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Introspection_is_refused_for_a_public_client()
    {
        using var factory = new ManagementTestFactory();
        await ((IAsyncLifetime)factory).InitializeAsync();
        using var client = factory.CreateClient();
        await using var setup = factory.Services.CreateAsyncScope();
        var applications = setup.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var clientId = $"ExamplePortal-{Guid.NewGuid():N}";
        await applications.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = "public",
            RedirectUris = { new Uri("https://client.example.invalid/signin") },
            Permissions = { "gt:authorization_code", "ept:authorization", "ept:token", "rst:code" },
            Requirements = { "ft:pkce" },
        });

        var path = $"/api/clients/{clientId}";
        var before = await client.GetFromJsonAsync<ManagementClientDetail>(path);
        Assert.NotNull(before);

        var family = $"/api/client-protocol-endpoints?clientId={Uri.EscapeDataString(clientId)}";
        using var refused = await client.PutAsJsonAsync(
            $"{family}&endpoint=introspection", new { expectedVersion = before.Version });
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains("protocol_endpoint_requires_confidential", await refused.Content.ReadAsStringAsync());

        // Revocation of its own tokens needs no client authentication.
        using var revocation = await client.PutAsJsonAsync(
            $"{family}&endpoint=revocation", new { expectedVersion = before.Version });
        Assert.Equal(HttpStatusCode.NoContent, revocation.StatusCode);
        var after = await client.GetFromJsonAsync<ManagementClientDetail>(path);
        Assert.Contains("ept:revocation", after!.Permissions);
        Assert.DoesNotContain("ept:introspection", after.Permissions);
    }
}
