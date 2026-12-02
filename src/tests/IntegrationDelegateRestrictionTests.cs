using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Sufficit.Identity.Management.Vault;
using Sufficit.Identity.STS.Controllers;
using Sufficit.Identity.STS.Grants;
using Sufficit.Identity.STS.Integrations;
using Sufficit.Identity.Tests.Infrastructure;
using Sufficit.Identity.Vault;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// The owner of a provider authorization can name the delegates allowed to use it. For every
/// other delegate the provider must look exactly as if it had never been connected.
/// </summary>
public sealed class IntegrationDelegateRestrictionTests
{
    private const string Owner = "0f1e2d3c-0000-4000-8000-000000000002";
    private const string Assistant = "6bfda9ed-9a1e-43b1-8f1c-8ef3e58069b7";
    private const string Other = "11111111-2222-4333-8444-555555555555";
    private const string Provider = "google-workspace";

    private static IntegrationOAuthController Controller(IServiceProvider services, string? label)
    {
        var claims = new List<Claim> { new("sub", Owner) };
        if (label is not null) claims.Add(new Claim(DelegatedCredential.LabelClaimType, label));
        var controller = ActivatorUtilities.CreateInstance<IntegrationOAuthController>(services);
        controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(new ClaimsIdentity(claims, "test")),
                RequestServices = services,
            },
        };
        return controller;
    }

    private static async Task ConnectAsync(IServiceProvider services)
    {
        var scopes = services.GetRequiredService<IntegrationOAuthProviderRegistry>().Find(Provider)!.Scopes;
        var token = new IntegrationOAuthToken("provider-access", "provider-refresh", "Bearer",
            DateTimeOffset.UtcNow.AddHours(1), string.Join(' ', scopes), null, null, "rev-1");
        await services.GetRequiredService<IVaultNamedSecretStore>().PutAsync(
            $"integrations/oauth/tokens/{Provider}",
            JsonSerializer.Serialize(token, new JsonSerializerOptions(JsonSerializerDefaults.Web)),
            Owner, VaultBackedSecretStore.NormalizeContextId("user-" + Owner), expiresAtUtc: null, default);
    }

    private static async Task<bool> ConnectedAsync(IntegrationOAuthController controller) =>
        Assert.IsType<IntegrationOAuthStatus>(
            Assert.IsType<OkObjectResult>(await controller.Status(Provider, default)).Value).Connected;

    [Fact]
    public async Task Restriction_hides_the_provider_from_every_other_delegate_and_never_from_the_owner()
    {
        await using var factory = new ManagementTestFactory(enablePersonalVaultTestSurface: true);
        await ((IAsyncLifetime)factory).InitializeAsync();
        using var scope = factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        await ConnectAsync(services);
        var owner = Controller(services, null);
        var assistant = Controller(services, Assistant);
        var other = Controller(services, Other);

        // Default: the grant belongs to the person, so every delegate of theirs may use it.
        Assert.True(await ConnectedAsync(assistant));
        Assert.True(await ConnectedAsync(other));
        var open = Assert.IsType<IntegrationOAuthDelegates>(
            Assert.IsType<OkObjectResult>(await owner.GetDelegates(Provider, default)).Value);
        Assert.False(open.Restricted);

        var restricted = Assert.IsType<IntegrationOAuthDelegates>(Assert.IsType<OkObjectResult>(
            await owner.PutDelegates(Provider, new IntegrationOAuthDelegatesCommand([Assistant.ToUpperInvariant(), Assistant]), default)).Value);
        Assert.True(restricted.Restricted);
        Assert.Equal([Assistant], restricted.Delegates);

        Assert.True(await ConnectedAsync(owner));
        Assert.True(await ConnectedAsync(assistant));
        Assert.False(await ConnectedAsync(other));

        // The excluded delegate gets the answer of a person who never connected the provider,
        // and no credential.
        var refused = await other.Access(Provider, default);
        var body = JsonSerializer.Serialize(Assert.IsAssignableFrom<ObjectResult>(refused).Value);
        Assert.DoesNotContain("provider-access", body);
        Assert.IsNotType<OkObjectResult>(refused);

        // Empty list: no delegate at all. Removing the restriction opens it again.
        await owner.PutDelegates(Provider, new IntegrationOAuthDelegatesCommand([]), default);
        Assert.False(await ConnectedAsync(assistant));
        Assert.True(await ConnectedAsync(owner));
        Assert.IsType<NoContentResult>(await owner.DeleteDelegates(Provider, default));
        Assert.True(await ConnectedAsync(other));
    }

    [Fact]
    public async Task A_delegate_cannot_change_the_list_nor_reach_the_brokers_records_through_the_vault()
    {
        await using var factory = new ManagementTestFactory(enablePersonalVaultTestSurface: true);
        await ((IAsyncLifetime)factory).InitializeAsync();
        using var scope = factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        await ConnectAsync(services);
        var owner = Controller(services, null);
        var other = Controller(services, Other);
        await owner.PutDelegates(Provider, new IntegrationOAuthDelegatesCommand([Assistant]), default);

        Assert.IsType<ForbidResult>(await other.PutDelegates(Provider, new IntegrationOAuthDelegatesCommand([Other]), default));
        Assert.IsType<ForbidResult>(await other.DeleteDelegates(Provider, default));
        Assert.IsType<BadRequestObjectResult>(await owner.PutDelegates(Provider, new IntegrationOAuthDelegatesCommand(["not-a-uuid"]), default));

        // The same records are closed in the personal Vault for any delegate, allowed or not:
        // the provider token (with its refresh token) and the list itself.
        foreach (var label in new[] { Assistant, Other })
        {
            Assert.False(VaultDelegatePartition.CanAccess(label, $"integrations/oauth/tokens/{Provider}"));
            Assert.False(VaultDelegatePartition.CanAccess(label, $"integrations/oauth/delegates/{Provider}"));
        }
        Assert.True(VaultDelegatePartition.CanAccess(null, $"integrations/oauth/tokens/{Provider}"));
    }

    [Fact]
    public async Task An_unreadable_list_fails_closed()
    {
        await using var factory = new ManagementTestFactory(enablePersonalVaultTestSurface: true);
        await ((IAsyncLifetime)factory).InitializeAsync();
        using var scope = factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        await ConnectAsync(services);
        await services.GetRequiredService<IVaultNamedSecretStore>().PutAsync(
            $"integrations/oauth/delegates/{Provider}", "not json", Owner,
            VaultBackedSecretStore.NormalizeContextId("user-" + Owner), expiresAtUtc: null, default);

        Assert.False(await ConnectedAsync(Controller(services, Assistant)));
        Assert.True(await ConnectedAsync(Controller(services, null)));
    }
}
