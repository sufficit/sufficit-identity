using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using Sufficit.Identity.Management.Provisioning;
using Xunit;

namespace Sufficit.Identity.Tests;

public sealed partial class ProvisioningManifestTests
{
    [Fact]
    public void Protocol_endpoints_are_validated()
    {
        var manifest = new IdentityProvisioningManifest
        {
            Clients =
            [
                new IdentityClientManifest
                {
                    ClientId = "example_portal",
                    ClientType = ManifestClientTypes.Public,
                    RequirePkce = true,
                    GrantTypes = [ManifestGrantTypes.AuthorizationCode],
                    ResponseTypes = [ManifestResponseTypes.Code],
                    RedirectUris = [new Uri("https://client.example.invalid/callback")],
                    ProtocolEndpoints = [ManifestProtocolEndpoints.Introspection, "token"],
                },
                new IdentityClientManifest
                {
                    ClientId = "example_grantless",
                    ClientType = ManifestClientTypes.Confidential,
                    SecretReference = "identity/clients/example_grantless/v1",
                    ProtocolEndpoints = [ManifestProtocolEndpoints.Revocation],
                },
            ],
        };

        var errors = IdentityProvisioningManifestValidator.Validate(manifest);

        Assert.Contains(errors, error => error.Contains(
            "'introspection' requires a confidential client", StringComparison.Ordinal));
        Assert.Contains(errors, error => error.Contains(
            "unsupported endpoint 'token'", StringComparison.Ordinal));
        Assert.Contains(errors, error => error.Contains(
            "clients[1].grantTypes must contain at least one target grant", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_resource_server_is_provisioned_with_introspection_and_no_grant()
    {
        var suffix = Guid.NewGuid().ToString("N");
        var apiId = $"example_orders_api_{suffix}";
        var portalId = $"example_portal_{suffix}";
        var apiSecret = $"identity/clients/{apiId}/v1";
        var resolver = new TrackingSecretResolver(
            new Dictionary<string, string> { [apiSecret] = $"secret-api-{suffix}" });
        await using var scope = _factory.Services.CreateAsyncScope();
        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var scopes = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        var provisioner = new OpenIddictManifestProvisioner(applications, scopes, resolver);
        var manifest = new IdentityProvisioningManifest
        {
            Clients =
            [
                new IdentityClientManifest
                {
                    ClientId = apiId,
                    ClientType = ManifestClientTypes.Confidential,
                    SecretReference = apiSecret,
                    ProtocolEndpoints = [ManifestProtocolEndpoints.Introspection],
                },
                new IdentityClientManifest
                {
                    ClientId = portalId,
                    ClientType = ManifestClientTypes.Public,
                    RequirePkce = true,
                    GrantTypes = [ManifestGrantTypes.AuthorizationCode],
                    ResponseTypes = [ManifestResponseTypes.Code],
                    RedirectUris = [new Uri("https://client.example.invalid/callback")],
                    ProtocolEndpoints = [ManifestProtocolEndpoints.Revocation],
                },
            ],
        };
        Assert.Empty(IdentityProvisioningManifestValidator.Validate(manifest));

        await provisioner.ApplyAsync(manifest);

        var api = await applications.FindByClientIdAsync(apiId);
        var portal = await applications.FindByClientIdAsync(portalId);
        Assert.Equal(
            OpenIddictConstants.Permissions.Endpoints.Introspection,
            Assert.Single(await applications.GetPermissionsAsync(api!)));
        var portalPermissions = await applications.GetPermissionsAsync(portal!);
        Assert.Contains(OpenIddictConstants.Permissions.Endpoints.Revocation, portalPermissions);
        Assert.DoesNotContain(OpenIddictConstants.Permissions.Endpoints.Introspection, portalPermissions);

        // Applying the same manifest again changes nothing.
        Assert.False((await provisioner.PreviewAsync(manifest)).HasChanges);
    }
}
