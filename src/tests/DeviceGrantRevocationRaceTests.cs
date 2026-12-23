using System.Net;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.STS.Tokens;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;
using static OpenIddict.Server.OpenIddictServerHandlers;

namespace Sufficit.Identity.Tests;

/// <summary>
/// Forces the interleaving that a race test only hits by chance: the grant is
/// revoked after the access token entry is created and before its payload is stored.
/// </summary>
[Collection(StsCollection.Name)]
public sealed class DeviceGrantRevocationRaceTests(SufficitIdentityTestFactory shared)
{
    private static readonly Dictionary<string, string> Credentials = new()
    {
        ["client_id"] = TestDataSeeder.DeviceClientId,
        ["client_secret"] = TestDataSeeder.DeviceClientSecret,
    };

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_grant_revoked_during_issuance_answers_invalid_grant_and_stays_revoked(bool refreshing)
    {
        var armed = false;
        string? authorizationId = null;
        using var factory = shared.WithWebHostBuilder(host => host.ConfigureServices(services =>
            services.AddOpenIddict().AddServer(server => server.AddEventHandler<GenerateTokenContext>(handler => handler
                .UseInlineHandler(async context =>
                {
                    if (!armed || context.TokenType != TokenTypeIdentifiers.AccessToken) return;
                    armed = false;
                    authorizationId = context.Principal.GetAuthorizationId();
                    await RevokeAsync(authorizationId!);
                })
                .SetOrder(Protection.AttachTokenPayload.Descriptor.Order - 1)))));
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var redemption = await ApproveDeviceAsync(factory, client);
        if (refreshing)
        {
            var (_, issued) = await client.PostFormAsync("/connect/token", redemption);
            redemption = new(Credentials)
            {
                ["grant_type"] = GrantTypes.RefreshToken,
                ["refresh_token"] = issued.GetProperty("refresh_token").GetString()!,
            };
        }

        armed = true;
        var (status, body) = await client.PostFormAsync("/connect/token", redemption);

        Assert.False(armed);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Errors.InvalidGrant, body.GetProperty("error").GetString());
        Assert.False(body.TryGetProperty("access_token", out _));

        using var scope = shared.Services.CreateScope();
        var authorizations = scope.ServiceProvider.GetRequiredService<IOpenIddictAuthorizationManager>();
        var grant = await authorizations.FindByIdAsync(authorizationId!);
        Assert.Equal(Statuses.Revoked, await authorizations.GetStatusAsync(grant!));
        var tokens = scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>();
        await foreach (var token in tokens.FindByAuthorizationIdAsync(authorizationId!))
            Assert.Equal(Statuses.Revoked, await tokens.GetStatusAsync(token));
    }

    [Fact]
    public void The_wrapper_runs_under_the_same_conditions_as_the_built_in_handler()
    {
        var replaced = RejectRevokedGrantDuringIssuance.Replaced;
        Assert.Equal(
            replaced.FilterTypes.Select(type => type.FullName).Order(),
            RejectRevokedGrantDuringIssuance.Descriptor.FilterTypes.Select(type => type.FullName).Order());
        Assert.Equal(replaced.Order, RejectRevokedGrantDuringIssuance.Descriptor.Order);
    }

    /// <summary>What OpenIddict does when a competing request reuses the grant.</summary>
    private async Task RevokeAsync(string authorizationId)
    {
        using var scope = shared.Services.CreateScope();
        var authorizations = scope.ServiceProvider.GetRequiredService<IOpenIddictAuthorizationManager>();
        Assert.True(await authorizations.TryRevokeAsync((await authorizations.FindByIdAsync(authorizationId))!));
        await scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>()
            .RevokeByAuthorizationIdAsync(authorizationId);
    }

    private static async Task<Dictionary<string, string>> ApproveDeviceAsync(
        WebApplicationFactory<SufficitIdentityTestFactory> factory, HttpClient client)
    {
        var username = $"device-revoked-{Guid.NewGuid():N}";
        using (var scope = factory.Services.CreateScope())
        {
            await TestDataSeeder.CreateUserAsync(
                scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>(),
                username,
                "Str0ng!Passw0rd#14");
        }

        var (_, device) = await client.PostFormAsync("/connect/deviceauthorization",
            new Dictionary<string, string>(Credentials) { ["scope"] = $"openid offline_access {TestDataSeeder.ScopeName}" });
        await TestOnlyEndpoints.SignInAsync(client, username);
        using var approval = await client.PostAsync("/connect/device", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["user_code"] = device.GetProperty("user_code").GetString()!,
            ["approved"] = "true",
            ["__RequestVerificationToken"] = await TestOnlyEndpoints.GetAntiforgeryTokenAsync(client),
        }));
        Assert.Equal(HttpStatusCode.Redirect, approval.StatusCode);

        return new(Credentials)
        {
            ["grant_type"] = GrantTypes.DeviceCode,
            ["device_code"] = device.GetProperty("device_code").GetString()!,
        };
    }
}
