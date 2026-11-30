using System.Security.Claims;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Sufficit.Identity.Management.Authorization;
using Sufficit.Identity.Management.Vault;
using Xunit;

namespace Sufficit.Identity.Tests;

public sealed partial class VaultTests
{
    [Fact]
    public async Task Browser_reveal_of_global_secret_requires_resolve_capability_before_the_code()
    {
        var clock = new MutableTimeProvider(DateTimeOffset.UtcNow);
        await using var app = await CreateRevealHostAsync(clock);
        var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://vault.tests.local");

        var (session, key) = await SignInAsync(app, client, "owner", enableTotp: true);
        var token = await TokenFromVaultAsync(client, session);
        var code = AccountTwoFactorServiceTests.CurrentAuthenticatorCode(key!);

        using var refused = await PostAsync(client, "example/global", token, session, code: code, scope: "global");
        await AssertStatusAsync(refused, "Forbidden");
        Assert.False(refused.Headers.Contains("Set-Cookie"));
    }

    [Fact]
    public async Task Browser_reveal_of_global_secret_resolves_through_management_after_totp()
    {
        var clock = new MutableTimeProvider(DateTimeOffset.UtcNow);
        var management = new GlobalRevealManagement();
        await using var app = await CreateRevealHostAsync(clock, services =>
        {
            services.RemoveAll<IManagementEntitlementResolver>();
            services.AddScoped<IManagementEntitlementResolver, ResolveOnlyEntitlements>();
            services.AddSingleton<IVaultSecretsManagementService>(management);
        });
        var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://vault.tests.local");

        var (session, key) = await SignInAsync(app, client, "owner", enableTotp: true);
        var token = await TokenFromVaultAsync(client, session);

        using var challenge = await PostAsync(client, "infra/example/password", token, session, scope: "global");
        await AssertStatusAsync(challenge, "Challenge");
        Assert.Empty(management.Resolved);

        var code = AccountTwoFactorServiceTests.CurrentAuthenticatorCode(key!);
        using var revealed = await PostAsync(client, "infra/example/password", token, session, code: code, scope: "global");
        var value = await AssertStatusAsync(revealed, "Revealed");
        Assert.Equal("fixture global", value.GetProperty("value").GetString());
        Assert.Equal(["infra/example/password"], management.Resolved);
        var grant = Assert.Single(revealed.Headers.GetValues("Set-Cookie")).Split(';')[0];

        using var expired = await PostAsync(client, "infra/example/expired", token, session, grant, scope: "global");
        await AssertStatusAsync(expired, "Expired");
        using var missing = await PostAsync(client, "infra/example/missing", token, session, grant, scope: "global");
        await AssertStatusAsync(missing, "NotFound");

        // The personal scope never falls through to the global namespace.
        using var personal = await PostAsync(client, "infra/example/password", token, session, grant);
        await AssertStatusAsync(personal, "NotFound");
    }

    private sealed class ResolveOnlyEntitlements : IManagementEntitlementResolver
    {
        public ValueTask<ManagementEntitlements> ResolveAsync(
            ClaimsPrincipal principal, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(new ManagementEntitlements(
                new HashSet<string>([ManagementCapabilities.SecretsResolve], StringComparer.Ordinal)));
    }

    private sealed class GlobalRevealManagement : IVaultSecretsManagementService
    {
        public List<string> Resolved { get; } = [];

        public Task<ResolvedManagementVaultSecret?> ResolveAsync(string name, string contextId,
            ManagementRequestContext context, CancellationToken cancellationToken = default)
        {
            Assert.Equal("global", contextId);
            Resolved.Add(name);
            return Task.FromResult<ResolvedManagementVaultSecret?>(name switch
            {
                "infra/example/password" => new(name, "infra", "global", "fixture global",
                    VaultSecretStatus.Active, null, DateTime.UtcNow),
                "infra/example/expired" => new(name, "infra", "global", null,
                    VaultSecretStatus.Expired, DateTime.UtcNow.AddDays(-1), DateTime.UtcNow),
                _ => null
            });
        }

        public Task<IReadOnlyList<ManagementVaultSecret>> ListAsync(string contextId,
            ManagementRequestContext context, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task<ManagementVaultSecret?> GetAsync(string name, string contextId,
            ManagementRequestContext context, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task<ManagementVaultSecret> PutAsync(string name, string contextId, SaveManagementVaultSecret command,
            ManagementRequestContext context, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task DeleteAsync(string name, string contextId,
            ManagementRequestContext context, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }
}
