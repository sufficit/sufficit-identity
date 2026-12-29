using System.Diagnostics;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Sufficit.Identity.Management.Authorization;
using Sufficit.Identity.Management.Clients;
using Sufficit.Identity.Management.Provisioning;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

public sealed partial class ManagementUiRoutingTests
{
    [Trait("Category", "BrowserHost")]
    [Fact]
    public async Task One_time_token_dialog_browser_flow()
    {
        var script = BrowserHostScript.Resolve("IDENTITY_TOKEN_DIALOG_BROWSER_SCRIPT");
        if (string.IsNullOrWhiteSpace(script)) return;
        await using var app = await CreateHostAsync(
            useKestrel: true,
            services => services.AddSingleton<
                IProvisioningTokenManagementService,
                StubProvisioningTokenManagementService>());
        var start = new ProcessStartInfo("node") { RedirectStandardOutput = true, RedirectStandardError = true };
        start.ArgumentList.Add(script);
        start.ArgumentList.Add(app.Urls.Single());
        using var process = Process.Start(start)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        try { await process.WaitForExitAsync(timeout.Token); }
        finally { if (!process.HasExited) process.Kill(entireProcessTree: true); }
        Assert.True(process.ExitCode == 0, await stdout + "\n" + await stderr);
    }

    [Trait("Category", "BrowserHost")]
    [Fact]
    public async Task Operator_token_selection_updates_the_address_without_reloading()
    {
        var script = BrowserHostScript.Resolve("IDENTITY_TOKEN_URL_BROWSER_SCRIPT");
        if (string.IsNullOrWhiteSpace(script)) return;
        // Production policies read the database. While one is pending the router
        // drops the page, so an instant fixture would hide a reload.
        await using var app = await CreateHostAsync(
            useKestrel: true,
            services => services.AddScoped<IAuthorizationService, PendingAuthorizationService>());
        var start = new ProcessStartInfo("node") { RedirectStandardOutput = true, RedirectStandardError = true };
        start.ArgumentList.Add(script);
        start.ArgumentList.Add(app.Urls.Single());
        using var process = Process.Start(start)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        try { await process.WaitForExitAsync(timeout.Token); }
        finally { if (!process.HasExited) process.Kill(entireProcessTree: true); }
        Assert.True(process.ExitCode == 0, await stdout + "\n" + await stderr);
    }

    [Trait("Category", "BrowserHost")]
    [Fact]
    public async Task Client_filters_update_the_address_without_reloading()
    {
        var script = BrowserHostScript.Resolve("IDENTITY_CLIENT_FILTER_BROWSER_SCRIPT");
        if (string.IsNullOrWhiteSpace(script)) return;
        await using var app = await CreateHostAsync(
            useKestrel: true,
            services => services
                .AddScoped<IAuthorizationService, PendingAuthorizationService>()
                .AddSingleton<IClientManagementService, FilterableClientManagementService>());
        var start = new ProcessStartInfo("node") { RedirectStandardOutput = true, RedirectStandardError = true };
        start.ArgumentList.Add(script);
        start.ArgumentList.Add(app.Urls.Single());
        using var process = Process.Start(start)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        try { await process.WaitForExitAsync(timeout.Token); }
        finally { if (!process.HasExited) process.Kill(entireProcessTree: true); }
        Assert.True(process.ExitCode == 0, await stdout + "\n" + await stderr);
    }

    /// <summary>
    /// Thirty clients, even ones public. Searching "held" waits until another
    /// request searches "release", so a late answer can be staged.
    /// </summary>
    private sealed class FilterableClientManagementService
        : StubClientManagementService, IClientManagementService
    {
        private readonly TaskCompletionSource release =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        async Task<ManagementClientPage> IClientManagementService.SearchAsync(
            ManagementClientQuery query,
            ManagementRequestContext context,
            CancellationToken cancellationToken)
        {
            if (query.Search == "held")
            {
                await release.Task.WaitAsync(cancellationToken);
                return new ManagementClientPage([Client(99)], 1, 1, query.PageSize);
            }
            if (query.Search == "release") release.TrySetResult();

            var matches = Enumerable.Range(1, 30)
                .Select(Client)
                .Where(client => query.Type is null or "all" || client.Type == query.Type)
                .Where(client => string.IsNullOrEmpty(query.Search)
                    || client.ClientId.Contains(query.Search, StringComparison.Ordinal))
                .ToArray();
            return new ManagementClientPage(
                matches.Skip((query.Page - 1) * query.PageSize).Take(query.PageSize).ToArray(),
                matches.Length,
                query.Page,
                query.PageSize);
        }

        private static ManagementClientSummary Client(int number) => new(
            Id: $"id-{number:00}",
            ClientId: $"client-{number:00}",
            DisplayName: $"Client {number:00}",
            Type: number % 2 == 0 ? "public" : "confidential");
    }

    private sealed class PendingAuthorizationService(
        IAuthorizationPolicyProvider policies,
        IAuthorizationHandlerProvider handlers,
        ILogger<DefaultAuthorizationService> logger,
        IAuthorizationHandlerContextFactory contexts,
        IAuthorizationEvaluator evaluator,
        IOptions<AuthorizationOptions> options) : IAuthorizationService
    {
        private readonly DefaultAuthorizationService inner =
            new(policies, handlers, logger, contexts, evaluator, options);

        public async Task<AuthorizationResult> AuthorizeAsync(
            ClaimsPrincipal user, object? resource, IEnumerable<IAuthorizationRequirement> requirements)
        {
            await Task.Yield();
            return await inner.AuthorizeAsync(user, resource, requirements);
        }

        public async Task<AuthorizationResult> AuthorizeAsync(
            ClaimsPrincipal user, object? resource, string policyName)
        {
            await Task.Yield();
            return await inner.AuthorizeAsync(user, resource, policyName);
        }
    }

    private sealed class StubProvisioningTokenManagementService : IProvisioningTokenManagementService
    {
        public Task<ProvisioningTokenIssueResult> IssueAsync(
            ManagementRequestContext context,
            ProvisioningTokenIssueRequest? request = null,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new ProvisioningTokenIssueResult(
                "stub-one-time-token-value",
                "Bearer",
                DateTimeOffset.UtcNow.AddMinutes(15),
                ["identity.provisioning"],
                ["identity.provisioning.preview", "identity.provisioning.apply"]));
    }
}
