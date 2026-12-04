using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// Refreshes the provider set on a timer so every node converges on its own, whichever node an
/// operator talked to. <c>IntegrationProviders:RefreshSeconds</c> (default 60, minimum 10) sets
/// the pace; 0 leaves the node with what startup registered until a refresh is asked for.
/// </summary>
internal sealed class IntegrationProviderRefreshWorker(
    IntegrationProviderRuntime runtime,
    IConfiguration configuration,
    ILogger<IntegrationProviderRefreshWorker> logger) : BackgroundService
{
    public const string IntervalKey = "Sufficit:Identity:IntegrationProviders:RefreshSeconds";

    /// <summary>
    /// Runs before the server accepts requests, so a node whose provider credentials live only in
    /// the Vault offers its providers from the first request, and a sign-in scheme without
    /// credentials is never listed. Bounded: a slow or unreachable Vault does not hold the start.
    /// </summary>
    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            if (configuration.GetValue(IntervalKey, 60) > 0)
            {
                using var bounded = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                bounded.CancelAfter(TimeSpan.FromSeconds(15));
                await runtime.RefreshAsync(bounded.Token);
            }
            else
            {
                await runtime.ReconcileSignInSchemesAsync(cancellationToken);
            }
        }
        catch (Exception error) when (!cancellationToken.IsCancellationRequested)
        {
            logger.LogWarning("Integration providers: the first refresh did not complete ({Error}); the timer retries.",
                error.GetType().Name);
            try { await runtime.ReconcileSignInSchemesAsync(cancellationToken); }
            catch (Exception) when (!cancellationToken.IsCancellationRequested) { }
        }
        await base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var seconds = configuration.GetValue(IntervalKey, 60);
        if (seconds <= 0) return;
        var interval = TimeSpan.FromSeconds(Math.Max(10, seconds));
        // Let the host finish starting; startup already registered what the node itself describes.
        try { await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken); }
        catch (OperationCanceledException) { return; }
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await runtime.RefreshAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception error)
            {
                logger.LogError("Integration provider refresh failed ({Error}).", error.GetType().Name);
            }
            try { await Task.Delay(interval, stoppingToken); }
            catch (OperationCanceledException) { return; }
        }
    }
}
