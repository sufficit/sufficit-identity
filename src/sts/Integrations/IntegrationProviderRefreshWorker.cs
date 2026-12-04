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
