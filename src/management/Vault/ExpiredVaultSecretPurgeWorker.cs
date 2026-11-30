using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Sufficit.Identity.Core.Data;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.Management.Authorization;
using Sufficit.Identity.Vault;

namespace Sufficit.Identity.Management.Vault;

/// <summary>
/// Deletes Vault secrets that expired more than
/// <see cref="ManagementOptions.VaultExpiredSecretPurgeDays"/> ago, in every
/// context (global, personal, connected credentials, clients).
/// </summary>
/// <remarks>
/// An expired secret is never decrypted, so past the grace period the row
/// only keeps ciphertext nobody can use. Every replica runs the pass; the
/// store deletes each row with the expiry condition repeated, so only the
/// replica that actually removed it writes the audit event, and a secret
/// rotated in the meantime survives.
/// </remarks>
internal sealed class ExpiredVaultSecretPurgeWorker(
    IServiceScopeFactory scopes,
    IOptions<ManagementOptions> optionsAccessor,
    ILogger<ExpiredVaultSecretPurgeWorker> logger) : BackgroundService
{
    internal const string Operator = "system:vault-expired-secret-purge";
    internal const string ReasonCode = "vault_secret_expired_purged";
    private static readonly TimeSpan Interval = TimeSpan.FromHours(24);
    private const int MaximumPerPass = 500;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    await PurgeAsync(stoppingToken);
                }
                catch (Exception error) when (error is not OperationCanceledException)
                {
                    // Falling behind on cleanup never takes the host down.
                    logger.LogWarning(error, "Expired Vault secret purge failed.");
                }
                await Task.Delay(Interval, stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    /// <summary>One pass; returns how many secrets it deleted.</summary>
    internal async Task<int> PurgeAsync(CancellationToken cancellationToken)
    {
        var days = optionsAccessor.Value.VaultExpiredSecretPurgeDays;
        if (days <= 0) return 0;

        await using var scope = scopes.CreateAsyncScope();
        var services = scope.ServiceProvider;
        if (services.GetService<VaultOptions>() is not { Enabled: true }
            || services.GetService<IVaultNamedSecretStore>() is not VaultBackedSecretStore store)
            return 0;

        var cutoff = DateTime.UtcNow.AddDays(-days);
        var purged = await store.PurgeExpiredAsync(cutoff, MaximumPerPass, cancellationToken);
        if (purged.Count == 0) return 0;

        var database = services.GetRequiredService<AppDbContext>();
        foreach (var secret in purged)
        {
            database.ManagementAuditEvents.Add(new ManagementAuditEvent
            {
                OccurredAtUtc = DateTime.UtcNow,
                OperatorSubject = Operator,
                Capability = ManagementCapabilities.SecretsManage,
                ResourceType = ManagementResourceTypes.VaultSecrets,
                ResourceId = secret.Name,
                AuthorizationOutcome = "allowed",
                OperationOutcome = "succeeded",
                ReasonCode = ReasonCode,
                CorrelationId = Guid.NewGuid().ToString("N"),
                // Metadata only: the value was unreadable since it expired.
                AfterJson = JsonSerializer.Serialize(new
                {
                    Deleted = true,
                    secret.ContextId,
                    secret.ExpiresAtUtc,
                    GraceDays = days
                }),
                ExpiresAtUtc = DateTime.UtcNow.AddDays(365),
            });
        }
        await database.SaveChangesAsync(cancellationToken);
        logger.LogInformation(
            "Expired Vault secret purge: {Deleted} secret(s) deleted ({Days} days after expiration).",
            purged.Count, days);
        return purged.Count;
    }
}
