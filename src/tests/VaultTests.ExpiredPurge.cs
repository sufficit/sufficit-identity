using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Sufficit.Identity.Core.Data;
using Sufficit.Identity.Management;
using Sufficit.Identity.Management.Vault;
using Sufficit.Identity.Vault;
using Xunit;

namespace Sufficit.Identity.Tests;

public sealed partial class VaultTests
{
    [Fact]
    public async Task Expired_secrets_are_purged_only_after_the_grace_period_and_audited()
    {
        var options = new VaultOptions { Enabled = true };
        var (vault, database) = CreateRealVault(options);
        await using (var db = await database.CreateDbContextAsync())
        {
            var connection = (SqliteConnection)db.Database.GetDbConnection();
            connection.CreateFunction("UTC_TIMESTAMP", () => DateTime.UtcNow);
            connection.CreateFunction<int, DateTime>("UTC_TIMESTAMP", _ => DateTime.UtcNow);
        }
        var store = new VaultBackedSecretStore(database, vault, options);
        var owner = Guid.NewGuid().ToString();
        var personal = UserVaultPersonalSecretService.ContextFor(owner);
        await store.PutAsync("infra/old/password", "fixture old", "tests", "global", DateTime.UtcNow.AddDays(1));
        await store.PutAsync("infra/recent/password", "fixture recent", "tests", "global", DateTime.UtcNow.AddDays(1));
        await store.PutAsync("personal/old/token", "fixture personal", owner, personal, DateTime.UtcNow.AddDays(1));
        await store.PutAsync("infra/forever/password", "fixture forever", "tests", "global");
        await SetExpiryAsync("infra/old/password", DateTime.UtcNow.AddDays(-91));
        await SetExpiryAsync("infra/recent/password", DateTime.UtcNow.AddDays(-89));
        await SetExpiryAsync("personal/old/token", DateTime.UtcNow.AddDays(-120));

        var services = new ServiceCollection()
            .AddSingleton(options)
            .AddScoped<IVaultNamedSecretStore>(_ => store)
            .AddScoped(_ => database.CreateDbContext())
            .BuildServiceProvider();
        var worker = new ExpiredVaultSecretPurgeWorker(
            services.GetRequiredService<IServiceScopeFactory>(),
            Options.Create(new ManagementOptions()),
            NullLogger<ExpiredVaultSecretPurgeWorker>.Instance);

        Assert.Equal(2, await worker.PurgeAsync(default));
        Assert.Equal(0, await worker.PurgeAsync(default));

        await using var check = await database.CreateDbContextAsync();
        var remaining = await check.VaultSecrets.Select(secret => secret.Name).ToListAsync();
        Assert.Equal(["infra/forever/password", "infra/recent/password"], remaining.Order());
        var audit = await check.ManagementAuditEvents
            .Where(item => item.ReasonCode == ExpiredVaultSecretPurgeWorker.ReasonCode)
            .Select(item => item.ResourceId).ToListAsync();
        Assert.Equal(["infra/old/password", "personal/old/token"], audit.Order());
        Assert.DoesNotContain(check.ManagementAuditEvents, item => item.AfterJson!.Contains("fixture"));

        var off = new ExpiredVaultSecretPurgeWorker(
            services.GetRequiredService<IServiceScopeFactory>(),
            Options.Create(new ManagementOptions { VaultExpiredSecretPurgeDays = 0 }),
            NullLogger<ExpiredVaultSecretPurgeWorker>.Instance);
        await SetExpiryAsync("infra/recent/password", DateTime.UtcNow.AddDays(-365));
        Assert.Equal(0, await off.PurgeAsync(default));

        async Task SetExpiryAsync(string name, DateTime expiresAtUtc)
        {
            await using var db = await database.CreateDbContextAsync();
            Assert.Equal(1, await db.VaultSecrets.Where(secret => secret.Name == name)
                .ExecuteUpdateAsync(set => set.SetProperty(secret => secret.ExpiresAtUtc, expiresAtUtc)));
        }
    }
}
