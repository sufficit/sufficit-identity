using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Sufficit.Identity.STS.Integrations.Plugins;

namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// Keeps a running node's integration providers in line with their sources: the node's
/// configuration, the compiled-in and directory plugins, and the Vault's definitions and
/// credentials. Each refresh recomputes the provider set, swaps the registry's snapshot and makes
/// the broker-only authentication schemes follow it: added when a provider becomes available,
/// rebuilt when its credentials or settings change, removed when it goes away. The sign-in
/// schemes follow their credentials the same way.
/// <para>
/// Only schemes this class manages are ever touched. A Vault that cannot be read keeps its last
/// contribution, so an outage never removes a provider that was working.
/// </para>
/// </summary>
public sealed partial class IntegrationProviderRuntime(
    IntegrationOAuthProviderRegistry registry,
    IntegrationProviderPluginLoader plugins,
    IntegrationProviderVaultSource vault,
    IAuthenticationSchemeProvider schemes,
    IOptionsMonitorCache<OAuthOptions> optionsCache,
    IEnumerable<ExternalSignInScheme> signInSchemes,
    IServiceProvider services,
    ILogger<IntegrationProviderRuntime> logger)
{
    private readonly SemaphoreSlim gate = new(1, 1);
    // Starts with what startup registered, so those are managed too.
    private readonly Dictionary<string, string> managed = registry.Current.BrokerSchemes
        .ToDictionary(pair => pair.Key, pair => pair.Value.Fingerprint, StringComparer.Ordinal);
    private IntegrationProviderVaultOverlay overlay = IntegrationProviderVaultOverlay.Empty;

    public IntegrationProviderRefreshResult? Last { get; private set; }

    public async Task<IntegrationProviderRefreshResult> RefreshAsync(CancellationToken cancellationToken = default)
    {
        await gate.WaitAsync(cancellationToken);
        try
        {
            var vaultRead = false;
            try
            {
                if (await vault.ReadAsync(cancellationToken) is { } read)
                {
                    overlay = read;
                    vaultRead = true;
                }
            }
            catch (Exception error) when (error is not OperationCanceledException)
            {
                logger.LogWarning("Integration providers: the Vault could not be read ({Error}); keeping its last contribution.",
                    error.GetType().Name);
            }

            var effective = new ConfigurationBuilder()
                .AddConfiguration(registry.Configuration)
                .AddInMemoryCollection(overlay.Configuration)
                .Build();
            // The plugin allow-list comes from the node's own configuration only.
            var loaded = plugins.Load(registry.Configuration);
            // The node's own secret boundary first, then the Vault.
            registry.ReplaceVaultSecrets(overlay.Secrets);
            IntegrationOAuthProviderSnapshot next;
            try
            {
                next = IntegrationOAuthProviderSnapshot.Compute(effective, registry.ResolveSecret, loaded);
            }
            finally
            {
                // The snapshot read everything it needs; a root left alive would keep listening
                // to the node's configuration, once more per refresh.
                (effective as IDisposable)?.Dispose();
            }
            registry.Replace(next);

            var added = new List<string>();
            var rebuilt = new List<string>();
            var removed = new List<string>();
            foreach (var gone in managed.Keys.Where(name => !next.BrokerSchemes.ContainsKey(name)).ToArray())
            {
                schemes.RemoveScheme(gone);
                optionsCache.TryRemove(gone);
                managed.Remove(gone);
                removed.Add(gone);
            }
            foreach (var (name, scheme) in next.BrokerSchemes)
            {
                var known = managed.TryGetValue(name, out var fingerprint);
                if (await schemes.GetSchemeAsync(name) is null)
                {
                    // A name some other registration already owns is never taken over.
                    if (!schemes.TryAddScheme(new AuthenticationScheme(name, displayName: null, typeof(OAuthHandler<OAuthOptions>))))
                        continue;
                    optionsCache.TryRemove(name);
                    added.Add(name);
                }
                else if (!known)
                {
                    continue; // exists, but not ours
                }
                else if (fingerprint != scheme.Fingerprint)
                {
                    optionsCache.TryRemove(name);
                    rebuilt.Add(name);
                }
                managed[name] = scheme.Fingerprint;
            }

            await ReconcileSignInSchemesAsync(added, rebuilt, removed);

            if (added.Count + rebuilt.Count + removed.Count > 0)
                logger.LogInformation(
                    "Integration providers refreshed: added [{Added}], rebuilt [{Rebuilt}], removed [{Removed}].",
                    string.Join(", ", added), string.Join(", ", rebuilt), string.Join(", ", removed));

            return Last = new IntegrationProviderRefreshResult(
                DateTimeOffset.UtcNow, vaultRead, added, rebuilt, removed,
                await StatesAsync(next), plugins.Files);
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>The providers as this node sees them now, without refreshing.</summary>
    public Task<IReadOnlyList<IntegrationProviderState>> StatesAsync() => StatesAsync(registry.Current);

    private async Task<IReadOnlyList<IntegrationProviderState>> StatesAsync(IntegrationOAuthProviderSnapshot snapshot)
    {
        var states = new List<IntegrationProviderState>();
        foreach (var provider in snapshot.Providers.Values.OrderBy(provider => provider.Id, StringComparer.Ordinal))
        {
            var broker = provider.Scheme is not null
                && (snapshot.BrokerSchemes.ContainsKey(provider.Scheme) || provider.Source != "built-in");
            states.Add(new IntegrationProviderState(
                provider.Id, provider.DisplayName, provider.Source, broker ? "broker" : "sign-in",
                provider.Available, provider.Scheme,
                provider.Scheme is not null && await schemes.GetSchemeAsync(provider.Scheme) is not null));
        }
        return states;
    }
}
