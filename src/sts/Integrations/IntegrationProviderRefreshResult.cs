using Sufficit.Identity.STS.Integrations.Plugins;

namespace Sufficit.Identity.STS.Integrations;

/// <param name="VaultRead">False when the Vault is disabled or could not be read; the previous
/// Vault contribution is then kept, so an outage never removes a provider.</param>
public sealed record IntegrationProviderRefreshResult(
    DateTimeOffset RefreshedAtUtc,
    bool VaultRead,
    IReadOnlyList<string> SchemesAdded,
    IReadOnlyList<string> SchemesRebuilt,
    IReadOnlyList<string> SchemesRemoved,
    IReadOnlyList<IntegrationProviderState> Providers,
    IReadOnlyList<IntegrationPluginFile> PluginFiles);
