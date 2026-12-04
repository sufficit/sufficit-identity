using Microsoft.Extensions.Configuration;
using Sufficit.Identity.Vault;

namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// Server-owned OAuth applications that can authorize the optional third-party
/// integrations an MCP client offers. Provider credentials never leave
/// Identity; device clients only receive short-lived user access tokens after
/// proving identity.mcp.
/// <para>
/// The registry starts from what the node's configuration and environment describe, so a node
/// offers its providers before anything else is reachable. <see cref="IntegrationProviderRuntime"/>
/// then replaces the snapshot as plugins, Vault definitions and secrets change.
/// </para>
/// </summary>
public sealed class IntegrationOAuthProviderRegistry
{
    private volatile IntegrationOAuthProviderSnapshot snapshot;

    public IntegrationOAuthProviderRegistry(
        IConfiguration configuration,
        ISecretStore secretStore)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(secretStore);
        Configuration = configuration;
        SecretStore = secretStore;
        snapshot = IntegrationOAuthProviderSnapshot.Compute(configuration, ResolveStartupSecret);
    }

    /// <summary>The node's own configuration, without any Vault overlay.</summary>
    internal IConfiguration Configuration { get; }

    /// <summary>The startup secret boundary (environment in production).</summary>
    internal ISecretStore SecretStore { get; }

    public IntegrationOAuthProviderSnapshot Current => snapshot;

    public IReadOnlyCollection<IntegrationOAuthProvider> Providers =>
        snapshot.Providers.Values.ToArray();

    public IntegrationOAuthProvider? Find(string id) =>
        string.IsNullOrWhiteSpace(id)
            ? null
            : snapshot.Providers.GetValueOrDefault(id.Trim().ToLowerInvariant());

    internal void Replace(IntegrationOAuthProviderSnapshot next) => snapshot = next;

    internal string? ResolveStartupSecret(string name) =>
        SecretStore.GetSecretAsync(name).GetAwaiter().GetResult();

    private volatile IReadOnlyDictionary<string, string> vaultSecrets = new Dictionary<string, string>();

    /// <summary>The provider credentials last read from the Vault.</summary>
    internal void ReplaceVaultSecrets(IReadOnlyDictionary<string, string> secrets) => vaultSecrets = secrets;

    /// <summary>
    /// A provider credential by its logical name: the node's own secret boundary first, then the
    /// Vault as last read. Null when neither has it.
    /// </summary>
    public string? ResolveSecret(string name) =>
        ResolveStartupSecret(name) is { } startup && !string.IsNullOrWhiteSpace(startup)
            ? startup
            : vaultSecrets.GetValueOrDefault(name);
}
