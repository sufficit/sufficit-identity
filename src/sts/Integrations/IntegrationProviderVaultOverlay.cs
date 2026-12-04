namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// What the Vault contributes to the provider set: configuration keys that overlay the node's
/// own, and the provider credentials found there.
/// </summary>
public sealed record IntegrationProviderVaultOverlay(
    IReadOnlyDictionary<string, string?> Configuration,
    IReadOnlyDictionary<string, string> Secrets)
{
    public static IntegrationProviderVaultOverlay Empty { get; } = new(
        new Dictionary<string, string?>(), new Dictionary<string, string>());
}
