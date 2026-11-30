namespace Sufficit.Identity.UI.Vault.Components.Secrets;

/// <summary>Metadata row shared by the personal and global Vault views.
/// Never carries the secret value.</summary>
public sealed record VaultSecretEntry(
    string Name,
    DateTime UpdatedAtUtc,
    string? UpdatedBy = null,
    DateTime? ExpiresAtUtc = null);
