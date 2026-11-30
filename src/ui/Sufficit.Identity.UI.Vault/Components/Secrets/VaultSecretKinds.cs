using Sufficit.Blazor.UI.Components;

namespace Sufficit.Identity.UI.Vault.Components.Secrets;

/// <summary>Infers a display kind from the last segment of a secret name so
/// every Vault list shows the same icon and colour for the same name.</summary>
public static class VaultSecretKinds
{
    public static VaultSecretKind Of(string name)
    {
        var leaf = name[(name.LastIndexOf('/') + 1)..].ToLowerInvariant().Replace('_', '-');
        return leaf switch
        {
            "password" or "senha" or "passphrase" or "passwd" => VaultSecretKind.Password,
            "api-key" or "apikey" => VaultSecretKind.ApiKey,
            "token" => VaultSecretKind.Token,
            _ when leaf.EndsWith("-password", StringComparison.Ordinal)
                || leaf.EndsWith("-senha", StringComparison.Ordinal) => VaultSecretKind.Password,
            _ when leaf.EndsWith("-api-key", StringComparison.Ordinal) => VaultSecretKind.ApiKey,
            _ when leaf.EndsWith("-token", StringComparison.Ordinal) => VaultSecretKind.Token,
            "session" or "sessao" => VaultSecretKind.Session,
            _ => VaultSecretKind.Other
        };
    }

    public static bool Matches(string name, VaultSecretFilter filter) => filter switch
    {
        VaultSecretFilter.Passwords => Of(name) == VaultSecretKind.Password,
        VaultSecretFilter.KeysAndTokens => Of(name) is VaultSecretKind.ApiKey or VaultSecretKind.Token,
        _ => true
    };

    public static string IconClass(VaultSecretKind kind) =>
        $"vault-secret-icon vault-secret-icon--{kind.ToString().ToLowerInvariant()}";

    public static string Icon(VaultSecretKind kind) => kind switch
    {
        VaultSecretKind.Password => "lock",
        VaultSecretKind.Token => "code",
        VaultSecretKind.Session => "browser",
        _ => "key"
    };

    public static SUIColor Color(VaultSecretKind kind) => kind switch
    {
        VaultSecretKind.Password => SUIColor.Warning,
        VaultSecretKind.ApiKey => SUIColor.Info,
        VaultSecretKind.Token => SUIColor.Success,
        _ => SUIColor.Default
    };
}
