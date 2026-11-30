namespace Sufficit.Identity.Management.Vault;

/// <summary>Which Vault area a browser reveal reads from. Both share the same
/// authenticator confirmation; the global area also demands the
/// <c>identity.secrets.resolve</c> capability and journals every disclosure.</summary>
public enum VaultRevealScope
{
    Personal,
    Global
}
