using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication;

namespace Sufficit.Identity.STS.Integrations;

public sealed partial class IntegrationProviderRuntime
{
    // Scheme name to the digest of the credentials its options were last built from.
    private readonly Dictionary<string, string> signInKnown = new(StringComparer.Ordinal);

    /// <summary>
    /// Makes the sign-in schemes follow their credentials without reading the Vault again: a
    /// scheme without both credentials is removed, one whose credentials arrived is added.
    /// </summary>
    public async Task ReconcileSignInSchemesAsync(CancellationToken cancellationToken = default)
    {
        await gate.WaitAsync(cancellationToken);
        try
        {
            await ReconcileSignInSchemesAsync([], [], []);
        }
        finally
        {
            gate.Release();
        }
    }

    private async Task ReconcileSignInSchemesAsync(List<string> added, List<string> rebuilt, List<string> removed)
    {
        foreach (var signIn in signInSchemes)
        {
            var clientId = registry.ResolveSecret(signIn.ClientIdSecretName);
            var clientSecret = registry.ResolveSecret(signIn.ClientSecretSecretName);
            var registered = await schemes.GetSchemeAsync(signIn.Scheme) is not null;
            if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(clientSecret))
            {
                if (registered)
                {
                    schemes.RemoveScheme(signIn.Scheme);
                    removed.Add(signIn.Scheme);
                }
                if (signInKnown.Remove(signIn.Scheme) || registered) signIn.EvictOptions(services);
                continue;
            }

            var fingerprint = Convert.ToHexString(SHA256.HashData(
                Encoding.UTF8.GetBytes(clientId + "\n" + clientSecret)));
            if (!registered)
            {
                if (!schemes.TryAddScheme(new AuthenticationScheme(signIn.Scheme, signIn.DisplayName, signIn.HandlerType)))
                    continue;
                signIn.EvictOptions(services);
                added.Add(signIn.Scheme);
            }
            else if (signInKnown.TryGetValue(signIn.Scheme, out var known) && known != fingerprint)
            {
                signIn.EvictOptions(services);
                rebuilt.Add(signIn.Scheme);
            }
            signInKnown[signIn.Scheme] = fingerprint;
        }
    }
}
