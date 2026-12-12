namespace Sufficit.Identity.Core.Services;

/// <summary>
/// Startup policy shared by credential management and client authentication.
/// The primary OpenIddict secret is outside the additional-credential budget.
/// </summary>
public sealed class ClientCredentialOptions
{
    public const string ConfigurationSection = "Sufficit:Identity:ClientCredentials";

    // Bound the work of a cold or unsuccessful lookup even on a misconfigured host.
    private const int UpperBound = 15;

    /// <summary>
    /// Maximum number of additional secrets per client, including scheduled secrets.
    /// Installations can lower the default to reduce the worst-case verification cost.
    /// </summary>
    public int MaximumActiveAdditionalSharedSecrets { get; init; } = UpperBound;

    public ClientCredentialOptions Validated()
    {
        if (MaximumActiveAdditionalSharedSecrets is < 1 or > UpperBound)
        {
            throw new InvalidOperationException(
                $"{ConfigurationSection}:{nameof(MaximumActiveAdditionalSharedSecrets)} must be between 1 and {UpperBound}.");
        }

        return this;
    }
}
