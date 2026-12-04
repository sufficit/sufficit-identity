namespace Sufficit.Identity.Application.Integrations;

/// <summary>
/// One OAuth 2.0 integration provider as a plugin describes it.
/// </summary>
/// <param name="Name">
/// Letters and digits only, up to 32. It names the provider's settings section, and in lowercase
/// it is the provider's public id, its redirect path (<c>/signin-&lt;id&gt;</c>) and part of its
/// secret names.
/// </param>
/// <param name="Scopes">Scopes a stored grant must carry to count as connected.</param>
public sealed record IntegrationProviderDefinition(
    string Name,
    string DisplayName,
    string AuthorizationEndpoint,
    string TokenEndpoint,
    IReadOnlyList<string> Scopes)
{
    public string? UserInformationEndpoint { get; init; }

    public bool UsePkce { get; init; } = true;

    /// <summary>
    /// Given a reader of the provider's own deployment settings (key to value, null when unset),
    /// returns the settings that follow from them. Lets a provider keep a setting of its own, for
    /// example a permission set that becomes an extra scope and an authorization parameter.
    /// </summary>
    public Func<Func<string, string?>, IntegrationProviderExtras>? Adapt { get; init; }
}
