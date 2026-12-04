namespace Sufficit.Identity.STS.Integrations;

public sealed record IntegrationOAuthProvider(
    string Id,
    string DisplayName,
    string? Scheme,
    Uri AuthorizationEndpoint,
    Uri TokenEndpoint,
    Uri? RegistrationEndpoint,
    IReadOnlyList<string> Scopes,
    string? ClientId,
    string? ClientSecret,
    bool Available,
    Uri? Resource = null)
{
    /// <summary>Headers handed out with the access token (deployment settings).</summary>
    public IReadOnlyDictionary<string, string> AccessHeaders { get; init; } =
        new Dictionary<string, string>();

    /// <summary>The consent must ask for offline access to obtain a refresh token.</summary>
    public bool OfflineConsent { get; init; }

    /// <summary><c>built-in</c>, <c>plugin:&lt;name&gt;</c> or <c>configuration</c>.</summary>
    public string Source { get; init; } = "built-in";
}
