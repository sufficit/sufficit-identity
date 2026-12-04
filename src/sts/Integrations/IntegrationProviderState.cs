namespace Sufficit.Identity.STS.Integrations;

/// <summary>One provider as this node currently sees it. Never carries a credential.</summary>
/// <param name="Kind"><c>sign-in</c> (scheme registered by its sign-in package) or <c>broker</c>.</param>
/// <param name="SchemeRegistered">Whether the authentication scheme exists on this node now.</param>
public sealed record IntegrationProviderState(
    string Id,
    string DisplayName,
    string Source,
    string Kind,
    bool Available,
    string? Scheme,
    bool SchemeRegistered);
