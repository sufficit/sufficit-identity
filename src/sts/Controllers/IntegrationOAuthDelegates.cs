namespace Sufficit.Identity.STS.Controllers;

/// <param name="Restricted">False when every delegate of the person may use the provider.</param>
/// <param name="Delegates">Labels of the delegated credentials allowed, when restricted.</param>
public sealed record IntegrationOAuthDelegates(
    string Provider,
    bool Restricted,
    IReadOnlyList<string> Delegates);
