namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// One sign-in provider this deployment enabled: the authentication scheme it answers on and the
/// logical names of its credentials. The handler and its options are registered at startup; the
/// scheme itself exists only while both credentials can be resolved, so a provider whose
/// credentials live in the Vault appears once the Vault was read and never shows a sign-in
/// button that cannot work.
/// </summary>
/// <param name="EvictOptions">Drops the scheme's cached options so the next use rebuilds them.</param>
public sealed record ExternalSignInScheme(
    string Scheme,
    string DisplayName,
    Type HandlerType,
    string ClientIdSecretName,
    string ClientSecretSecretName,
    Action<IServiceProvider> EvictOptions);
