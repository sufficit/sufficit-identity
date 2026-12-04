namespace Sufficit.Identity.Application.Integrations;

/// <summary>
/// Contributes integration providers to the authorization broker. A plugin only describes
/// providers: the server derives each provider's id, authentication scheme, redirect path and
/// secret names from the provider's name, and it alone runs the consent and keeps the grants.
/// <para>
/// An implementation needs a public parameterless constructor and must be cheap to construct: it
/// may be created again whenever the server recomputes its providers.
/// </para>
/// </summary>
public interface IIntegrationProviderPlugin
{
    /// <summary>Name shown to operators, for example in the provider listing.</summary>
    string Name { get; }

    /// <summary>The providers this plugin contributes.</summary>
    IReadOnlyList<IntegrationProviderDefinition> Providers { get; }
}
