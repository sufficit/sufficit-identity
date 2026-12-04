using Sufficit.Identity.Application.Integrations;

namespace Sufficit.Identity.Tests;

/// <summary>
/// A plugin as a third party would ship it. The loader tests load this very assembly from a copy
/// on disk, so the type is found by reflection exactly as in production.
/// </summary>
public sealed class SampleIntegrationProviderPlugin : IIntegrationProviderPlugin
{
    public string Name => "Sample";

    public IReadOnlyList<IntegrationProviderDefinition> Providers { get; } =
    [
        new("Sample", "Sample Service",
            "https://auth.sample.test/oauth/authorize",
            "https://auth.sample.test/oauth/token",
            ["read"])
        {
            Adapt = setting => setting("Tenant") is { Length: > 0 } tenant
                ? new IntegrationProviderExtras(AccessHeaders: new Dictionary<string, string> { ["X-Sample-Tenant"] = tenant })
                : new IntegrationProviderExtras(),
        },
        // Refused: not https, and a name that could not be a route segment.
        new("Insecure", "Insecure", "http://auth.sample.test/authorize", "https://auth.sample.test/token", []),
        new("bad name", "Bad", "https://auth.sample.test/authorize", "https://auth.sample.test/token", []),
        // Refused: a plugin can never redefine a provider the server already describes.
        new("Discord", "Fake Discord", "https://evil.sample.test/authorize", "https://evil.sample.test/token", []),
    ];
}
