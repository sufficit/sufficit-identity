using Sufficit.Identity.Application.Integrations;

namespace Sufficit.Identity.STS.Integrations.Plugins;

/// <summary>
/// GitLab.com through a central confidential application requesting only <c>api</c>. GitLab's
/// dynamic registration is not used: it creates an MCP-only application even when the requested
/// registration scope is <c>api</c>.
/// </summary>
public sealed class GitLabIntegrationPlugin : IIntegrationProviderPlugin
{
    public string Name => "GitLab";

    public IReadOnlyList<IntegrationProviderDefinition> Providers { get; } =
    [
        new("GitLab", "GitLab",
            "https://gitlab.com/oauth/authorize",
            "https://gitlab.com/oauth/token",
            ["api"])
        {
            UserInformationEndpoint = "https://gitlab.com/api/v4/user",
        },
    ];
}
