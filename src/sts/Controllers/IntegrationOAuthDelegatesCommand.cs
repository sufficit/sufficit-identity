namespace Sufficit.Identity.STS.Controllers;

public sealed record IntegrationOAuthDelegatesCommand(IReadOnlyList<string>? Delegates);
