using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Sufficit.Identity.Management.Authorization;
using Sufficit.Identity.STS.Integrations;

namespace Sufficit.Identity.STS.Controllers;

/// <summary>
/// Operator view of this node's integration providers and the way to make it recompute them now
/// instead of waiting for its timer. Answers describe providers and plugin files; they never
/// carry a credential.
/// </summary>
[ApiController]
[Authorize(Policy = "sufficit-identity-management")]
[Route("api/integration-providers")]
public sealed class IntegrationProvidersController(
    IntegrationProviderRuntime runtime,
    IManagementAuthorizationEvaluator authorization) : ControllerBase
{
    private static readonly ManagementResource Resource = new(ManagementResourceTypes.IntegrationProviders);

    [HttpGet]
    public async Task<IActionResult> List(CancellationToken cancellationToken)
    {
        if (!(await authorization.EvaluateAsync(User, ManagementCapabilities.MaintenanceRead, Resource, cancellationToken)).IsAllowed)
            return Forbid();
        return Ok(new
        {
            providers = await runtime.StatesAsync(),
            lastRefresh = runtime.Last,
        });
    }

    [HttpPost("refresh")]
    public async Task<IActionResult> Refresh(CancellationToken cancellationToken)
    {
        if (!(await authorization.EvaluateAsync(User, ManagementCapabilities.MaintenanceManage, Resource, cancellationToken)).IsAllowed)
            return Forbid();
        return Ok(await runtime.RefreshAsync(cancellationToken));
    }
}
