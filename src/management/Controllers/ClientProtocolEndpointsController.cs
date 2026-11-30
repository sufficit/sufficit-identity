using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Sufficit.Identity.Management.Authorization;
using Sufficit.Identity.Management.Clients;

namespace Sufficit.Identity.Management.Controllers;

/// <summary>
/// HTTP adapter for the protocol endpoints a client may call that do not
/// follow from its grants (token introspection and revocation). The client
/// and the endpoint are named in the query string; together they identify
/// the resource the method acts on.
/// </summary>
[ApiController]
[Authorize(Policy = "sufficit-identity-management")]
[Route("api/client-protocol-endpoints")]
public sealed class ClientProtocolEndpointsController(
    IClientProtocolEndpointManagementService endpoints)
    : ControllerBase
{
    /// <summary>Allows the client to call one protocol endpoint, preserving its other settings.</summary>
    [HttpPut]
    public async Task<IActionResult> Grant(
        [FromQuery] string clientId,
        [FromQuery] string endpoint,
        [FromBody] AddClientScopeRequest request,
        CancellationToken cancellationToken)
    {
        await endpoints.SetProtocolEndpointAsync(clientId, endpoint, allowed: true,
            request.ExpectedVersion, RequestContext(), cancellationToken);
        return NoContent();
    }

    /// <summary>Stops the client from calling one protocol endpoint.</summary>
    [HttpDelete]
    public async Task<IActionResult> Revoke(
        [FromQuery] string clientId,
        [FromQuery] string endpoint,
        [FromQuery] string expectedVersion,
        CancellationToken cancellationToken)
    {
        await endpoints.SetProtocolEndpointAsync(clientId, endpoint, allowed: false,
            expectedVersion, RequestContext(), cancellationToken);
        return NoContent();
    }

    private ManagementRequestContext RequestContext() =>
        new(User, HttpContext.TraceIdentifier);
}
