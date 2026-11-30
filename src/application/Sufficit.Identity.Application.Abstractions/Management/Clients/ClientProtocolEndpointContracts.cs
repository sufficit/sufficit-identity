using Sufficit.Identity.Management.Authorization;

namespace Sufficit.Identity.Management.Clients;

/// <summary>
/// Grants or revokes the protocol endpoints a client may call that do not
/// follow from its grants: token introspection (RFC 7662) and token
/// revocation (RFC 7009).
/// </summary>
public interface IClientProtocolEndpointManagementService
{
    Task SetProtocolEndpointAsync(string clientId, string endpoint, bool allowed,
        string expectedVersion, ManagementRequestContext context,
        CancellationToken cancellationToken);
}

/// <summary>Endpoint names accepted by <see cref="IClientProtocolEndpointManagementService"/>.</summary>
public static class ClientProtocolEndpoints
{
    public const string Introspection = "introspection";
    public const string Revocation = "revocation";
}
