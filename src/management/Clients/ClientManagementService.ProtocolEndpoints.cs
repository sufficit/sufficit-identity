using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using Sufficit.Identity.Management.Audit;
using Sufficit.Identity.Management.Authorization;
using Sufficit.Identity.Management.Provisioning;

namespace Sufficit.Identity.Management.Clients;

internal sealed partial class ClientManagementService
{
    /// <summary>
    /// Endpoints an operator may grant by name. Endpoints derived from grants
    /// (authorization, token, device authorization) are deliberately absent:
    /// they are rewritten from the grants on every client update.
    /// </summary>
    private static readonly IReadOnlyDictionary<string, string> GrantableProtocolEndpoints =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [ClientProtocolEndpoints.Introspection] = OpenIddictConstants.Permissions.Endpoints.Introspection,
            [ClientProtocolEndpoints.Revocation] = OpenIddictConstants.Permissions.Endpoints.Revocation,
        };

    public async Task SetProtocolEndpointAsync(string clientId, string endpoint, bool allowed,
        string expectedVersion, ManagementRequestContext context,
        CancellationToken cancellationToken)
    {
        const string capability = ManagementCapabilities.ClientsUpdate;
        var resource = new ManagementResource(ManagementResourceTypes.Client, clientId);
        var decision = await guard.DemandAsync(context, capability, resource, cancellationToken, auditDenial: true);
        if (!GrantableProtocolEndpoints.TryGetValue(endpoint, out var permission))
        {
            throw new ManagementValidationException(
                "protocol_endpoint_unsupported",
                $"Protocol endpoint '{endpoint}' cannot be granted through the management API. " +
                $"Valid values: {string.Join(", ", GrantableProtocolEndpoints.Keys.Order(StringComparer.Ordinal))}.",
                "endpoint");
        }

        var application = await applications.FindByClientIdAsync(clientId, cancellationToken)
            as OpenIddictEntityFrameworkCoreApplication
            ?? throw new ManagementNotFoundException("client_not_found", "The client was not found.");
        var descriptor = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(descriptor, application, cancellationToken);
        if (descriptor.Properties.ContainsKey(OpenIddictManifestProvisioner.SchemaVersionProperty))
        {
            throw new ManagementConflictException(
                "client_manifest_managed",
                "This client is managed by a declarative manifest. Change the manifest and apply provisioning.");
        }

        // The protocol server lets every client holding the refresh_token
        // grant revoke its own tokens (RFC 7009 section 2). Removing the
        // explicit permission from such a client would change nothing, so
        // the request is refused instead of answered with a false success.
        if (!allowed
            && permission == OpenIddictConstants.Permissions.Endpoints.Revocation
            && descriptor.Permissions.Contains(OpenIddictConstants.Permissions.GrantTypes.RefreshToken))
        {
            throw new ManagementValidationException(
                "protocol_endpoint_implied",
                "Revocation follows from the refresh_token grant and cannot be taken away while the client holds that grant.",
                "endpoint");
        }

        if (descriptor.Permissions.Contains(permission) == allowed)
            return;

        if (!string.Equals(expectedVersion, application.ConcurrencyToken, StringComparison.Ordinal))
            throw new ManagementConflictException("client_changed", "Reload the client before changing a protocol endpoint.");

        // RFC 7662 section 2.1: the introspection endpoint must authenticate
        // its caller, otherwise it becomes a token-scanning oracle. A public
        // client has nothing to authenticate with.
        if (allowed
            && permission == OpenIddictConstants.Permissions.Endpoints.Introspection
            && !string.Equals(descriptor.ClientType, OpenIddictConstants.ClientTypes.Confidential, StringComparison.Ordinal))
        {
            throw new ManagementValidationException(
                "protocol_endpoint_requires_confidential",
                "Only a confidential client may call the introspection endpoint. Give the client a credential first.",
                "endpoint");
        }

        if (allowed)
            descriptor.Permissions.Add(permission);
        else
            descriptor.Permissions.Remove(permission);

        try
        {
            await using var transaction = await database.Database.BeginTransactionAsync(cancellationToken);
            await applications.UpdateAsync(application, descriptor, cancellationToken);

            var audit = ManagementAuditEventFactory.Create(context, capability, resource, decision,
                "succeeded", allowed ? "client_protocol_endpoint_granted" : "client_protocol_endpoint_revoked");
            audit.AfterJson = JsonSerializer.Serialize(new { Endpoint = endpoint });
            database.ManagementAuditEvents.Add(audit);
            await database.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        }
        catch (Exception exception) when (exception is DbUpdateConcurrencyException or OpenIddictExceptions.ConcurrencyException)
        {
            throw new ManagementConflictException("client_changed", "Reload the client before changing a protocol endpoint.");
        }
    }
}
