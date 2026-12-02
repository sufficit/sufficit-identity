using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using Sufficit.Identity.Core.Data;
using Sufficit.Identity.Management.Authorization;
using Sufficit.Identity.Management.Mcp;
using Sufficit.Identity.Management.Vault;
using Sufficit.Identity.Vault;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sufficit.Identity.Management.Controllers;

/// <summary>
/// Subject-bound HTTP adapter for the personal Identity Vault. Unlike the
/// management Vault API, callers cannot choose a context: every operation is
/// forced into <c>user-&lt;sub&gt;</c>. It exists so first-party device clients
/// can implement a secret store without tunnelling CRUD through MCP tool calls.
/// </summary>
/// <remarks>
/// Two scopes open it: the Identity MCP scope, and <see cref="NarrowScope"/>, which
/// opens only this personal Vault API and nothing else of the Identity MCP. The narrow
/// one is what a delegated agent credential carries (a cloud executor acting for its
/// owner): by the owner's decision an agent reaches its owner's personal Vault
/// like the owner's own devices do, except the partitions of the owner's other
/// delegates (<see cref="VaultDelegatePartition"/>).
/// </remarks>
[ApiController]
[Authorize(Policy = PolicyName)]
[Route("api/vault/personal/secrets")]
public sealed class PersonalVaultController(
    IVaultNamedSecretStore store,
    AppDbContext database,
    IOptions<VaultOptions> options) : ControllerBase
{
    public const string PolicyName = "sufficit-identity-personal-vault";
    public const string NarrowScope = "identity.vault";

    [HttpGet]
    public async Task<IActionResult> List(
        CancellationToken cancellationToken = default)
    {
        EnsureEnabled();
        var items = await store.ListAsync(
            PersonalContext(),
            namespaces: null,
            cancellationToken);
        var now = DateTime.UtcNow;
        var label = VaultDelegatePartition.Label(User);

        return Ok(new
        {
            secrets = items.Where(item => VaultDelegatePartition.CanAccess(label, item.Name)).Select(item => new
            {
                name = item.Name,
                @namespace = item.Namespace,
                scope = VaultDelegatePartition.ScopeOf(label, item.Name),
                updatedAtUtc = item.UpdatedAtUtc,
                expiresAtUtc = item.ExpiresAtUtc,
                status = VaultSecretExpiration.GetStatus(
                    item.ExpiresAtUtc,
                    now).ToString(),
            }),
        });
    }

    [HttpGet("{*name}")]
    public async Task<IActionResult> Resolve(
        string name,
        CancellationToken cancellationToken = default)
    {
        EnsureEnabled();
        var normalizedName = NormalizeName(name);
        var contextId = PersonalContext();
        // Another delegate's partition is never read: the store is not even asked, and the
        // answer (and its audit record) is the one of a missing entry.
        var resolution = InOtherPartition(normalizedName)
            ? null
            : await store.ResolveAsync(
                normalizedName,
                contextId,
                cancellationToken);
        var status = VaultSecretExpiration.GetStatus(
            resolution?.Metadata.ExpiresAtUtc,
            DateTime.UtcNow);
        await AuditResolveAsync(
            normalizedName,
            resolution,
            status,
            cancellationToken);
        if (resolution is null)
        {
            return NotFound();
        }
        if (status == VaultSecretStatus.Expired || resolution.Value is null)
        {
            return StatusCode(StatusCodes.Status410Gone, new
            {
                name = normalizedName,
                contextId,
                status = status.ToString(),
                expiresAtUtc = resolution.Metadata.ExpiresAtUtc,
            });
        }

        return Ok(new
        {
            name = normalizedName,
            contextId,
            value = resolution.Value,
            status = status.ToString(),
            expiresAtUtc = resolution.Metadata.ExpiresAtUtc,
        });
    }

    [HttpPut("{*name}")]
    public async Task<IActionResult> Put(
        string name,
        [FromBody] SavePersonalVaultSecret command,
        CancellationToken cancellationToken = default)
    {
        EnsureEnabled();
        if (string.IsNullOrWhiteSpace(command.Value))
        {
            return BadRequest(new { error = "value_required" });
        }
        if (command.ExpiresAtUtc is { } expiration
            && expiration <= DateTime.UtcNow)
        {
            return BadRequest(new { error = "expiration_must_be_in_the_future" });
        }

        var normalizedName = NormalizeName(name);
        if (InOtherPartition(normalizedName))
        {
            return NotFound();
        }
        var contextId = PersonalContext();
        var metadata = await store.PutAsync(
            normalizedName,
            command.Value,
            Subject(),
            contextId,
            command.ExpiresAtUtc,
            cancellationToken);
        return Ok(new
        {
            saved = true,
            name = metadata.Name,
            contextId = metadata.ContextId,
            expiresAtUtc = metadata.ExpiresAtUtc,
        });
    }

    [HttpDelete("{*name}")]
    public async Task<IActionResult> Delete(
        string name,
        CancellationToken cancellationToken = default)
    {
        EnsureEnabled();
        var normalizedName = NormalizeName(name);
        if (InOtherPartition(normalizedName))
        {
            return NotFound();
        }
        var deleted = await store.DeleteAsync(
            normalizedName,
            PersonalContext(),
            cancellationToken);
        return deleted ? NoContent() : NotFound();
    }

    private bool InOtherPartition(string normalizedName) =>
        !VaultDelegatePartition.CanAccess(VaultDelegatePartition.Label(User), normalizedName);

    private string PersonalContext() =>
        VaultBackedSecretStore.NormalizeContextId(
            VaultMcpTools.PersonalContextPrefix + Subject().ToLowerInvariant());

    private string Subject() => User.GetClaim(OpenIddictConstants.Claims.Subject)
        ?? throw new InvalidOperationException(
            "The authenticated personal Vault caller has no subject.");

    private void EnsureEnabled()
    {
        if (!options.Value.Enabled)
        {
            throw new InvalidOperationException(
                "The Vault is disabled on this deployment (Sufficit:Vault:Enabled).");
        }
    }

    private static string NormalizeName(string name) =>
        VaultBackedSecretStore.NormalizeName(name);

    private async Task AuditResolveAsync(
        string name,
        VaultNamedSecretResolution? resolution,
        VaultSecretStatus status,
        CancellationToken cancellationToken)
    {
        database.ManagementAuditEvents.Add(
            Audit.ManagementAuditEventFactory.Create(
                new ManagementRequestContext(
                    User,
                    HttpContext.TraceIdentifier),
                ManagementCapabilities.SecretsResolve,
                new ManagementResource(
                    ManagementResourceTypes.VaultSecrets,
                    name),
                ManagementAuthorizationDecision.Allowed(
                    "personal_vault_scope"),
                "succeeded",
                resolution is null
                    ? "personal_vault_resolve_missing"
                    : status == VaultSecretStatus.Expired
                        ? "personal_vault_resolve_expired"
                        : "personal_vault_resolved"));
        await database.SaveChangesAsync(cancellationToken);
    }
}

public sealed record SavePersonalVaultSecret(
    string Value,
    DateTime? ExpiresAtUtc = null);
