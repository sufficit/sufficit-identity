using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Sufficit.Identity.STS.Grants;

namespace Sufficit.Identity.STS.Controllers;

/// <summary>
/// Which delegates of a person may use that person's authorization of a provider.
/// <para>
/// A provider grant belongs to the person, so by default every delegated credential of theirs
/// (an executor acting for them) may use it. The owner can instead name the delegates that may:
/// for the others the provider then looks not connected, with the same answers a person who never
/// connected it would get. The owner's own sessions (credentials without a delegate label) are
/// never restricted, and only they can change the list.
/// </para>
/// </summary>
public sealed partial class IntegrationOAuthController
{
    private static string DelegatesName(string provider) =>
        $"integrations/oauth/delegates/{provider}";

    /// <summary>The caller's delegate label, or null for the owner's own sessions.</summary>
    private string? DelegateLabel() =>
        DelegatedCredential.TryNormalizeLabel(
            User.FindFirst(DelegatedCredential.LabelClaimType)?.Value, out var label)
            ? label
            : null;

    private async Task<IReadOnlyList<string>?> ReadDelegatesAsync(
        string subject,
        string provider,
        CancellationToken cancellationToken)
    {
        var value = await secrets.GetSecretAsync(
            DelegatesName(provider), PersonalContext(subject), cancellationToken);
        if (value is null) return null;
        try
        {
            return JsonSerializer.Deserialize<string[]>(value, Json) ?? [];
        }
        catch (JsonException)
        {
            // An unreadable list must not turn into "everybody": fail closed.
            return [];
        }
    }

    /// <summary>True when the caller is a delegate the owner left out of this provider.</summary>
    private async Task<bool> DelegateExcludedAsync(
        string subject,
        string provider,
        CancellationToken cancellationToken)
    {
        if (DelegateLabel() is not { } label) return false;
        var allowed = await ReadDelegatesAsync(subject, provider, cancellationToken);
        return allowed is not null && !allowed.Contains(label, StringComparer.Ordinal);
    }

    /// <summary>Querystring on purpose: <c>GET …/delegates?provider=</c>.</summary>
    [Authorize(Policy = McpPolicy)]
    [HttpGet("delegates")]
    public async Task<IActionResult> GetDelegates(
        [FromQuery] string provider,
        CancellationToken cancellationToken)
    {
        var definition = providers.Find(provider);
        if (definition is null) return NotFound();
        var allowed = await ReadDelegatesAsync(Subject(), definition.Id, cancellationToken);
        return Ok(new IntegrationOAuthDelegates(definition.Id, allowed is not null, allowed ?? []));
    }

    /// <summary>
    /// Replaces the list. An empty list means no delegate may use the provider; removing the
    /// restriction altogether is <c>DELETE …/delegates?provider=</c>.
    /// </summary>
    [Authorize(Policy = McpPolicy)]
    [HttpPut("delegates")]
    public async Task<IActionResult> PutDelegates(
        [FromQuery] string provider,
        [FromBody] IntegrationOAuthDelegatesCommand command,
        CancellationToken cancellationToken)
    {
        var definition = providers.Find(provider);
        if (definition is null) return NotFound();
        // A delegate holding a broad scope still may not widen its own reach.
        if (DelegateLabel() is not null) return Forbid();
        var labels = new List<string>();
        foreach (var candidate in command.Delegates ?? [])
        {
            if (!DelegatedCredential.TryNormalizeLabel(candidate, out var label))
                return BadRequest(new { error = "invalid_delegate", message = "Each delegate must be a UUID." });
            if (!labels.Contains(label, StringComparer.Ordinal)) labels.Add(label);
        }
        if (labels.Count > 64) return BadRequest(new { error = "too_many_delegates" });

        var subject = Subject();
        await secrets.PutAsync(
            DelegatesName(definition.Id),
            JsonSerializer.Serialize(labels, Json),
            subject,
            PersonalContext(subject),
            expiresAtUtc: null,
            cancellationToken);
        logger.LogInformation(
            "Integration {Provider} restricted to {Count} delegate(s); Subject={Subject}.",
            definition.Id, labels.Count, subject);
        return Ok(new IntegrationOAuthDelegates(definition.Id, true, labels));
    }

    [Authorize(Policy = McpPolicy)]
    [HttpDelete("delegates")]
    public async Task<IActionResult> DeleteDelegates(
        [FromQuery] string provider,
        CancellationToken cancellationToken)
    {
        var definition = providers.Find(provider);
        if (definition is null) return NotFound();
        if (DelegateLabel() is not null) return Forbid();
        var subject = Subject();
        await secrets.DeleteAsync(DelegatesName(definition.Id), PersonalContext(subject), cancellationToken);
        logger.LogInformation(
            "Integration {Provider} is open to every delegate again; Subject={Subject}.", definition.Id, subject);
        return NoContent();
    }
}
