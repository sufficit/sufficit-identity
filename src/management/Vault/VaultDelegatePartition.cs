using System.Security.Claims;

namespace Sufficit.Identity.Management.Vault;

/// <summary>
/// Keeps the delegates of one person apart inside that person's personal Vault.
/// <para>
/// A delegated credential (an executor acting for its owner) carries the owner's subject, so by
/// itself it reaches the owner's whole personal Vault. Each such credential also has a label, a
/// UUID fixed when the delegation is issued and carried in its access tokens. An entry whose first
/// path segment is a UUID belongs to the delegate with that label: its <em>partition</em>.
/// </para>
/// <list type="bullet">
/// <item>A delegate reads and writes its own partition and every entry outside any partition.</item>
/// <item>Another delegate's partition does not exist for it: not listed, not resolved, not
/// writable, and answered exactly like a missing entry.</item>
/// <item>The authorization broker's own records are closed to every delegate.</item>
/// <item>The owner (a credential without a label) sees and manages everything.</item>
/// </list>
/// The rule is a naming boundary inside one context, so it needs no schema and applies to the
/// entries consumers already keep under <c>&lt;delegate id&gt;/…</c>.
/// </summary>
public static class VaultDelegatePartition
{
    /// <summary>Access-token claim holding the delegated credential's label.</summary>
    public const string LabelClaimType = "dcred_label";

    /// <summary>The caller's partition, or null when the caller is not a delegate.</summary>
    public static string? Label(ClaimsPrincipal principal)
    {
        ArgumentNullException.ThrowIfNull(principal);
        return Canonical(principal.FindFirst(LabelClaimType)?.Value);
    }

    /// <summary>The partition an entry belongs to, or null when it belongs to none.</summary>
    public static string? PartitionOf(string name)
    {
        if (string.IsNullOrEmpty(name)) return null;
        var separator = name.IndexOf('/');
        return separator <= 0 ? null : Canonical(name[..separator]);
    }

    /// <summary>
    /// Records the authorization broker keeps in the personal context: provider tokens, pending
    /// flows and the list of delegates allowed per provider. A delegate reaches providers through
    /// the broker, which applies that list; reading or writing these records directly would bypass
    /// it (and would hand a delegate the provider's refresh token).
    /// </summary>
    public const string BrokerNamespace = "integrations/oauth/";

    /// <summary>Whether a caller with this label may know the entry exists.</summary>
    public static bool CanAccess(string? callerLabel, string name)
    {
        if (callerLabel is null) return true;
        if (name.StartsWith(BrokerNamespace, StringComparison.OrdinalIgnoreCase)) return false;
        var partition = PartitionOf(name);
        return partition is null || string.Equals(partition, callerLabel, StringComparison.Ordinal);
    }

    /// <summary>How the entry relates to the caller: for labelling answers, never for access.</summary>
    public static VaultEntryScope ScopeOf(string? callerLabel, string name)
    {
        var partition = PartitionOf(name);
        if (partition is null)
            return new VaultEntryScope("personal", null, "The person's personal Vault, shared with their delegates.");
        return string.Equals(partition, callerLabel, StringComparison.Ordinal)
            ? new VaultEntryScope("partition", partition, "Belongs to this delegated credential only.")
            : new VaultEntryScope("partition", partition, "Belongs to one delegated credential of this person.");
    }

    // Only the canonical 36-character form counts: a name that merely parses as a GUID in some
    // other notation is an ordinary name, so nothing becomes a partition by accident.
    private static string? Canonical(string? value) =>
        value is { Length: 36 } && Guid.TryParseExact(value, "D", out var parsed) && parsed != Guid.Empty
            ? parsed.ToString("D")
            : null;
}
