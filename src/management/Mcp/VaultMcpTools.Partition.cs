using Sufficit.Identity.Management.Vault;
using Sufficit.Identity.Vault;

namespace Sufficit.Identity.Management.Mcp;

public sealed partial class VaultMcpTools
{
    /// <summary>
    /// The caller's delegate partition when the operation targets the caller's own personal
    /// context; null otherwise (the owner, or a shared context, where partitions do not apply).
    /// </summary>
    private static string? PartitionLabel(McpToolCallContext context, string vaultContext) =>
        IsPersonal(context, vaultContext) ? VaultDelegatePartition.Label(context.Principal) : null;

    /// <summary>Same wording as a missing entry, so a partition's existence is not disclosed.</summary>
    private static void EnsureVisible(McpToolCallContext context, string vaultContext, string name)
    {
        if (!VaultDelegatePartition.CanAccess(PartitionLabel(context, vaultContext), name))
            throw new McpToolException($"Secret '{name}' not found.");
    }

    private static VaultEntryScope ScopeOf(McpToolCallContext context, string vaultContext, string name)
    {
        if (IsPersonal(context, vaultContext))
            return VaultDelegatePartition.ScopeOf(VaultDelegatePartition.Label(context.Principal), name);
        return string.Equals(vaultContext, VaultBackedSecretStore.GlobalContextId, StringComparison.Ordinal)
            ? new VaultEntryScope("global", null, "Shared by the whole deployment.")
            : new VaultEntryScope("shared", null, "A shared context named by its contextId.");
    }

    private static bool IsPersonal(McpToolCallContext context, string vaultContext) =>
        string.Equals(
            vaultContext,
            VaultBackedSecretStore.NormalizeContextId(PersonalContextPrefix + context.Subject.ToLowerInvariant()),
            StringComparison.Ordinal);
}
