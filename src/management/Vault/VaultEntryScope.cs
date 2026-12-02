using System.Text.Json.Serialization;

namespace Sufficit.Identity.Management.Vault;

/// <summary>Where a Vault entry lives, told to the caller so it never has to guess.</summary>
/// <param name="Kind"><c>personal</c>, <c>partition</c>, <c>shared</c> or <c>global</c>.</param>
/// <param name="Partition">The delegate label, for <c>partition</c>.</param>
/// <param name="Description">One sentence a person or an agent can read.</param>
public sealed record VaultEntryScope(
    [property: JsonPropertyName("kind")] string Kind,
    [property: JsonPropertyName("partition")] string? Partition,
    [property: JsonPropertyName("description")] string Description);
