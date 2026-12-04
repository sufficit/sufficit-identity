namespace Sufficit.Identity.STS.Integrations.Plugins;

/// <summary>What became of one allow-listed plugin file, for operators.</summary>
/// <param name="State"><c>loaded</c>, <c>missing</c>, <c>hash_mismatch</c>, <c>writable</c>,
/// <c>invalid_name</c>, <c>invalid_hash</c>, <c>no_plugin</c> or <c>load_failed</c>.</param>
public sealed record IntegrationPluginFile(string File, string State, IReadOnlyList<string> Plugins);
