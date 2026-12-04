using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Sufficit.Identity.Vault;

namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// Reads provider definitions and credentials from the Vault's global context, so every node
/// learns about a provider without anybody editing files on it.
/// <list type="bullet">
/// <item><c>identity/integration-providers/&lt;name&gt;</c>: a JSON object with the keys of an
/// <c>ExternalProviders:&lt;Name&gt;</c> configuration section. It overlays the node's
/// configuration for that provider. Credentials are never read from it.</item>
/// <item><c>identity/external-providers/&lt;id&gt;/client-id</c> and <c>…/client-secret</c>:
/// the provider's credentials, used when the environment does not supply them.</item>
/// </list>
/// </summary>
public sealed class IntegrationProviderVaultSource(
    IServiceScopeFactory scopes,
    IOptions<VaultOptions> options,
    ILogger<IntegrationProviderVaultSource> logger)
{
    public const string DefinitionPrefix = "identity/integration-providers/";
    public const string SecretPrefix = "identity/external-providers/";
    private static readonly HashSet<string> Namespace = new(StringComparer.Ordinal) { "identity" };

    /// <summary>Null when the Vault is disabled on this deployment.</summary>
    public async Task<IntegrationProviderVaultOverlay?> ReadAsync(CancellationToken cancellationToken)
    {
        if (!options.Value.Enabled) return null;
        using var scope = scopes.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IVaultNamedSecretStore>();
        var configuration = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var secrets = new Dictionary<string, string>(StringComparer.Ordinal);
        var now = DateTime.UtcNow;
        foreach (var entry in await store.ListAsync(VaultBackedSecretStore.GlobalContextId, Namespace, cancellationToken))
        {
            if (entry.ExpiresAtUtc is { } expires && expires <= now) continue;
            var definition = entry.Name.StartsWith(DefinitionPrefix, StringComparison.Ordinal);
            if (!definition && !entry.Name.StartsWith(SecretPrefix, StringComparison.Ordinal)) continue;
            var value = await store.GetSecretAsync(entry.Name, VaultBackedSecretStore.GlobalContextId, cancellationToken);
            if (string.IsNullOrWhiteSpace(value)) continue;
            if (definition) AddDefinition(configuration, entry.Name[DefinitionPrefix.Length..], value);
            else secrets[entry.Name] = value;
        }
        return new IntegrationProviderVaultOverlay(configuration, secrets);
    }

    private void AddDefinition(Dictionary<string, string?> configuration, string key, string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object) return;
            // The Vault normalizes names; the definition may restate its name to keep its casing.
            var name = document.RootElement.TryGetProperty("Name", out var stated)
                && stated.ValueKind == JsonValueKind.String
                && string.Equals(stated.GetString(), key, StringComparison.OrdinalIgnoreCase)
                    ? stated.GetString()!
                    : key;
            if (name.Length is 0 or > 32 || !name.All(char.IsAsciiLetterOrDigit)) return;
            Flatten(configuration, $"{IntegrationOAuthProviderDescriptor.ConfigurationRoot}:{name}", document.RootElement, depth: 0);
        }
        catch (JsonException)
        {
            logger.LogWarning("Integration provider definition {Name} in the Vault is not valid JSON; ignored.", key);
        }
    }

    private static void Flatten(Dictionary<string, string?> target, string path, JsonElement element, int depth)
    {
        if (depth > 4) return;
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    // Credentials have their own entries; a definition can never carry them.
                    if (depth == 0 && property.Name is "Name"
                        || property.Name.Equals("ClientId", StringComparison.OrdinalIgnoreCase)
                        || property.Name.Equals("ClientSecret", StringComparison.OrdinalIgnoreCase))
                        continue;
                    Flatten(target, $"{path}:{property.Name}", property.Value, depth + 1);
                }
                break;
            case JsonValueKind.Array:
                var index = 0;
                foreach (var item in element.EnumerateArray()) Flatten(target, $"{path}:{index++}", item, depth + 1);
                break;
            case JsonValueKind.String:
                target[path] = element.GetString();
                break;
            case JsonValueKind.True or JsonValueKind.False or JsonValueKind.Number:
                target[path] = element.GetRawText();
                break;
        }
    }
}
