using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Sufficit.Identity.Management.Authorization;
using Sufficit.Identity.Vault;

namespace Sufficit.Identity.Management.Mcp;

/// <summary>
/// Builds the pre-filled temporary management-token request link for an agent.
/// The link only describes the request: a signed-in human still reviews and
/// confirms it on the issuance page. Validation happens here so an agent gets
/// a precise correction instead of a link the page would refuse.
/// </summary>
public sealed class ManagementTokenMcpTools(
    IOptions<ManagementOptions> options,
    IHttpContextAccessor httpContextAccessor)
{
    internal const string ToolName = "management_token_link";
    internal const string DefaultVaultEntry = "identity/management/temporary-token";
    internal const int MaximumPurposeLength = 120;

    private static readonly HashSet<string> NonDelegable = new(StringComparer.Ordinal)
    {
        ManagementCapabilities.TokensIssue,
        ManagementCapabilities.TokensRevoke,
    };

    public IReadOnlyList<McpToolDescriptor> Tools =>
    [
        new(
            ToolName,
            "Build the ready-to-open link that asks the user to issue a short-lived Identity management token with the purpose, lifetime and capabilities already filled in. Use this whenever a task needs the Identity management API (clients, scopes, users, claims, sessions, secrets, provisioning...) and you have no token. Never write the URL by hand and never ask for the token in chat: send the returned links in order and follow nextStep. Capability names come from the 'catalog' field of an error; ask for the fewest, read-only when you only need to look.",
            new
            {
                type = "object",
                properties = new Dictionary<string, object>
                {
                    ["purpose"] = new { type = "string", description = $"Short sentence the user reads before confirming (max {MaximumPurposeLength} chars), e.g. 'Add scope provisioning.manage to client sufficit-ai-genius-executor'." },
                    ["capabilities"] = new
                    {
                        type = "array",
                        items = new { type = "string" },
                        description = "Exact capabilities, e.g. [\"identity.clients.read\", \"identity.clients.update\"]. The 'identity.' prefix may be omitted.",
                    },
                    ["lifetimeSeconds"] = new { type = "integer", description = "Optional. Defaults to the deployment default (usually 900 = 15 min)." },
                    ["vaultEntry"] = new { type = "string", description = $"Optional personal Vault entry the user saves the token into. Default: {DefaultVaultEntry}." },
                },
                required = new[] { "purpose", "capabilities" },
            },
            BuildAsync),
    ];

    private Task<object> BuildAsync(
        McpToolCallContext context, JsonElement args, CancellationToken ct)
    {
        var policy = options.Value.TemporaryOperatorToken;
        if (!policy.Enabled)
            throw new McpToolException("Temporary management tokens are disabled in this Identity deployment.");

        var purpose = IdentityMcpToolRegistry.RequireString(args, "purpose").Trim();
        if (purpose.Length is 0)
            throw new McpToolException("'purpose' is required: one short sentence describing the change.");
        if (purpose.Length > MaximumPurposeLength)
            throw new McpToolException($"'purpose' has {purpose.Length} characters; keep it at most {MaximumPurposeLength}.");

        var maximumLifetime = Math.Clamp(policy.MaximumLifetimeSeconds, 60, 3600);
        var defaultLifetime = Math.Clamp(policy.DefaultLifetimeSeconds, 60, maximumLifetime);
        var lifetime = ReadInt(args, "lifetimeSeconds") ?? defaultLifetime;
        if (lifetime < 60 || lifetime > maximumLifetime)
            throw new McpToolException($"'lifetimeSeconds' must be between 60 and {maximumLifetime}.");

        var capabilities = NormalizeCapabilities(ReadCapabilities(args));
        var maximumCapabilities = Math.Clamp(policy.MaximumCapabilities, 1, 64);
        if (capabilities.Length > maximumCapabilities)
            throw new McpToolException($"At most {maximumCapabilities} capabilities fit in one token; split the task.");

        var vaultEntry = ReadVaultEntry(args);
        var origin = ResolveOrigin();
        var query = new List<KeyValuePair<string, string?>>
        {
            new("action", "issue"),
            new("purpose", purpose),
            new("lifetimeSeconds", lifetime.ToString(System.Globalization.CultureInfo.InvariantCulture)),
        };
        query.AddRange(capabilities.Select(item => new KeyValuePair<string, string?>("capability", item)));
        var tokenUrl = QueryHelpers.AddQueryString(origin + "/management/tokens", query);
        var vaultUrl = QueryHelpers.AddQueryString(origin + "/vault/new", "name",
            UserVaultPersonalSecretService.ToDisplayName(vaultEntry));

        return Task.FromResult<object>(new
        {
            url = tokenUrl,
            purpose,
            lifetimeSeconds = lifetime,
            capabilities,
            vault = new { url = vaultUrl, secretName = vaultEntry },
            issued = false,
            nextStep = "Send the user both links, in this order, as clickable links: (1) 'url' opens the token form already filled in — they review it and press the confirm button, then copy the token; (2) 'vault.url' opens their personal Vault — they paste the token and save. Do not ask for the token in chat. When they say it is done, read it with vault_resolve(name=vault.secretName, confirmPlaintext=true) and call the Identity API at the same origin under /api/... with 'Authorization: Bearer <token>'. If the form says a capability is not available to them, that is their access to fix, not something to route around. The token expires by itself; do not store it anywhere else.",
        });
    }

    internal static string[] NormalizeCapabilities(IEnumerable<string> raw)
    {
        var normalized = raw
            .SelectMany(item => item.Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries))
            .Select(item => item.Trim().ToLowerInvariant())
            .Select(item => item.StartsWith("identity.", StringComparison.Ordinal) ? item : "identity." + item)
            .Select(ManagementCapabilities.Normalize)
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .ToArray();
        if (normalized.Length is 0)
            throw new McpToolException("'capabilities' is required: list at least one, e.g. [\"identity.clients.read\"].");

        if (normalized.Contains("identity.management"))
            throw new McpToolException("'identity.management' is an OAuth scope, not a capability; the token always carries it. Name the narrow capabilities instead, e.g. identity.clients.update.");

        var nonDelegable = normalized.Where(NonDelegable.Contains).ToArray();
        if (nonDelegable.Length > 0)
            throw new McpToolException($"A temporary token can never carry {string.Join(", ", nonDelegable)}. Remove it.");

        var unknown = normalized.Where(item => !ManagementCapabilities.All.Contains(item)).ToArray();
        if (unknown.Length > 0)
        {
            var hints = unknown.Select(item =>
            {
                var resource = item.Split('.').ElementAtOrDefault(1) ?? string.Empty;
                var sameResource = ManagementCapabilities.All
                    .Where(known => !NonDelegable.Contains(known)
                        && known.StartsWith($"identity.{resource}.", StringComparison.Ordinal))
                    .Order(StringComparer.Ordinal)
                    .ToArray();
                return sameResource.Length > 0
                    ? $"{item} (did you mean one of: {string.Join(", ", sameResource)}?)"
                    : item;
            });
            throw new McpToolException(
                $"Unknown capabilities: {string.Join("; ", hints)}. catalog: {string.Join(", ", Catalog())}");
        }
        return normalized;
    }

    internal static IEnumerable<string> Catalog() =>
        ManagementCapabilities.All
            .Where(item => !NonDelegable.Contains(item))
            .Order(StringComparer.Ordinal);

    private static IEnumerable<string> ReadCapabilities(JsonElement args)
    {
        if (args.ValueKind != JsonValueKind.Object
            || !args.TryGetProperty("capabilities", out var value))
            return [];
        return value.ValueKind switch
        {
            JsonValueKind.Array => value.EnumerateArray()
                .Where(item => item.ValueKind == JsonValueKind.String)
                .Select(item => item.GetString() ?? string.Empty)
                .ToArray(),
            JsonValueKind.String => [value.GetString() ?? string.Empty],
            _ => [],
        };
    }

    private static int? ReadInt(JsonElement args, string property)
    {
        if (args.ValueKind != JsonValueKind.Object
            || !args.TryGetProperty(property, out var value))
            return null;
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number))
            return number;
        if (value.ValueKind == JsonValueKind.String
            && int.TryParse(value.GetString(), out var parsed))
            return parsed;
        if (value.ValueKind == JsonValueKind.Null)
            return null;
        throw new McpToolException($"'{property}' must be an integer number of seconds.");
    }

    private static string ReadVaultEntry(JsonElement args)
    {
        var raw = IdentityMcpToolRegistry.ReadString(args, "vaultEntry");
        try
        {
            return UserVaultPersonalSecretService.ToStoredName(
                string.IsNullOrWhiteSpace(raw) ? DefaultVaultEntry : raw);
        }
        catch (ArgumentException)
        {
            throw new McpToolException($"Use a valid personal Vault entry name, e.g. {DefaultVaultEntry}.");
        }
    }

    private string ResolveOrigin()
    {
        var request = httpContextAccessor.HttpContext?.Request
            ?? throw new McpToolException("The Identity browser address is unavailable.");
        if (!request.IsHttps && !string.Equals(request.Host.Host, "localhost", StringComparison.OrdinalIgnoreCase))
            throw new McpToolException("A secure Identity browser address is required.");
        return $"{request.Scheme}://{request.Host}{request.PathBase}";
    }
}
