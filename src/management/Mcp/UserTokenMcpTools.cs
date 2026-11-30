using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using OpenIddict.Abstractions;

namespace Sufficit.Identity.Management.Mcp;

/// <summary>
/// Gets the calling user an access token with exactly the scopes a task
/// needs, through the standard device authorization grant run by the server:
/// the agent only sends the returned link and then polls. The human still
/// approves on the consent page, the client's scope permissions still apply,
/// and nothing here can mint a token without that approval.
/// </summary>
public sealed partial class UserTokenMcpTools(
    IOpenIddictApplicationManager applications,
    IHttpClientFactory httpClients,
    IDataProtectionProvider dataProtection,
    IConfiguration configuration,
    IHttpContextAccessor httpContextAccessor)
{
    internal const string RequestToolName = "user_token_request";
    internal const string PollToolName = "user_token_poll";
    internal const string HttpClientName = "identity-mcp-user-token";
    internal const string ClientIdSetting = "Sufficit:Identity:Mcp:UserTokenClientId";
    private const string DeviceCodeGrant = "urn:ietf:params:oauth:grant-type:device_code";

    private static readonly HashSet<string> ImplicitScopes = new(StringComparer.Ordinal)
    {
        OpenIddictConstants.Scopes.OpenId,
    };

    private IDataProtector Protector =>
        dataProtection.CreateProtector("Sufficit.Identity.Mcp.UserToken.v1");

    public IReadOnlyList<McpToolDescriptor> Tools =>
    [
        new(
            RequestToolName,
            "Start getting an access token for YOU (the signed-in user) with specific OAuth scopes, e.g. when an API needs a scope your stored key does not have. Returns 'url' for the user to open and approve, and 'requestId'. Do not run the device flow yourself with curl. After the user says they approved, call user_token_poll with requestId. Unknown scopes come back with the list this client may request.",
            new
            {
                type = "object",
                properties = new Dictionary<string, object>
                {
                    ["scopes"] = new
                    {
                        type = "array",
                        items = new { type = "string" },
                        description = "OAuth scopes, e.g. [\"directives\", \"roles\"]. Use 'roles' (not 'role') when the API checks manager/administrator roles. 'openid' is added automatically.",
                    },
                    ["purpose"] = new { type = "string", description = "One short sentence telling the user why, shown in your message." },
                    ["clientId"] = new { type = "string", description = "Optional public client with the device grant. Defaults to the deployment's configured client." },
                },
                required = new[] { "scopes" },
            },
            RequestAsync),
        new(
            PollToolName,
            "Finish user_token_request: returns status 'pending' until the user approves, then 'issued' with accessToken. Call once after the user says they approved; on 'pending' wait for them instead of looping fast. Use the token as 'Authorization: Bearer <accessToken>' in this conversation only; never store it.",
            new
            {
                type = "object",
                properties = new Dictionary<string, object>
                {
                    ["requestId"] = new { type = "string", description = "requestId returned by user_token_request." },
                },
                required = new[] { "requestId" },
            },
            PollAsync),
    ];

    private async Task<object> RequestAsync(
        McpToolCallContext context, JsonElement args, CancellationToken ct)
    {
        var clientId = IdentityMcpToolRegistry.ReadString(args, "clientId")?.Trim();
        if (string.IsNullOrEmpty(clientId))
            clientId = configuration[ClientIdSetting]?.Trim();
        if (string.IsNullOrEmpty(clientId))
            throw new McpToolException($"No client is configured for user tokens ({ClientIdSetting}); pass clientId of a public client with the device grant.");

        var application = await applications.FindByClientIdAsync(clientId, ct)
            ?? throw new McpToolException($"Client '{clientId}' does not exist.");
        if (!await applications.HasClientTypeAsync(application, OpenIddictConstants.ClientTypes.Public, ct))
            throw new McpToolException($"Client '{clientId}' is not public; use a public client with the device grant.");
        if (!await applications.HasPermissionAsync(application, OpenIddictConstants.Permissions.GrantTypes.DeviceCode, ct)
            || !await applications.HasPermissionAsync(application, OpenIddictConstants.Permissions.Endpoints.DeviceAuthorization, ct))
            throw new McpToolException($"Client '{clientId}' is not allowed to use the device grant.");

        var scopes = await ResolveScopesAsync(application, ReadScopes(args), ct);
        var origin = ResolveOrigin();
        using var response = await PostAsync(origin + "/connect/deviceauthorization",
            new Dictionary<string, string>
            {
                ["client_id"] = clientId,
                ["scope"] = string.Join(' ', scopes),
            }, ct);
        var body = response.Body;
        if (!response.Ok)
            throw new McpToolException($"Identity refused the request: {Describe(body)}");

        var deviceCode = body.GetProperty("device_code").GetString()!;
        var expiresIn = body.TryGetProperty("expires_in", out var expires) ? expires.GetInt32() : 300;
        var url = body.TryGetProperty("verification_uri_complete", out var complete)
            ? complete.GetString()!
            : body.GetProperty("verification_uri").GetString()!;
        var payload = JsonSerializer.Serialize(new PendingRequest(deviceCode, clientId, context.Subject, origin));
        var requestId = Protector.ToTimeLimitedDataProtector()
            .Protect(payload, TimeSpan.FromSeconds(expiresIn));

        return new
        {
            url,
            userCode = body.TryGetProperty("user_code", out var code) ? code.GetString() : null,
            requestId,
            scopes,
            clientId,
            expiresInSeconds = expiresIn,
            nextStep = $"Send the user 'url' as a clickable link and say in one sentence why you need these scopes. They sign in with the same account and approve. When they say it is done, call {PollToolName} with requestId. The link expires in {expiresIn / 60} minutes; after that call {RequestToolName} again.",
        };
    }

    private async Task<IReadOnlyList<string>> ResolveScopesAsync(
        object application, IEnumerable<string> requested, CancellationToken ct)
    {
        var normalized = requested
            .SelectMany(item => item.Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries))
            .Select(item => item.Trim())
            .Where(item => item.Length > 0)
            .Distinct(StringComparer.Ordinal)
            .ToList();
        if (normalized.Count is 0)
            throw new McpToolException("'scopes' is required, e.g. [\"directives\"].");

        var permissions = await applications.GetPermissionsAsync(application, ct);
        var allowed = permissions
            .Where(item => item.StartsWith(OpenIddictConstants.Permissions.Prefixes.Scope, StringComparison.Ordinal))
            .Select(item => item[OpenIddictConstants.Permissions.Prefixes.Scope.Length..])
            .Concat(ImplicitScopes)
            .ToHashSet(StringComparer.Ordinal);

        var unknown = normalized.Where(item => !allowed.Contains(item)).ToArray();
        if (unknown.Length > 0)
        {
            var hint = unknown.Contains("role") && allowed.Contains("roles")
                ? " Use 'roles', not 'role'."
                : string.Empty;
            throw new McpToolException(
                $"This client may not request: {string.Join(", ", unknown)}.{hint} Allowed: {string.Join(", ", allowed.Order(StringComparer.Ordinal))}.");
        }

        if (!normalized.Contains(OpenIddictConstants.Scopes.OpenId))
            normalized.Insert(0, OpenIddictConstants.Scopes.OpenId);
        return normalized;
    }

    private static IEnumerable<string> ReadScopes(JsonElement args)
    {
        if (args.ValueKind != JsonValueKind.Object
            || !args.TryGetProperty("scopes", out var value))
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

    private string ResolveOrigin()
    {
        var request = httpContextAccessor.HttpContext?.Request
            ?? throw new McpToolException("The Identity address is unavailable.");
        if (!request.IsHttps && !string.Equals(request.Host.Host, "localhost", StringComparison.OrdinalIgnoreCase))
            throw new McpToolException("A secure Identity address is required.");
        return $"{request.Scheme}://{request.Host}{request.PathBase}";
    }
}
