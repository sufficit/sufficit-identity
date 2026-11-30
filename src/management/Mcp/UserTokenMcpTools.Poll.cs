using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;

namespace Sufficit.Identity.Management.Mcp;

public sealed partial class UserTokenMcpTools
{
    private async Task<object> PollAsync(
        McpToolCallContext context, JsonElement args, CancellationToken ct)
    {
        var requestId = IdentityMcpToolRegistry.RequireString(args, "requestId");
        PendingRequest pending;
        try
        {
            var payload = Protector.ToTimeLimitedDataProtector().Unprotect(requestId);
            pending = JsonSerializer.Deserialize<PendingRequest>(payload)
                ?? throw new McpToolException("Invalid requestId.");
        }
        catch (CryptographicException)
        {
            throw new McpToolException($"This requestId is invalid or expired; call {RequestToolName} again.");
        }
        if (!string.Equals(pending.Subject, context.Subject, StringComparison.Ordinal))
            throw new McpToolException("This requestId belongs to another account.");

        using var response = await PostAsync(pending.Origin + "/connect/token",
            new Dictionary<string, string>
            {
                ["grant_type"] = DeviceCodeGrant,
                ["device_code"] = pending.DeviceCode,
                ["client_id"] = pending.ClientId,
            }, ct);
        var body = response.Body;
        if (!response.Ok)
        {
            var error = body.ValueKind == JsonValueKind.Object
                && body.TryGetProperty("error", out var value) ? value.GetString() : null;
            return error switch
            {
                "authorization_pending" or "slow_down" => new
                {
                    status = "pending",
                    nextStep = "The user has not approved yet. Ask them to open the link and approve, then call again. Do not loop.",
                },
                "access_denied" => new { status = "denied", nextStep = "The user refused. Do not retry unless they ask." },
                "expired_token" => new { status = "expired", nextStep = $"The link expired. Call {RequestToolName} again." },
                _ => throw new McpToolException($"Identity refused the token: {Describe(body)}"),
            };
        }

        var accessToken = body.GetProperty("access_token").GetString()!;
        var subject = ReadJwtSubject(accessToken);
        if (subject is not null && !string.Equals(subject, context.Subject, StringComparison.Ordinal))
            throw new McpToolException("The link was approved by a different account than yours. Ask the user to approve it signed in as themselves.");

        return new
        {
            status = "issued",
            accessToken,
            tokenType = body.TryGetProperty("token_type", out var type) ? type.GetString() : "Bearer",
            expiresInSeconds = body.TryGetProperty("expires_in", out var expires) ? expires.GetInt32() : (int?)null,
            scope = body.TryGetProperty("scope", out var scope) ? scope.GetString() : null,
            nextStep = "Use it as 'Authorization: Bearer <accessToken>' for this task only. It expires by itself; never write it to a file, memory, log or commit.",
        };
    }

    private async Task<TokenEndpointResponse> PostAsync(
        string url, Dictionary<string, string> form, CancellationToken ct)
    {
        var client = httpClients.CreateClient(HttpClientName);
        using var content = new FormUrlEncodedContent(form);
        using var response = await client.PostAsync(url, content, ct);
        var text = await response.Content.ReadAsStringAsync(ct);
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(string.IsNullOrWhiteSpace(text) ? "{}" : text);
        }
        catch (JsonException)
        {
            throw new McpToolException($"Identity answered HTTP {(int)response.StatusCode} without JSON.");
        }
        return new TokenEndpointResponse(response.IsSuccessStatusCode, document);
    }

    private static string Describe(JsonElement body)
    {
        if (body.ValueKind != JsonValueKind.Object) return "unknown error";
        var error = body.TryGetProperty("error", out var code) ? code.GetString() : "error";
        var description = body.TryGetProperty("error_description", out var text) ? text.GetString() : null;
        return description is null ? error ?? "error" : $"{error}: {description}";
    }

    private static string? ReadJwtSubject(string token)
    {
        var parts = token.Split('.');
        if (parts.Length != 3) return null;
        try
        {
            var payload = parts[1].Replace('-', '+').Replace('_', '/');
            payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');
            using var json = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(payload)));
            return json.RootElement.TryGetProperty("sub", out var sub) ? sub.GetString() : null;
        }
        catch (Exception exception) when (exception is FormatException or JsonException)
        {
            return null;
        }
    }
}
