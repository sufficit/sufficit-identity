using System.Net;
using System.Text.Json;

namespace Sufficit.Identity.STS.Integrations;

internal sealed record IntegrationOAuthProviderFailure(
    HttpStatusCode StatusCode,
    string? Error)
{
    /// <summary>
    /// The stored grant can never be refreshed again, so the person must consent once more.
    /// Besides a revoked or expired grant, this covers a refresh token issued to an earlier OAuth
    /// client: after the central client is replaced, Google answers <c>401 unauthorized_client</c>
    /// for every grant made with the old one (verified 2026-12-08). Treating that as an outage
    /// kept integrations "connected" but unusable forever.
    /// </summary>
    public bool RequiresReauthorization =>
        (StatusCode == HttpStatusCode.BadRequest && Error is "invalid_grant" or "invalid_token")
        || (StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized
            && Error == "unauthorized_client");

    public static IntegrationOAuthProviderFailure Parse(
        HttpStatusCode statusCode,
        string payload)
    {
        if (string.IsNullOrWhiteSpace(payload))
            return new(statusCode, null);
        try
        {
            using var document = JsonDocument.Parse(payload);
            var error = document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("error", out var value)
                && value.ValueKind == JsonValueKind.String
                    ? value.GetString()
                    : null;
            return new(statusCode, error);
        }
        catch (JsonException)
        {
            return new(statusCode, null);
        }
    }
}

internal sealed class IntegrationOAuthTokenRequestException(
    IntegrationOAuthProviderFailure failure) : HttpRequestException(
        $"OAuth provider token request failed with HTTP {(int)failure.StatusCode}.",
        inner: null,
        failure.StatusCode)
{
    public IntegrationOAuthProviderFailure Failure { get; } = failure;
}
