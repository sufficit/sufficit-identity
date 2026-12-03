using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Google;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;
using Sufficit.Identity.Application.Accounts;
using Sufficit.Identity.STS.Integrations;
using Sufficit.Identity.Vault;
using static OpenIddict.Abstractions.OpenIddictConstants;
using WebBase64UrlTextEncoder = Microsoft.AspNetCore.WebUtilities.Base64UrlTextEncoder;

namespace Sufficit.Identity.STS.Controllers;

/// <summary>
/// Subject-bound OAuth broker for the optional third-party integrations a
/// native client may connect on the user's behalf. The bearer token selects
/// the Vault owner; browser callbacks carry only a short-lived, encrypted
/// ticket and never an Identity or provider token in their URL.
/// </summary>
[ApiController]
[Route("api/integrations/oauth")]
public sealed partial class IntegrationOAuthController(
    IntegrationOAuthProviderRegistry providers,
    IVaultNamedSecretStore secrets,
    IDataProtectionProvider dataProtection,
    IHttpClientFactory httpClients,
    IClientNativeReturnUriResolver nativeReturnUris,
    IOpenIddictApplicationManager applications,
    Microsoft.Extensions.Localization.IStringLocalizer<Sufficit.Identity.STS.Resources.AccountMessages> messages,
    ILogger<IntegrationOAuthController> logger)
    : ControllerBase
{
    private const string McpPolicy = "sufficit-identity-mcp";
    /// <summary>The personal-Vault policy: Identity MCP or the narrow identity.vault scope a delegated
    /// agent credential carries. By the owner's decision (13/10) an agent reaches everything of its
    /// owner, so it reads integration status and access like the owner's devices; connecting and
    /// disconnecting an integration stay with the owner's MCP scope.</summary>
    private const string OwnerDataPolicy = "sufficit-identity-personal-vault";
    private const string HttpClientName = "identity-integration-oauth";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly ITimeLimitedDataProtector tickets = dataProtection
        .CreateProtector("Sufficit.Identity.IntegrationOAuth.v1")
        .ToTimeLimitedDataProtector();

    [Authorize(Policy = OwnerDataPolicy)]
    [HttpGet("{provider}/status")]
    public async Task<IActionResult> Status(
        string provider,
        CancellationToken cancellationToken)
    {
        var definition = providers.Find(provider);
        if (definition is null) return NotFound();
        var token = await DelegateExcludedAsync(Subject(), definition.Id, cancellationToken)
            ? null
            : await ReadTokenAsync(Subject(), definition.Id, cancellationToken);
        var connected = token is not null
            && IntegrationOAuthProtocol.HasRequiredScopes(
                definition.Scopes,
                token.Scope);
        return Ok(new IntegrationOAuthStatus(
            definition.Id,
            definition.Available,
            connected,
            token?.ExpiresAtUtc,
            token?.AuthorizationRevision));
    }

    [Authorize(Policy = McpPolicy)]
    [HttpPost("{provider}/authorize")]
    public async Task<IActionResult> Authorize(
        string provider,
        [FromQuery(Name = "return_uri")] string? returnUri,
        CancellationToken cancellationToken,
        [FromQuery(Name = "launch_mode")] string? launchMode = null)
    {
        var definition = providers.Find(provider);
        if (definition is null) return NotFound();
        if (!definition.Available)
        {
            return Conflict(new
            {
                error = "provider_unavailable",
                message = $"{definition.DisplayName} does not yet have central authorization configured.",
            });
        }

        var subject = Subject();
        var nonce = WebBase64UrlTextEncoder.Encode(RandomNumberGenerator.GetBytes(24));
        var callbackUri = AbsoluteCallback(definition.Id);

        // Where the browser goes when the provider is done is registration
        // data belonging to the calling client, never a value this server
        // knows in advance (RFC 8252, section 8.1).
        var popup = string.Equals(launchMode, "popup", StringComparison.OrdinalIgnoreCase);
        var nativeReturnUri = await nativeReturnUris.ResolveAsync(
            CallerClientId(),
            returnUri,
            cancellationToken);
        // A popup ends on a page that closes itself, so when the client asks for
        // no return it needs no registration: a headless client (an agent
        // running in the cloud) has nothing to bring back to the foreground.
        if (nativeReturnUri is null && popup && string.IsNullOrWhiteSpace(returnUri))
            nativeReturnUri = string.Empty;
        if (nativeReturnUri is null)
        {
            return BadRequest(new
            {
                error = "return_uri_not_registered",
                message =
                    "The calling client does not have a native return registered for this operation.",
            });
        }

        var pending = definition.RegistrationEndpoint is null
            ? new PendingIntegrationOAuth(
                definition.Id,
                nativeReturnUri,
                callbackUri,
                CodeVerifier: null,
                ClientId: null,
                ClientSecret: null)
            : await RegisterDynamicClientAsync(
                definition,
                callbackUri,
                nativeReturnUri,
                await CallerDisplayNameAsync(cancellationToken),
                cancellationToken);
        pending = pending with { Popup = popup };
        await secrets.PutAsync(
            PendingName(nonce),
            JsonSerializer.Serialize(pending, Json),
            subject,
            PersonalContext(subject),
            DateTime.UtcNow.AddMinutes(15),
            cancellationToken);
        var ticket = Protect(new IntegrationOAuthTicket(
            subject,
            definition.Id,
            nonce,
            nativeReturnUri,
            Popup: popup));

        var authorizationUrl = definition.Scheme is not null
            ? QueryHelpers.AddQueryString(
                Absolute($"/api/integrations/oauth/{definition.Id}/start"),
                "ticket",
                ticket)
            : BuildDynamicAuthorizationUrl(definition, pending, ticket);
        return Ok(new IntegrationOAuthAuthorization(authorizationUrl));
    }

    [AllowAnonymous]
    [HttpGet("{provider}/start")]
    public async Task<IActionResult> Start(
        string provider,
        [FromQuery] string ticket,
        CancellationToken cancellationToken)
    {
        var definition = providers.Find(provider);
        if (definition?.Available != true || definition.Scheme is null)
            return NotFound();
        IntegrationOAuthTicket flow;
        try
        {
            flow = Unprotect(ticket, definition.Id);
        }
        catch (Exception exception) when (exception is CryptographicException or FormatException)
        {
            return BadRequest("Authorization request expired.");
        }
        var pending = await ReadPendingAsync(flow, cancellationToken);
        if (pending is null) return BadRequest("Authorization request expired.");

        var callback = QueryHelpers.AddQueryString(
            pending.CallbackUri,
            "ticket",
            ticket);
        OAuthChallengeProperties properties = definition.OfflineConsent
            ? new GoogleChallengeProperties
            {
                RedirectUri = callback,
                Scope = definition.Scopes.ToArray(),
                AccessType = "offline",
                Prompt = "consent",
                IncludeGrantedScopes = true,
            }
            : new OAuthChallengeProperties
            {
                RedirectUri = callback,
                Scope = definition.Scopes.ToArray(),
            };
        properties.Items["LoginProvider"] = definition.Scheme;
        return Challenge(properties, definition.Scheme);
    }

    [AllowAnonymous]
    [HttpGet("callback/{provider}")]
    public async Task<IActionResult> Callback(
        string provider,
        [FromQuery] string? ticket,
        [FromQuery] string? state,
        [FromQuery] string? code,
        [FromQuery] string? error,
        CancellationToken cancellationToken)
    {
        var definition = providers.Find(provider);
        if (definition is null) return NotFound();
        IntegrationOAuthTicket flow;
        try
        {
            flow = Unprotect(ticket ?? state ?? string.Empty, definition.Id);
        }
        catch (Exception exception) when (exception is CryptographicException or FormatException)
        {
            logger.LogWarning(
                "Integration OAuth callback for {Provider} rejected: unreadable or expired ticket; TraceId={TraceId}.",
                definition.Id,
                HttpContext.TraceIdentifier);
            // Nothing here is trustworthy: an unreadable ticket names no
            // client, so there is no registered callback to send the browser
            // to and inventing one would be an open redirect.
            return BadRequest(new
            {
                error = "authorization_expired",
                message = "The authorization has expired. Restart the connection from the application.",
            });
        }

        // The outcome and its cause only: the ticket, code and tokens stay out.
        void LogOutcome(string status, string reason) => logger.Log(
            status == "connected" ? LogLevel.Information : LogLevel.Warning,
            "Integration OAuth callback for {Provider} ended as {Status}: {Reason}; Subject={Subject}; TraceId={TraceId}.",
            definition.Id,
            status,
            reason,
            flow.Subject,
            HttpContext.TraceIdentifier);

        var pending = await ReadPendingAsync(flow, cancellationToken);
        if (pending is null)
        {
            LogOutcome("expired", "no pending authorization");
            return await CompleteAuthorizationAsync(flow.ReturnUri, definition.Id, "expired", flow.Popup);
        }
        if (!string.IsNullOrWhiteSpace(error))
        {
            LogOutcome("cancelled", $"provider returned {SafeProviderError(error)}");
            await DeletePendingAsync(flow, cancellationToken);
            return await CompleteAuthorizationAsync(pending.ReturnUri, definition.Id, "cancelled", pending.Popup);
        }

        try
        {
            IntegrationOAuthToken token;
            if (definition.Scheme is not null)
            {
                var authentication = await HttpContext.AuthenticateAsync(
                    IdentityConstants.ExternalScheme);
                if (!authentication.Succeeded || authentication.Properties is null)
                {
                    LogOutcome("failed", authentication.None
                        ? "no external sign-in cookie"
                        : $"external sign-in rejected ({authentication.Failure?.GetType().Name})");
                    return await CompleteAuthorizationAsync(pending.ReturnUri, definition.Id, "failed", pending.Popup);
                }
                authentication.Properties.Items.TryGetValue(
                    "LoginProvider",
                    out var loginProvider);
                if (!string.Equals(
                        loginProvider,
                        definition.Scheme,
                        StringComparison.Ordinal))
                {
                    LogOutcome("failed", "external sign-in came from another provider");
                    return await CompleteAuthorizationAsync(pending.ReturnUri, definition.Id, "failed", pending.Popup);
                }
                token = FromAuthenticationProperties(authentication.Properties);
            }
            else
            {
                if (string.IsNullOrWhiteSpace(code))
                {
                    LogOutcome("failed", "provider returned no authorization code");
                    return await CompleteAuthorizationAsync(pending.ReturnUri, definition.Id, "failed", pending.Popup);
                }
                token = await ExchangeCodeAsync(
                    definition,
                    pending,
                    code,
                    cancellationToken);
            }

            if (!IntegrationOAuthProtocol.HasRequiredScopes(definition.Scopes, token.Scope))
            {
                LogOutcome("permissions_required", "provider granted fewer scopes than required");
                await DeletePendingAsync(flow, cancellationToken);
                return await CompleteAuthorizationAsync(pending.ReturnUri, definition.Id, "permissions_required", pending.Popup);
            }

            // Changes only on successful consent, never on automatic token refresh.
            token = token with { AuthorizationRevision = Guid.NewGuid().ToString("N") };
            await SaveTokenAsync(flow.Subject, definition.Id, token, cancellationToken);
            await DeletePendingAsync(flow, cancellationToken);
            LogOutcome("connected", "token stored");
            return await CompleteAuthorizationAsync(pending.ReturnUri, definition.Id, "connected", pending.Popup);
        }
        catch (IntegrationOAuthTokenRequestException exception)
        {
            LogOutcome("failed", $"token request returned HTTP {(int)exception.Failure.StatusCode} {SafeProviderError(exception.Failure.Error)}");
            return await CompleteAuthorizationAsync(pending.ReturnUri, definition.Id, "failed", pending.Popup);
        }
        catch (HttpRequestException exception)
        {
            LogOutcome("failed", $"provider unreachable ({exception.HttpRequestError})");
            return await CompleteAuthorizationAsync(pending.ReturnUri, definition.Id, "failed", pending.Popup);
        }
        catch (Exception exception) when (exception is InvalidOperationException or JsonException)
        {
            // Type only: these messages may quote the provider's response.
            LogOutcome("failed", $"unusable token response ({exception.GetType().Name})");
            return await CompleteAuthorizationAsync(pending.ReturnUri, definition.Id, "failed", pending.Popup);
        }
        finally
        {
            if (definition.Scheme is not null)
                await HttpContext.SignOutAsync(IdentityConstants.ExternalScheme);
        }
    }

    [Authorize(Policy = OwnerDataPolicy)]
    [HttpGet("{provider}/access")]
    public async Task<IActionResult> Access(
        string provider,
        CancellationToken cancellationToken)
    {
        var definition = providers.Find(provider);
        if (definition is null) return NotFound();
        if (!definition.Available)
            return Conflict(new { error = "provider_unavailable" });

        var subject = Subject();
        var token = await DelegateExcludedAsync(subject, definition.Id, cancellationToken)
            ? null
            : await ReadTokenAsync(subject, definition.Id, cancellationToken);
        if (token is null
            || !IntegrationOAuthProtocol.HasRequiredScopes(
                definition.Scopes,
                token.Scope))
            return Conflict(new { error = "authorization_required" });
        if (token.ExpiresAtUtc is { } expiration
            && expiration <= DateTimeOffset.UtcNow.AddMinutes(2))
        {
            if (string.IsNullOrWhiteSpace(token.RefreshToken))
                return Conflict(new { error = "authorization_expired" });
            try
            {
                token = await RefreshAsync(definition, token, cancellationToken);
                await SaveTokenAsync(subject, definition.Id, token, cancellationToken);
            }
            catch (IntegrationOAuthTokenRequestException exception)
                when (exception.Failure.RequiresReauthorization)
            {
                await secrets.DeleteAsync(
                    TokenName(definition.Id),
                    PersonalContext(subject),
                    cancellationToken);
                return Conflict(new { error = "authorization_expired" });
            }
            catch (IntegrationOAuthTokenRequestException)
            {
                return StatusCode(
                    (int)System.Net.HttpStatusCode.BadGateway,
                    new { error = "provider_temporarily_unavailable" });
            }
            catch (Exception exception)
                when (exception is HttpRequestException or JsonException or InvalidOperationException)
            {
                return StatusCode(
                    (int)System.Net.HttpStatusCode.BadGateway,
                    new { error = "provider_temporarily_unavailable" });
            }
        }

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Authorization"] = $"{token.TokenType ?? "Bearer"} {token.AccessToken}",
        };
        foreach (var header in definition.AccessHeaders)
            if (!string.Equals(header.Key, "Authorization", StringComparison.OrdinalIgnoreCase))
                headers[header.Key] = header.Value;
        return Ok(new IntegrationOAuthAccess(headers, token.ExpiresAtUtc, token.AuthorizationRevision));
    }

    [Authorize(Policy = McpPolicy)]
    [HttpDelete("{provider}")]
    public async Task<IActionResult> Disconnect(
        string provider,
        CancellationToken cancellationToken)
    {
        var definition = providers.Find(provider);
        if (definition is null) return NotFound();
        await secrets.DeleteAsync(
            TokenName(definition.Id),
            PersonalContext(Subject()),
            cancellationToken);
        return NoContent();
    }

}

