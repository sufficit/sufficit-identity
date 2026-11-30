using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using Sufficit.Identity.Application.Diagnostics;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;
using static OpenIddict.Server.OpenIddictServerHandlers;

namespace Sufficit.Identity.STS.ClientAuthentication;

/// <summary>
/// Measures, without refusing anything, how clients use
/// <c>private_key_jwt</c> assertions: how long an assertion lives and whether
/// the same one is presented again.
/// </summary>
/// <remarks>
/// RFC 7523 section 3 lets a server refuse an assertion that was already used
/// (item 7) or that expires unreasonably far ahead (item 4), and OpenID
/// Connect Core section 9 expects single use. Neither is enforced because a
/// correct client may reuse one assertion for its whole lifetime. This handler
/// produces the numbers that decision needs: a counter per outcome and one log
/// line per client, reason and hour. A cache failure or a slow cache is
/// swallowed, since a measurement must never fail or delay an authentication.
/// </remarks>
internal sealed class ObserveClientAssertionUse(
    IDistributedCache cache,
    ISecurityDecisionTelemetry telemetry,
    ILogger<ObserveClientAssertionUse> logger)
    : IOpenIddictServerHandler<ValidateTokenContext>
{
    internal const string Policy = "client_assertion";
    internal const string ReasonReused = "client_assertion_reused";
    internal const string ReasonLongLived = "client_assertion_long_lived";

    /// <summary>Above this an assertion counts as long-lived. Five minutes is what most libraries mint.</summary>
    internal static readonly TimeSpan LongLived = TimeSpan.FromMinutes(5);

    /// <summary>How long a seen identifier is kept at most, whatever the assertion claims.</summary>
    private static readonly TimeSpan LongestMemory = TimeSpan.FromHours(24);

    /// <summary>The most the reuse lookup may add to a token request.</summary>
    private static readonly TimeSpan CacheBudget = TimeSpan.FromMilliseconds(500);

    private const string ClientAssertionTokenType =
        "urn:openiddict:params:oauth:token-type:client_assertion";

    private static readonly ConcurrentDictionary<string, DateTimeOffset> LastLogged = new(StringComparer.Ordinal);

    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
            .UseSingletonHandler<ObserveClientAssertionUse>()
            // After the assertion was fully validated: only accepted ones are measured.
            .SetOrder(Protection.ValidatePrincipal.Descriptor.Order + 500)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public async ValueTask HandleAsync(ValidateTokenContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (context.IsRejected
            || context.Principal is not { } principal
            || !principal.HasTokenType(ClientAssertionTokenType))
        {
            return;
        }

        var clientId = principal.GetClaim(Claims.Issuer) ?? context.Request?.ClientId;
        if (string.IsNullOrEmpty(clientId))
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        var expires = principal.GetExpirationDate();
        var lifetime = expires is { } end
            ? end - (principal.GetCreationDate() ?? now)
            : TimeSpan.Zero;
        var reasons = new List<string>(2);
        if (lifetime > LongLived)
        {
            reasons.Add(ReasonLongLived);
        }

        if (await WasSeenBeforeAsync(clientId, principal.GetClaim(Claims.JwtId), expires, now, context.CancellationToken))
        {
            reasons.Add(ReasonReused);
        }

        telemetry.Record(Policy, "observe", wouldReject: reasons.Count > 0, rejected: false, reasons);
        foreach (var reason in reasons)
        {
            LogOncePerHour(clientId, reason, lifetime, now);
        }
    }

    private async ValueTask<bool> WasSeenBeforeAsync(
        string clientId,
        string? tokenId,
        DateTimeOffset? expires,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(tokenId))
        {
            return false;
        }

        var key = "client-assertion-seen:" + Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(clientId + "\n" + tokenId)));
        // A slow cache must not slow an authentication down: the lookup gets
        // a short budget of its own and is abandoned when it runs out.
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budget.CancelAfter(CacheBudget);
        cancellationToken = budget.Token;
        try
        {
            if (await cache.GetAsync(key, cancellationToken) is not null)
            {
                return true;
            }

            var remaining = (expires ?? now) - now;
            await cache.SetAsync(
                key,
                [1],
                new DistributedCacheEntryOptions
                {
                    AbsoluteExpirationRelativeToNow = remaining <= TimeSpan.Zero
                        ? TimeSpan.FromMinutes(1)
                        : remaining < LongestMemory ? remaining : LongestMemory,
                },
                cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException || budget.IsCancellationRequested)
        {
            logger.LogDebug(exception, "Client assertion reuse could not be recorded.");
        }

        return false;
    }

    private void LogOncePerHour(string clientId, string reason, TimeSpan lifetime, DateTimeOffset now)
    {
        var key = clientId + "\n" + reason;
        if (LastLogged.TryGetValue(key, out var last) && now - last < TimeSpan.FromHours(1))
        {
            return;
        }

        LastLogged[key] = now;
        logger.LogWarning(
            "Client assertion observed: {Reason}. ClientId={ClientId} LifetimeSeconds={LifetimeSeconds}. "
            + "Nothing was refused; see docs/rfc/RFC-7523-CLIENT-ASSERTION.md.",
            reason,
            LogValue.Sanitize(clientId),
            (long)lifetime.TotalSeconds);
    }
}
