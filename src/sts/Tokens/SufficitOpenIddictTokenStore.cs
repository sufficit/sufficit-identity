using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using OpenIddict.EntityFrameworkCore;
using OpenIddict.EntityFrameworkCore.Models;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sufficit.Identity.STS.Tokens;

/// <summary>
/// Keeps authorization-chain revocation set-based even when MariaDB requires
/// OpenIddict's tracked fallback for pruning (DELETE with LIMIT in a subquery).
/// </summary>
internal sealed class SufficitOpenIddictTokenStore(
    IMemoryCache cache,
    IOpenIddictEntityFrameworkCoreContext context,
    IOptionsMonitor<OpenIddictEntityFrameworkCoreOptions> options)
    : OpenIddictEntityFrameworkCoreTokenStore(cache, context, options)
{
    public override async ValueTask<long> RevokeByAuthorizationIdAsync(
        string identifier, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(identifier);

        var database = await Context.GetDbContextAsync(cancellationToken);
        var key = ConvertIdentifierFromString(identifier);
        var concurrencyToken = Guid.NewGuid().ToString();

        // Keep the native bulk revocation's concurrency protection so a
        // tracked token cannot overwrite its revocation. This UPDATE works
        // on MariaDB with bulk pruning disabled.
        return await database.Set<OpenIddictEntityFrameworkCoreToken>()
            .Where(token => token.Authorization!.Id == key && token.Status != Statuses.Revoked)
            .ExecuteUpdateAsync(update => update
                .SetProperty(token => token.Status, Statuses.Revoked)
                .SetProperty(token => token.ConcurrencyToken, concurrencyToken), cancellationToken);
    }

    /// <summary>
    /// Removing a claim revokes everything the account holds. The tracked fallback loads
    /// and saves one token per transaction: a system user with 19 000 tokens outlasted the
    /// caller, and the loop then kept failing on every remaining token.
    /// </summary>
    public override async ValueTask<long> RevokeBySubjectAsync(
        string subject, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(subject);

        var database = await Context.GetDbContextAsync(cancellationToken);
        var concurrencyToken = Guid.NewGuid().ToString();

        return await database.Set<OpenIddictEntityFrameworkCoreToken>()
            .Where(token => token.Subject == subject && token.Status != Statuses.Revoked)
            .ExecuteUpdateAsync(update => update
                .SetProperty(token => token.Status, Statuses.Revoked)
                .SetProperty(token => token.ConcurrencyToken, concurrencyToken), cancellationToken);
    }
}
