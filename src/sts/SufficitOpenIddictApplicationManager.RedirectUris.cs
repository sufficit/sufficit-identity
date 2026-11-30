using OpenIddict.EntityFrameworkCore.Models;

namespace Sufficit.Identity.STS;

internal sealed partial class SufficitOpenIddictApplicationManager
{
    /// <summary>
    /// Exact string comparison, as OpenIddict does it, plus the port of a
    /// loopback IP redirect URI (RFC 8252 section 7.3).
    /// </summary>
    public override async ValueTask<bool> ValidateRedirectUriAsync(
        OpenIddictEntityFrameworkCoreApplication application,
        string uri,
        CancellationToken cancellationToken = default)
    {
        if (await base.ValidateRedirectUriAsync(application, uri, cancellationToken))
        {
            return true;
        }

        foreach (var registered in await GetRedirectUrisAsync(application, cancellationToken))
        {
            if (LoopbackRedirectUri.MatchesIgnoringPort(uri, registered))
            {
                return true;
            }
        }

        return false;
    }
}
