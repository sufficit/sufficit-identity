namespace Sufficit.Identity.STS.Security;

/// <summary>
/// Counters with a window. A fixed window starts at the first increment; a
/// sliding one restarts at every increment, so a source that keeps trying
/// never sees its count expire.
/// </summary>
public interface ICredentialFailureCounter
{
    Task<long> GetAsync(string key, CancellationToken cancellationToken);

    Task<long> IncrementAsync(string key, TimeSpan window, CancellationToken cancellationToken, bool sliding = false);

    Task ResetAsync(string key, CancellationToken cancellationToken);
}
