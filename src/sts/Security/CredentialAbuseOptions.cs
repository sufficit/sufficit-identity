namespace Sufficit.Identity.STS.Security;

/// <summary>
/// Password-guessing protection shared by every replica (plan D6), bound from
/// <c>Sufficit:Identity:AbuseProtection</c>. Failures are counted per account
/// and per client IP over a window; the account is never stored, only an HMAC
/// of its normalized name.
/// </summary>
/// <remarks>
/// Failure counters alone miss credential stuffing: a list of leaked
/// username/password pairs mostly <em>succeeds</em>, one attempt per account,
/// so neither the account nor the IP accumulates failures (incident of
/// 2026-12-05). The distinct-account limits count every account an IP tries,
/// whatever the outcome.
/// </remarks>
public sealed class CredentialAbuseOptions
{
    public CredentialAbuseMode Mode { get; init; } = CredentialAbuseMode.Observe;

    /// <summary>How long a failure counts. At least 15 minutes.</summary>
    public int WindowMinutes { get; init; } = 15;

    /// <summary>Account failures after which each attempt waits, doubling up to <see cref="MaxDelaySeconds"/>.</summary>
    public int AccountDelayAfter { get; init; } = 3;

    public int MaxDelaySeconds { get; init; } = 8;

    /// <summary>Account failures after which the sign-in needs human verification.</summary>
    public int AccountVerificationAfter { get; init; } = 5;

    /// <summary>
    /// Failures from one IP, across accounts (password spraying), after which
    /// it needs human verification. Attempts refused for lack of verification
    /// count too, and every one restarts the IP's window, so a source that
    /// keeps trying stays behind verification instead of waiting it out.
    /// </summary>
    public int IpVerificationAfter { get; init; } = 20;

    /// <summary>Failures from one IP after which its attempts are refused outright until the window passes.</summary>
    public int IpBlockAfter { get; init; } = 200;

    /// <summary>
    /// Distinct accounts one IP may try in <see cref="IpAccountsWindowMinutes"/>
    /// before every further attempt from it needs human verification
    /// (credential stuffing). A household or a small office stays below it.
    /// </summary>
    public int IpAccountsVerificationAfter { get; init; } = 5;

    /// <summary>Distinct accounts after which the IP's attempts are refused outright until its window passes.</summary>
    public int IpAccountsBlockAfter { get; init; } = 50;

    /// <summary>Window of the distinct-account count, restarted by every new account. At least 15 minutes.</summary>
    public int IpAccountsWindowMinutes { get; init; } = 60;

    /// <summary>Password-reset or confirmation emails one account receives per window; past it nothing is sent, and the answer does not change.</summary>
    public int AccountEmailsPerWindow { get; init; } = 3;

    public TimeSpan Window => TimeSpan.FromMinutes(Math.Max(15, WindowMinutes));

    public TimeSpan IpAccountsWindow => TimeSpan.FromMinutes(Math.Max(15, IpAccountsWindowMinutes));
}
