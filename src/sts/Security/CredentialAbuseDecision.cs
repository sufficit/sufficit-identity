namespace Sufficit.Identity.STS.Security;

/// <summary>
/// What the guard decided, with the counts it decided on: failures of the
/// account, failures (and refused attempts) of the IP, and distinct accounts
/// the IP tried in its window.
/// </summary>
public sealed record CredentialAbuseDecision(
    CredentialAbuseAction Action,
    TimeSpan Delay,
    long AccountFailures,
    long IpFailures,
    long IpAccounts = 0)
{
    public static CredentialAbuseDecision Allowed { get; } = new(CredentialAbuseAction.Allow, TimeSpan.Zero, 0, 0);
}
