using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Logging;

namespace Sufficit.Identity.STS.Security;

/// <summary>
/// Decides, before a password is checked, whether the attempt goes ahead,
/// waits, needs human verification or is refused; and records its outcome.
/// A storage failure never blocks a sign-in: the guard fails open and says so.
/// </summary>
public sealed partial class CredentialAbuseGuard
{
    private const string KeyPrefix = "sufficit:identity:abuse:";
    private readonly ICredentialFailureCounter _counter;
    private readonly CredentialAbuseOptions _options;
    private readonly byte[] _accountKey;
    private readonly ISecurityDecisionTelemetry? _telemetry;
    private readonly ILogger<CredentialAbuseGuard> _logger;

    public CredentialAbuseGuard(
        ICredentialFailureCounter counter,
        CredentialAbuseOptions options,
        CredentialAbuseAccountKey accountKey,
        ILogger<CredentialAbuseGuard> logger,
        ISecurityDecisionTelemetry? telemetry = null)
    {
        _counter = counter;
        _options = options;
        _accountKey = accountKey.Value;
        _logger = logger;
        _telemetry = telemetry;
    }

    public CredentialAbuseMode Mode => _options.Mode;

    public async Task<CredentialAbuseDecision> EvaluateAsync(string account, string? ip, CancellationToken cancellationToken,
        CredentialAbusePurpose purpose = CredentialAbusePurpose.Password)
    {
        if (_options.Mode == CredentialAbuseMode.Off)
            return CredentialAbuseDecision.Allowed;

        long accountFailures, ipFailures, ipAccounts;
        try
        {
            accountFailures = await _counter.GetAsync(AccountKey(account, purpose), cancellationToken);
            ipFailures = string.IsNullOrEmpty(ip) ? 0 : await _counter.GetAsync(IpKey(ip, purpose), cancellationToken);
            ipAccounts = string.IsNullOrEmpty(ip) || purpose != CredentialAbusePurpose.Password
                ? 0
                : await _counter.GetAsync(IpAccountsKey(ip), cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            _logger.LogWarning(exception, "Credential abuse counters unavailable; the sign-in proceeds unprotected.");
            _telemetry?.Record("credential_abuse", Describe(), false, false, ["store_unavailable"]);
            return CredentialAbuseDecision.Allowed;
        }

        var decision = Decide(accountFailures, ipFailures, ipAccounts);
        if (decision.Action != CredentialAbuseAction.Allow)
        {
            var enforced = _options.Mode == CredentialAbuseMode.Enforce;
            _telemetry?.Record("credential_abuse", Describe(), wouldReject: true, rejected: enforced,
                [decision.Action.ToString().ToLowerInvariant()]);
            _logger.LogInformation(
                "Credential abuse ({Mode}): {Action} {Purpose} for account {AccountRef} from {Ip}; "
                + "failures account={AccountFailures} ip={IpFailures}; distinct accounts ip={IpAccounts}.",
                Describe(), decision.Action, purpose, AccountReference(account), ip, accountFailures, ipFailures, ipAccounts);
        }

        return _options.Mode == CredentialAbuseMode.Enforce ? decision : decision with { Action = CredentialAbuseAction.Allow };
    }

    internal CredentialAbuseDecision Decide(long accountFailures, long ipFailures, long ipAccounts = 0)
    {
        if (ipFailures >= _options.IpBlockAfter || ipAccounts >= _options.IpAccountsBlockAfter)
            return new(CredentialAbuseAction.Block, TimeSpan.Zero, accountFailures, ipFailures, ipAccounts);
        if (accountFailures >= _options.AccountVerificationAfter || ipFailures >= _options.IpVerificationAfter
            || ipAccounts >= _options.IpAccountsVerificationAfter)
            return new(CredentialAbuseAction.RequireVerification, TimeSpan.Zero, accountFailures, ipFailures, ipAccounts);
        if (accountFailures >= _options.AccountDelayAfter)
        {
            var exponent = (int)Math.Min(accountFailures - _options.AccountDelayAfter, 10);
            var seconds = Math.Min(1 << exponent, Math.Max(1, _options.MaxDelaySeconds));
            return new(CredentialAbuseAction.Delay, TimeSpan.FromSeconds(seconds), accountFailures, ipFailures, ipAccounts);
        }
        return new(CredentialAbuseAction.Allow, TimeSpan.Zero, accountFailures, ipFailures, ipAccounts);
    }

    public Task RecordFailureAsync(string account, string? ip, CancellationToken cancellationToken,
        CredentialAbusePurpose purpose = CredentialAbusePurpose.Password) =>
        SafelyAsync(async () =>
        {
            await _counter.IncrementAsync(AccountKey(account, purpose), _options.Window, cancellationToken);
            if (!string.IsNullOrEmpty(ip))
                await _counter.IncrementAsync(IpKey(ip, purpose), _options.Window, cancellationToken, sliding: true);
        });

    /// <summary>A success clears the account's count; the IP's stays (one success does not excuse a spray).</summary>
    public Task RecordSuccessAsync(string account, CancellationToken cancellationToken,
        CredentialAbusePurpose purpose = CredentialAbusePurpose.Password) =>
        SafelyAsync(() => _counter.ResetAsync(AccountKey(account, purpose), cancellationToken));

    /// <summary>
    /// Counts <paramref name="account"/> among the distinct accounts
    /// <paramref name="ip"/> tried, whatever the outcome. Call it for every
    /// password attempt that reached the password check.
    /// </summary>
    public Task RecordAttemptAsync(string account, string? ip, CancellationToken cancellationToken) =>
        string.IsNullOrEmpty(ip)
            ? Task.CompletedTask
            : SafelyAsync(async () =>
            {
                // One marker per (IP, account): only its first attempt in the
                // window adds to the IP's distinct-account count.
                var first = await _counter.IncrementAsync(
                    IpAccountsKey(ip) + ":" + AccountHash(account), _options.IpAccountsWindow, cancellationToken, sliding: true);
                if (first != 1) return;
                var accounts = await _counter.IncrementAsync(
                    IpAccountsKey(ip), _options.IpAccountsWindow, cancellationToken, sliding: true);
                if (accounts == _options.IpAccountsVerificationAfter || accounts == _options.IpAccountsBlockAfter)
                    _logger.LogWarning(
                        "Credential abuse ({Mode}): IP {Ip} tried {Accounts} distinct accounts within {WindowMinutes} minutes.",
                        Describe(), ip, accounts, _options.IpAccountsWindow.TotalMinutes);
            });

    /// <summary>
    /// An attempt the guard refused (block, or verification missing) still
    /// counts against its IP and restarts the IP's window.
    /// </summary>
    public Task RecordRefusalAsync(string? ip, CancellationToken cancellationToken) =>
        string.IsNullOrEmpty(ip)
            ? Task.CompletedTask
            : SafelyAsync(() => _counter.IncrementAsync(
                IpKey(ip, CredentialAbusePurpose.Password), _options.Window, cancellationToken, sliding: true));

    /// <summary>Short, non-reversible reference to an account for logs.</summary>
    public string AccountReference(string account) => AccountHash(account)[..8];

    private async Task SafelyAsync(Func<Task> action)
    {
        if (_options.Mode == CredentialAbuseMode.Off) return;
        try
        {
            await action();
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            _logger.LogWarning(exception, "Credential abuse counters could not be updated.");
        }
    }

    private string Describe() => _options.Mode.ToString().ToLowerInvariant();

    // Password keys keep their original shape; the other purposes get their own space.
    private static string Segment(CredentialAbusePurpose purpose) => purpose switch
    {
        CredentialAbusePurpose.Password => string.Empty,
        CredentialAbusePurpose.SecondFactor => "second-factor:",
        _ => "account-email:",
    };

    private string AccountKey(string account, CredentialAbusePurpose purpose) =>
        KeyPrefix + Segment(purpose) + "account:" + AccountHash(account);

    private static string IpKey(string ip, CredentialAbusePurpose purpose) => KeyPrefix + Segment(purpose) + "ip:" + ip;

    private static string IpAccountsKey(string ip) => KeyPrefix + "ip-accounts:" + ip;

    /// <summary>HMAC of the normalized account name: the counter store never holds the name.</summary>
    internal string AccountHash(string account) =>
        WebEncoders.Base64UrlEncode(HMACSHA256.HashData(_accountKey,
            Encoding.UTF8.GetBytes(account.Trim().ToUpperInvariant())));
}
