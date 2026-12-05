using Microsoft.Extensions.Logging;

namespace Sufficit.Identity.STS.Security;

public sealed partial class CredentialAbuseGuard
{
    /// <summary>
    /// Counts one more email to <paramref name="account"/> and says whether it
    /// may go. Past <see cref="CredentialAbuseOptions.AccountEmailsPerWindow"/>
    /// it may not (in Enforce); the caller answers exactly as if it had sent,
    /// so the limit reveals nothing about the account.
    /// </summary>
    public async Task<bool> AllowAccountEmailAsync(string account, CancellationToken cancellationToken)
    {
        if (_options.Mode == CredentialAbuseMode.Off) return true;
        long sent;
        try
        {
            sent = await _counter.IncrementAsync(AccountKey(account, CredentialAbusePurpose.AccountEmail),
                _options.Window, cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            _logger.LogWarning(exception, "Credential abuse counters unavailable; the email goes unlimited.");
            return true;
        }
        if (sent <= _options.AccountEmailsPerWindow) return true;
        var enforced = _options.Mode == CredentialAbuseMode.Enforce;
        _telemetry?.Record("credential_abuse", Describe(), wouldReject: true, rejected: enforced, ["account_email"]);
        _logger.LogInformation("Credential abuse ({Mode}): email {Count} in the window for account {AccountRef}{Outcome}.",
            Describe(), sent, AccountReference(account), enforced ? "; not sent" : string.Empty);
        return !enforced;
    }
}
