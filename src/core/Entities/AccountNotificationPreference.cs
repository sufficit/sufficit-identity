namespace Sufficit.Identity.Core.Entities;

/// <summary>
/// One stored choice of the account owner about a kind of notice on a
/// channel. No row means the default: the notice is sent. A row with
/// <see cref="Enabled"/> false is honored only while the account has
/// two-factor authentication on.
/// </summary>
public sealed class AccountNotificationPreference
{
    public long Id { get; set; }

    public string UserId { get; set; } = string.Empty;

    /// <summary><c>AccountNotificationKind</c> name, e.g. <c>Password</c>.</summary>
    public string Kind { get; set; } = string.Empty;

    /// <summary><c>AccountNotificationChannel</c> name, e.g. <c>Email</c>.</summary>
    public string Channel { get; set; } = string.Empty;

    public bool Enabled { get; set; } = true;

    public DateTime UpdatedAtUtc { get; set; }
}
