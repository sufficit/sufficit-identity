namespace Sufficit.Identity.STS.Security;

/// <summary>What is being guessed or abused; each keeps its own counters.</summary>
public enum CredentialAbusePurpose
{
    /// <summary>Password sign-in, per account and per IP.</summary>
    Password,

    /// <summary>Authenticator or recovery code, per account (the user the password already identified).</summary>
    SecondFactor,

    /// <summary>Password-reset and confirmation emails sent to one account (mailbox flooding).</summary>
    AccountEmail,
}
