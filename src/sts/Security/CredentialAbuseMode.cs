namespace Sufficit.Identity.STS.Security;

public enum CredentialAbuseMode
{
    /// <summary>Nothing is counted.</summary>
    Off,

    /// <summary>Counts and reports what it would do; never changes an answer.</summary>
    Observe,

    /// <summary>Applies the decision.</summary>
    Enforce,
}
