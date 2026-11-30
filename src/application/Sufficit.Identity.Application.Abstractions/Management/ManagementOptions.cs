using Sufficit.Identity.Management.Authorization;

using Sufficit.Identity.Application.Security;

namespace Sufficit.Identity.Management;

/// <summary>Bindable options for the provider-management application.</summary>
public sealed class ManagementOptions
{
    public bool Enabled { get; init; }

    public string RoutePrefix { get; init; } = "api";

    /// <summary>
    /// Image origins (scheme + host, no path) the console may load user avatars
    /// from, e.g. the identity provider that issues the <c>picture</c> claim.
    /// </summary>
    /// <remarks>
    /// Empty by default, so avatars fall back to initials until a deployment
    /// opts in. The <c>picture</c> claim is untrusted — it comes from an
    /// external provider or from what a user typed — and an unfiltered value
    /// would make every operator's browser call an address the listed account
    /// chose. Each entry must also appear in the Content-Security-Policy
    /// <c>img-src</c> directive; the header is composed from this list so the
    /// two cannot drift apart.
    /// </remarks>
    public string[] AvatarPictureOrigins { get; init; } = [];

    /// <summary>
    /// When true (default), the management endpoints require an access token
    /// carrying the configured scope. Setting false makes the whole management
    /// API anonymous and is <b>rejected at composition time outside
    /// Development</b> (eval 2026-08-14, F-4) — use a dedicated Development
    /// environment for that migration scenario instead.
    /// </summary>
    public bool RequireAuthorization { get; init; } = true;

    public string RequiredScope { get; init; } =
        "identity.management";


    public ManagementAuthorizationOptions Authorization { get; init; } = new();

    /// <summary>
    /// Short-lived operator tokens used to run a provisioning command outside
    /// the embedded console. The token is deliberately attenuated to the two
    /// provisioning capabilities and never inherits administrator roles.
    /// </summary>
    public TemporaryProvisioningTokenOptions TemporaryProvisioningToken { get; init; } = new();

    /// <summary>
    /// Short-lived, explicitly attenuated bearer tokens issued by an
    /// authenticated Management operator. Query-string values in the UI may
    /// prepare an issuance request, but this policy and the canonical service
    /// remain the authorization boundary.
    /// </summary>
    public TemporaryOperatorTokenOptions TemporaryOperatorToken { get; init; } = new();

    /// <summary>
    /// Requires multi-factor evidence for sensitive provider-management
    /// operations. Deployment configuration controls this policy.
    /// </summary>
    public bool RequireMfa { get; init; } = true;

    /// <summary>
    /// Days of management audit history to keep. The table is append-only and
    /// had no retention at all, so it grew without bound for the life of the
    /// deployment — and it is written on every privileged operation, plus
    /// every refusal on the surfaces that record those.
    /// <para>
    /// The default is deliberately short. This trail exists to DETECT wrong
    /// behavior on an identity service, and an operator who has not noticed
    /// something wrong within a fortnight is not going to notice it in month
    /// eleven — the extra history buys storage and lock contention, not
    /// safety. Keeping the window tight also limits how much operator
    /// activity sits around waiting to be exfiltrated.
    /// </para>
    /// <para>
    /// Deployments whose obligations differ should say so explicitly: raise
    /// this value, or set it to <c>0</c> to disable pruning entirely and keep
    /// everything. Note that breaches are often discovered from OUTSIDE
    /// (a credential surfaces in a dump, a customer reports it) long after
    /// the fact, so a deployment that expects to investigate backwards should
    /// either raise the window or ship these rows to its own archive before
    /// they are pruned.
    /// </para>
    /// </summary>
    public int AuditRetentionDays { get; init; } = 15;

    /// <summary>
    /// Days without any sign of use after which an account whose email was
    /// never confirmed is deleted; 0 (default) never deletes. Only accounts
    /// that hold nothing are eligible: no external login, claim or role, and
    /// in the window no token, authorization, session, failed sign-in or usage.
    /// Accounts without an email (system users) are never touched.
    /// </summary>
    public int UnconfirmedAccountPurgeDays { get; init; }

    /// <summary>
    /// Grace period, in days after its expiration, before a Vault secret is
    /// deleted for good; 0 never deletes. During the grace period the secret
    /// is listed as expired, is never decrypted and can still be rotated.
    /// </summary>
    public int VaultExpiredSecretPurgeDays { get; init; } = 90;

    /// <summary>
    /// API-protection scopes that must NEVER be created via the runtime
    /// scope-management CRUD API or assigned to a client via the management-API
    /// client-create path. These scopes gate administrative surfaces (the
    /// management API itself, SCIM, and any custom privileged API); letting an
    /// operator mint one through the regular CRUD path is a privilege-
    /// escalation vector (H2/M3, eval): an operator with only
    /// <c>identity.scopes.create</c> could otherwise define
    /// <c>identity.management</c> as a custom scope and bind it to a client
    /// they control. Defaults cover the management + SCIM required scopes; add
    /// any custom privileged API scope here. These can still be declared via
    /// bootstrap/provisioning.
    /// </summary>
    public string[] ReservedApiScopes { get; init; } =
        [
            "identity.management",
            "scim",
            RetiredIdentityScopes.SkorubaIdentityAdminApi
        ];

    /// <summary>
    /// Operator-aware scope-grant decision (plan A2): deployment-defined
    /// privileged scopes, the capability each one requires, and the rollout
    /// mode. <see cref="ReservedApiScopes"/> stays the non-bypassable floor
    /// underneath it. Dynamic registration reads the same section.
    /// </summary>
    public ClientScopeGrantOptions ClientScopeGrants { get; init; } = new();

    /// <summary>How the Management HTTP contract accepts client secrets.</summary>
    public ManagementClientSecretOptions ClientSecrets { get; init; } = new();
}

/// <summary>
/// The Management create/update client contract takes a
/// <c>secretReference</c> to a vault named secret. The raw
/// <c>clientSecret</c> field survives only as a deprecated compatibility
/// adapter, and only until <see cref="PlaintextExpiresAtUtc"/>.
/// </summary>
public sealed class ManagementClientSecretOptions
{
    /// <summary>
    /// The default end of the plaintext <c>clientSecret</c> adapter: one
    /// release window after <c>secretReference</c> shipped.
    /// </summary>
    public static readonly DateTimeOffset DefaultPlaintextExpiresAtUtc =
        new(2027, 4, 30, 0, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// From this instant on, a Management HTTP request carrying a plaintext
    /// <c>clientSecret</c> is refused (<c>client_secret_plaintext_expired</c>);
    /// before it, it is accepted with an audit warning
    /// (<c>client_secret_plaintext_deprecated</c>). Configure it at
    /// <c>Sufficit:Identity:Management:ClientSecrets:PlaintextExpiresAtUtc</c>.
    /// </summary>
    public DateTimeOffset PlaintextExpiresAtUtc { get; set; } =
        DefaultPlaintextExpiresAtUtc;
}

public sealed class TemporaryProvisioningTokenOptions
{
    /// <summary>Enables the short-lived provisioning-token action.</summary>
    public bool Enabled { get; init; }

    /// <summary>Default lifetime when the caller does not choose one.</summary>
    public int DefaultLifetimeSeconds { get; init; } = 900;

    /// <summary>Hard upper bound for every issued token.</summary>
    public int MaximumLifetimeSeconds { get; init; } = 3600;
}

public sealed class TemporaryOperatorTokenOptions
{
    /// <summary>Enables the temporary Management-token action.</summary>
    public bool Enabled { get; init; }

    /// <summary>Default lifetime when the caller does not choose one.</summary>
    public int DefaultLifetimeSeconds { get; init; } = 900;

    /// <summary>Hard upper bound for every issued token.</summary>
    public int MaximumLifetimeSeconds { get; init; } = 3600;

    /// <summary>Maximum number of capabilities carried by one token.</summary>
    public int MaximumCapabilities { get; init; } = 24;
}
