using System.Security.Claims;

namespace Sufficit.Identity.Management.Authorization;

/// <summary>
/// The management capability catalog.
/// </summary>
/// <remarks>
/// Naming rule: every capability is <c>identity.&lt;resource&gt;.&lt;action&gt;</c>
/// or <c>identity.&lt;resource&gt;.&lt;qualifier&gt;</c>, optionally followed by
/// one more single-word level (e.g. <c>identity.users.mfa.reset</c>). Every
/// segment is ONE lowercase word: no hyphens, no compound words. The
/// <c>.system</c> qualifier means "every action of that resource, but only on
/// system users". Retired spellings keep working through
/// <see cref="Normalize"/>.
/// </remarks>
public static class ManagementCapabilities
{
    public const string ClientsRead = "identity.clients.read";
    public const string ClientsCreate = "identity.clients.create";
    public const string ClientsUpdate = "identity.clients.update";
    public const string ClientsDelete = "identity.clients.delete";
    public const string BrandingRead = "identity.branding.read";
    public const string BrandingManage = "identity.branding.manage";
    public const string UsersRead = "identity.users.read";
    public const string UsersCreate = "identity.users.create";
    public const string UsersUpdate = "identity.users.update";
    public const string UsersDisable = "identity.users.disable";
    public const string UsersDelete = "identity.users.delete";
    public const string UsersReset = "identity.users.reset";

    /// <summary>
    /// Sends the user a password-recovery link. Separate from
    /// <see cref="UsersReset"/> because the owner chooses the new password at
    /// the confirmed mailbox: the operator neither learns nor sets it, so
    /// holding this cannot take over an account. <see cref="UsersReset"/>
    /// also satisfies the same action.
    /// </summary>
    public const string UsersRecovery = "identity.users.recovery";
    public const string UsersMfaReset = "identity.users.mfa.reset";

    /// <summary>
    /// Resends the account-confirmation email to an arbitrary user. Gated by
    /// its own capability (eval 2026-08-14, F-8) because it is an outbound
    /// mail action, not a read: riding on <see cref="UsersRead"/> let a
    /// read-only operator trigger unlimited account emails (mail-bombing
    /// vector) with no audit row of its own.
    /// </summary>
    public const string UsersConfirmation =
        "identity.users.confirmation";
    /// <summary>
    /// Every users action, but only on system users: create, enable/disable,
    /// issue and revoke enrollment codes (and, during the transition, the
    /// legacy entitlements routes). Every operation is confined to users
    /// recognized as system users, so a provisioning service holding only
    /// this cannot touch a person.
    /// </summary>
    public const string UsersSystem = "identity.users.system";
    /// <summary>
    /// Obtain a short-lived access token in the name of a person (token
    /// exchange with <c>impersonated_subject</c>), to reproduce what that person
    /// sees. Never covers administrators, managers or protected principals.
    /// </summary>
    public const string UsersImpersonate = "identity.users.impersonate";
    public const string ClaimsRead = "identity.claims.read";
    public const string ClaimsCreate = "identity.claims.create";
    public const string ClaimsUpdate = "identity.claims.update";
    public const string ClaimsDelete = "identity.claims.delete";
    /// <summary>
    /// Every claims action (read, create, update, delete), but only on claims
    /// whose owner is a system user. For any other owner it never satisfies
    /// anything; reserved claim types and the protected-principal policy
    /// still apply.
    /// </summary>
    public const string ClaimsSystem = "identity.claims.system";
    public const string ScopesRead = "identity.scopes.read";
    public const string ScopesCreate = "identity.scopes.create";
    public const string ScopesUpdate = "identity.scopes.update";
    public const string ScopesDelete = "identity.scopes.delete";
    /// <summary>
    /// Puts a deployment-defined privileged scope on a client (plan A2). The
    /// default capability of every entry in
    /// <c>Management:ClientScopeGrants:PrivilegedScopes</c> without one of its
    /// own. Holding <see cref="ClientsCreate"/> or <see cref="ClientsUpdate"/>
    /// is not enough: an operator may only grant authority they hold.
    /// </summary>
    public const string ScopesGrant = "identity.scopes.grant";
    public const string SessionsRead = "identity.sessions.read";
    public const string SessionsRevoke = "identity.sessions.revoke";
    public const string AuthorizationsRead = "identity.authorizations.read";
    public const string AuthorizationsRevoke =
        "identity.authorizations.revoke";
    public const string AuditRead = "identity.audit.read";
    public const string MaintenanceRead = "identity.maintenance.read";
    public const string MaintenanceManage = "identity.maintenance.manage";
    public const string DatabaseRead = "identity.database.read";
    public const string ProxiesRead = "identity.proxies.read";
    public const string ProxiesManage = "identity.proxies.manage";
    public const string MetricsRead = "identity.metrics.read";
    public const string MetricsManage = "identity.metrics.manage";
    public const string SecretsRead = "identity.secrets.read";
    public const string SecretsManage = "identity.secrets.manage";
    /// <summary>Plaintext disclosure of a named secret. Deliberately separate
    /// from <see cref="SecretsRead"/> (metadata only) so service
    /// principals that resolve secrets need an explicit grant.</summary>
    public const string SecretsResolve = "identity.secrets.resolve";
    public const string ProvisioningPreview =
        "identity.provisioning.preview";
    public const string ProvisioningApply =
        "identity.provisioning.apply";
    public const string TokensRead = "identity.tokens.read";
    public const string TokensIssue = "identity.tokens.issue";
    public const string TokensRevoke = "identity.tokens.revoke";

    [Obsolete($"Use {nameof(UsersReset)}.")]
    public const string UsersResetPassword = UsersReset;

    [Obsolete($"Use {nameof(UsersMfaReset)}.")]
    public const string UsersResetMfa = UsersMfaReset;

    [Obsolete($"Use {nameof(UsersSystem)}.")]
    public const string SystemUsersManage = UsersSystem;

    [Obsolete($"Use {nameof(ProxiesRead)}.")]
    public const string TrustedProxiesRead = ProxiesRead;

    [Obsolete($"Use {nameof(ProxiesManage)}.")]
    public const string TrustedProxiesManage = ProxiesManage;

    [Obsolete($"Use {nameof(SecretsRead)}.")]
    public const string VaultSecretsRead = SecretsRead;

    [Obsolete($"Use {nameof(SecretsManage)}.")]
    public const string VaultSecretsManage = SecretsManage;

    [Obsolete($"Use {nameof(SecretsResolve)}.")]
    public const string VaultSecretsResolve = SecretsResolve;

    [Obsolete($"Use {nameof(TokensRead)}.")]
    public const string ManagementTokensRead = TokensRead;

    [Obsolete($"Use {nameof(TokensIssue)}.")]
    public const string ManagementTokensIssue = TokensIssue;

    [Obsolete($"Use {nameof(TokensRevoke)}.")]
    public const string ManagementTokensRevoke = TokensRevoke;

    [Obsolete($"Use {nameof(TokensRead)}.")]
    public const string OperatorTokensRead = TokensRead;

    [Obsolete($"Use {nameof(TokensIssue)}.")]
    public const string OperatorTokensIssue = TokensIssue;

    [Obsolete($"Use {nameof(TokensRevoke)}.")]
    public const string OperatorTokensRevoke = TokensRevoke;

    public static IReadOnlySet<string> All { get; } =
        new HashSet<string>(
            [
                ClientsRead,
                ClientsCreate,
                ClientsUpdate,
                ClientsDelete,
                BrandingRead,
                BrandingManage,
                UsersRead,
                UsersCreate,
                UsersUpdate,
                UsersDisable,
                UsersDelete,
                UsersReset,
                UsersRecovery,
                UsersMfaReset,
                UsersConfirmation,
                UsersSystem,
                UsersImpersonate,
                ClaimsRead,
                ClaimsCreate,
                ClaimsUpdate,
                ClaimsDelete,
                ClaimsSystem,
                ScopesRead,
                ScopesCreate,
                ScopesUpdate,
                ScopesDelete,
                ScopesGrant,
                SessionsRead,
                SessionsRevoke,
                AuthorizationsRead,
                AuthorizationsRevoke,
                AuditRead,
                DatabaseRead,
                MaintenanceRead,
                MaintenanceManage,
                ProxiesRead,
                ProxiesManage,
                MetricsRead,
                MetricsManage,
                SecretsRead,
                SecretsManage,
                SecretsResolve,
                ProvisioningPreview,
                ProvisioningApply,
                TokensRead,
                TokensIssue,
                TokensRevoke
            ],
            StringComparer.Ordinal);

    /// <summary>
    /// Maps retired capability spellings to their canonical identifiers. This
    /// bounded compatibility bridge protects already-issued short-lived tokens
    /// and deployment role mappings while all new output uses <see cref="All"/>.
    /// </summary>
    public static string Normalize(string capability) =>
        capability is not null
        && LegacyNames.TryGetValue(capability, out var canonical)
            ? canonical
            : capability!;

    /// <summary>
    /// Every retired spelling and the canonical name it maps to. Kept as data
    /// so tests can prove each one lands on a member of <see cref="All"/>.
    /// </summary>
    public static IReadOnlyDictionary<string, string> LegacyNames { get; } =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["identity.users.reset-password"] = UsersReset,
            ["identity.users.resend_confirmation"] = UsersConfirmation,
            ["identity.users.reset-mfa"] = UsersMfaReset,
            ["identity.system-users.manage"] = UsersSystem,
            ["identity.trusted-proxies.read"] = ProxiesRead,
            ["identity.trusted-proxies.manage"] = ProxiesManage,
            ["identity.vault.secrets.read"] = SecretsRead,
            ["identity.vault.secrets.manage"] = SecretsManage,
            ["identity.vault.secrets.resolve"] = SecretsResolve,
            ["identity.management.tokens.read"] = TokensRead,
            ["identity.management.tokens.issue"] = TokensIssue,
            ["identity.management.tokens.revoke"] = TokensRevoke,
            ["identity.operator-tokens.read"] = TokensRead,
            ["identity.operator-tokens.issue"] = TokensIssue,
            ["identity.operator-tokens.revoke"] = TokensRevoke,
        };
}

public static class ManagementResourceTypes
{
    public const string Client = "client";
    public const string ClientCollection = "client-collection";
    public const string BrandingTheme = "branding-theme";
    public const string BrandingCollection = "branding-collection";
    public const string User = "user";
    public const string UserCollection = "user-collection";
    public const string Claim = "claim";
    public const string ClaimCollection = "claim-collection";
    public const string Scope = "scope";
    public const string ScopeCollection = "scope-collection";
    public const string Session = "session";
    public const string SessionCollection = "session-collection";
    public const string Authorization = "authorization";
    public const string AuthorizationCollection = "authorization-collection";
    public const string Audit = "audit";
    public const string DatabaseRuntime = "database-runtime";
    public const string Overview = "overview";
    public const string TrustedProxies = "trusted-proxies";
    public const string IntegrationProviders = "integration-providers";
    public const string Metrics = "metrics";
    public const string VaultSecrets = "vault-secrets";
    public const string VaultSecretCollection = "vault-secret-collection";
    public const string VaultUser = "vault-user";
    public const string VaultUserCollection = "vault-user-collection";
    public const string Provisioning = "provisioning";
    public const string OperatorToken = "operator-token";
    public const string OperatorTokenCollection = "operator-token-collection";
    public const string DcrInitialAccessToken = "dcr-initial-access-token";
    public const string DcrInitialAccessTokenCollection = "dcr-initial-access-token-collection";
}

public sealed record ManagementRequestContext(
    ClaimsPrincipal Operator,
    string CorrelationId)
{
    public string OperatorSubject =>
        Operator.FindFirst("sub")?.Value
        ?? Operator.FindFirst(ClaimTypes.NameIdentifier)?.Value
        ?? "unknown";

    public string? OperatorDisplayName =>
        Operator.Identity?.Name
        ?? Operator.FindFirst(ClaimTypes.Email)?.Value;

    public string? AuthenticationMethods
    {
        get
        {
            var values = Operator.FindAll("amr")
                .SelectMany(claim => claim.Value.Split(
                    ' ',
                    StringSplitOptions.RemoveEmptyEntries))
                .Distinct(StringComparer.Ordinal)
                .Order(StringComparer.Ordinal)
                .ToArray();

            return values.Length is 0 ? null : string.Join(' ', values);
        }
    }
}

/// <summary>
/// Object-level authorization target. The former <c>TenantId</c> parameter was
/// removed with the internal multi-tenant system (2026-08 decision, eval F-6):
/// spawning a complete new application (docker) and sharing hardware is cheap,
/// and external isolation per deployment is both stronger and simpler than a
/// row-level tenant boundary. Object-level authorization now means protected
/// principals; vault secret contexts remain as pure data organization.
/// </summary>
/// <param name="Type">One of <see cref="ManagementResourceTypes"/>.</param>
/// <param name="Id">The resource's own identifier.</param>
/// <param name="SubjectId">
/// The user this operation reaches, when it reaches one through a resource
/// that is not the user itself — a claim, a session, an authorization. The
/// protected-principal policy decides on the user, so without this it only
/// ever saw operations addressed to a <see cref="ManagementResourceTypes.User"/>
/// and missed every other way of changing or signing out that user.
/// </param>
public sealed record ManagementResource(
    string Type,
    string? Id = null,
    string? SubjectId = null);

public enum ManagementAuthorizationOutcome
{
    Allowed,
    Denied,
    StepUpRequired
}

public sealed record ManagementAuthorizationDecision(
    ManagementAuthorizationOutcome Outcome,
    string ReasonCode,
    string? RequiredCapability = null)
{
    public bool IsAllowed => Outcome is ManagementAuthorizationOutcome.Allowed;

    public static ManagementAuthorizationDecision Allowed(
        string reasonCode = "allowed") =>
        new(ManagementAuthorizationOutcome.Allowed, reasonCode);

    public static ManagementAuthorizationDecision Denied(
        string reasonCode,
        string? requiredCapability = null) =>
        new(
            ManagementAuthorizationOutcome.Denied,
            reasonCode,
            requiredCapability);

    public static ManagementAuthorizationDecision StepUpRequired(
        string reasonCode,
        string? requiredCapability = null) =>
        new(
            ManagementAuthorizationOutcome.StepUpRequired,
            reasonCode,
            requiredCapability);
}

public interface IManagementAuthorizationEvaluator
{
    ValueTask<ManagementAuthorizationDecision> EvaluateAsync(
        ClaimsPrincipal principal,
        string capability,
        ManagementResource resource,
        CancellationToken cancellationToken = default);
}

public sealed record ManagementEntitlements(
    IReadOnlySet<string> Capabilities,
    IReadOnlySet<string>? MultiFactorExempt = null)
{
    public bool Contains(string capability) =>
        Capabilities.Contains(capability);

    /// <summary>
    /// This capability was granted to a MACHINE principal, and therefore has
    /// no second factor to present.
    ///
    /// Whoever resolves the grant is the one who knows HOW it was granted, so
    /// the exception lives here and not in a per-resource policy: the policy
    /// sees the resource, not the origin of the capability.
    ///
    /// Empty by default. A human principal never lands here, so the MFA
    /// requirement remains exactly as it was for them.
    /// </summary>
    public bool IsMultiFactorExempt(string capability) =>
        MultiFactorExempt?.Contains(capability) is true;
}

public interface IManagementEntitlementResolver
{
    ValueTask<ManagementEntitlements> ResolveAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken = default);
}

public sealed record ManagementAccessPolicy(bool RequireMfa);

public interface IManagementAccessPolicyProvider
{
    ValueTask<ManagementAccessPolicy> GetAsync(
        ManagementResource resource,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Object-level authorization boundary (BOLA). Consulted by the authorization
/// evaluator AFTER the capability check and the MFA step-up check pass, to
/// decide whether the operator may exercise <paramref name="capability"/>
/// against this specific <paramref name="resource"/> — e.g. protected
/// principals ("can this operator disable *this* user"). The tenant-scoping
/// half of this seam was removed with the internal multi-tenant system
/// (2026-08 decision): isolation is per deployment, externally.
/// </summary>
/// <remarks>
/// The default implementation fails closed. Hosts must register a concrete
/// policy; missing composition can never become blanket access.
/// </remarks>
public interface IManagementObjectAccessPolicy
{
    ValueTask<ManagementAuthorizationDecision> EvaluateAsync(
        ClaimsPrincipal principal,
        string capability,
        ManagementResource resource,
        CancellationToken cancellationToken = default);
}

public interface IProtectedPrincipalAccessPolicy
{
    ValueTask<ManagementAuthorizationDecision> EvaluateAsync(
        ClaimsPrincipal principal,
        string capability,
        string targetUserId,
        CancellationToken cancellationToken = default);
}

public enum ManagementPolicyEnforcementMode
{
    Observe,
    Enforce,
}

public sealed class ProtectedPrincipalAccessOptions
{
    public ManagementPolicyEnforcementMode Mode { get; set; } =
        ManagementPolicyEnforcementMode.Enforce;

    public string TierClaimType { get; set; } = "identity_principal_tier";

    public string[] ProtectedUserIds { get; set; } = [];

    public string[] ProtectedRoles { get; set; } = [];

    public string BreakGlassClaimType { get; set; } =
        "identity_break_glass";

    public string BreakGlassClaimValue { get; set; } =
        "identity.management";

    /// <summary>
    /// Acknowledges that running this policy in <see cref="Mode"/> =
    /// <see cref="ManagementPolicyEnforcementMode.Observe"/> in production is a
    /// deliberate choice. When false (default), the production posture check
    /// flags Observe mode as an unresolved permissive default — privilege-
    /// escalation attempts against protected principals are logged but
    /// permitted.
    /// </summary>
    public bool AcknowledgeObserveInProduction { get; set; }
}

public sealed class ManagementAuthorizationOptions
{
    public ProtectedPrincipalAccessOptions ProtectedPrincipals { get; set; } =
        new();

    public VaultSecretAccessOptions VaultSecrets { get; set; } = new();

    /// <summary>
    /// Deployment-specific roles that receive every management capability
    /// (full administrator). <b>Use sparingly.</b> Every principal in any of
    /// these roles bypasses per-capability checks and gets every capability.
    /// Default is empty (no god-mode) — set explicitly to grant blanket access.
    /// </summary>
    public string[] FullAdministratorRoles { get; set; } = [];

    /// <summary>
    /// Maps a role name to the set of capabilities it grants. This is the
    /// granular alternative to <see cref="FullAdministratorRoles"/>: a role
    /// like <c>identity-user-manager</c> can map to
    /// <c>[identity.users.read, identity.users.create, identity.users.update]</c>
    /// without granting client/scope/provisioning capabilities. Default is
    /// empty — configure per environment.
    /// </summary>
    public Dictionary<string, string[]> RoleCapabilities { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Claim types that carry exact management capability names (e.g.
    /// <c>identity.users.read</c>). <b>Must NOT include <c>"scope"</c></b>:
    /// the OAuth <c>scope</c> claim carries OAuth scope values (like
    /// <c>identity.management</c>), which are a different namespace from
    /// management capabilities. Mixing the two would let an OAuth scope
    /// accidentally grant a management capability.
    /// </summary>
    public string[] CapabilityClaimTypes { get; set; } =
        ["permission"];
}

/// <summary>
/// Where <c>client_id</c> appears in a principal coming from an access token.
/// <c>azp</c> is used as a fallback because it's what some issuers use when
/// the token targets a different audience.
/// </summary>
public static class ManagementPrincipal
{
    private static readonly string[] ClientIdClaimTypes = ["client_id", "azp"];

    public static string? ClientId(ClaimsPrincipal principal) =>
        ClientIdClaimTypes
            .Select(type => principal.FindFirst(type)?.Value)
            .FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));

    /// <summary>
    /// A MACHINE principal — authenticated with a client secret, with no user
    /// behind it. The distinguishing factor is <c>sub</c> equal to
    /// <c>client_id</c>: the client_credentials handler sets the client_id
    /// itself as the subject, because there is no one else to set.
    /// </summary>
    public static bool IsService(ClaimsPrincipal principal)
    {
        var clientId = ClientId(principal);
        if (string.IsNullOrWhiteSpace(clientId))
        {
            return false;
        }

        var subject = principal.FindFirst("sub")?.Value
            ?? principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;

        return string.Equals(subject, clientId, StringComparison.Ordinal);
    }
}

/// <summary>Independent namespace and break-glass claims for named secrets.
/// These claims are issued by deployment policy and are not mutable through
/// the generic Management APIs.</summary>
public sealed class VaultSecretAccessOptions
{
    public string NamespaceClaimType { get; set; } =
        "identity_vault_namespace";

    public string BreakGlassClaimType { get; set; } =
        "identity_vault_break_glass";

    public string BreakGlassClaimValue { get; set; } =
        "identity.vault.secrets";
}

public sealed class ManagementAccessException(
    ManagementAuthorizationDecision decision) : Exception(decision.ReasonCode)
{
    public ManagementAuthorizationDecision Decision { get; } = decision;
}

public sealed class ManagementValidationException(
    string reasonCode,
    string message,
    string? field = null) : Exception(message)
{
    public string ReasonCode { get; } = reasonCode;

    public string? Field { get; } = field;
}

public sealed class ManagementConflictException(
    string reasonCode,
    string message) : Exception(message)
{
    public string ReasonCode { get; } = reasonCode;
}

public sealed class ManagementNotFoundException(
    string reasonCode,
    string message) : Exception(message)
{
    public string ReasonCode { get; } = reasonCode;
}
