namespace Sufficit.Identity.Core.Data;

/// <summary>
/// Canonical relational contract shared by runtime configuration, migrations
/// and schema tests.
/// </summary>
public static class IdentityDatabaseSchema
{
    public const int MetricsProviderLength = 50;
    public const int MetricsEndpointLength = 1024;
    public const int MetricsDatabaseLength = 255;
    public const int MetricsAuthorizationSchemeLength = 32;
    public const int MetricsUsernameLength = 255;
    public const int MetricsClientIdLength = 255;
    public const int MetricsEventTypeLength = 64;
    public const int MetricsEndpointTypeLength = 64;
    public const int MetricsGrantTypeLength = 100;
    public const int MetricsOutcomeLength = 32;
    public const int MetricsNodeLength = 64;

    /// <summary>User ids are GUIDs (36); longer ones are counted without a user, never truncated into another's.</summary>
    public const int MetricsUserIdLength = 64;
    public const string TrustedProxyConfigurationMigrationId = "20260910131719_AddTrustedProxyConfiguration";
    public const string InitialMigrationId = "20260726213918_Initial";
    public const string BrandingThemesMigrationId = "20260729025623_AddBrandingThemes";
    public const string ManagementAuditMigrationId = "20260729221512_AddManagementAuditEvents";
    public const string ScimProvisioningMigrationId = "20260730220100_AddScimProvisioning";
    public const string UserCreatedAtMigrationId = "20260804020337_AddUserCreatedAtUtc";
    public const string SsfStreamsMigrationId = "20260805202819_AddSsfStreams";
    public const string OidcUserSessionsMigrationId = "20260806131249_AddOidcUserSessions";
    public const string VaultKeysMigrationId = "20260806162913_AddVaultKeys"; // gitleaks:allow
    public const string VaultSecretsMigrationId = "20260808173938_AddVaultSecrets"; // gitleaks:allow
    /// <summary>
    /// Historical: the table this created was dropped by
    /// <see cref="DropVaultPersonalSecretsMigrationId"/>. The id stays because
    /// the row stays in the migration history of every database that applied it.
    /// </summary>
    public const string VaultPersonalSecretsMigrationId = "20260808191220_AddVaultPersonalSecrets"; // gitleaks:allow
    public const string VaultSigningKeyJwkMigrationId = "20260808174200_AddVaultSigningKeyJwk"; // gitleaks:allow
    public const string VaultSigningKeyLifecycleMigrationId = "20260809224037_AddVaultSigningKeyLifecycle"; // gitleaks:allow
    public const string VaultSecretNamespacesMigrationId = "20260809230136_AddVaultSecretNamespaces"; // gitleaks:allow
    public const string IdentityApplicationMetricsMigrationId = "20260807020859_AddIdentityApplicationMetrics";
    public const string SsfStreamSecurityMigrationId = "20260807135147_HardenSsfStreams";
    public const string AtomicProtocolStateMigrationId = "20260807140821_AddAtomicProtocolState";
    public const string ManagementClientDraftsMigrationId = "20260807161036_AddManagementClientDrafts";
    public const string BinaryIdentifierCollationMigrationId = "20260814202136_UseBinaryCollationForOpaqueIdentifiers";
    public const string VaultSecretExpirationMigrationId = "20260816221816_AddVaultSecretExpiration"; // gitleaks:allow
    public const string OAuthClientCredentialsMigrationId = "20260820143602_AddOAuthClientCredentials";

    /// <summary>
    /// Per-registrant, revocable initial access tokens for dynamic client
    /// registration, replacing the shared static token.
    /// </summary>
    public const string DcrInitialAccessTokensMigrationId = "20260914012253_AddDcrInitialAccessTokens";

    /// <summary>Per-token grant type and scope limits for DCR initial access tokens.</summary>
    public const string DcrInitialAccessTokenPolicyMigrationId = "20260914151128_AddDcrInitialAccessTokenPolicy";

    /// <summary>System users (never sign in) and their one-time enrollment codes.</summary>
    public const string SystemUsersMigrationId = "20261021163537_AddSystemUsers";

    /// <summary>
    /// System users become ordinary users without e-mail or password (marker
    /// table dropped, origin kept as a permanent audit event) and audit events
    /// gain their own expiry.
    /// </summary>
    /// <summary>Usage metrics as a daily aggregate per node; the per-event table goes.</summary>
    public const string AggregateUsageMetricsMigrationId = "20261022141619_AggregateUsageMetrics";

    /// <summary>The user becomes a dimension of the usage aggregate (single table for applications and users).</summary>
    public const string AddUserToUsageMetricsMigrationId = "20261022144056_AddUserToUsageMetrics";
    /// <summary>Client credentials stop carrying a fingerprint derived from the secret (plan E2).</summary>
    public const string DropClientCredentialSecretHintMigrationId = "20261022170606_DropClientCredentialSecretHint";
    /// <summary>One account per normalized email (plan F9).</summary>
    public const string TokenMaintenanceMigrationId = "20261024204655_AddTokenMaintenance";
    /// <summary>Owner choices about account notices (on by default; off needs two-factor).</summary>
    public const string AccountNotificationPreferencesMigrationId = "20261209182452_AddAccountNotificationPreferences";
    /// <summary>Per-account token listing and revocation stop scanning the whole table.</summary>
    public const string TokenSubjectIndexMigrationId = "20261229194008_AddTokenSubjectIndex";
    public const string UniqueNormalizedEmailMigrationId = "20261023124342_UniqueNormalizedEmail";

    public const string SystemUsersAsOrdinaryUsersMigrationId = "20261022140929_SystemUsersAsOrdinaryUsers";

    /// <summary>
    /// Durable primary for DPoP nonces, front-channel logout context and
    /// passkey ceremony tickets (eval 2026-08-30, F-4).
    /// </summary>
    public const string ProtocolStateEntriesMigrationId = "20260830224108_AddProtocolStateEntries";

    /// <summary>
    /// Retires the parallel personal-secret table; user-typed secrets moved to
    /// vaultsecrets under the reserved "personal" namespace. The table was empty
    /// in production, so the drop carries no data migration.
    /// </summary>
    public const string DropVaultPersonalSecretsMigrationId = "20260902194143_DropVaultPersonalSecrets"; // gitleaks:allow

    /// <summary>
    /// Binary collation for opaque, case-sensitive utf8mb4 identifiers
    /// (reference tokens, session/stream ids, CIBA auth_req_ids, DPoP replay
    /// keys) — see AppDbContext.ApplyOpaqueIdentifierCollations (F-3, eval
    /// 2026-08-14). Same charset as the rest of the schema, so the ALTER only
    /// changes the collation, never the encoding.
    /// </summary>
    public const string BinaryIdentifierCollation = "utf8mb4_bin";

    /// <summary>Binary collation for ascii-keyed identifiers (draft GUIDs).</summary>
    public const string AsciiBinaryCollation = "ascii_bin";

    /// <summary>
    /// Migration history owned by the new Sufficit Identity model.
    /// It must not share the Skoruba/Duende <c>__efmigrationshistory</c> table.
    /// </summary>
    public const string MigrationsHistoryTable = "__sufficit_identity_migrations";

    public const int OpenIddictKeyLength = 100;
    public const int OpenIddictShortValueLength = 50;
    public const int OpenIddictClientIdLength = 100;
    public const int OpenIddictScopeNameLength = 200;
    public const int OpenIddictSubjectLength = 400;
    public const int OpenIddictTokenTypeLength = 150;
    public const int PasskeyCredentialIdLength = 1024;

    // Provider-neutral OAuth client credentials.
    public const int OAuthClientCredentialKindLength = 32;
    public const int OAuthClientCredentialLabelLength = 100;
    public const int OAuthClientCredentialHashLength = 1024;
    public const int OAuthClientCredentialReasonLength = 256;
    public const int OAuthClientCredentialConcurrencyLength = 32;

    // Dynamic client registration initial access tokens.
    public const int DcrInitialAccessTokenLabelLength = 100;
    public const int DcrInitialAccessTokenHashLength = 64;
    public const int DcrInitialAccessTokenHintLength = 12;
    public const int DcrInitialAccessTokenSubjectLength = 255;
    public const int DcrInitialAccessTokenPolicyJsonLength = 2048;

    // System users and their enrollment codes.
    public const int SystemUserSubjectLength = 255;

    /// <summary>Kind and channel names of a notification preference.</summary>
    public const int NotificationPreferenceKeyLength = 32;
    public const int SystemUserCorrelationLength = 64;
    public const int SystemUserClientIdLength = 100;
    public const int SystemUserEnrollmentLabelLength = 100;
    public const int SystemUserEnrollmentHashLength = 64;
    public const int SystemUserEnrollmentHintLength = 12;
    public const int SystemUserAuthorizationIdLength = 100;

    // Branding
    public const int BrandingUrlLength = 512;
    public const int BrandingColorLength = 7;   // #RRGGBB
    public const int BrandingNameLength = 100;
    public const int BrandingTitleLength = 200;

    // Management audit
    public const int AuditOperatorLength = 255;
    public const int AuditCapabilityLength = 150;
    public const int AuditResourceTypeLength = 100;
    public const int AuditResourceIdLength = 255;
    public const int AuditOutcomeLength = 50;
    public const int AuditReasonLength = 100;
    public const int AuditCorrelationLength = 100;
    public const int AuditAuthenticationMethodsLength = 255;

    // Management OAuth/OIDC application drafts
    public const int ManagementDraftOwnerLength = 255;
    public const int ManagementDraftProfileLength = 40;
    public const int ManagementDraftStepLength = 32;
    public const int ManagementDraftStatusLength = 24;
    public const int ManagementDraftVersionLength = 32;

    // SCIM
    public const int ScimIdentifierLength = 255;
    public const int ScimDisplayNameLength = 256;
    public const int ScimProfileValueLength = 256;
    public const int ScimLanguageLength = 35;
    public const int ScimTimezoneLength = 100;
    public const int ScimConcurrencyStampLength = 64;

    // SSF / CAEP stream management (RFC 8933)
    public const int SsfStreamIdLength = 64;          // opaque stream id
    public const int SsfAudienceLength = 256;
    public const int SsfDeliveryMethodLength = 32;    // urn:ietf:rfc:8935 / 8934
    public const int SsfEndpointLength = 512;
    public const int SsfStatusLength = 16;            // enabled | disabled | paused
    public const int SsfVerificationStateLength = 16; // pending | verified
    public const int SsfScopeLength = 512;            // subject scope JSON
    public const int SsfEventsRequestedLength = 1024; // events JSON array
    public const int SsfDescriptionLength = 256;
    public const int SsfJtiLength = 64;               // SET jti (poll queue)
    public const int SsfOwnerClientIdLength = 100;
    public const int SsfChallengeHashLength = 43;     // base64url SHA-256
    public const int SsfDeliveryKeyLength = 64;       // lowercase hex SHA-256

    // Protocol replay / one-shot state
    public const int ProtocolStateKeyLength = 64;
    public const int ProtocolStateValueLength = 400;
    public const int ProtocolStateJsonLength = 2048;
    public const int ProtocolStateStatusLength = 16;
    public const int CibaBindingMessageLength = 180;

    // OIDC server-side sessions (browser SSO sessions for the Identity cookie)
    public const int OidcSessionIdLength = 64;          // the sid (32 random bytes base64url)
    public const int OidcSessionUserAgentLength = 512;
    public const int OidcSessionRemoteIpLength = 64;

    // Vault keys (internal secret vault — wrapped DEKs / item keys)
    public const int VaultKeyNameLength = 64;
    public const int VaultPurposeLength = 16;           // symmetric | signing
    public const int VaultSigningStateLength = 16;
    public const int VaultLifecycleOperationIdLength = 80;
    public const int VaultLifecycleActionLength = 24;
    public const int VaultLifecycleReasonLength = 256;
    public const int VaultLockOwnerLength = 64;
    public const int VaultSecretNameLength = 128;
    public const int VaultSecretNamespaceLength = 64;

    /// <summary>
    /// Owner-kind discriminator of a vault secret context. The row key is
    /// (type, contextid, name): the same context Guid may exist as a user's
    /// private context and as a client's system context without colliding.
    /// </summary>
    public const int VaultSecretTypeLength = 16;
    public const string VaultSecretTypeUser = "user";
    public const string VaultSecretTypeTenant = "tenant";
    public const string VaultSecretTypeClient = "client";
    public const string VaultSecretTypeGlobal = "global";

    /// <summary>
    /// Storage is binary(16) since AddVaultSecretTypes; the length still
    /// bounds the textual context form accepted at the string boundary
    /// (management contracts, MCP tools) before it is parsed into the typed
    /// (type, context Guid) key.
    /// </summary>
    public const int VaultSecretContextLength = 64;
    public const string VaultSecretTypesMigrationId = "20260905172658_AddVaultSecretTypes"; // gitleaks:allow
    public const int VaultSecretOwnerLength = 128;
    public const int VaultSecretUpdatedByLength = 128;
}
