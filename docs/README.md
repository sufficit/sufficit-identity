# Documentation index

This directory is organized by document purpose. `README.md` is reserved for
indexes; every other Markdown file uses `TYPE-SUBJECT.md`, with an uppercase
type prefix and an uppercase kebab-case subject. Completed work is archived in
`activities/` with a `YYYYMMDDHHmm-` timestamp prefix.

## Naming convention

| Prefix | Use |
| --- | --- |
| `ARCHITECTURE-` | Durable boundaries, ownership and technical decisions |
| `DESIGN-` | Product intent, interaction and visual-system rules |
| `PLAN-` | Active work with explicit gates — only pending items |
| `RUNBOOK-` | Ordered operational procedure, validation and rollback |
| `USAGE-` | Configuration and consumer-facing use of an implemented feature |
| `EVALUATION-` | Evaluation instructions or dated assessment |
| `INVESTIGATION-` | Time-bounded evidence, diagnosis and conclusions |
| `RFC-` | Conformance with an IETF RFC, under `rfc/` |
| `SPEC-` | Conformance with a non-IETF specification (OpenID Foundation, W3C, drafts), under `rfc/` |

Dated evaluations that are useful only as historical evidence live under
`archive/evaluations`.

## Specification conformance

[`rfc/README.md`](rfc/README.md) indexes one document per implemented RFC or
specification, with coverage level, implementation origin (OpenIddict,
in-house or mixed) and known gaps. The source of truth is the code: each
claim cites `file:line`.

## Plans (pending work)

[Identity plan index](plans/PLAN-IDENTITY.md) routes the remaining work to twelve
focused plans. Stable A–G section IDs are preserved; each plan records source/test
foundations, remaining scope, dependencies and acceptance evidence. The
[2026-11-06 reconciliation](activities/202611061100-plan-reconciliation-split.md)
accounts for all 105 original items, seven closure criteria and the operational calendar.

## Completed work (activities/)

- [Credential-stuffing incident and the two-factor question](activities/202612051400-credential-stuffing-incident.md)

- [Vault scrollbar revert rollout](activities/202612040350-vault-scrollbar-revert-rollout.md)

- [Management navigation and Vault scrolling in production](activities/202612040339-management-vault-production-rollout.md)

- [Vault document scrolling](activities/202612040330-vault-document-scroll.md)

- [Management navigation with SUI](activities/202612040318-management-sui-navigation.md)

- [Vault API validation answers 400](activities/202612011710-vault-api-validation-400.md) — malformed name, context or oversized value no longer returns 500.
- [Vault expired secret purge](activities/202611301600-vault-expired-secret-purge.md) — expired secrets deleted 90 days after expiration, audited.
- [Fleet N1 telephony client: narrow global grants per customer](activities/202611301700-fleet-n1-narrow-global.md)

- [Global Vault shared components](activities/202611301500-global-vault-shared-components.md) — global secrets reuse the personal list, detail and 2FA reveal.

- [Personal Vault SUI dialog](activities/202611251110-personal-vault-sui-dialog.md) — shared dialog and authenticator field.

- [Personal Vault details panel](activities/202611251057-personal-vault-details-panel.md) — searchable inventory and protected reveal.

- [Personal Vault reveal](activities/202611250956-personal-vault-reveal.md) — authenticator confirmation and a 15-minute browser session grant.

- [Add a scope to an existing OAuth client](activities/202611241232-oauth-client-scope-addition.md) — audited rollout and production verification.

- [Case-sensitive client identifiers in management paths](activities/202611241212-client-id-path-case.md) — production rollout and authenticated verification.

- [Legacy OAuth aliases retired](activities/202611231443-legacy-resource-identifiers.md) — Background and all three Endpoints nodes.

- [November operational review](activities/202611231252-november-operational-review.md) — disabled clients, scope grant auditing and legacy token decryption.

- [Password reset error page deployed](activities/202611231226-password-reset-rollout.md) — production verification on three nodes and in Chrome.

- [Password reset HTTP 400 recovery](activities/202611231150-password-reset-http-400.md) — localized recovery guidance for rejected browser requests.

- [Dependency PR resolution](activities/202611111425-dependency-pr-resolution.md) — six PRs integrated, dependency conflicts resolved and locally validated.

- [Claim confirmation preservation deployed](activities/202611091921-claim-confirmation-deployment.md) — exact release verified healthy on all three production nodes.

- [Preserve confirmation through claim changes](activities/202611091910-claim-confirmation-preservation.md) — pending confirmation links survive provisioning while credentials and browser sessions are revoked.

- [Email confirmation recovery deployed](activities/202611091333-email-confirmation-deployment.md) — all three production nodes verified and public recovery action observed.

- [Email confirmation recovery](activities/202611091328-email-confirmation-recovery.md) — localized token errors and access to resend; incident cause remains unproven.

- [Browser-session repository extraction](activities/202611061246-session-repository-extraction.md) — F4.1 closure: cancellable persistence boundary and real session regressions.

- [Session ticket cancellation propagation](activities/202611061240-session-ticket-cancellation.md) — F4.1 cancellation portion, cache timeout distinction and post-commit tests.

- [Mixed KEK rewrap and DEK rotation race](activities/202611061234-mixed-kek-dek-race.md) — C1.2: both lease orderings, cold decrypt, version and journal invariants.

- [Holder-bound DPoP subject-token exchange](activities/202611061228-dpop-subject-token-exchange.md) — B3.1: wire-token hash, request-local proof handoff and nonce/replay regressions.

- [Production publication completed](activities/202611061222-production-publication.md) — legacy layout migrated atomically; release activated and verified on all three nodes.

- [Publication preflight and prepared artifact](activities/202611061218-publication-preflight.md) — build complete; production activation blocked by legacy directory layout.

- [Client lifecycle vault references](activities/202611061213-client-lifecycle-secret-references.md) — A2.4: rotation/additional credentials, vault authorization and bounded plaintext compatibility.

- [Bounded CSP calibration exception](activities/202611061207-bounded-csp-calibration.md) — D1.1 closure using owner, reason and expiry; legacy boolean cannot bypass expiry.

- [MFA evidence and browser authorization chain](activities/202611061148-mfa-evidence-browser-chain.md) — A4.1/A4.2 closure: verified passkey issuance, normalized evidence, Chromium-to-Management/SCIM and refresh.

- [Session assurance and evidence ownership](activities/202611061129-session-assurance-evidence-ownership.md) — conservative AAL and authenticated same-user renewal evidence.

- [Single-factor MFA refusal](activities/202611061124-single-factor-mfa-refusal.md) — rejects possession-only passkey and other single-method evidence at MFA gates.

- [SCIM shared MFA evidence](activities/202611061120-scim-shared-mfa-evidence.md) — removes the duplicated reader; writer audit remains in A4.1.

- [Shared Management options](activities/202611061115-shared-management-options.md) — STS and Management use one configuration contract (F2.2).

- [Focused plan reconciliation](activities/202611061100-plan-reconciliation-split.md) — reviewed backlog, removed completed/duplicate work and preserved evidence for every item.

- [Profile audit history](activities/202611061049-profile-audit-history.md) — changed profile fields and restricted, paginated history search.

- [Nightly conformance and Dependabot lock files](activities/202611030100-conformance-healthcheck-dependabot-locks.md) — the nightly run failed on a database healthcheck that passed before TCP was open, and Dependabot PRs failed on stale lock files.
- [Password recovery by link](activities/202610071840-password-recovery-link.md) — operators request a reset e-mail to the confirmed address; the account holder sets the password in Identity
- [Delegated device credentials](activities/202610042300-delegated-device-credentials.md) — a trusted client exchanges a fresh user token for another client's refresh token, bound to the device's DPoP key; off by default
- [The secret scan was reporting the secret store](activities/202609202100-secret-scan-false-positive.md) — a finding that fired on every correctly-configured node, found in the production journal
- [SCIM decides each operation on its own terms](activities/202609201900-scim-per-operation.md) — provisioning no longer carries deletion and password reset with it
- [What happens when the breach service does not answer](activities/202609201700-breached-password-fallback.md) — a third failure mode, a range cache, and a 200 that is not a range listing no longer reads as "not breached"
- [CIBA: who may start one, and what happens mid-deploy](activities/202609201500-ciba-initiator-and-rolling-deploy.md) — anonymous and public initiators refused, and a request created by the previous release still honoured
- [acr_values now asks for something](activities/202609201300-acr-values.md) — a relying party can request an assurance level and get the ceremony, with one attempt when the level is unreachable
- [The ceremony moved in front of the token](activities/202609201100-authorize-step-up.md) — a remembered device is challenged at `/authorize` instead of letting relying parties reject the token; plus the claim that was being dropped on renewal
- [Measuring who authorizes from a remembered device](activities/202609200900-remembered-second-factor-measurement.md) — the affected clients come from production, not from reading their source
- [A remembered device operates Management; it does not mint credentials](activities/202609200800-remembered-second-factor.md) — the owner's rule, plus one reading of `amr` and the drift it was hiding
- [SCIM enabled with nobody allowed to use it](activities/202609200600-scim-empty-allow-list.md) — advisory for an enabled, enforcing SCIM with an empty client allow-list
- [Token exchange: a delegation chain now has a bottom](activities/202609200500-delegation-depth.md) — `act` chains bounded at 5 by default; unreadable chains refused instead of throwing
- [JAR and JARM: the code was done, the refusals were not proven](activities/202609200300-jar-jarm-already-built.md) — every request-object refusal asserted on its reason; replay scoped per client, proven with two clients
- [DPoP nonces: the handler was written for a store it was not given](activities/202609200100-dpop-stateless-nonce.md) — concurrent challenges no longer displace each other; stateless nonces agree across replicas through the key ring
- [Protected principals on every mutation that reaches a user](activities/202609192300-protected-principals-everywhere.md) — claims, sessions and authorizations no longer bypass the tier check; and why the plan's tenant machinery was taken back out first
- [Proving a secret came from the right place](activities/202609192100-secret-boundary-provenance.md) — redacted provenance per startup secret, a convention scan for the ones nobody mapped, and a permission check on the files holding them
- [Six settings the production posture check was not looking at](activities/202609191900-posture-check-coverage.md) — legacy grants block startup; permissive CSP sources, one certificate for two purposes, token exchange on by default, optional passkey verification and unmapped claims are reported
- [A passkey now claims only what the ceremony proved](activities/202609191700-passkey-assurance.md) — `amr=mfa` derived from the WebAuthn user-verification flag instead of asserted before the ceremony
- [Account enumeration, legacy grants and a default interface method](activities/202609191500-enumeration-legacy-grants-revoker.md) — sign-in no longer reveals a locked or unconfirmed account to a wrong password; `implicit` refused outright and `password` gated on the deployment; the session revoker's dropped argument
- [Evaluation remediation and god-service decomposition](activities/202608240940-fable-5-evaluation-remediation.md) — vault signature verification, audit retention and volume, administrative rate limiting, refusal-audit rule
- [Identity MCP — Vault and self-service](activities/202608162300-identity-mcp-vault-self-service.md)
- [Authorization, SCIM and secrets plan reconciliation](activities/202608092130-security-plan-reconciliation.md)
- [Activity name and summary normalization](activities/202608092120-activity-documentation-normalization.md)
- [Security plan implementation and closure](activities/202608092110-implementation-plan-closure.md)
- [Production operational gate handoff](activities/202608092105-operational-gate-handoff.md)
- [P2 architectural refactor reconciliation](activities/202608092100-p2-architecture-reconciliation.md)
- [Per-client and per-resource access token format](activities/202608092055-per-client-access-token-format.md)
- [AES-GCM message metrics and budget](activities/202608092052-vault-encryption-budget-metrics.md)
- [Cryptographic model and replay composition](activities/202608092045-crypto-model-replay-composition.md)
- [P1 integrated validation — JAR and mTLS](activities/202608092036-p1-integrated-validation.md)
- [mTLS revocation and verifiable topology](activities/202608092035-mtls-revocation-topology.md)
- [JAR with secure remote `jwks_uri`](activities/202608092022-jar-remote-jwks.md)
- [Vault — named secret authorization](activities/202608092010-vault-secret-namespaces.md)
- [Vault — distributed signing key lifecycle](activities/202608092355-vault-signing-key-lifecycle.md)
- [Vault — secret and consumer isolation](activities/202608092020-vault-secret-context-and-secret-store.md)
- [Vault — production fail-closed boundaries](activities/202608091930-vault-fail-closed-boundaries.md)
- [Sender constraints — DPoP/mTLS exclusivity](activities/202608091925-sender-constraint-exclusivity.md)
- [Client and Request Object invariants](activities/202608091918-pkce-jar-invariants.md)
- [Sensitive policies — secure defaults](activities/202608091911-secure-policy-defaults.md)
- [Production posture — modular contributors](activities/202608091904-production-posture-contributors.md)
- [Security hardening wave 2](activities/202608071330-security-hardening-wave-2.md)
- [Protocol and boundary security fixes](activities/202608071227-protocol-security-remediation.md)
- [Security, session and vault hardening](activities/202608071210-security-hardening.md)
- [Protocol roadmap baseline](activities/202608011800-protocol-roadmap-baseline.md)
- [Legacy cutover — DB/provider gates](activities/202608011820-legacy-cutover-db-provider.md)
- [Pluggable UI — phases 0-1](activities/202608012000-pluggable-ui-phase0-phase1.md)
- [Internal vault — Phase 1](activities/202608081430-vault-phase-1.md)
- [Internal vault — Phases 2/3 foundation](activities/202608081745-vault-phases-2-3-foundation.md)
- [Internal vault — signing provider and JWKS](activities/202608081530-vault-signing-provider-jwks.md)

## Architecture

- [Repository and module architecture](architecture/ARCHITECTURE-REPOSITORY.md)
- [Revogação de tokens e limpeza de registros](architecture/ARCHITECTURE-TOKEN-REVOCATION.md)
- [Distributed snapshot cache architecture](architecture/ARCHITECTURE-DISTRIBUTED-CACHE.md)
- [Single-source UI boundary](architecture/ARCHITECTURE-SINGLE-SOURCE-UI.md)
- [Management authorization boundary](architecture/ARCHITECTURE-MANAGEMENT-AUTHORIZATION.md)
- [Public UI architecture](architecture/ARCHITECTURE-PUBLIC-UI.md)
- [Host profiles: one binary, two planes](architecture/ARCHITECTURE-HOST-PROFILES.md)
- [Client credentials and authentication methods](architecture/ARCHITECTURE-CLIENT-AUTHENTICATION-CREDENTIALS.md)
- [Session validity: from polling to notification](architecture/ARCHITECTURE-SESSION-VALIDITY.md)
- [Native return URIs](architecture/ARCHITECTURE-NATIVE-RETURN-URIS.md)
- [Integration OAuth broker](architecture/ARCHITECTURE-INTEGRATION-OAUTH-BROKER.md)

## Design

- [Product definition](design/DESIGN-PRODUCT.md)
- [Visual and interaction system](design/DESIGN-SYSTEM.md)
- [Management product definition](design/DESIGN-MANAGEMENT-PRODUCT.md)
- [Management visual contract](design/DESIGN-MANAGEMENT-UI.md)
- [Audience management surface](design/DESIGN-AUDIENCES.md)

## Usage

- [Administrative profile audit history](management/USAGE-AUDIT-HISTORY.md) — changed fields, restricted search and cursor pagination.

- [Audience management](management/USAGE-AUDIENCES.md) — inventory, scope bindings, permissions and audit.

- [Opening and closing the Device Flow in a popup](design/DESIGN-DEVICE-FLOW-POPUP.md) — launcher for native clients, messaging and browser limits.

- [Browser, API and Playwright classification](networking/USAGE-BROWSER-API-CLASSIFICATION.md) — HTML/JSON presentation rules, limits and reuse.

- [Rate limiting by operation and browser errors](networking/USAGE-RATE-LIMITING.md)

- [Managed client credentials](usage/USAGE-MANAGED-CLIENT-CREDENTIALS.md) — validade, rotação e emissão de tokens de aplicação
- [Privileged client scopes and vault secret references](usage/USAGE-CLIENT-SCOPE-GRANTS.md) — quem pode conceder escopo privilegiado e `secretReference` no cadastro de aplicações
- [Client protocol endpoints](usage/USAGE-CLIENT-PROTOCOL-ENDPOINTS.md) — grant or revoke token introspection and revocation for one client.

- [Embedded public and Management UIs](usage/USAGE-EMBEDDED-UI.md)
- [Identity MCP — Vault and self-service](usage/USAGE-IDENTITY-MCP.md)
- [SCIM 2.0](usage/USAGE-SCIM.md)
- [Personal tokens: scope and authorization](usage/USAGE-PERSONAL-TOKENS.md)
- [System users](usage/USAGE-SYSTEM-USERS.md) — ordinary users without e-mail, password, external login or passkey
- [Context-restricted tokens](usage/USAGE-CONTEXT-RESTRICTED-TOKENS.md) — `entitlement_context` narrows a token to one context
- [Impersonation](usage/USAGE-IMPERSONATION.md) — staff obtain a short-lived token as a person (token exchange with `impersonated_subject`), audited, never for privileged accounts
- [Administrative password recovery by e-mail](management/USAGE-PASSWORD-RECOVERY.md)
- [Database migration assets](migration/README.md)

## Operations

- [First-party user scopes](runbooks/RUNBOOK-FIRST-PARTY-USER-SCOPES.md) — administrator-approved scope mappings and rollout checks.

- [Deployment configuration](runbooks/RUNBOOK-DEPLOYMENT.md)
- [Distributed cache and snapshot](runbooks/RUNBOOK-DISTRIBUTED-CACHE.md)
- [Production evidence and release gates](runbooks/RUNBOOK-PRODUCTION-EVIDENCE.md)
- [Account lockout notice](runbooks/RUNBOOK-LOCKOUT-NOTICE.md) — who typed the wrong password, store reviewer accounts and safe password rotation.
- [Database connection resilience and monitoring](runbooks/RUNBOOK-DATABASE-CONNECTION-RESILIENCE.md)
- [Token certificates (signing & encryption)](runbooks/RUNBOOK-CERTIFICATES.md) — generation, deployment, rotation and troubleshooting of token certificates (signing/encryption/KEK). **CRITICAL**: the .NET 10.0.10 runtime in production rejects PFX files generated by OpenSSL/SDK — see runbook.
- [CSP calibration](runbooks/RUNBOOK-CSP-CALIBRATION.md)
- [Confirmed-email rollout](runbooks/RUNBOOK-CONFIRMED-EMAIL.md)
- [Internal vault](runbooks/RUNBOOK-VAULT.md)
- [Cluster rolling deployment](runbooks/RUNBOOK-CLUSTER-ROLLING-DEPLOY.md)
- [mTLS activation on a dedicated port](runbooks/RUNBOOK-MTLS-NODE-A.md)
- [FAPI 2.0, JARM and Shared Signals rollout](runbooks/RUNBOOK-FAPI-SHARED-SIGNALS.md)
- [Administrative authenticator recovery](runbooks/RUNBOOK-ADMIN-MFA-RECOVERY.md)
- [Application usage metrics](operations/USAGE-APPLICATION-METRICS.md) — successful and rejected OAuth/OIDC operations per `client_id`
- [Authorized scope for external security testing](security/RUNBOOK-STRIX-IDENTITY-SCOPE.md)

## Evaluations

- [Evaluation prompt](evaluations/EVALUATION-PROMPT.md)
- [Shared UI library adoption](frontend/EVALUATION-SUI-ADOPTION.md)

An evaluation describes the repository at a point in time. Findings that still
require work must be copied into the relevant active plan; an archived evaluation
must never silently become the current roadmap.

## Shared patterns

- [Runtime snapshots](architecture/ARCHITECTURE-RUNTIME-SNAPSHOTS.md) — reference to the Sufficit contract and differences from the current implementation.

- [Limpeza centralizada de tokens e alerta de atraso](operations/RUNBOOK-TOKEN-PRUNING.md)

Entrega verificada: [edição do grant de usuários de sistema](activities/202610291300-system-enrollment-client-edit.md).

- [Access token format by audience](activities/202611231310-device-token-format.md)
