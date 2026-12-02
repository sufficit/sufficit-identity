using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;
using Sufficit.Identity.Core.Entities;

namespace Sufficit.Identity.STS.Grants;

/// <summary>
/// Shared building blocks for every token-endpoint grant (A2, eval
/// 2026-08-14): principal construction from current user state, scope and
/// resource resolution, claim destinations, and DPoP binding. Previously
/// private members of <c>AuthorizationController</c> — moved verbatim so each
/// <see cref="ITokenGrantHandler"/> composes the same pipeline, and future
/// grants (RFC 7523 assertions, CIMD) plug in without touching the controller.
/// </summary>
public sealed class GrantOperations(
    UserManager<ApplicationUser> userManager,
    SignInManager<ApplicationUser> signInManager,
    IOpenIddictApplicationManager applicationManager,
    IOpenIddictScopeManager scopeManager,
    IApplicationClaimDestinationPolicy applicationClaimPolicy,
    IAuthenticationContextProjector authenticationContextProjector,
    IAuthenticationContextClassMapper authenticationContextClasses,
    ScopeEntitlementProvisioner scopeEntitlementProvisioner,
    McpScopeGrantPolicy mcpScopeGrantPolicy,
    FirstPartyUserScopePolicy firstPartyUserScopes,
    IConfiguration configuration)
{
    internal const string SessionIdClaimType =
        OidcSessionClaimsPrincipalFactory.SessionIdClaimType;

    // `address` is an OIDC structured claim. Legacy user claims may use the
    // same name for arbitrary text, so preserve those values under a
    // product-private namespace instead of asking the Identity service to
    // understand domain-specific address data.
    internal const string LegacyAddressClaimType = "urn:identity:claim:address";

    internal const string ActClaimType = "act";

    /// <summary>
    /// RFC 8693 §4.4: names the party allowed to act for the token's subject.
    /// Persisted on a user, it reaches access tokens so a later exchange can
    /// enforce it.
    /// </summary>
    internal const string MayActClaimType = "may_act";

    public UserManager<ApplicationUser> UserManager => userManager;

    public IAuthenticationContextClassMapper AuthenticationContextClasses =>
        authenticationContextClasses;
    public SignInManager<ApplicationUser> SignInManager => signInManager;
    public IOpenIddictApplicationManager ApplicationManager => applicationManager;
    public IOpenIddictScopeManager ScopeManager => scopeManager;
    public IApplicationClaimDestinationPolicy ApplicationClaimPolicy => applicationClaimPolicy;

    public Task<IdentityResult> ProvisionScopeEntitlementsAsync(
        ApplicationUser user,
        IEnumerable<string> approvedScopes,
        CancellationToken cancellationToken = default) =>
        scopeEntitlementProvisioner.ProvisionAsync(
            user,
            approvedScopes,
            cancellationToken);

    public ValueTask<ImmutableArray<string>> ResolveFirstPartyUserScopesAsync(
        string? clientId, IEnumerable<string> grantedScopes, CancellationToken ct = default) =>
        firstPartyUserScopes.ResolveAsync(clientId,
            mcpScopeGrantPolicy.Resolve(clientId, grantedScopes), ct);

    public TokenExchangeOptions TokenExchangeOptions { get; } =
        configuration.GetSection("Sufficit:Identity:TokenExchange")
            .Get<TokenExchangeOptions>() ?? new TokenExchangeOptions();

    /// <summary>
    /// Attaches the DPoP confirmation handoff claim (<c>sufficit_private_dpop_jkt</c>)
    /// when the request carried a valid DPoP proof (RFC 9449 §7.2). OpenIddict
    /// strips inherited <c>cnf</c> claims while preparing token principals, so the
    /// thumbprint travels in a non-emitted marker and the custom ProcessSignIn
    /// handler attaches <c>cnf</c> after that preparation stage. No-op when the
    /// proof was absent/invalid (and not required).
    /// </summary>
    public static void ApplyDpopBinding(
        ClaimsIdentity identity,
        Dpop.DpopProof? proof)
    {
        if (proof is null) return;
        identity.SetClaim(
            Dpop.DpopProofValidator.BindingThumbprintClaimType,
            proof.KeyThumbprint);
    }

    public static bool HasMatchingDpopBinding(
        ClaimsPrincipal principal,
        Dpop.DpopProof? proof)
    {
        var boundThumbprint = principal.GetClaim(
            Dpop.DpopProofValidator.BindingThumbprintClaimType);
        if (string.IsNullOrEmpty(boundThumbprint)) return true;
        if (proof is null) return false;
        return string.Equals(
            boundThumbprint,
            proof.KeyThumbprint,
            StringComparison.Ordinal);
    }

    /// <summary>
    /// Best-effort extraction of the <c>nonce</c> claim from a DPoP proof
    /// header, without full validation. The value is accepted only after the
    /// partition-bound nonce protector and full proof validator approve it.
    /// </summary>
    public static string? ExtractNonceFromHeader(string? dpopHeader)
    {
        if (string.IsNullOrWhiteSpace(dpopHeader)) return null;
        try
        {
            var jwt = new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(dpopHeader);
            return jwt.TryGetPayloadValue("nonce", out string nonce) ? nonce : null;
        }
        catch
        {
            return null;
        }
    }

    public static ClaimsPrincipal CreateAuthenticationContextPrincipal(
        IReadOnlyCollection<string> methods,
        string authenticationContextClass)
    {
        var identity = new ClaimsIdentity();
        identity.AddClaims(methods.Select(method => new Claim(
            AuthenticationContextProjector.AuthenticationMethodClaimType,
            method)));
        identity.AddClaim(new Claim(
            AuthenticationContextProjector.AuthenticationContextClassClaimType,
            authenticationContextClass));
        identity.AddClaim(new Claim(
            AuthenticationContextProjector.AuthenticationTimeClaimType,
            DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(
                System.Globalization.CultureInfo.InvariantCulture)));
        return new ClaimsPrincipal(identity);
    }

    public async Task<ClaimsIdentity> BuildIdentityAsync(
        ApplicationUser user,
        ClaimsPrincipal? authenticationContext = null,
        ClaimsPrincipal? hostPrincipal = null)
    {
        var identity = new ClaimsIdentity(
            authenticationType: Microsoft.IdentityModel.Tokens.TokenValidationParameters.DefaultAuthenticationType,
            nameType: Claims.Name,
            roleType: Claims.Role);

        identity.SetClaim(Claims.Subject, await userManager.GetUserIdAsync(user))
                .SetClaim(Claims.Email, await userManager.GetEmailAsync(user))
                .SetClaim(Claims.Name, await userManager.GetUserNameAsync(user))
                .SetClaim(Claims.PreferredUsername, await userManager.GetUserNameAsync(user))
                .SetClaims(Claims.Role, [.. await userManager.GetRolesAsync(user)]);

        var sessionId = hostPrincipal?.GetClaim(SessionIdClaimType);
        if (!string.IsNullOrWhiteSpace(sessionId))
        {
            identity.SetClaim(SessionIdClaimType, sessionId);
        }

        authenticationContextProjector.Project(
            authenticationContext ?? hostPrincipal ?? new ClaimsPrincipal(),
            identity);

        // Project persisted claims (AspNetUserClaims — e.g. `directive`,
        // required by downstream APIs for authorization) onto the token.
        // Without this, the 5000+ claims stored against users never reach
        // any token.
        await AddPersistedClaimsAsync(identity, user);

        return identity;
    }

    /// <summary>
    /// Builds the identity of a client acting as itself: subject, display
    /// name and the entitlements from its registration. Shared by the
    /// client_credentials grant and token exchange with a client subject.
    /// </summary>
    public async Task<ClaimsIdentity> BuildClientIdentityAsync(
        object application,
        string fallbackClientId)
    {
        var identity = new ClaimsIdentity(
            authenticationType: Microsoft.IdentityModel.Tokens.TokenValidationParameters.DefaultAuthenticationType,
            nameType: Claims.Name,
            roleType: Claims.Role);

        identity.SetClaim(Claims.Subject,
            await ApplicationManager.GetClientIdAsync(application) as string
                ?? fallbackClientId);
        identity.SetClaim(Claims.Name,
            await ApplicationManager.GetDisplayNameAsync(application) as string
                ?? fallbackClientId);

        // Entitlements from the client registration: the only way a machine
        // account receives a grant per INSTANCE (which context) and not only
        // per category (which role). Without this the token carries sub, name
        // and scopes, and nothing the service on the other side can decide on.
        foreach (var entitlement in ClientEntitlements.Read(
            await ApplicationManager.GetPropertiesAsync(application)))
        {
            identity.AddClaim(ClientEntitlements.ClaimType, entitlement);
        }

        return identity;
    }

    /// <summary>
    /// Sends client entitlement claims to the access token only. Call after
    /// <c>SetDestinations</c>, and only for a client identity: the same claim
    /// type exists in user tokens, where the claim-to-scope map decides its
    /// destination and it may reach the id_token; stamping by type inside
    /// <see cref="GetDestinations"/> would hijack that path. A client identity
    /// has no id_token: an entitlement is an authorization claim (RFC 9068
    /// §2.2.3.1), and the resource server is the one that decides with it.
    /// </summary>
    public static void RestrictEntitlementsToAccessToken(ClaimsIdentity identity)
    {
        foreach (var claim in identity.Claims.Where(claim =>
            claim.Type is ClientEntitlements.ClaimType
                or ClientEntitlements.LegacyClaimType))
        {
            claim.SetDestinations(Destinations.AccessToken);
        }
    }

    /// <summary>
    /// Claim types already derived from ASP.NET Core Identity in
    /// <see cref="BuildIdentityAsync"/>. Persisted claims of these types are
    /// skipped when re-projecting the user's stored claims, and the OIDC
    /// <c>address</c> claim is remapped to Sufficit's private namespace
    /// because OpenIddict requires the standard name to contain a structured
    /// JSON object.
    /// </summary>
    private static readonly HashSet<string> ReservedClaimTypes = new(StringComparer.Ordinal)
    {
        Claims.Subject,
        Claims.Email,
        Claims.Name,
        Claims.PreferredUsername,
        Claims.Role,
        "amr", "acr", "aal", "auth_time", SessionIdClaimType,
        Sufficit.Identity.Application.Security.MfaEvidencePolicy.RememberedSecondFactorClaimType
    };

    /// <summary>
    /// Copies the user's persisted claims (AspNetUserClaims) onto the identity,
    /// skipping reserved types and exact duplicates, preserving multiple
    /// distinct values per type.
    /// </summary>
    public async Task AddPersistedClaimsAsync(ClaimsIdentity identity, ApplicationUser user)
    {
        var existing = new HashSet<(string Type, string Value)>(
            identity.Claims.Select(claim => (claim.Type, claim.Value)));

        foreach (var claim in await userManager.GetClaimsAsync(user))
        {
            if (claim.Type == Claims.Address)
            {
                var remapped = new Claim(
                    LegacyAddressClaimType,
                    claim.Value,
                    ClaimValueTypes.String,
                    claim.Issuer);

                if (existing.Add((remapped.Type, remapped.Value)))
                {
                    identity.AddClaim(remapped);
                }

                continue;
            }

            if (claim.Type == MayActClaimType)
            {
                // OpenIddict requires may_act to be a JSON object claim. A
                // malformed persisted value is dropped rather than failing
                // every sign-in of the user.
                if (TryParseJsonObject(claim.Value, out var mayAct)
                    && existing.Add((claim.Type, claim.Value)))
                {
                    identity.SetClaim(MayActClaimType, mayAct);
                }

                continue;
            }

            if (ReservedClaimTypes.Contains(claim.Type) || !existing.Add((claim.Type, claim.Value)))
            {
                continue;
            }

            identity.AddClaim(claim);
        }
    }

    private static bool TryParseJsonObject(string value, out System.Text.Json.JsonElement element)
    {
        try
        {
            element = System.Text.Json.JsonSerializer.Deserialize<System.Text.Json.JsonElement>(value);
            return element.ValueKind == System.Text.Json.JsonValueKind.Object;
        }
        catch (System.Text.Json.JsonException)
        {
            element = default;
            return false;
        }
    }

    /// <summary>
    /// Resolves the resource/audience set for an issued token: the UNION of
    /// (a) resources derived from the granted scopes and (b) any
    /// <c>resource</c> indicators the client explicitly requested (RFC 8707).
    /// OpenIddict validates the requested resource against the client's
    /// <c>oi_rprm</c> permission BEFORE this runs.
    /// </summary>
    public async Task<List<string>> ResolveResourcesAsync(
        ClaimsIdentity identity,
        OpenIddictRequest? request)
    {
        var resources = new List<string>();
        await foreach (var resource in scopeManager.ListResourcesAsync(identity.GetScopes()))
        {
            resources.Add(resource);
        }
        if (request is not null)
        {
            foreach (var resource in request.GetResources())
            {
                if (!resources.Contains(resource, StringComparer.Ordinal))
                {
                    resources.Add(resource);
                }
            }
        }
        return resources;
    }

    /// <summary>
    /// Gates which token(s) each claim reaches: name/email/role are bound to
    /// their matching scope for BOTH tokens; authentication-context claims
    /// travel to both; sid is ID-token-only; DPoP confirmation is
    /// access-token-only; custom persisted claims follow the config-driven
    /// <see cref="IApplicationClaimDestinationPolicy"/>.
    /// </summary>
    /// <summary>
    /// Sets every claim's destinations. Server-resolved entitlements are
    /// removed first: they are never released in a token, and OpenIddict keeps
    /// destinations per claim type, so leaving them destination-less beside
    /// released claims of the same type ("entitlements") fails the sign-in
    /// with "Conflicting destinations". The resource server reads them from
    /// userinfo, which resolves them from the store, not from the principal.
    /// </summary>
    public void ApplyDestinations(ClaimsIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        foreach (var claim in identity.Claims
                     .Where(applicationClaimPolicy.IsServerResolved)
                     .ToArray())
        {
            identity.TryRemoveClaim(claim);
        }

        identity.SetDestinations(GetDestinations);
    }

    public IEnumerable<string> GetDestinations(Claim claim)
    {
        switch (claim.Type)
        {
            case Claims.Name:
            case Claims.PreferredUsername:
                if (claim.Subject!.HasScope(Scopes.Profile))
                {
                    yield return Destinations.AccessToken;
                    yield return Destinations.IdentityToken;
                }
                yield break;

            case Claims.Email:
                if (claim.Subject!.HasScope(Scopes.Email))
                {
                    yield return Destinations.AccessToken;
                    yield return Destinations.IdentityToken;
                }
                yield break;

            case Claims.Role:
                if (claim.Subject!.HasScope(Scopes.Roles))
                {
                    yield return Destinations.AccessToken;
                    yield return Destinations.IdentityToken;
                }
                yield break;

            case AuthenticationContextProjector.AuthenticationMethodClaimType:
            case AuthenticationContextProjector.AuthenticationContextClassClaimType:
            case AuthenticationContextProjector.AuthenticationTimeClaimType:
                yield return Destinations.AccessToken;
                yield return Destinations.IdentityToken;
                yield break;

            case ActClaimType:
                // RFC 8693 §4.1: resource servers must see who acts for the
                // subject. Explicit, so a deployment that withholds unmapped
                // claims (IncludeUnmappedClaimsInAccessTokens=false) keeps it.
                yield return Destinations.AccessToken;
                yield break;

            case SessionIdClaimType:
                // OIDC Front-/Back-Channel Logout session correlation. sid is
                // an ID Token claim; it is not needed by resource servers.
                yield return Destinations.IdentityToken;
                yield break;

            case "AspNet.Identity.SecurityStamp":
                yield break;

            case Dpop.DpopProofValidator.ConfirmationClaimType:
                // DPoP confirmation (RFC 9449 §7.2): route to the access
                // token only — resource servers validate it; the id_token is
                // for the client and must not carry the sender-binding
                // thumbprint.
                yield return Destinations.AccessToken;
                yield break;

            case MayActClaimType:
                // Read by the token exchange of a resource server or of this
                // server; the client has no use for it in the id_token.
                yield return Destinations.AccessToken;
                yield break;

            case Dpop.DpopProofValidator.BindingThumbprintClaimType:
                // Internal handoff consumed by AttachDpopConfirmation after
                // OpenIddict prepares the concrete token principals.
                yield break;

            case DelegatedCredential.ExpiresAtClaimType:
                // Delegated-credential bookkeeping: lives in the refresh
                // token (which keeps every claim) and nowhere else.
                yield break;

            case DelegatedCredential.LabelClaimType:
                // Tells this server's own APIs which delegate is calling, so
                // the delegates of one person can be kept apart (the personal
                // Vault partitions). Never in the id_token: it identifies a
                // credential, not the person.
                yield return Destinations.AccessToken;
                yield break;

            default:
                // Custom persisted claims (AspNetUserClaims): the
                // config-driven claim-to-scope map decides (eval #10).
                foreach (var destination in applicationClaimPolicy.GetDestinations(
                             claim, includeIdentityToken: true))
                    yield return destination;
                break;
        }
    }

    /// <summary>
    /// Materializes an <see cref="IAsyncEnumerable{T}"/> into a list (the
    /// OpenIddict managers expose results as async streams).
    /// </summary>
    public static async Task<List<T>> ToListAsync<T>(IAsyncEnumerable<T> source)
    {
        var list = new List<T>();
        await foreach (var item in source)
        {
            list.Add(item);
        }
        return list;
    }

    private static readonly Meter Meter = new(
        "Sufficit.Identity.Security",
        "1.0.0");

    /// <summary>
    /// One record per grant that authorized issuance, the counterpart of
    /// <c>identity.security.privileged_tokens.minted</c> (B1). They are
    /// deliberately separate instruments: a privileged mint records a token
    /// that exists, while a grant records the decision OpenIddict then turns
    /// into a token set. Tagged with the grant type only — subject, client
    /// and token identifiers would make it unbounded.
    /// </summary>
    private static readonly Counter<long> Issued = Meter.CreateCounter<long>(
        "identity.security.grant_tokens.issued");

    /// <summary>
    /// The last steps of every grant: claim destinations, the issuance
    /// record, and the sign-in result OpenIddict turns into tokens (B1).
    /// Kept together because a grant that signs in without destinations
    /// releases no claim to any token and mints an empty one — going through
    /// here is what makes that unrepresentable.
    /// </summary>
    /// <param name="adjustDestinations">
    /// Applied after the destination policy, for what the policy must not
    /// decide by claim type: client entitlements reach the access token only
    /// in a client identity, while the same claim type may reach the id_token
    /// in a user one.
    /// </param>
    public Microsoft.AspNetCore.Mvc.SignInResult SignIn(
        ClaimsIdentity identity,
        OpenIddictRequest request,
        Action<ClaimsIdentity>? adjustDestinations = null)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(request);

        ApplyDestinations(identity);
        adjustDestinations?.Invoke(identity);

        Issued.Add(1,
            new KeyValuePair<string, object?>(
                "grant_type", request.GrantType ?? "unknown"));

        return new Microsoft.AspNetCore.Mvc.SignInResult(
            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
            new ClaimsPrincipal(identity));
    }
}
