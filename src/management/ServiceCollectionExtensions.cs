using System.Reflection;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ApplicationParts;
using Microsoft.AspNetCore.Mvc.ApplicationModels;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;
using Sufficit.Identity.Application.Branding;
using Sufficit.Identity.Application.Security;
using Sufficit.Identity.Core.Branding;
using Sufficit.Identity.Core.Services;
using Sufficit.Identity.Management.Audit;
using Sufficit.Identity.Management.Authorizations;
using Sufficit.Identity.Management.Authorization;
using Sufficit.Identity.Management.Branding;
using Sufficit.Identity.Management.Claims;
using Sufficit.Identity.Management.Clients;
using Sufficit.Identity.Management.Controllers;
using Sufficit.Identity.Management.Database;
using Sufficit.Identity.Management.Overview;
using Sufficit.Identity.Management.Metrics;
using Sufficit.Identity.Management.Mcp;
using Sufficit.Identity.Management.OperatorTokens;
using Sufficit.Identity.Core.Metrics;
using Sufficit.Identity.Management.Provisioning;
using Sufficit.Identity.Management.Scopes;
using Sufficit.Identity.Management.Sessions;
using Sufficit.Identity.Management.Users;
using Sufficit.Identity.Management.Vault;

namespace Sufficit.Identity.Management;

/// <summary>
/// DI extensions for the optional management REST API.
/// Use <see cref="AddSufficitIdentityManagement"/> to register the management
/// controllers, then <see cref="UseSufficitIdentityManagementEndpoints"/> in the
/// pipeline to map their routes. Both are opt-in.
///
/// Configuration section: <c>Sufficit:Identity:Management</c>
///   - Enabled: bool (default false) — informational only; the host decides
///     whether to call this method. Provided for documentation/discovery.
///   - RoutePrefix: string (default "api")
///   - RequireAuthorization: bool (default true)
///   - RequiredScope: string (default "identity.management")
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers the management API controllers and (optionally) the authorization
    /// policy that gates them. The host must also call
    /// <see cref="UseSufficitIdentityManagementEndpoints"/> in its pipeline.
    /// </summary>
    public static IServiceCollection AddSufficitIdentityManagement(
        this IServiceCollection services,
        IConfiguration configuration,
        string configurationSection = "Sufficit:Identity:Management")
    {
        var options = configuration
            .GetSection(configurationSection)
            .Get<ManagementOptions>() ?? new ManagementOptions();
        var configurationRoot = configuration.GetSection(configurationSection);
        var mcpRequiredScope = configuration[
                "Sufficit:Identity:Mcp:RequiredScope"]?.Trim()
            ?? McpResourceMetadataChallenge.DefaultRequiredScope;
        if (string.IsNullOrWhiteSpace(mcpRequiredScope))
        {
            throw new InvalidOperationException(
                "Sufficit:Identity:Mcp:RequiredScope must not be empty.");
        }

        // F-4 (eval 2026-08-14): RequireAuthorization=false turns the entire
        // management surface — directory, clients, vault metadata, provisioning
        // — into an anonymous API. Outside Development this is now rejected at
        // composition time instead of remaining a working switch that only the
        // production posture check would report after startup. The posture
        // finding (management-authorization-disabled) stays registered as a
        // second layer for hosts that compose the policy by other means.
        // The environment prefers the configuration value (tests inject it)
        // and falls back to the raw variable because this DI extension has no
        // IHostEnvironment — the same pattern the vault extension uses.
        ValidateManagementAuthorizationMode(
            options,
            configuration["ASPNETCORE_ENVIRONMENT"]
                ?? Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT"));

        services.AddOptions<ManagementOptions>()
            .Bind(configurationRoot);
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IProductionPostureContributor,
                ManagementProductionPostureContributor>());
        services.Replace(ServiceDescriptor.Singleton<IReservedScopePolicy>(
            new ReservedScopePolicy(options.ReservedApiScopes
                .Concat(RetiredIdentityScopes.Names))));
        services.TryAddSingleton<IClientScopeGrantPolicy,
            ClientScopeGrantPolicy>();
        services.TryAddSingleton<IClientDefinitionValidator,
            ClientDefinitionValidator>();
        // Composition fails on a privileged scope mapped to a capability
        // outside the catalog. The STS registers the same decision first from
        // the same section; this covers a host that composes Management alone.
        options.ClientScopeGrants.ResolvePrivilegedScopes();
        services.TryAddSingleton<IClientScopeGrantAuthorization>(provider =>
            new ClientScopeGrantAuthorization(
                provider.GetRequiredService<IReservedScopePolicy>(),
                options.ClientScopeGrants));
        services.TryAddSingleton<IIdentityRuntimeCapabilityCatalog,
            DisabledIdentityRuntimeCapabilityCatalog>();

        // Register the controllers in this assembly.
        var routePrefix = NormalizeRoutePrefix(options.RoutePrefix);
        services.AddControllers(mvc =>
            {
                mvc.Filters.Add<ManagementExceptionFilter>();
                mvc.Conventions.Add(
                    new ManagementRoutePrefixConvention(routePrefix));
            })
            .PartManager.ApplicationParts.Add(new AssemblyPart(Assembly.GetExecutingAssembly()));

        services.TryAddScoped<OpenIddictManifestProvisioner>();
        services.TryAddScoped<IProvisioningManagementService,
            ProvisioningManagementService>();
        services.TryAddScoped<IProvisioningTokenManagementService,
            ProvisioningTokenManagementService>();
        services.TryAddScoped<IProvisioningTokenIssuer,
            ProvisioningTokenIssuer>();
        services.TryAddScoped<Registration.IDcrInitialAccessTokenManagementService,
            Registration.DcrInitialAccessTokenManagementService>();
        services.TryAddScoped<SystemUsers.ISystemUserManagementService,
            SystemUsers.SystemUserManagementService>();
        services.TryAddScoped<IOperatorTokenManagementService,
            OperatorTokenManagementService>();
        // System users get management capabilities from their roles, read at
        // check time; everyone else passes through unchanged. See
        // SystemUserEntitlementResolver.
        services.TryAddScoped<ScopeAndRoleManagementEntitlementResolver>();
        services.TryAddSingleton<Sufficit.Identity.Core.Services.SystemUserStore>();
        services.TryAddScoped<IManagementEntitlementResolver>(provider =>
            new SystemUserEntitlementResolver(
                provider.GetRequiredService<ScopeAndRoleManagementEntitlementResolver>(),
                provider.GetRequiredService<Sufficit.Identity.Core.Services.SystemUserStore>(),
                provider.GetRequiredService<Microsoft.AspNetCore.Identity.UserManager<Sufficit.Identity.Core.Entities.ApplicationUser>>(),
                provider.GetRequiredService<Microsoft.Extensions.Options.IOptions<ManagementOptions>>()));
        services.TryAddScoped<IManagementAccessPolicyProvider,
            ConfigurationManagementAccessPolicyProvider>();
        services.TryAddScoped<IProtectedPrincipalAccessPolicy,
            ConfigurationProtectedPrincipalAccessPolicy>();
        services.TryAddScoped<IManagementObjectAccessPolicy,
            ConfigurationManagementObjectAccessPolicy>();
        services.TryAddScoped<IManagementAuthorizationEvaluator,
            CapabilityManagementAuthorizationEvaluator>();
        services.TryAddSingleton<ManagementAuthorizationMiddlewareResultHandler>();
        // Replace, not TryAdd: AddSufficitIdentitySTS runs first and its
        // AddAuthorization already registered the framework handler, so a
        // TryAdd here would silently lose and neither the management problem
        // details nor the MCP discovery pointer would ever be emitted.
        services.Replace(
            ServiceDescriptor.Singleton<IAuthorizationMiddlewareResultHandler>(
                provider => provider.GetRequiredService<
                    ManagementAuthorizationMiddlewareResultHandler>()));
        services.TryAddScoped<IManagementAuditService, ManagementAuditService>();
        services.TryAddScoped<Sufficit.Identity.Management.Networking.ITrustedProxyManagementService, Sufficit.Identity.Management.Networking.TrustedProxyManagementService>();
        // The audit table is append-only and had no retention; this prunes
        // it past ManagementOptions.AuditRetentionDays.
        services.AddHostedService<ManagementAuditRetentionWorker>();
        // Abandoned registrations (UnconfirmedAccountPurgeDays; 0 = off).
        services.AddHostedService<Users.UnconfirmedAccountPurgeWorker>();
        // Expired Vault secrets past VaultExpiredSecretPurgeDays (0 = off).
        services.AddHostedService<Vault.ExpiredVaultSecretPurgeWorker>();
        // Shared authorization+denial-audit boundary (see
        // ManagementOperationGuard for why the audit choice stays explicit).
        services.AddMemoryCache();
        services.TryAddScoped<ManagementOperationGuard>();
        services.TryAddScoped<ManagementOperationExecutor>();
        // A standalone management host needs the same policy as the combined STS host.
        services.TryAddSingleton((configuration.GetSection(ClientCredentialOptions.ConfigurationSection)
            .Get<ClientCredentialOptions>() ?? new ClientCredentialOptions()).Validated());
        services.TryAddScoped<ClientCredentialRegistry>();
        services.TryAddScoped<IClientManagementService, ClientManagementService>();
        services.TryAddScoped<IClientScopeManagementService, ClientManagementService>();
        services.TryAddScoped<IClientProtocolEndpointManagementService, ClientManagementService>();
        services.TryAddScoped<IManagementClientSecretReferenceResolver,
            VaultClientSecretReferenceResolver>();
        services.TryAddScoped<PlaintextClientSecretAdapter>();
        services.TryAddScoped<IClientConfigurationDraftService,
            ClientConfigurationDraftService>();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddScoped<IClaimManagementService, ClaimManagementService>();
        services.TryAddScoped<IScopeManagementService, ScopeManagementService>();
        services.TryAddScoped<ISessionManagementService,
            SessionManagementService>();
        services.TryAddScoped<IAuthorizationManagementService,
            AuthorizationManagementService>();
        services.TryAddScoped<IBrandingManagementService,
            BrandingManagementService>();
        services.TryAddScoped<IUserManagementService, UserManagementService>();
        services.TryAddScoped<IManagementOverviewService,
            ManagementOverviewService>();
        services.TryAddScoped<Maintenance.ITokenMaintenanceManagementService, Maintenance.TokenMaintenanceManagementService>();
        services.TryAddScoped<IDatabaseMonitoringService,
            DatabaseMonitoringService>();
        services.TryAddScoped<IMetricsManagementService,
            MetricsManagementService>();
        services.TryAddScoped<IVaultSecretsManagementService,
            VaultSecretsManagementService>();
        services.TryAddScoped<IUserVaultManagementService,
            UserVaultManagementService>();
        services.TryAddSingleton<McpSessionManager>();
        services.AddHttpContextAccessor();
        services.TryAddScoped<VaultMcpTools>();
        services.TryAddScoped<SelfServiceMcpTools>();
        services.TryAddScoped<ManagementTokenMcpTools>();
        services.AddHttpClient(UserTokenMcpTools.HttpClientName);
        services.TryAddScoped<UserTokenMcpTools>();
        services.TryAddScoped<IdentityMcpToolRegistry>();
        services.TryAddSingleton<IdentityMetricsRuntimeState>();
        services.TryAddSingleton<IBrandingThemeProvider,
            BrandingThemeProvider>();
        services.TryAddSingleton<IUserAvatarUrlResolver,
            UserAvatarUrlResolver>();
        services.TryAddSingleton<IClientCredentialSecretHasher,
            ClientCredentialSecretHasher>();
        services.TryAddSingleton<IClientSecretResolver, MissingClientSecretResolver>();

        // The named policy is always registered because controllers reference
        // it unconditionally. The RequireAuthorization=false branch below is
        // reachable only in Development — the guard at the top of this method
        // rejects the setting everywhere else — and exists so a Development
        // host never faces an unresolvable-policy 500.
        services.AddAuthorization(builder =>
        {
            builder.AddPolicy("sufficit-identity-management", policy =>
            {
                if (options.RequireAuthorization)
                {
                    policy.AuthenticationSchemes.Add(
                        OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
                    policy.RequireAuthenticatedUser();
                    policy.Requirements.Add(new ScopeRequirement(options.RequiredScope));
                    if (options.RequireMfa)
                    {
                        policy.Requirements.Add(new MfaRequirement());
                    }

                }
                else
                {
                    policy.RequireAssertion(_ => true);
                }
            });
            builder.AddPolicy("sufficit-identity-mcp", policy =>
            {
                policy.AuthenticationSchemes.Add(
                    OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
                policy.RequireAuthenticatedUser();
                policy.Requirements.Add(new ScopeRequirement(mcpRequiredScope));
            });
            // The shared Vault HTTP API (named secrets per context): the management scope, or the narrow
            // Vault scope when the caller is a system user. A system user reaches the Vault without the
            // whole administrative surface (least privilege, RFC 9700 §2.3); what it may read still comes
            // from its roles' capabilities. The narrow scope of a person's delegated credential stays confined
            // to the personal Vault: the requirement refuses it here.
            builder.AddPolicy(VaultScopeRequirement.PolicyName, policy =>
            {
                if (options.RequireAuthorization)
                {
                    policy.AuthenticationSchemes.Add(
                        OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
                    policy.RequireAuthenticatedUser();
                    policy.Requirements.Add(new VaultScopeRequirement(
                        options.RequiredScope, Controllers.PersonalVaultController.NarrowScope));
                    if (options.RequireMfa)
                    {
                        policy.Requirements.Add(new MfaRequirement());
                    }
                }
                else
                {
                    policy.RequireAssertion(_ => true);
                }
            });
            // The personal Vault HTTP API: the full Identity MCP scope, or the narrow
            // personal Vault scope a delegated agent credential carries (the controller
            // confines that one to the agent namespaces).
            builder.AddPolicy(Controllers.PersonalVaultController.PolicyName, policy =>
            {
                policy.AuthenticationSchemes.Add(
                    OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
                policy.RequireAuthenticatedUser();
                policy.Requirements.Add(new ScopeRequirement(
                    mcpRequiredScope, Controllers.PersonalVaultController.NarrowScope));
            });
        });

        services.AddSingleton<IAuthorizationHandler, ScopeHandler>();
        services.AddSingleton<IAuthorizationHandler, VaultScopeHandler>();
        if (options.RequireAuthorization)
        {
            // MfaHandler evaluates the MfaRequirement added to the policy when
            // RequireMfa is true. Without this registration the requirement is
            // never satisfied, causing fail-closed (every management request
            // denied) when RequireMfa is on.
            services.AddSingleton<IAuthorizationHandler, MfaHandler>();
        }

        return services;
    }

    /// <summary>
    /// F-4 (eval 2026-08-14): anonymous management is a Development-only
    /// migration scenario. Kept as a pure function so the mode contract is
    /// unit-testable without mutating the process environment.
    /// </summary>
    internal static void ValidateManagementAuthorizationMode(
        ManagementOptions options,
        string? environment)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (!options.RequireAuthorization
            && !string.Equals(environment, "Development", StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "Sufficit:Identity:Management:RequireAuthorization=false is only supported in " +
                "Development. Outside Development it would expose the full management API " +
                "(users, clients, scopes, sessions, vault metadata, provisioning) without " +
                "authentication. Remove the setting, or run a dedicated Development " +
                "environment for the anonymous migration scenario.");
        }
    }

    private static string NormalizeRoutePrefix(string? value)
    {
        var prefix = (value ?? "api").Trim('/');
        if (prefix.Length == 0
            || prefix.Contains('{', StringComparison.Ordinal)
            || prefix.Contains('}', StringComparison.Ordinal)
            || prefix.Contains('?', StringComparison.Ordinal)
            || prefix.Contains('#', StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "Management RoutePrefix must be a non-empty literal path.");
        }

        return prefix;
    }
}

public sealed class ManagementRoutePrefixConvention(string routePrefix)
    : IApplicationModelConvention
{
    public void Apply(ApplicationModel application)
    {
        foreach (var controller in application.Controllers.Where(controller =>
                     controller.ControllerType.Assembly == typeof(ManagementRoutePrefixConvention).Assembly))
        {
            foreach (var selector in controller.Selectors)
            {
                var route = selector.AttributeRouteModel;
                if (route?.Template is not { } template)
                {
                    continue;
                }

                if (string.Equals(template, "api", StringComparison.OrdinalIgnoreCase))
                {
                    route.Template = routePrefix;
                }
                else if (template.StartsWith("api/", StringComparison.OrdinalIgnoreCase))
                {
                    route.Template = routePrefix + template[3..];
                }
            }
        }
    }
}

/// <summary>Policy requirement that checks for a specific OAuth scope (any of several).</summary>
/// <summary>
/// Shared Vault API access: the management scope, or the narrow Vault scope carried by a system user (a token
/// issued to a client bound to a system user). The narrow scope alone, from a person, is not enough.
/// </summary>
public sealed class VaultScopeRequirement(string managementScope, string vaultScope) : IAuthorizationRequirement
{
    public const string PolicyName = "sufficit-identity-vault";
    public string ManagementScope { get; } = managementScope;
    public string VaultScope { get; } = vaultScope;
}

public sealed class VaultScopeHandler(IServiceScopeFactory scopeFactory) : AuthorizationHandler<VaultScopeRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, VaultScopeRequirement requirement)
    {
        if (ScopeHandler.HasAnyScope(context.User, [requirement.ManagementScope]))
        {
            context.Succeed(requirement);
            return;
        }
        if (!ScopeHandler.HasAnyScope(context.User, [requirement.VaultScope])
            || string.IsNullOrWhiteSpace(Authorization.ManagementPrincipal.ClientId(context.User)))
        {
            return;
        }
        var subject = context.User.FindFirst("sub")?.Value ?? context.User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrWhiteSpace(subject)) return;
        await using var scope = scopeFactory.CreateAsyncScope();
        if (await scope.ServiceProvider.GetRequiredService<Sufficit.Identity.Core.Services.SystemUserStore>().IsSystemUserAsync(subject))
        {
            context.Succeed(requirement);
        }
    }
}

public sealed class ScopeRequirement : IAuthorizationRequirement
{
    public string Scope => Scopes[0];
    public IReadOnlyList<string> Scopes { get; }
    public ScopeRequirement(string scope, params string[] alternatives) =>
        Scopes = [scope, .. alternatives];
}

/// <summary>Validates that the access token carries the required scope.</summary>
public sealed class ScopeHandler : AuthorizationHandler<ScopeRequirement>
{
    private const string ScopeClaimType = "scope";

    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context, ScopeRequirement requirement)
    {
        // OpenIddict keeps granted scopes in private principal metadata while
        // processing reference tokens. Other JWT middleware can expose the
        // same information as the public RFC `scope` claim. Accept both
        // representations so a valid management token is not denied merely
        // because of the validation transport used by the host.
        if (HasAnyScope(context.User, requirement.Scopes))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }

    internal static bool HasAnyScope(System.Security.Claims.ClaimsPrincipal user, IReadOnlyList<string> scopes) =>
        scopes.Any(user.HasScope) || user
            .FindAll(ScopeClaimType)
            .SelectMany(claim => claim.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .Any(scope => scopes.Contains(scope, StringComparer.Ordinal));
}

/// <summary>
/// Policy requirement that the access token carries evidence of multi-factor
/// authentication (RFC 8705 / OIDC Core <c>amr</c> claim — item 5.2 [L3]).
/// Accepts the standard <c>amr</c> values that indicate a second factor was
/// used: <c>mfa</c> (MFA performed), <c>otp</c> (one-time password), and
/// <c>hwk</c> (hardware key). A token minted from a password-only session has
/// none of these, so it is rejected when this requirement is active.
/// </summary>
public sealed class MfaRequirement : IAuthorizationRequirement;

/// <summary>
/// Validates the <see cref="MfaRequirement"/>: the principal must carry an
/// <c>amr</c> claim with at least one MFA-indicating value. Succeeds only then;
/// otherwise leaves the requirement unsatisfied (the policy then denies).
/// </summary>
public sealed class MfaHandler(
    IServiceScopeFactory scopeFactory) : AuthorizationHandler<MfaRequirement>
{
    protected override async Task HandleRequirementAsync(
        AuthorizationHandlerContext context, MfaRequirement requirement)
    {
        // Reads through the shared policy: this copy compared whole claim
        // values against the method list, so an amr that arrived
        // space-delimited — which is how it comes back from token validation —
        // never matched, and the requirement failed for a genuinely
        // multi-factor caller.
        if (MfaEvidencePolicy.HasMfaEvidence(context.User))
        {
            context.Succeed(requirement);
            return;
        }

        // Software (a system user, or during the transition a client with
        // roles of its own) never carries `amr`: requiring a second factor
        // from it is a permanent denial, not a gate. It passes here only when
        // the entitlement resolver granted it something MFA-exempt — a
        // deliberate grant in the database, revocable with an UPDATE — and
        // passing grants nothing by itself: every operation still requires
        // its capability. Software without such a grant stays barred here.
        //
        // Only a token carries a client: no client, nothing to resolve.
        if (string.IsNullOrWhiteSpace(Authorization.ManagementPrincipal.ClientId(context.User)))
        {
            return;
        }

        // The handler is a singleton and the resolver is scoped (it talks to
        // the database); the short-lived scope is the price of not
        // downgrading it.
        await using var scope = scopeFactory.CreateAsyncScope();
        var grants = await scope.ServiceProvider
            .GetRequiredService<Authorization.IManagementEntitlementResolver>()
            .ResolveAsync(context.User);

        if (grants.MultiFactorExempt is { Count: > 0 })
        {
            context.Succeed(requirement);
        }
    }
}

/// <summary>Endpoint mapping helper (call from Program.cs after Build).</summary>
public static class ManagementEndpointsExtensions
{
    public static IApplicationBuilder UseSufficitIdentityManagementEndpoints(
        this IApplicationBuilder app, IConfiguration configuration,
        string configurationSection = "Sufficit:Identity:Management")
    {
        var options = configuration
            .GetSection(configurationSection)
            .Get<ManagementOptions>() ?? new ManagementOptions();

        var prefix = options.RoutePrefix.Trim('/');

        app.MapWhen(ctx => ctx.Request.Path.StartsWithSegments($"/{prefix}"),
            branch => branch.UseRouting().UseEndpoints(endpoints =>
            {
                endpoints.MapControllers();
            }));

        return app;
    }
}
