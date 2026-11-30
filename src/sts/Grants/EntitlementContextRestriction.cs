using System.Security.Claims;
using System.Text.Json;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sufficit.Identity.STS.Grants;

/// <summary>
/// Narrows a token to the entitlements of a single context (<c>entitlement_context</c> request
/// parameter), so a service that holds grants for many contexts can hand a downstream party a token
/// that only reaches one of them.
/// </summary>
/// <remarks>
/// Attenuation only: entitlements whose context is not exactly the requested one are removed, and so
/// are role claims and global (empty-context) entitlements, because a resource server lets either of
/// them reach every context. Nothing is ever added. Entitlement values are <c>key:context</c>, alone
/// or packed as a JSON array of such values.
/// </remarks>
public static class EntitlementContextRestriction
{
    /// <summary>Token request parameter carrying the context id.</summary>
    public const string Parameter = "entitlement_context";

    private static readonly string[] EntitlementClaimTypes =
        [ClientEntitlements.ClaimType, ClientEntitlements.LegacyClaimType];

    private static readonly string[] RoleClaimTypes =
        [Claims.Role, System.Security.Claims.ClaimTypes.Role, "roles"];

    /// <summary>
    /// Reads the requested context. Returns <see langword="false"/> with an error when the parameter
    /// is present but is not a single non-empty id.
    /// </summary>
    public static bool TryRead(OpenIddictRequest request, out Guid? context, out string? error)
    {
        context = null;
        error = null;
        var parameter = request.GetParameter(Parameter);
        if (parameter is null)
            return true;

        // A repeated parameter does not convert to a single string, so it is refused too.
        var value = (string?)parameter;
        if (!Guid.TryParse(value, out var parsed) || parsed == Guid.Empty)
        {
            error = $"The {Parameter} parameter must be a single non-empty context id.";
            return false;
        }

        context = parsed;
        return true;
    }

    /// <summary>Removes every role and every entitlement outside <paramref name="context"/>.</summary>
    public static void Apply(ClaimsIdentity identity, Guid context)
    {
        foreach (var claim in identity.Claims.ToArray())
        {
            if (RoleClaimTypes.Contains(claim.Type, StringComparer.Ordinal))
            {
                identity.RemoveClaim(claim);
                continue;
            }

            if (!EntitlementClaimTypes.Contains(claim.Type, StringComparer.Ordinal))
                continue;

            var kept = Values(claim.Value).Where(value => InContext(value, context)).ToArray();
            identity.RemoveClaim(claim);
            foreach (var value in kept)
                identity.AddClaim(new Claim(claim.Type, value, claim.ValueType, claim.Issuer));
        }
    }

    private static IEnumerable<string> Values(string value)
    {
        if (!value.TrimStart().StartsWith('['))
            return [value];
        try
        {
            return JsonSerializer.Deserialize<string[]>(value)?.Where(item => !string.IsNullOrWhiteSpace(item)).ToArray() ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static bool InContext(string value, Guid context)
    {
        var separator = value.LastIndexOf(':');
        return separator > 0
            && Guid.TryParse(value[(separator + 1)..], out var entitlementContext)
            && entitlementContext == context;
    }
}
