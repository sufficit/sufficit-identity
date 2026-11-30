using System.Security.Claims;
using System.Text.Json;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sufficit.Identity.STS.Grants;

/// <summary>
/// Narrows a token's entitlements: <c>entitlement_context</c> keeps a single context and
/// <c>entitlement_keys</c> keeps only the listed entitlement keys (space separated, like
/// <c>scope</c>). Either or both may be sent. A service that holds grants for many contexts can hand a
/// downstream party a token that only reaches one of them, or only reads.
/// </summary>
/// <remarks>
/// Attenuation only. With a context, entitlements of other contexts and global (empty-context)
/// entitlements are removed; with keys, entitlements of other keys are removed. Any restriction also
/// removes role claims, because a resource server lets a role reach every context and every action.
/// Nothing is ever added. Entitlement values are <c>key:context</c>, alone or packed as a JSON array.
/// </remarks>
public static class EntitlementContextRestriction
{
    /// <summary>Token request parameter carrying the context id.</summary>
    public const string Parameter = "entitlement_context";

    /// <summary>Token request parameter carrying the space-separated entitlement keys to keep.</summary>
    public const string KeysParameter = "entitlement_keys";

    private const int MaximumKeys = 32;

    private static readonly string[] EntitlementClaimTypes =
        [ClientEntitlements.ClaimType, ClientEntitlements.LegacyClaimType];

    private static readonly string[] RoleClaimTypes =
        [Claims.Role, System.Security.Claims.ClaimTypes.Role, "roles"];

    /// <summary>
    /// Reads the requested context. Returns <see langword="false"/> with an error when the parameter
    /// is present but is not a single non-empty id.
    /// </summary>
    public static bool TryRead(OpenIddictRequest request, out Guid? context, out string? error)
        => TryRead(request, out context, out _, out error);

    /// <summary>
    /// Reads the requested context and keys. Returns <see langword="false"/> with an error when a
    /// parameter is present but malformed.
    /// </summary>
    public static bool TryRead(OpenIddictRequest request, out Guid? context, out IReadOnlySet<string>? keys, out string? error)
    {
        keys = null;
        if (!TryReadContext(request, out context, out error))
            return false;
        var keysParameter = request.GetParameter(KeysParameter);
        if (keysParameter is null)
            return true;

        var parsed = ((string?)keysParameter ?? string.Empty)
            .Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (parsed.Count is 0 or > MaximumKeys || parsed.Any(key => key.Contains(':') || key.Length > 64))
        {
            error = $"The {KeysParameter} parameter must list between 1 and {MaximumKeys} entitlement keys separated by spaces.";
            return false;
        }

        keys = parsed;
        return true;
    }

    private static bool TryReadContext(OpenIddictRequest request, out Guid? context, out string? error)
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
    public static void Apply(ClaimsIdentity identity, Guid context) => Apply(identity, context, null);

    /// <summary>
    /// Removes every role and every entitlement outside <paramref name="context"/> (when given) or
    /// outside <paramref name="keys"/> (when given). Does nothing when neither is given.
    /// </summary>
    public static void Apply(ClaimsIdentity identity, Guid? context, IReadOnlySet<string>? keys)
    {
        if (context is null && keys is null)
            return;

        foreach (var claim in identity.Claims.ToArray())
        {
            if (RoleClaimTypes.Contains(claim.Type, StringComparer.Ordinal))
            {
                identity.RemoveClaim(claim);
                continue;
            }

            if (!EntitlementClaimTypes.Contains(claim.Type, StringComparer.Ordinal))
                continue;

            var kept = Values(claim.Value)
                .Where(value => (context is not { } only || InContext(value, only)) && (keys is null || HasKey(value, keys)))
                .ToArray();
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

    private static bool HasKey(string value, IReadOnlySet<string> keys)
    {
        var separator = value.LastIndexOf(':');
        return separator > 0 && keys.Contains(value[..separator]);
    }

    private static bool InContext(string value, Guid context)
    {
        var separator = value.LastIndexOf(':');
        return separator > 0
            && Guid.TryParse(value[(separator + 1)..], out var entitlementContext)
            && entitlementContext == context;
    }
}
