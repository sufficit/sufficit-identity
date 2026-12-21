using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using Sufficit.Identity.Core.Services;
using Sufficit.Identity.STS;
using Sufficit.Identity.STS.Grants;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sufficit.Identity.Tests;

/// <summary>
/// <c>entitlement_context</c> narrows a token to one context: a service holding grants for many
/// contexts can hand a downstream party (an AI agent serving one customer) a token that cannot reach
/// the others. It only removes; it never adds.
/// </summary>
public sealed partial class EntitlementContextRestrictionTests
{
    private const string ContextA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string ContextB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private const string Global = "00000000000000000000000000000000";

    [Fact]
    public async Task Restricted_token_keeps_only_the_requested_context()
    {
        var clientId = $"svc-ctx-{Guid.NewGuid():N}";
        using var factory = CreateFactory(clientId);
        await ((IAsyncLifetime)factory).InitializeAsync();
        var secret = await CreateAccountAsync(factory, clientId,
            [$"library.read:{ContextA}", $"library.items.update:{ContextA}", $"library.read:{ContextB}", $"library.read:{Global}"]);

        var claims = await IssueAndReadClaimsAsync(factory, clientId, secret, Guid.Parse(ContextA).ToString("D"));

        var values = Values(claims, ClientEntitlements.ClaimType);
        Assert.Equal([$"library.items.update:{ContextA}", $"library.read:{ContextA}"], values.Order(StringComparer.Ordinal).ToArray());
    }

    [Fact]
    public async Task Unrestricted_token_is_unchanged()
    {
        var clientId = $"svc-ctx-{Guid.NewGuid():N}";
        using var factory = CreateFactory(clientId);
        await ((IAsyncLifetime)factory).InitializeAsync();
        var secret = await CreateAccountAsync(factory, clientId, [$"library.read:{ContextA}", $"library.read:{ContextB}"]);

        var claims = await IssueAndReadClaimsAsync(factory, clientId, secret, null);

        Assert.Equal(2, Values(claims, ClientEntitlements.ClaimType).Length);
    }

    [Fact]
    public async Task Context_without_grants_yields_a_token_without_entitlements()
    {
        var clientId = $"svc-ctx-{Guid.NewGuid():N}";
        using var factory = CreateFactory(clientId);
        await ((IAsyncLifetime)factory).InitializeAsync();
        var secret = await CreateAccountAsync(factory, clientId, [$"library.read:{ContextA}"]);

        var claims = await IssueAndReadClaimsAsync(factory, clientId, secret, ContextB);

        Assert.Empty(Values(claims, ClientEntitlements.ClaimType));
    }

    [Theory]
    [InlineData("not-a-guid")]
    [InlineData(Global)]
    public async Task Malformed_or_global_context_is_refused(string context)
    {
        var clientId = $"svc-ctx-{Guid.NewGuid():N}";
        using var factory = CreateFactory(clientId);
        await ((IAsyncLifetime)factory).InitializeAsync();
        var secret = await CreateAccountAsync(factory, clientId, [$"library.read:{ContextA}"]);

        var (status, body) = await RequestAsync(factory, clientId, secret, context);

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Contains(EntitlementContextRestriction.Parameter, body, StringComparison.Ordinal);
    }

    [Fact]
    public void Roles_and_packed_entitlements_are_narrowed()
    {
        var identity = new ClaimsIdentity(
        [
            new Claim(Claims.Role, "manager"),
            new Claim(System.Security.Claims.ClaimTypes.Role, "administrator"),
            new Claim(ClientEntitlements.ClaimType, JsonSerializer.Serialize(new[] { $"profile.self:{ContextA}", $"profile.self:{ContextB}" })),
            new Claim(ClientEntitlements.LegacyClaimType, $"profile.self:{Global}"),
            new Claim(Claims.Subject, "keeps-subject"),
        ]);

        EntitlementContextRestriction.Apply(identity, Guid.Parse(ContextA));

        Assert.DoesNotContain(identity.Claims, claim => claim.Type is Claims.Role or System.Security.Claims.ClaimTypes.Role);
        Assert.Equal([$"profile.self:{ContextA}"], identity.FindAll(ClientEntitlements.ClaimType).Select(claim => claim.Value).ToArray());
        Assert.Empty(identity.FindAll(ClientEntitlements.LegacyClaimType));
        Assert.Equal("keeps-subject", identity.FindFirst(Claims.Subject)?.Value);
    }

    [Fact]
    public async Task Keys_and_context_together_keep_only_matching_entitlements()
    {
        var clientId = $"svc-ctx-{Guid.NewGuid():N}";
        using var factory = CreateFactory(clientId);
        await ((IAsyncLifetime)factory).InitializeAsync();
        var secret = await CreateAccountAsync(factory, clientId,
            [$"library.read:{ContextA}", $"library.items.update:{ContextA}", $"library.read:{ContextB}"]);

        var claims = await IssueAndReadClaimsAsync(factory, clientId, secret, ContextA, "Library.Read");

        Assert.Equal([$"library.read:{ContextA}"], Values(claims, ClientEntitlements.ClaimType));
    }

    [Fact]
    public async Task Dotted_key_filter_is_exact_and_limited_to_one_context()
    {
        var clientId = $"svc-ctx-{Guid.NewGuid():N}";
        using var factory = CreateFactory(clientId);
        await ((IAsyncLifetime)factory).InitializeAsync();
        const string key = "library.items.update";
        var secret = await CreateAccountAsync(factory, clientId,
            [$"{key}:{ContextA}", $"{key}:{ContextB}", $"{key}.extra:{ContextA}", $"library.read:{ContextA}"]);

        var claims = await IssueAndReadClaimsAsync(factory, clientId, secret, ContextA, key);

        Assert.Equal([$"{key}:{ContextA}"], Values(claims, ClientEntitlements.ClaimType));
    }

    [Fact]
    public async Task Keys_alone_keep_every_context_of_those_keys()
    {
        var clientId = $"svc-ctx-{Guid.NewGuid():N}";
        using var factory = CreateFactory(clientId);
        await ((IAsyncLifetime)factory).InitializeAsync();
        var secret = await CreateAccountAsync(factory, clientId,
            [$"library.read:{ContextA}", $"library.items.update:{ContextA}", $"library.read:{Global}"]);

        var claims = await IssueAndReadClaimsAsync(factory, clientId, secret, null, "library.read");

        Assert.Equal([$"library.read:{Global}", $"library.read:{ContextA}"], Values(claims, ClientEntitlements.ClaimType).Order().ToArray());
    }

    [Theory]
    [InlineData("")]
    [InlineData("library.read:aaaa")]
    public async Task Malformed_keys_are_refused(string keys)
    {
        var clientId = $"svc-ctx-{Guid.NewGuid():N}";
        using var factory = CreateFactory(clientId);
        await ((IAsyncLifetime)factory).InitializeAsync();
        var secret = await CreateAccountAsync(factory, clientId, [$"library.read:{ContextA}"]);

        var (status, body) = await RequestAsync(factory, clientId, secret, ContextA, keys);

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Contains(EntitlementContextRestriction.KeysParameter, body, StringComparison.Ordinal);
    }

    [Fact]
    public void Keys_restriction_also_drops_roles()
    {
        var identity = new ClaimsIdentity(
        [
            new Claim(Claims.Role, "manager"),
            new Claim(ClientEntitlements.ClaimType, $"library.read:{ContextA}"),
            new Claim(ClientEntitlements.ClaimType, $"library.items.update:{ContextA}"),
        ]);

        EntitlementContextRestriction.Apply(identity, null, new HashSet<string>(["library.read"], StringComparer.OrdinalIgnoreCase));

        Assert.Empty(identity.FindAll(Claims.Role));
        Assert.Equal([$"library.read:{ContextA}"], identity.FindAll(ClientEntitlements.ClaimType).Select(claim => claim.Value).ToArray());
    }

    [Fact]
    public async Task Opted_in_client_narrows_global_grants_to_the_context()
    {
        var clientId = $"svc-ctx-{Guid.NewGuid():N}";
        using var factory = CreateFactory(clientId);
        await ((IAsyncLifetime)factory).InitializeAsync();
        var secret = await CreateAccountAsync(factory, clientId,
            [$"library.read:{Global}", $"library.items.update:{Global}", $"library.read:{ContextB}"], narrowGlobal: true);

        var claims = await IssueAndReadClaimsAsync(factory, clientId, secret, ContextA, "library.read");

        Assert.Equal([$"library.read:{ContextA}"], Values(claims, ClientEntitlements.ClaimType));
    }

    [Fact]
    public async Task Global_grants_are_dropped_without_the_opt_in()
    {
        var clientId = $"svc-ctx-{Guid.NewGuid():N}";
        using var factory = CreateFactory(clientId);
        await ((IAsyncLifetime)factory).InitializeAsync();
        var secret = await CreateAccountAsync(factory, clientId, [$"library.read:{Global}"]);

        var claims = await IssueAndReadClaimsAsync(factory, clientId, secret, ContextA, null);

        Assert.Empty(Values(claims, ClientEntitlements.ClaimType));
    }

    [Fact]
    public async Task Opt_in_without_a_context_keeps_global_grants_global()
    {
        var clientId = $"svc-ctx-{Guid.NewGuid():N}";
        using var factory = CreateFactory(clientId);
        await ((IAsyncLifetime)factory).InitializeAsync();
        var secret = await CreateAccountAsync(factory, clientId, [$"library.read:{Global}"], narrowGlobal: true);

        var claims = await IssueAndReadClaimsAsync(factory, clientId, secret, null, "library.read");

        Assert.Equal([$"library.read:{Global}"], Values(claims, ClientEntitlements.ClaimType));
    }

    private static string[] Values(JsonElement claims, string claimType)
    {
        if (!claims.TryGetProperty(claimType, out var element))
            return [];
        return element.ValueKind == JsonValueKind.Array
            ? element.EnumerateArray().Select(item => item.GetString()!).ToArray()
            : [element.GetString()!];
    }

    private static ManagementTestFactory CreateFactory(string clientId) =>
        new(extraConfiguration: new Dictionary<string, string?>
        {
            // Regra por cliente: JWS auto-contido, sem cifragem, como um
            // servidor de recurso externo receberia.
            [$"Sufficit:Identity:Tokens:AccessTokenFormatsByClient:{clientId}"] = "Jwt",
        });

    private static async Task<string> CreateAccountAsync(
        ManagementTestFactory factory,
        string clientId,
        IReadOnlyList<string>? entitlements,
        bool narrowGlobal = false,
        string? systemUserId = null)
    {
        var secret = $"s-{Guid.NewGuid():N}";
        using var scope = factory.Services.CreateScope();
        var applications = scope.ServiceProvider
            .GetRequiredService<IOpenIddictApplicationManager>();

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientSecret = secret,
            ClientType = ClientTypes.Confidential,
            Permissions =
            {
                Permissions.Endpoints.Token,
                Permissions.GrantTypes.ClientCredentials,
            },
        };

        if (entitlements is not null)
        {
            descriptor.Properties[ClientEntitlements.PropertyName] =
                JsonSerializer.SerializeToElement(entitlements);
        }

        if (systemUserId is not null)
            descriptor.Properties[SystemUserClientBinding.PropertyName] = JsonSerializer.SerializeToElement(systemUserId);

        if (narrowGlobal)
        {
            descriptor.Properties[EntitlementContextRestriction.NarrowGlobalProperty] =
                JsonSerializer.SerializeToElement(true);
        }

        await applications.CreateAsync(descriptor);
        return secret;
    }

    private static async Task<(HttpStatusCode Status, string Body)> RequestAsync(
        ManagementTestFactory factory, string clientId, string secret, string? context, string? keys = null)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = GrantTypes.ClientCredentials,
            ["client_id"] = clientId,
            ["client_secret"] = secret,
        };
        if (context is not null)
            form[EntitlementContextRestriction.Parameter] = context;
        if (keys is not null)
            form[EntitlementContextRestriction.KeysParameter] = keys;
        using var http = factory.CreateClient();
        using var response = await http.PostAsync("/connect/token", new FormUrlEncodedContent(form));
        return (response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    private static async Task<JsonElement> IssueAndReadClaimsAsync(
        ManagementTestFactory factory, string clientId, string secret, string? context, string? keys = null)
    {
        var (status, body) = await RequestAsync(factory, clientId, secret, context, keys);
        Assert.True(status == HttpStatusCode.OK, body);

        using var document = JsonDocument.Parse(body);
        var token = document.RootElement.GetProperty("access_token").GetString();
        Assert.False(string.IsNullOrWhiteSpace(token));

        return ReadPayload(token!);
    }

    /// <summary>
    /// Decodifica o payload do JWS. Não valida assinatura: quem valida é o
    /// servidor de recurso, e o que este teste pergunta é o CONTEÚDO.
    /// </summary>
    private static JsonElement ReadPayload(string token)
    {
        var parts = token.Split('.');
        Assert.True(parts.Length == 3, $"token não é um JWS: {parts.Length} partes");

        var payload = parts[1].Replace('-', '+').Replace('_', '/');
        payload = payload.PadRight(payload.Length + ((4 - (payload.Length % 4)) % 4), '=');

        return JsonDocument
            .Parse(Encoding.UTF8.GetString(Convert.FromBase64String(payload)))
            .RootElement.Clone();
    }

    /// <summary>Claim único vem como string; repetido, como array.</summary>
    private static string Single(JsonElement claims, string claimType)
    {
        Assert.True(
            claims.TryGetProperty(claimType, out var element),
            $"claim ausente no token: {claimType} — payload {claims.GetRawText()}");

        return element.ValueKind == JsonValueKind.Array
            ? element.EnumerateArray().First().GetString()!
            : element.GetString()!;
    }
}
