using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.STS;
using Sufficit.Identity.STS.Grants;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sufficit.Identity.Tests;

public sealed partial class EntitlementContextRestrictionTests
{
    [Fact]
    public async Task Audit_partitions_the_requested_keys_without_logging_other_grants_or_credentials()
    {
        const string clientId = "example-reader";
        using var factory = CreateFactory(clientId);
        await ((IAsyncLifetime)factory).InitializeAsync();
        var audit = Capture(factory.Services);
        var secret = await CreateAccountAsync(factory, clientId,
            [$"library.read:{ContextA}", $"library.edit:{ContextB}", $"unrelated:{ContextA}"]);

        var (status, body) = await RequestAsync(factory, clientId, secret, ContextA,
            "Library.Read library.edit library.read missing");

        Assert.Equal(HttpStatusCode.OK, status);
        var token = JsonDocument.Parse(body).RootElement.GetProperty("access_token").GetString()!;
        Assert.Equal([$"library.read:{ContextA}"], Values(ReadPayload(token), ClientEntitlements.ClaimType));
        var entry = Assert.Single(audit.Entries);
        Assert.Equal(clientId, entry.Fields["client_id"]);
        Assert.Equal(GrantTypes.ClientCredentials, entry.Fields["grant_type"]);
        Assert.Equal(["library.edit", "Library.Read", "missing"], entry.Keys("requested_keys"));
        Assert.Equal(["Library.Read"], entry.Keys("granted_keys"));
        Assert.Equal(["library.edit", "missing"], entry.Keys("unmatched_keys"));
        Assert.Contains("unmatched_keys=[library.edit, missing]", entry.Text);
        foreach (var value in new[] { token, secret, ContextA, ContextB, "unrelated" })
            Assert.DoesNotContain(value, entry.Text + JsonSerializer.Serialize(entry.Fields));
    }

    [Fact]
    public async Task Repeated_grants_across_contexts_produce_one_match_and_logging_failure_keeps_the_token_valid()
    {
        const string clientId = "example-multi";
        using var factory = CreateFactory(clientId);
        await ((IAsyncLifetime)factory).InitializeAsync();
        var audit = Capture(factory.Services);
        var secret = await CreateAccountAsync(factory, clientId, [$"library.read:{ContextA}", $"library.read:{ContextB}"]);

        var first = await IssueAndReadClaimsAsync(factory, clientId, secret, null, "library.read");
        var entry = Assert.Single(audit.Entries);
        Assert.Equal(["library.read"], entry.Keys("granted_keys"));
        Assert.Empty(entry.Keys("unmatched_keys"));

        audit.ThrowOnWrite = true;
        var next = await IssueAndReadClaimsAsync(factory, clientId, secret, null, "library.read");
        Assert.Equal(Values(first, ClientEntitlements.ClaimType), Values(next, ClientEntitlements.ClaimType));
        Assert.Equal(2, audit.WriteAttempts);
    }

    [Fact]
    public async Task Audit_uses_the_final_access_token_after_the_bound_users_scope_check()
    {
        const string clientId = "example-bound";
        using var factory = CreateFactory(clientId);
        await ((IAsyncLifetime)factory).InitializeAsync();
        var audit = Capture(factory.Services);
        using var scope = factory.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var user = new ApplicationUser { UserName = "example-automation" };
        Assert.True((await users.CreateAsync(user)).Succeeded);
        Assert.True((await users.AddClaimAsync(user, new Claim(ClientEntitlements.ClaimType, $"library.read:{ContextA}"))).Succeeded);
        var secret = await CreateAccountAsync(factory, clientId, null, systemUserId: user.Id);

        // The key matches the user's grant, but the request omitted its required scope.
        var claims = await IssueAndReadClaimsAsync(factory, clientId, secret, ContextA, "library.read");

        Assert.Empty(Values(claims, ClientEntitlements.ClaimType));
        var entry = Assert.Single(audit.Entries);
        Assert.Empty(entry.Keys("granted_keys"));
        Assert.Equal(["library.read"], entry.Keys("unmatched_keys"));
        Assert.DoesNotContain(user.Id, entry.Text);
    }

    [Fact]
    public async Task Exchange_audits_the_issued_token_without_the_subject_token()
    {
        await using var session = await ConformanceSession.StartAsync();
        var audit = Capture(session.Factory.Services);
        var subject = (await session.TokensAsync(
            TestDataSeeder.AuthorizationCodeClientId, ("scope", $"openid {TestDataSeeder.ScopeName}")))
            .GetProperty("access_token").GetString()!;
        var (status, body) = await session.Anonymous.PostFormAsync("/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = GrantTypes.TokenExchange,
            ["client_id"] = TestDataSeeder.TokenExchangeClientId,
            ["client_secret"] = TestDataSeeder.TokenExchangeClientSecret,
            ["subject_token"] = subject,
            ["subject_token_type"] = TokenTypeIdentifiers.AccessToken,
            ["entitlement_keys"] = "library.edit"
        });

        Assert.Equal(HttpStatusCode.OK, status);
        var entry = Assert.Single(audit.Entries);
        Assert.Equal(GrantTypes.TokenExchange, entry.Fields["grant_type"]);
        Assert.Equal(TestDataSeeder.TokenExchangeClientId, entry.Fields["client_id"]);
        Assert.Empty(entry.Keys("granted_keys"));
        Assert.Equal(["library.edit"], entry.Keys("unmatched_keys"));
        Assert.DoesNotContain(subject, entry.Text);
        Assert.DoesNotContain(body.GetProperty("access_token").GetString()!, entry.Text);
    }

    [Fact]
    public async Task Audit_ignores_implicit_and_rejected_filters_and_keeps_log_entries_on_one_line()
    {
        const string clientId = "example-unrestricted";
        using var factory = CreateFactory(clientId);
        await ((IAsyncLifetime)factory).InitializeAsync();
        var audit = Capture(factory.Services);
        var secret = await CreateAccountAsync(factory, clientId, [$"library.read:{ContextA}"]);
        Assert.Equal(HttpStatusCode.OK, (await RequestAsync(factory, clientId, secret, null)).Status);
        Assert.Equal(HttpStatusCode.OK, (await RequestAsync(factory, clientId, secret, ContextA)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await RequestAsync(factory, clientId, secret, ContextA, "bad:key")).Status);
        Assert.Empty(audit.Entries);

        await IssueAndReadClaimsAsync(factory, clientId, secret, null, "library.read missing\r\nkey\u2028test");
        var entry = Assert.Single(audit.Entries);
        Assert.Equal(["library.read"], entry.Keys("granted_keys"));
        Assert.Equal(["missingkeytest"], entry.Keys("unmatched_keys"));
        Assert.DoesNotMatch("[\r\n\u0085\u2028\u2029]", entry.Text);
    }

    private static AuditLogger Capture(IServiceProvider services)
    {
        var logger = new AuditLogger();
        services.GetRequiredService<ILoggerFactory>().AddProvider(logger);
        return logger;
    }

    private sealed record Entry(string Text, Dictionary<string, object?> Fields)
    {
        public string[] Keys(string name) => Assert.IsType<string[]>(Fields[name]);
    }

    private sealed class AuditLogger : ILoggerProvider, ILogger
    {
        public List<Entry> Entries { get; } = [];
        public bool ThrowOnWrite { get; set; }
        public int WriteAttempts { get; private set; }
        public ILogger CreateLogger(string categoryName) =>
            categoryName == typeof(EntitlementKeyAudit).FullName ? this : NullLogger.Instance;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel level) => level == LogLevel.Information;
        public void Dispose() { }
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? error, Func<TState, Exception?, string> formatter)
        {
            WriteAttempts++;
            if (ThrowOnWrite)
                throw new InvalidOperationException("Example logging provider unavailable.");
            if (state is IEnumerable<KeyValuePair<string, object?>> fields)
                Entries.Add(new Entry(formatter(state, error), fields.ToDictionary()));
        }
    }
}
