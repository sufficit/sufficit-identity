using System.Data.Common;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using OpenIddict.EntityFrameworkCore.Models;
using Sufficit.Identity.Core.Data;
using Sufficit.Identity.Management.OperatorTokens;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sufficit.Identity.Tests;

/// <summary>
/// An account keeps every token it was ever issued until pruning. Listing the
/// few live operator tokens must not read that history, nor any token payload.
/// </summary>
public sealed class OperatorTokenListingTests
{
    private const string Kind = "urn:identity:temporary-token:kind";
    private const string LegacyKind = "urn:sufficit:identity:temporary-token:kind";
    private static readonly DateTime Now = new(2026, 12, 29, 12, 0, 0, DateTimeKind.Utc);

    [Fact]
    public async Task Only_live_operator_tokens_of_the_subject_are_listed_newest_first()
    {
        await using var fixture = await Fixture.CreateAsync(
            Token("current", Kind, minutesOld: 5),
            Token("legacy", LegacyKind, minutesOld: 10),
            Token("expired", Kind, configure: t => t.ExpirationDate = Now),
            Token("no-expiry", Kind, configure: t => t.ExpirationDate = null),
            Token("revoked", Kind, configure: t => t.Status = Statuses.Revoked),
            Token("other-type", Kind, configure: t => t.Type = TokenTypeIdentifiers.RefreshToken),
            Token("other-subject", Kind, configure: t => t.Subject = "someone-else"),
            Token("ordinary", kindProperty: null));

        var listed = await fixture.ListAsync();

        Assert.Equal(["current", "legacy"], listed.Select(token => token.Id));
        Assert.Equal("Maintenance", listed[0].Purpose);
        Assert.Equal(new DateTimeOffset(Now.AddMinutes(-5)), listed[0].CreatedAtUtc);
        Assert.Equal(new DateTimeOffset(Now.AddMinutes(10)), listed[0].ExpiresAtUtc);
        Assert.Equal(Statuses.Valid, listed[0].Status);
        Assert.Equal(["identity.clients.read"], listed[0].Capabilities);
    }

    [Fact]
    public async Task History_and_payload_stay_in_the_database()
    {
        var history = Enumerable.Range(0, 200).Select(index =>
            Token($"old-{index}", Kind, configure: t => t.ExpirationDate = Now.AddDays(-1)));
        await using var fixture = await Fixture.CreateAsync(
            [.. history, Token("current", Kind)]);

        Assert.Single(await fixture.ListAsync());

        var sql = Assert.Single(fixture.Commands.Sql);
        Assert.DoesNotContain("payload", sql, StringComparison.OrdinalIgnoreCase);
        var filter = sql[sql.IndexOf("WHERE", StringComparison.Ordinal)..];
        Assert.Contains("\"subject\"", filter);
        Assert.Contains("\"status\"", filter);
        Assert.Contains("\"type\"", filter);
        Assert.Contains("\"expiration_date\"", filter);
    }

    private static OpenIddictEntityFrameworkCoreToken Token(
        string id,
        string? kindProperty,
        int minutesOld = 1,
        Action<OpenIddictEntityFrameworkCoreToken>? configure = null)
    {
        var token = new OpenIddictEntityFrameworkCoreToken
        {
            Id = id,
            Subject = "operator",
            Status = Statuses.Valid,
            Type = TokenTypeIdentifiers.AccessToken,
            CreationDate = Now.AddMinutes(-minutesOld),
            ExpirationDate = Now.AddMinutes(10),
            Payload = "large protected payload",
            Properties = kindProperty is null ? null : $$"""
                {"{{kindProperty}}":"operator",
                 "{{kindProperty.Replace("kind", "purpose")}}":"Maintenance",
                 "{{kindProperty.Replace("kind", "capabilities")}}":["identity.clients.read"]}
                """,
        };
        configure?.Invoke(token);
        return token;
    }

    private sealed class Fixture(SqliteConnection connection, AppDbContext database, CommandCapture commands)
        : IAsyncDisposable
    {
        public CommandCapture Commands => commands;

        public static async Task<Fixture> CreateAsync(params OpenIddictEntityFrameworkCoreToken[] tokens)
        {
            var connection = new SqliteConnection("Data Source=:memory:");
            await connection.OpenAsync();
            var commands = new CommandCapture();
            var options = new DbContextOptionsBuilder<AppDbContext>()
                .UseSqlite(connection)
                .UseOpenIddict()
                .AddInterceptors(commands)
                .Options;
            var database = new AppDbContext(options);
            await database.Database.EnsureCreatedAsync();
            database.AddRange(tokens);
            await database.SaveChangesAsync();
            database.ChangeTracker.Clear();
            commands.Sql.Clear();
            return new Fixture(connection, database, commands);
        }

        public Task<IReadOnlyList<OperatorTokenSummary>> ListAsync() =>
            OperatorTokenManagementService.ListActiveAsync(
                database, "operator", new DateTimeOffset(Now), CancellationToken.None);

        public async ValueTask DisposeAsync()
        {
            await database.DisposeAsync();
            await connection.DisposeAsync();
        }
    }

    private sealed class CommandCapture : DbCommandInterceptor
    {
        public List<string> Sql { get; } = [];

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command, CommandEventData eventData, InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            Sql.Add(command.CommandText);
            return ValueTask.FromResult(result);
        }
    }
}
