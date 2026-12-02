using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Sufficit.Identity.Core.Data;
using Sufficit.Identity.Management.Controllers;
using Sufficit.Identity.Management.Mcp;
using Sufficit.Identity.Management.Vault;
using Sufficit.Identity.STS.Grants;
using Sufficit.Identity.Tests.Infrastructure;
using Sufficit.Identity.Vault;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// Two delegates of one person share that person's subject. Each must reach its own partition and
/// the shared personal entries, and must not be able to tell that the other's partition exists.
/// </summary>
public sealed class VaultDelegatePartitionTests
{
    private const string Owner = "0f1e2d3c-0000-4000-8000-000000000001";
    private const string First = "6bfda9ed-9a1e-43b1-8f1c-8ef3e58069b7";
    private const string Second = "11111111-2222-4333-8444-555555555555";

    private static ClaimsPrincipal Principal(string? label)
    {
        var claims = new List<Claim> { new("sub", Owner) };
        if (label is not null) claims.Add(new Claim(VaultDelegatePartition.LabelClaimType, label));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "test"));
    }

    [Fact]
    public void The_claim_name_is_the_one_the_token_server_emits() =>
        Assert.Equal(DelegatedCredential.LabelClaimType, VaultDelegatePartition.LabelClaimType);

    [Theory]
    [InlineData("6bfda9ed-9a1e-43b1-8f1c-8ef3e58069b7/telegram-token", First)]
    [InlineData("6BFDA9ED-9A1E-43B1-8F1C-8EF3E58069B7/x", First)]            // case does not make a second partition
    [InlineData("personal/bank/password", null)]
    [InlineData("6bfda9ed-9a1e-43b1-8f1c-8ef3e58069b7", null)]               // no segment after it: an ordinary name
    [InlineData("6bfda9ed9a1e43b18f1c8ef3e58069b7/x", null)]                 // not the canonical form
    [InlineData("{6bfda9ed-9a1e-43b1-8f1c-8ef3e58069b7}/x", null)]
    [InlineData("00000000-0000-0000-0000-000000000000/x", null)]
    [InlineData("ai/6bfda9ed-9a1e-43b1-8f1c-8ef3e58069b7/x", null)]          // only the first segment counts
    public void Partition_is_the_canonical_uuid_first_segment(string name, string? expected) =>
        Assert.Equal(expected, VaultDelegatePartition.PartitionOf(name));

    [Fact]
    public void Access_rule()
    {
        Assert.True(VaultDelegatePartition.CanAccess(null, $"{First}/x"));      // the owner
        Assert.True(VaultDelegatePartition.CanAccess(First, $"{First}/x"));
        Assert.True(VaultDelegatePartition.CanAccess(First, "personal/x"));
        Assert.False(VaultDelegatePartition.CanAccess(First, $"{Second}/x"));
        Assert.Null(VaultDelegatePartition.Label(Principal("not-a-uuid")));     // a malformed label is no label...
        Assert.Equal(First, VaultDelegatePartition.Label(Principal(First.ToUpperInvariant())));
    }

    private static PersonalVaultController Controller(IServiceProvider services, string? label) =>
        new(services.GetRequiredService<IVaultNamedSecretStore>(),
            services.GetRequiredService<AppDbContext>(),
            services.GetRequiredService<IOptions<VaultOptions>>())
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext { User = Principal(label) } },
        };

    private static string[] Names(IActionResult result) =>
        JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(result).Value)
            .GetProperty("secrets").EnumerateArray().Select(item => item.GetProperty("name").GetString()!).Order().ToArray();

    [Fact]
    public async Task Http_api_keeps_two_delegates_of_one_person_apart()
    {
        await using var factory = new ManagementTestFactory(enablePersonalVaultTestSurface: true);
        await ((IAsyncLifetime)factory).InitializeAsync();
        using var scope = factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        var owner = Controller(services, null);
        var first = Controller(services, First);
        var second = Controller(services, Second);

        Assert.IsType<OkObjectResult>(await owner.Put("personal/shared", new SavePersonalVaultSecret("s")));
        Assert.IsType<OkObjectResult>(await first.Put($"{First}/token", new SavePersonalVaultSecret("one")));
        Assert.IsType<OkObjectResult>(await second.Put($"{Second}/token", new SavePersonalVaultSecret("two")));

        // Listing: own partition plus the shared entries; the owner sees all three.
        Assert.Equal(new[] { $"{First}/token", "personal/shared" }.Order(), Names(await first.List()));
        Assert.Equal(new[] { $"{Second}/token", "personal/shared" }.Order(), Names(await second.List()));
        Assert.Equal(3, Names(await owner.List()).Length);

        // The other partition answers exactly like an entry that was never written.
        var foreign = await first.Resolve($"{Second}/token");
        var missing = await first.Resolve($"{Second}/never-written");
        Assert.IsType<NotFoundResult>(foreign);
        Assert.IsType<NotFoundResult>(missing);
        Assert.IsType<NotFoundResult>(await first.Put($"{Second}/token", new SavePersonalVaultSecret("overwrite")));
        Assert.IsType<NotFoundResult>(await first.Delete($"{Second}/token"));

        // Nothing was touched, and the owner still manages every partition.
        var kept = JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(await second.Resolve($"{Second}/token")).Value);
        Assert.Equal("two", kept.GetProperty("value").GetString());
        Assert.IsType<OkObjectResult>(await first.Resolve("personal/shared"));
        Assert.IsType<OkObjectResult>(await owner.Resolve($"{First}/token"));
        Assert.IsType<NoContentResult>(await owner.Delete($"{Second}/token"));
    }

    [Fact]
    public async Task Mcp_tools_apply_the_same_rule_and_label_each_entry()
    {
        await using var factory = new ManagementTestFactory(enablePersonalVaultTestSurface: true);
        await ((IAsyncLifetime)factory).InitializeAsync();
        using var scope = factory.Services.CreateScope();
        var tools = scope.ServiceProvider.GetRequiredService<VaultMcpTools>();
        Task<object> Call(string? label, string tool, object arguments) =>
            tools.Tools.Single(candidate => candidate.Name == tool).Handler(
                new McpToolCallContext(Principal(label), Owner, "test"), JsonSerializer.SerializeToElement(arguments), default);

        await Call(null, "vault_save", new { name = "personal/shared", value = "s" });
        await Call(First, "vault_save", new { name = $"{First}/token", value = "one" });
        await Call(Second, "vault_save", new { name = $"{Second}/token", value = "two" });

        var listed = JsonSerializer.SerializeToElement(await Call(First, "vault_list", new { }));
        var entries = listed.GetProperty("secrets").EnumerateArray().ToDictionary(
            item => item.GetProperty("name").GetString()!, item => item.GetProperty("scope"));
        Assert.Equal(2, entries.Count);
        Assert.Equal("partition", entries[$"{First}/token"].GetProperty("kind").GetString());
        Assert.Equal("personal", entries["personal/shared"].GetProperty("kind").GetString());

        // Same words for another delegate's entry and for one that does not exist.
        var foreign = await Assert.ThrowsAsync<McpToolException>(() =>
            Call(First, "vault_resolve", new { name = $"{Second}/token", confirmPlaintext = true }));
        var missing = await Assert.ThrowsAsync<McpToolException>(() =>
            Call(First, "vault_resolve", new { name = $"{Second}/nothing", confirmPlaintext = true }));
        Assert.Equal(foreign.Message.Replace("token", "nothing"), missing.Message);
        await Assert.ThrowsAsync<McpToolException>(() => Call(First, "vault_get_info", new { name = $"{Second}/token" }));
        await Assert.ThrowsAsync<McpToolException>(() => Call(First, "vault_delete", new { name = $"{Second}/token" }));
        await Assert.ThrowsAsync<McpToolException>(() => Call(First, "vault_save", new { name = $"{Second}/token", value = "x" }));

        var own = JsonSerializer.SerializeToElement(await Call(Second, "vault_resolve", new { name = $"{Second}/token", confirmPlaintext = true }));
        Assert.Equal("two", own.GetProperty("value").GetString());
        Assert.Equal(3, JsonSerializer.SerializeToElement(await Call(null, "vault_list", new { })).GetProperty("secrets").GetArrayLength());
    }
}
