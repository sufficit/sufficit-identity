using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

public sealed partial class IdentityMcpTests
{
    [Fact]
    public async Task Management_token_link_is_prefilled_normalized_and_issues_nothing()
    {
        await using var factory = new ManagementTestFactory(bypassAuthz: false, enablePersonalVaultTestSurface: true);
        await ((IAsyncLifetime)factory).InitializeAsync();
        using var client = factory.CreateClient();
        await AuthenticateAsync(client);

        var response = await CallToolAsync(client, "management_token_link", new
        {
            purpose = "Add scope provisioning.manage to client example-executor",
            capabilities = new[] { "clients.update", "identity.clients.read", "identity.clients.update" },
        });

        Assert.False(response.TryGetProperty("isError", out var failed) && failed.GetBoolean());
        var result = ReadToolJson(response);
        var url = new Uri(result.GetProperty("url").GetString()!);
        Assert.Equal("/management/tokens", url.AbsolutePath);
        var query = QueryHelpers.ParseQuery(url.Query);
        Assert.Equal("issue", query["action"].ToString());
        Assert.Equal("Add scope provisioning.manage to client example-executor", query["purpose"].ToString());
        Assert.Equal("900", query["lifetimeSeconds"].ToString());
        Assert.Equal(new[] { "identity.clients.read", "identity.clients.update" }, query["capability"].Select(value => value!).ToArray());
        Assert.False(result.GetProperty("issued").GetBoolean());
        var vault = result.GetProperty("vault");
        Assert.Equal("personal/identity/management/temporary-token", vault.GetProperty("secretName").GetString());
        Assert.Equal("http://localhost/vault/new?name=identity%2Fmanagement%2Ftemporary-token", vault.GetProperty("url").GetString());
    }

    [Theory]
    [InlineData("identity.management", "OAuth scope")]
    [InlineData("identity.tokens.issue", "can never carry")]
    [InlineData("identity.clients.edit", "identity.clients.update")]
    public async Task Management_token_link_explains_invalid_capabilities(string capability, string expected)
    {
        await using var factory = new ManagementTestFactory(bypassAuthz: false, enablePersonalVaultTestSurface: true);
        await ((IAsyncLifetime)factory).InitializeAsync();
        using var client = factory.CreateClient();
        await AuthenticateAsync(client);

        var response = await CallToolAsync(client, "management_token_link", new
        {
            purpose = "Test",
            capabilities = new[] { capability },
        });

        Assert.True(response.GetProperty("isError").GetBoolean());
        Assert.Contains(expected, response.GetRawText());
    }

    private static JsonElement ReadToolJson(JsonElement result) =>
        JsonDocument.Parse(result.GetProperty("content")[0].GetProperty("text").GetString()!).RootElement;

    private static async Task<JsonElement> CallToolAsync(HttpClient client, string name, object arguments)
    {
        if (!client.DefaultRequestHeaders.Contains("mcp-session-id"))
        {
            using var initialized = await client.PostAsJsonAsync("/api/mcp", new
            {
                jsonrpc = "2.0", id = 0, method = "initialize",
                @params = new { protocolVersion = "2025-06-18" }
            });
            initialized.EnsureSuccessStatusCode();
            client.DefaultRequestHeaders.Add("mcp-session-id", initialized.Headers.GetValues("mcp-session-id").Single());
        }
        using var response = await client.PostAsJsonAsync("/api/mcp", new
        {
            jsonrpc = "2.0", id = 1, method = "tools/call",
            @params = new { name, arguments }
        });
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        return body.GetProperty("result").Clone();
    }
}
