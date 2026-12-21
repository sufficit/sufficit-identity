using Bunit;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Localization;
using Sufficit.Blazor.UI.Components;
using Sufficit.Blazor.UI.Services;
using Sufficit.Identity.UI.Vault.Components.Secrets;
using Sufficit.Identity.UI.Vault.Resources;
using Xunit;

namespace Sufficit.Identity.Tests;

public sealed class VaultSecretDetailTests : IDisposable
{
    private readonly BunitContext context = new();
    private readonly VaultSecretEntry item = new("example/access-token", DateTime.UtcNow);
    private readonly List<string> removed = [];
    private readonly IStringLocalizer<VaultResource> localizer;

    public VaultSecretDetailTests()
    {
        context.JSInterop.Mode = JSRuntimeMode.Loose;
        context.Services.AddLocalization();
        context.Services.AddSingleton<ISUIDialogService>(new SUIDialogService());
        localizer = context.Services.GetRequiredService<IStringLocalizer<VaultResource>>();
    }

    public void Dispose() => context.Dispose();

    [Theory]
    [InlineData("personal")]
    [InlineData("global")]
    public void Replace_links_to_the_standard_entry_page_for_the_current_selection(string scope)
    {
        var detail = Render(canReveal: false);
        detail.Render(p => p.Add(c => c.Scope, scope));

        var link = detail.Find(".vault-secret-detail__actions a");
        Assert.Contains(localizer["Vault.Personal.Replace"].Value, link.TextContent);
        Assert.Equal($"/vault/new?name=example%2Faccess-token&replace={scope}", link.GetAttribute("href"));
        Assert.Empty(detail.FindAll("form, input"));

        detail.Render(p => p.Add(c => c.Item, item with { Name = "example/second/api-key" }));
        Assert.Equal($"/vault/new?name=example%2Fsecond%2Fapi-key&replace={scope}",
            detail.Find(".vault-secret-detail__actions a").GetAttribute("href"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Visible_delete_requires_confirmation_without_revealing_the_secret(bool confirm)
    {
        var host = context.Render<SUIDialogHost>();
        var detail = Render(canReveal: false);
        Assert.Empty(detail.FindAll(".vault-secret-detail__reveal"));
        var delete = detail.Find(".vault-secret-detail__actions button[aria-haspopup=dialog]");
        Assert.Contains(localizer["Vault.Personal.DeleteFromVault"].Value, delete.TextContent);

        var click = delete.ClickAsync(new());
        var dialog = host.WaitForElement("[role=dialog]");
        Assert.Contains(item.Name, dialog.TextContent);
        Assert.Contains(localizer["Vault.Personal.RemovalScope"].Value, dialog.TextContent);
        Assert.Empty(removed);

        var label = localizer[confirm ? "Vault.Personal.DeleteFromVault" : "Vault.Personal.Cancel"].Value;
        host.FindAll(".sui-dialog__actions button").Single(b => b.TextContent.Trim() == label).Click();
        await click;
        if (confirm) Assert.Equal([item.Name], removed);
        else Assert.Empty(removed);
    }

    [Fact]
    public async Task Confirmation_does_not_apply_to_a_different_selection()
    {
        var host = context.Render<SUIDialogHost>();
        var detail = Render();
        var click = detail.Find(".vault-secret-detail__actions button[aria-haspopup=dialog]").ClickAsync(new());
        host.WaitForElement("[role=dialog]");
        detail.Render(p => p.Add(c => c.Item, item with { Name = "example/other-token" }));
        host.FindAll(".sui-dialog__actions button")
            .Single(b => b.TextContent.Trim() == localizer["Vault.Personal.DeleteFromVault"].Value).Click();
        await click;
        Assert.Empty(removed);
    }

    [Fact]
    public void Management_actions_are_hidden_without_permission_and_disabled_while_busy()
    {
        var detail = Render(canManage: false);
        Assert.Single(detail.FindAll(".vault-secret-detail__reveal"));
        Assert.Empty(detail.FindAll(".vault-secret-detail__actions"));

        detail.Render(p => p.Add(c => c.CanManage, true).Add(c => c.Busy, true));
        Assert.Equal(2, detail.FindAll(".vault-secret-detail__actions button[disabled]").Count);
        Assert.Empty(detail.FindAll(".vault-secret-detail__actions a[href]"));
    }

    private IRenderedComponent<VaultSecretDetail> Render(bool canManage = true, bool canReveal = true) =>
        context.Render<VaultSecretDetail>(p => p
            .Add(c => c.Item, item)
            .Add(c => c.CanManage, canManage)
            .Add(c => c.CanReveal, canReveal)
            .Add(c => c.Remove, (string name) => removed.Add(name)));
}
