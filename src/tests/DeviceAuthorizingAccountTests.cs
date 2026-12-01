using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.Hosting;
using Sufficit.Identity.Server;
using Sufficit.Identity.Tests.Infrastructure;
using Sufficit.Identity.UI;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// Consent and device-flow screens act on behalf of the signed-in session. A
/// user with several accounts must see which one approves before clicking and
/// which one decided after the redirect, so every authorization screen
/// renders the current account.
/// </summary>
[Collection(StsCollection.Name)]
public sealed class DeviceAuthorizingAccountTests(SufficitIdentityTestFactory factory)
{
    [Theory]
    [InlineData("approved")]
    [InlineData("denied")]
    public async Task Device_terminal_page_shows_the_account_that_decided(string result)
    {
        using var ui = CreateUiHost(factory);
        string userId, email;
        await using (var scope = ui.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var user = await TestDataSeeder.CreateUserAsync(users,
                $"device-account-{Guid.NewGuid():N}", TestDataSeeder.DefaultPassword);
            userId = user.Id;
            email = user.Email!;
        }
        using var client = ui.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://sts.tests.local"), AllowAutoRedirect = false,
        });
        (await client.GetAsync("/device-account-tests/signin/" + userId)).EnsureSuccessStatusCode();

        var response = await client.GetAsync($"/device?result={result}");
        var html = WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains($"data-device-flow-result=\"{result}\"", html);
        Assert.Contains("data-authorizing-account", html);
        Assert.Contains("Autorizado pela conta", html);
        Assert.Contains(email, html);
    }

    [Theory]
    [InlineData("Pages/Consent.razor")]
    [InlineData("Pages/Device/UserCode.razor")]
    public void Decision_screens_show_the_account_before_the_buttons(string relative)
    {
        var repository = new DirectoryInfo(AppContext.BaseDirectory);
        while (repository is not null
            && !File.Exists(Path.Combine(repository.FullName, "Sufficit.Identity.sln")))
            repository = repository.Parent;
        Assert.True(repository is not null, "repository root not found");

        var page = File.ReadAllText(Path.Combine(
            [repository!.FullName, "src", "ui", "Sufficit.Identity.UI", .. relative.Split('/')]));

        var account = page.IndexOf("<AuthorizingAccount />", StringComparison.Ordinal);
        var form = page.IndexOf("<form method=\"post\"", StringComparison.Ordinal);
        Assert.True(account >= 0, "decision screen must render the signed-in account");
        Assert.True(account < form, "the account must be visible before the decision form");
    }

    private static WebApplicationFactory<SufficitIdentityTestFactory> CreateUiHost(
        SufficitIdentityTestFactory source) => source.WithWebHostBuilder(builder =>
    {
        builder.ConfigureServices(services =>
        {
            services.AddSufficitIdentityUI();
            services.AddCascadingAuthenticationState();
        });
        builder.Configure(app =>
        {
            app.UseRouting();
            app.UseRequestLocalization(new RequestLocalizationOptions().SetDefaultCulture("pt-BR")
                .AddSupportedCultures("pt-BR", "en-US").AddSupportedUICultures("pt-BR", "en-US"));
            var pipeline = new IdentityPipelineBuilder();
            new PublicUiIdentityModule().ConfigurePipeline(pipeline);
            pipeline.ApplyStage(app, IdentityPipelineStage.PreAuthentication);
            app.UseAuthentication();
            app.UseAuthorization();
            app.UseAntiforgery();
            app.UseEndpoints(endpoints =>
            {
                endpoints.MapRazorComponents<Sufficit.Identity.UI.Components.App>().AddInteractiveServerRenderMode();
                endpoints.MapGet("/device-account-tests/signin/{id}", async (string id,
                    UserManager<ApplicationUser> users, SignInManager<ApplicationUser> signIn) =>
                {
                    var user = await users.FindByIdAsync(id);
                    await signIn.SignInAsync(user!, false);
                    return Results.Ok();
                });
            });
        });
    });
}
