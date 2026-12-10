using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AngleSharp.Html.Parser;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sufficit.Identity.Application.Accounts;
using Sufficit.Identity.Core.Data;
using Sufficit.Identity.Core.Entities;
using Sufficit.Identity.Hosting;
using Sufficit.Identity.Server;
using Sufficit.Identity.STS;
using Sufficit.Identity.Tests.Infrastructure;
using Sufficit.Identity.UI;
using Xunit;

namespace Sufficit.Identity.Tests;

[Collection(StsCollection.Name)]
public sealed class PasswordFormTests(SufficitIdentityTestFactory factory)
{
    [Theory]
    [InlineData(false, "success", "Senha alterada com sucesso.")]
    [InlineData(true, "success", "Senha redefinida com sucesso.")]
    [InlineData(false, "short", "Use pelo menos 8 caracteres.")]
    [InlineData(true, "short", "Use pelo menos 8 caracteres.")]
    [InlineData(false, "symbol", "Inclua um símbolo")]
    [InlineData(true, "symbol", "Inclua um símbolo")]
    [InlineData(false, "confirmation", "Digite a mesma senha nos dois campos")]
    [InlineData(true, "confirmation", "Digite a mesma senha nos dois campos")]
    [InlineData(false, "current", "A senha atual está incorreta.")]
    public async Task Browser_form_fields_reach_password_validation_and_report_the_result(
        bool reset, string scenario, string expected)
    {
        using var ui = CreateUiHost(factory);
        string userId, email, resetCode;
        await using (var scope = ui.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var user = await TestDataSeeder.CreateUserAsync(users,
                $"password-form-{Guid.NewGuid():N}", TestDataSeeder.DefaultPassword);
            userId = user.Id;
            email = user.Email!;
            resetCode = WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(
                await users.GeneratePasswordResetTokenAsync(user)));
        }
        using var client = ui.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://sts.tests.local"), AllowAutoRedirect = false,
        });
        if (!reset) (await client.GetAsync("/password-tests/signin/" + userId)).EnsureSuccessStatusCode();
        var url = reset ? QueryHelpers.AddQueryString("/account/resetpassword",
            new Dictionary<string, string?> { ["userId"] = userId, ["code"] = resetCode })
            : "/manage/changepassword";
        var response = await client.GetAsync(url);
        response.EnsureSuccessStatusCode();
        var html = await response.Content.ReadAsStringAsync();
        Assert.Contains(reset ? "Use de 8 a 100" : "Use pelo menos 8", WebUtility.HtmlDecode(html));
        Assert.Contains("password-requirements", html);

        // Build the request from rendered controls, as the browser does. A
        // missing Name must fail here instead of a hand-built POST hiding it.
        var formId = reset ? "reset-password-form" : "change-password-form";
        var form = Regex.Match(html, $"<form[^>]*id=\"{formId}\"[^>]*>(.*?)</form>",
            RegexOptions.Singleline | RegexOptions.IgnoreCase).Groups[1].Value;
        Assert.NotEmpty(form);
        var accountInput = Regex.Match(form, "<input[^>]*id=\"password-account\"[^>]*>").Value;
        Assert.Contains("type=\"text\"", accountInput);
        Assert.Contains("autocomplete=\"username\"", accountInput);
        Assert.Contains("hidden", accountInput);
        var fields = ReadInputs(form);
        Assert.Equal(email, fields["username"]);
        // The browser hint is not authority to select the target account.
        fields["username"] = "different-account@example.test";
        var passwordField = reset ? "_model.Password" : "_model.NewPassword";
        Assert.Contains(passwordField, fields.Keys);
        Assert.Contains("_model.ConfirmPassword", fields.Keys);
        var password = scenario switch
        {
            "short" => "Qx7!mZ2",
            "symbol" => "ReplacementPassword123",
            _ => "Qx7!mZ2p",
        };
        fields[passwordField] = password;
        fields["_model.ConfirmPassword"] = scenario == "confirmation" ? "Different!Password123" : password;
        if (!reset)
        {
            Assert.Contains("_model.OldPassword", fields.Keys);
            fields["_model.OldPassword"] = scenario == "current" ? "Wrong!Password123" : TestDataSeeder.DefaultPassword;
        }
        var posted = await client.PostAsync(url, new FormUrlEncodedContent(fields));
        posted.EnsureSuccessStatusCode();
        var result = WebUtility.HtmlDecode(await posted.Content.ReadAsStringAsync());
        Assert.Contains(expected, result);
        Assert.DoesNotContain("field is required", result);
        await using var verification = ui.Services.CreateAsyncScope();
        var manager = verification.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var changed = await manager.FindByIdAsync(userId);
        Assert.NotNull(changed);
        Assert.True(await manager.CheckPasswordAsync(changed,
            scenario == "success" ? password : TestDataSeeder.DefaultPassword));
    }

    [Theory]
    [InlineData("pt-BR", "Não foi possível redefinir a senha", "Solicitar novo link")]
    [InlineData("en-US", "Unable to reset your password", "Request a new link")]
    [InlineData("pt-BR", null, null)]
    public async Task Rejected_reset_post_shows_recovery_only_for_browser_navigation(
        string culture, string? title, string? action)
    {
        using var ui = CreateUiHost(factory, "Production");
        using var client = ui.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/account/resetpassword?code=DO-NOT-REFLECT")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["_handler"] = "reset",
                ["_model.Password"] = "DO-NOT-REFLECT-PASSWORD",
            }),
        };
        request.Headers.Accept.ParseAdd(title is null ? "application/json" : "text/html");
        request.Headers.AcceptLanguage.ParseAdd(culture);

        using var response = await client.SendAsync(request);
        var html = WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        if (title is null)
        {
            Assert.Empty(html);
            return;
        }

        Assert.Contains(title, html);
        Assert.Equal("text/html", response.Content.Headers.ContentType?.MediaType);
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Equal("no-referrer", Assert.Single(response.Headers.GetValues("Referrer-Policy")));
        Assert.Contains(action!, html);
        Assert.Contains("href=\"/account/forgotpassword\"", html);
        Assert.DoesNotContain("DO-NOT-REFLECT", html);
    }

    [Fact]
    public async Task Invalid_reset_token_does_not_reveal_password_manager_account()
    {
        using var ui = CreateUiHost(factory);
        string userId, email;
        await using (var scope = ui.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var user = await TestDataSeeder.CreateUserAsync(users,
                $"invalid-reset-form-{Guid.NewGuid():N}", TestDataSeeder.DefaultPassword);
            userId = user.Id;
            email = user.Email!;
        }
        using var client = ui.CreateClient();
        var url = QueryHelpers.AddQueryString("/account/resetpassword", new Dictionary<string, string?>
        {
            ["userId"] = userId,
            ["code"] = WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes("invalid-token")),
        });
        var html = await client.GetStringAsync(url);
        Assert.Contains("Link de redefinição inválido ou expirado.", WebUtility.HtmlDecode(html));
        Assert.Contains("href=\"/account/forgotpassword\"", html);
        Assert.DoesNotContain("password-account", html);
        Assert.DoesNotContain(email, WebUtility.HtmlDecode(html));
        Assert.DoesNotContain("reset-password-form", html);
    }

    [Fact]
    public async Task Guidance_uses_configured_runtime_requirements_and_localized_copy()
    {
        using var isolated = SufficitIdentityTestFactory.CreateIsolated(new Dictionary<string, string?>
        {
            ["Sufficit:Identity:Password:RequiredLength"] = "16",
            ["Sufficit:Identity:Password:RequireNonAlphanumeric"] = "false",
            ["Sufficit:Identity:Password:RequiredUniqueChars"] = "5",
            ["Sufficit:Identity:Password:RejectBreached"] = "true",
        });
        using var ui = CreateUiHost(isolated);
        using var client = ui.CreateClient();
        var html = WebUtility.HtmlDecode(await client.GetStringAsync("/account/register?culture=en-US&ui-culture=en-US"));
        Assert.Contains("Use 16 to 100 characters.", html);
        Assert.Contains("Use at least 5 distinct characters.", html);
        Assert.DoesNotContain("passwords exposed in data breaches", html);
        Assert.Contains("data-password-minimum=\"16\"", html);
        Assert.Contains("data-password-unique=\"5\"", html);
        Assert.DoesNotContain("Include a symbol", html);
        using var scope = ui.Services.CreateScope();
        var policy = scope.ServiceProvider.GetRequiredService<IAccountPasswordPolicyProvider>().GetPolicy();
        var runtime = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>().Options.Password;
        Assert.Equal(runtime.RequiredLength, policy.RequiredLength);
        Assert.Equal(runtime.RequireNonAlphanumeric, policy.RequireNonAlphanumeric);
        Assert.Equal(runtime.RequiredUniqueChars, policy.RequiredUniqueChars);
    }

    [Fact]
    public async Task Notification_form_saves_both_switches_and_audits_the_post_network()
    {
        using var ui = CreateUiHost(factory, notificationMfa: true);
        string userId;
        await using (var scope = ui.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var user = await TestDataSeeder.CreateUserAsync(users,
                $"notification-form-{Guid.NewGuid():N}", TestDataSeeder.DefaultPassword);
            Assert.True((await users.SetTwoFactorEnabledAsync(user, true)).Succeeded);
            userId = user.Id;
        }

        using var client = ui.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://sts.tests.local"), AllowAutoRedirect = false,
        });
        using var signedIn = await client.GetAsync("/password-tests/signin/" + userId);
        signedIn.EnsureSuccessStatusCode();
        const string page = "/manage/notifications";
        var parser = new HtmlParser();
        var document = parser.ParseDocument(await client.GetStringAsync(page));
        var form = Assert.Single(document.QuerySelectorAll("form#notification-preferences-form"));
        var saveButton = Assert.Single(document.QuerySelectorAll(".notifications-page button[type='submit']"));
        Assert.Equal("notification-preferences-form", saveButton.GetAttribute("form"));
        Assert.NotNull(saveButton.Closest(".notification-save-bar"));
        Assert.Equal(2, form.QuerySelectorAll("input[type='checkbox'][name='enabled'][checked]").Length);

        var fields = HiddenFields(form);
        Assert.Contains(new KeyValuePair<string, string>("_handler", "notification-preferences"), fields);
        Assert.Equal(2, fields.Count(field => field.Key == "initiallyEnabled"));
        // Unchecked checkboxes are omitted from the request.
        using var posted = await client.PostAsync(page, new FormUrlEncodedContent(fields));
        posted.EnsureSuccessStatusCode();
        var postedHtml = await posted.Content.ReadAsStringAsync();
        Assert.Contains("Preferências salvas.", WebUtility.HtmlDecode(postedHtml));

        await using var verification = ui.Services.CreateAsyncScope();
        var database = verification.ServiceProvider.GetRequiredService<AppDbContext>();
        var preferences = database.AccountNotificationPreferences.AsNoTracking().Where(row => row.UserId == userId);
        var saved = await preferences.ToListAsync();
        Assert.Equal(new[] { "Lockout", "Password" }, saved.Select(row => row.Kind).Order());
        Assert.All(saved, row => Assert.False(row.Enabled));

        var audits = await database.ManagementAuditEvents.Where(row => row.OperatorSubject == userId
            && row.ReasonCode == AccountNotificationPreferencesService.ChangedReasonCode).ToListAsync();
        Assert.Equal(2, audits.Count);
        foreach (var audit in audits)
        {
            using var after = JsonDocument.Parse(audit.AfterJson!);
            Assert.Equal("2001:db8:1234:5678::/64", after.RootElement.GetProperty("client").GetString());
        }

        var editedForm = Assert.Single(parser.ParseDocument(postedHtml).QuerySelectorAll("form#notification-preferences-form"));
        var restoreFields = HiddenFields(editedForm);
        Assert.DoesNotContain(restoreFields, field => field.Key == "initiallyEnabled");
        restoreFields.Add(new("enabled", "notify-Password-Email"));
        restoreFields.Add(new("enabled", "notify-Lockout-Email"));
        using var restored = await client.PostAsync(page, new FormUrlEncodedContent(restoreFields));
        restored.EnsureSuccessStatusCode();
        Assert.Contains("Preferências salvas.", WebUtility.HtmlDecode(await restored.Content.ReadAsStringAsync()));
        Assert.All(await preferences.ToListAsync(), row => Assert.True(row.Enabled));

        // The password preference was unchecked when this older form was rendered.
        restoreFields.RemoveAll(field => field is { Key: "enabled", Value: "notify-Password-Email" });
        using var unchanged = await client.PostAsync(page, new FormUrlEncodedContent(restoreFields));
        unchanged.EnsureSuccessStatusCode();
        Assert.All(await preferences.ToListAsync(), row => Assert.True(row.Enabled));

        static List<KeyValuePair<string, string>> HiddenFields(AngleSharp.Dom.IElement form) => form
            .QuerySelectorAll("input[type='hidden'][name]")
            .Select(input => new KeyValuePair<string, string>(input.GetAttribute("name")!, input.GetAttribute("value") ?? ""))
            .ToList();
    }

    [Fact]
    public async Task Authenticator_code_requests_a_numeric_keyboard_and_recovery_code_accepts_text()
    {
        using var ui = CreateUiHost(factory);
        string userId;
        await using (var scope = ui.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var user = await TestDataSeeder.CreateUserAsync(users,
                $"authenticator-form-{Guid.NewGuid():N}", TestDataSeeder.DefaultPassword);
            Assert.True((await users.ResetAuthenticatorKeyAsync(user)).Succeeded);
            Assert.True((await users.SetTwoFactorEnabledAsync(user, true)).Succeeded);
            userId = user.Id;
        }

        using var client = ui.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://sts.tests.local"), AllowAutoRedirect = false,
        });
        using var challenge = await client.PostAsync("/password-tests/start-2fa/" + userId, content: null);
        challenge.EnsureSuccessStatusCode();

        var parser = new HtmlParser();
        var authenticator = parser.ParseDocument(await client.GetStringAsync("/account/loginwith2fa"))
            .QuerySelector("input#code");
        Assert.NotNull(authenticator);
        Assert.Equal("numeric", authenticator.GetAttribute("inputmode"));
        Assert.Equal("text", authenticator.GetAttribute("type"));
        Assert.Equal("one-time-code", authenticator.GetAttribute("autocomplete"));

        var recovery = parser.ParseDocument(await client.GetStringAsync("/account/loginwithrecoverycode"))
            .QuerySelector("input#code");
        Assert.NotNull(recovery);
        Assert.Equal("text", recovery.GetAttribute("type"));
        Assert.Null(recovery.GetAttribute("inputmode"));
    }

    private static WebApplicationFactory<SufficitIdentityTestFactory> CreateUiHost(
        SufficitIdentityTestFactory source, string? environment = null, bool notificationMfa = false) => source.WithWebHostBuilder(builder =>
    {
        if (environment is not null) builder.UseEnvironment(environment);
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
            if (notificationMfa)
            {
                app.Use(async (context, next) =>
                {
                    if (HttpMethods.IsPost(context.Request.Method))
                        context.Connection.RemoteIpAddress = IPAddress.Parse("2001:db8:1234:5678::9");
                    await next();
                });
            }
            app.UseAntiforgery();
            app.UseEndpoints(endpoints =>
            {
                endpoints.MapRazorComponents<Sufficit.Identity.UI.Components.App>().AddInteractiveServerRenderMode();
                endpoints.MapPost("/password-tests/start-2fa/{id}", async (string id,
                    UserManager<ApplicationUser> users, SignInManager<ApplicationUser> signIn) =>
                {
                    var user = await users.FindByIdAsync(id);
                    var result = await signIn.PasswordSignInAsync(user!, TestDataSeeder.DefaultPassword,
                        isPersistent: false, lockoutOnFailure: false);
                    return result.RequiresTwoFactor ? Results.Ok() : Results.Conflict();
                });
                endpoints.MapGet("/password-tests/signin/{id}", async (string id,
                    UserManager<ApplicationUser> users, SignInManager<ApplicationUser> signIn) =>
                {
                    var user = await users.FindByIdAsync(id);
                    await signIn.SignInWithClaimsAsync(user!, false,
                        notificationMfa ? [new Claim("amr", "mfa")] : []);
                    return Results.Ok();
                });
            });
        });
    });

    private static Dictionary<string, string> ReadInputs(string html)
    {
        // HTML attribute names are case-insensitive. Older SUI packages
        // forward Name as an input attribute; current SUI emits name directly.
        var result = new Dictionary<string, string>();
        foreach (Match input in Regex.Matches(html, @"<input\b[^>]*>", RegexOptions.IgnoreCase))
        {
            var name = Regex.Match(input.Value, "\\bname=\"([^\"]*)\"", RegexOptions.IgnoreCase);
            if (!name.Success) continue;
            var value = Regex.Match(input.Value, "\\bvalue=\"([^\"]*)\"", RegexOptions.IgnoreCase);
            result[WebUtility.HtmlDecode(name.Groups[1].Value)] = WebUtility.HtmlDecode(value.Groups[1].Value);
        }
        return result;
    }
}
