using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.Extensions.Localization;
using Sufficit.Blazor.UI.Services;
using Sufficit.Identity.UI.Vault.Components.Secrets;

namespace Sufficit.Identity.UI.Vault.Components.Pages;

public partial class AdminGlobalVault
{
    private const string Scope = "global";
    private readonly VaultSecretBrowser browser = new();
    private AdminSecretForm form = new();
    private VaultSecretDetail? detail;
    private ElementReference editorRegion;
    private bool loading = true;
    private bool saving;
    private bool showEditor;
    private bool focusEditor;
    private bool focusSelected;
    private bool canManage;
    private bool canResolve;
    private string? loadError;

    [CascadingParameter] private Task<AuthenticationState>? AuthenticationState { get; set; }

    protected override async Task OnInitializedAsync()
    {
        form.Localizer = L;
        if (AuthenticationState is not null)
        {
            var user = (await AuthenticationState).User;
            canManage = (await Authorization.AuthorizeAsync(user, VaultUiPolicies.AdminManage)).Succeeded;
            canResolve = (await Authorization.AuthorizeAsync(user, VaultUiPolicies.AdminResolve)).Succeeded;
        }
        await LoadAsync();
    }

    protected override async Task OnAfterRenderAsync(bool firstRender)
    {
        if (focusEditor)
        {
            focusEditor = false;
            await editorRegion.FocusAsync();
        }
        if (focusSelected)
        {
            focusSelected = false;
            if (detail is not null) await detail.FocusAsync();
        }
    }

    private async Task LoadAsync()
    {
        loading = true;
        loadError = null;
        var result = await Data.ListAdminAsync();
        if (result.IsSuccess && result.Value is not null)
        {
            browser.Load(result.Value.Select(item =>
                new VaultSecretEntry(item.Name, item.UpdatedAtUtc, item.UpdatedBy, item.ExpiresAtUtc)));
        }
        else
        {
            browser.Clear();
            loadError = result.Error ?? L["Vault.Data.OperationFailed"].Value;
        }
        loading = false;
    }

    private void Refresh() { }

    private void FocusSelected(VaultSecretEntry _) => focusSelected = true;

    private void ToggleEditor()
    {
        if (showEditor) CloseEditor();
        else OpenEditor();
    }

    private void OpenEditor(string? name = null)
    {
        form = new AdminSecretForm { Name = name ?? string.Empty, Localizer = L };
        showEditor = true;
        focusEditor = true;
    }

    private void CloseEditor()
    {
        form.Name = string.Empty;
        form.Value = string.Empty;
        showEditor = false;
    }

    private Task RevealAsync(string name) => Dialogs.ShowAsync<VaultSecretReveal>(
        L["Vault.Reveal.GlobalTitle"].Value,
        new Dictionary<string, object?>
        {
            [nameof(VaultSecretReveal.SecretName)] = name,
            [nameof(VaultSecretReveal.Scope)] = Scope
        },
        new SUIDialogOptions { Icon = "shield" });

    private async Task SaveAsync()
    {
        saving = true;
        var result = await Data.PutAdminAsync(form.Name, form.Value);
        Notify(result.IsSuccess, L["Vault.AdminVault.GlobalSecretSaved"].Value, result.Error);
        if (result.IsSuccess)
        {
            CloseEditor();
            browser.ResetFilters();
            await LoadAsync();
            browser.Select(result.Value?.Name);
        }
        saving = false;
    }

    private async Task DeleteAsync(string name)
    {
        saving = true;
        var result = await Data.DeleteAdminAsync(name);
        Notify(result.IsSuccess, L["Vault.AdminVault.GlobalSecretRemoved"].Value, result.Error);
        if (result.IsSuccess) await LoadAsync();
        saving = false;
    }

    private void Notify(bool succeeded, string successMessage, string? error)
    {
        if (succeeded) Toast.Success(successMessage);
        else Toast.Error(error ?? L["Vault.Data.OperationFailed"].Value);
    }

    private sealed class AdminSecretForm : IValidatableObject
    {
        public IStringLocalizer<Sufficit.Identity.UI.Vault.Resources.VaultResource>? Localizer { get; set; }

        public string Name { get; set; } = string.Empty;

        public string Value { get; set; } = string.Empty;

        public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
        {
            if (Localizer is null)
                throw new InvalidOperationException("Localizer must be assigned before validation.");
            var l = Localizer;

            if (string.IsNullOrWhiteSpace(Name))
                yield return new ValidationResult(l["Vault.AdminVault.Validation.NameRequired"].Value, [nameof(Name)]);

            if (string.IsNullOrWhiteSpace(Value))
                yield return new ValidationResult(l["Vault.AdminVault.Validation.ValueRequired"].Value, [nameof(Value)]);
        }
    }
}
