using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.Localization;
using Sufficit.Blazor.UI.Services;
using Sufficit.Identity.Management.Vault;
using Sufficit.Identity.UI.Vault.Components.Secrets;

namespace Sufficit.Identity.UI.Vault.Components.Pages;

public partial class UserVault
{
    private const string Namespace = "personal";
    private string PersonalSecretHint => $"{L["Vault.UserVault.PersonalSecretHintPrefix"].Value} example/api-key.";
    private PersonalSecretForm form = new();
    private IReadOnlyList<UserVaultManagedCredentialMetadata> managedCredentials = [];
    private readonly VaultSecretBrowser browser = new();
    private VaultSecretDetail? detail;
    private bool showEditor;
    private bool focusSelected;
    private bool focusEditor;
    private ElementReference editorRegion;
    private static readonly RenderFragment EmptyError = _ => { };
    private bool loading = true;
    private bool saving;
    private string? loadError;

    protected override async Task OnInitializedAsync()
    {
        form.Localizer = L;
        await LoadAsync();
    }

    private async Task LoadAsync()
    {
        loading = true;
        loadError = null;
        var result = await Data.LoadPersonalOverviewAsync();
        if (result.IsSuccess && result.Value is not null)
        {
            browser.Load(result.Value.PersonalSecrets.Select(item =>
                new VaultSecretEntry(item.Name, item.UpdatedAtUtc)));
            managedCredentials = result.Value.ManagedCredentials;
        }
        else
        {
            browser.Clear();
            managedCredentials = [];
            loadError = result.Error;
        }
        loading = false;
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

    private void Refresh() { }

    private void FocusSelected(VaultSecretEntry _) => focusSelected = true;

    private void ToggleEditor()
    {
        if (showEditor) CloseEditor();
        else OpenEditor();
    }

    private void OpenEditor(string? name = null)
    {
        form = new PersonalSecretForm { Name = name ?? string.Empty, Localizer = L };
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
        L["Vault.Reveal.Title"].Value,
        new Dictionary<string, object?> { [nameof(VaultSecretReveal.SecretName)] = name },
        new SUIDialogOptions { Icon = "shield" });

    private async Task SaveAsync()
    {
        saving = true;
        var result = await Data.PutPersonalAsync(Namespace, form.Name, form.Value);
        Notify(result.IsSuccess, L["Vault.UserVault.SecretSavedWithEnvelope"].Value, result.Error);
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
        var result = await Data.DeletePersonalAsync(Namespace, name);
        Notify(result.IsSuccess, L["Vault.UserVault.SecretRemoved"].Value, result.Error);
        if (result.IsSuccess) await LoadAsync();
        saving = false;
    }

    private void Notify(bool succeeded, string successMessage, string? error)
    {
        if (succeeded) Toast.Success(successMessage);
        else Toast.Error(error ?? L["Vault.Data.OperationFailed"].Value);
    }

    private sealed class PersonalSecretForm : IValidatableObject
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
            {
                yield return new ValidationResult(l["Vault.UserVault.Validation.NameRequired"].Value, [nameof(Name)]);
            }
            else
            {
                if (Name.Length > 128)
                    yield return new ValidationResult(l["Vault.UserVault.Validation.NameMaxLength"].Value, [nameof(Name)]);

                if (!System.Text.RegularExpressions.Regex.IsMatch(
                        Name,
                        @"^(?!/)(?!.*(?:\.\.|//))[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+(?<!/)$"))
                    yield return new ValidationResult(l["Vault.UserVault.Validation.NamePattern"].Value, [nameof(Name)]);
            }

            if (string.IsNullOrWhiteSpace(Value))
                yield return new ValidationResult(l["Vault.UserVault.Validation.ValueRequired"].Value, [nameof(Value)]);
            else if (Value.Length > 16384)
                yield return new ValidationResult(l["Vault.UserVault.Validation.ValueMaxLength"].Value, [nameof(Value)]);
        }
    }
}
