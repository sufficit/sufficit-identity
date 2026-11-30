namespace Sufficit.Identity.UI.Vault.Components.Secrets;

/// <summary>Search, filter and selection state behind a Vault secret list.
/// The page owns one instance and hands it to <see cref="VaultSecretInventory"/>
/// and <see cref="VaultSecretDetail"/> so both views stay in step.</summary>
public sealed class VaultSecretBrowser
{
    public IReadOnlyList<VaultSecretEntry> Items { get; private set; } = [];
    public IReadOnlyList<VaultSecretEntry> Visible { get; private set; } = [];
    public VaultSecretEntry? Selected { get; private set; }
    public string Search { get; private set; } = string.Empty;
    public VaultSecretFilter Filter { get; private set; }

    public void Load(IEnumerable<VaultSecretEntry> items)
    {
        Items = items.ToArray();
        Apply();
    }

    public void Clear() => Load([]);

    public void SetSearch(string? value)
    {
        Search = value ?? string.Empty;
        Apply();
    }

    public void SetFilter(VaultSecretFilter value)
    {
        Filter = value;
        Apply();
    }

    public void ResetFilters()
    {
        Search = string.Empty;
        Filter = VaultSecretFilter.All;
        Apply();
    }

    public void Select(VaultSecretEntry item) => Selected = item;

    public void Select(string? name)
    {
        if (Visible.FirstOrDefault(item => string.Equals(item.Name, name, StringComparison.Ordinal)) is { } match)
            Selected = match;
    }

    private void Apply()
    {
        var term = Search.Trim();
        Visible = Items.Where(item =>
            item.Name.Contains(term, StringComparison.OrdinalIgnoreCase)
            && VaultSecretKinds.Matches(item.Name, Filter)).ToArray();
        Selected = Visible.FirstOrDefault(item =>
            string.Equals(item.Name, Selected?.Name, StringComparison.Ordinal)) ?? Visible.FirstOrDefault();
    }
}
