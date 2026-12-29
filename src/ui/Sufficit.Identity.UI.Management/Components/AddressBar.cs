using Microsoft.JSInterop;

namespace Sufficit.Identity.UI.Management.Components;

/// <summary>
/// Keeps a page's filters in the address without navigating. Going through
/// NavigationManager runs the router, which drops the page while its policy is
/// checked again and rebuilds it from the database. NavigationManager.Uri
/// therefore stays at the opening address: callers must rewrite every query
/// parameter they own and load their own data.
/// </summary>
internal static class AddressBar
{
    private const string ModulePath = "./_content/Sufficit.Identity.UI.Management/address-bar.js";

    /// <summary>
    /// Best effort: the page already shows the new selection, so a failure
    /// only leaves the shareable address behind until the next change.
    /// </summary>
    public static async Task ReplaceAsync(IJSRuntime js, string uri)
    {
        try
        {
            await using var module = await js.InvokeAsync<IJSObjectReference>("import", ModulePath);
            await module.InvokeVoidAsync("replaceUrl", uri);
        }
        catch (JSException) { }
        catch (JSDisconnectedException) { }
        catch (OperationCanceledException) { }
    }
}
