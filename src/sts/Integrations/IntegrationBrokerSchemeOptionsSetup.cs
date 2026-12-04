using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.Extensions.Options;

namespace Sufficit.Identity.STS.Integrations;

/// <summary>
/// Builds the options of a broker-only scheme from the registry's current snapshot. Options are
/// created on first use and cached per scheme; the runtime drops the cached entry when the
/// provider's credentials or settings change, so the next request builds them again.
/// </summary>
internal sealed class IntegrationBrokerSchemeOptionsSetup(
    IntegrationOAuthProviderRegistry registry,
    IOptions<AuthenticationOptions> authentication) : IConfigureNamedOptions<OAuthOptions>
{
    public void Configure(OAuthOptions options)
    {
    }

    public void Configure(string? name, OAuthOptions options)
    {
        if (name is null || !registry.Current.BrokerSchemes.TryGetValue(name, out var scheme)) return;
        var descriptor = scheme.Descriptor;
        var settings = scheme.Settings;

        ServiceCollectionExtensions.ConfigureExternalProvider(options);
        // AddOAuth would default this from the authentication options; a scheme added while the
        // server runs has to say it.
        options.SignInScheme ??= authentication.Value.DefaultSignInScheme ?? authentication.Value.DefaultScheme;
        options.ClientId = scheme.ClientId;
        options.ClientSecret = scheme.ClientSecret;
        options.CallbackPath = descriptor.CallbackPath;
        options.AuthorizationEndpoint = descriptor.AuthorizationEndpoint;
        options.TokenEndpoint = descriptor.TokenEndpoint;
        if (descriptor.UserInformationEndpoint is not null)
            options.UserInformationEndpoint = descriptor.UserInformationEndpoint;
        options.UsePkce = descriptor.UsePkce;
        options.Events.OnRedirectToAuthorizationEndpoint = context =>
        {
            context.Response.Redirect(IntegrationAuthorizationRedirect.Append(context.RedirectUri, settings));
            return Task.CompletedTask;
        };
    }
}
