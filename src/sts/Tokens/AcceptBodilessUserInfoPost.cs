using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Http;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Sufficit.Identity.STS.Tokens;

/// <summary>
/// Lets a UserInfo request arrive as a POST that carries only the
/// Authorization header. OpenID Connect Core section 5.3 requires the
/// endpoint to support POST, and a POST without a body legitimately has no
/// Content-Type, but OpenIddict refuses any POST that lacks one.
/// </summary>
/// <remarks>
/// The request is given the form media type before OpenIddict extracts it. An
/// empty form has no parameters, so nothing is read from it; the access token
/// still comes from the header. A POST that does have a body keeps whatever
/// Content-Type it sent and is judged by OpenIddict as before.
/// </remarks>
internal sealed class AcceptBodilessUserInfoPost
    : IOpenIddictServerHandler<ExtractUserInfoRequestContext>
{
    private const string FormMediaType = "application/x-www-form-urlencoded";

    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor
            .CreateBuilder<ExtractUserInfoRequestContext>()
            .UseSingletonHandler<AcceptBodilessUserInfoPost>()
            .SetOrder(
                OpenIddictServerAspNetCoreHandlers
                    .ExtractGetOrPostRequest<ExtractUserInfoRequestContext>
                    .Descriptor.Order - 500)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public ValueTask HandleAsync(ExtractUserInfoRequestContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var request = context.Transaction.GetHttpRequest();
        if (request is not null
            && HttpMethods.IsPost(request.Method)
            && string.IsNullOrEmpty(request.ContentType)
            && request.ContentLength is null or 0
            && !request.Headers.ContainsKey(Microsoft.Net.Http.Headers.HeaderNames.TransferEncoding))
        {
            request.ContentType = FormMediaType;
        }

        return default;
    }
}
