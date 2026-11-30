using System.Net;

namespace Sufficit.Identity.STS;

/// <summary>
/// The one relaxation of exact redirect URI matching: RFC 8252 section 7.3
/// requires an authorization server to accept any port on a loopback IP
/// redirect URI, because a native application binds whichever port the
/// operating system hands it at the time of the request.
/// </summary>
/// <remarks>
/// It applies to <c>http</c> URIs whose host is a loopback IP literal
/// (<c>127.0.0.1</c>, <c>[::1]</c>). <c>localhost</c> is left to exact
/// matching: section 8.3 discourages it, since the name can resolve to
/// something other than the loopback interface.
/// </remarks>
internal static class LoopbackRedirectUri
{
    /// <summary>
    /// Whether <paramref name="requested"/> is a loopback IP redirect URI
    /// that differs from <paramref name="registered"/> in nothing but its port.
    /// </summary>
    public static bool MatchesIgnoringPort(string requested, string registered) =>
        TryParse(requested, out var request)
        && TryParse(registered, out var registration)
        && request.Address.Equals(registration.Address)
        && string.Equals(request.Uri.AbsolutePath, registration.Uri.AbsolutePath, StringComparison.Ordinal)
        && string.Equals(request.Uri.Query, registration.Uri.Query, StringComparison.Ordinal);

    private static bool TryParse(string value, out (Uri Uri, IPAddress Address) parsed)
    {
        parsed = default;
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.Ordinal)
            || uri.HostNameType is not (UriHostNameType.IPv4 or UriHostNameType.IPv6)
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Fragment)
            || !IPAddress.TryParse(uri.Host.Trim('[', ']'), out var address)
            || !IPAddress.IsLoopback(address))
        {
            return false;
        }

        parsed = (uri, address);
        return true;
    }
}
