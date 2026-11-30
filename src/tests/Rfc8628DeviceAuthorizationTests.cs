using System.Net;
using Sufficit.Identity.Tests.Infrastructure;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// Pins what docs/rfc/RFC-8628-DEVICE-AUTHORIZATION-GRANT.md states about the
/// device authorization response and polling, beyond <see cref="DeviceFlowTests"/>.
/// </summary>
public sealed class Rfc8628DeviceAuthorizationTests
{
    [Fact]
    public async Task Device_authorization_response_and_polling_match_the_document()
    {
        await using var session = await ConformanceSession.StartAsync();
        var client = session.Anonymous;
        var (status, response) = await client.PostFormAsync("/connect/deviceauthorization", new Dictionary<string, string>
        {
            ["client_id"] = TestDataSeeder.DeviceClientId,
            ["client_secret"] = TestDataSeeder.DeviceClientSecret,
            ["scope"] = "openid",
        });

        // Section 3.2: the required members, plus the optional complete URI.
        Assert.Equal(HttpStatusCode.OK, status);
        var deviceCode = response.GetProperty("device_code").GetString()!;
        var userCode = response.GetProperty("user_code").GetString()!;
        var verificationUri = response.GetProperty("verification_uri").GetString()!;
        Assert.EndsWith("/connect/device", verificationUri);
        Assert.Equal(
            $"{verificationUri}?user_code={userCode}",
            response.GetProperty("verification_uri_complete").GetString());
        Assert.True(response.GetProperty("expires_in").GetInt32() > 0);

        // "interval" is optional and not sent: the client applies the
        // default of 5 seconds from section 3.2.
        Assert.False(response.TryGetProperty("interval", out _));

        // Section 3.5: polling before approval is authorization_pending.
        // The server does not answer slow_down; the rate limiter bounds
        // aggressive polling instead.
        var poll = new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
            ["device_code"] = deviceCode,
            ["client_id"] = TestDataSeeder.DeviceClientId,
            ["client_secret"] = TestDataSeeder.DeviceClientSecret,
        };
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var (pollStatus, pending) = await client.PostFormAsync("/connect/token", poll);
            Assert.Equal(HttpStatusCode.BadRequest, pollStatus);
            Assert.Equal("authorization_pending", pending.GetProperty("error").GetString());
        }

        poll["device_code"] = "not-a-device-code";
        var (unknownStatus, unknown) = await client.PostFormAsync("/connect/token", poll);
        Assert.Equal(HttpStatusCode.BadRequest, unknownStatus);
        Assert.Equal("invalid_grant", unknown.GetProperty("error").GetString());
    }
}
