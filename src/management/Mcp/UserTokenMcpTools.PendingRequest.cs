namespace Sufficit.Identity.Management.Mcp;

public sealed partial class UserTokenMcpTools
{
    /// <summary>What a requestId carries, protected and time-limited.</summary>
    internal sealed record PendingRequest(
        string DeviceCode, string ClientId, string Subject, string Origin);
}
