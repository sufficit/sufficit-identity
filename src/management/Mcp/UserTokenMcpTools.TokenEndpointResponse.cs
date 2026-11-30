using System.Text.Json;

namespace Sufficit.Identity.Management.Mcp;

public sealed partial class UserTokenMcpTools
{
    /// <summary>A parsed answer of the device authorization or token endpoint.</summary>
    private sealed class TokenEndpointResponse(bool ok, JsonDocument document) : IDisposable
    {
        public bool Ok { get; } = ok;
        public JsonElement Body => document.RootElement;
        public void Dispose() => document.Dispose();
    }
}
