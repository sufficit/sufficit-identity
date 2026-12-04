using System.Reflection;
using System.Runtime.Loader;

namespace Sufficit.Identity.STS.Integrations.Plugins;

/// <summary>
/// Holds one plugin assembly so it can be unloaded when its file changes or leaves the allow-list.
/// Every dependency resolves from the server itself: a plugin shares the contract assembly with
/// the server (or its types would not be the server's) and brings no libraries of its own.
/// </summary>
internal sealed class IntegrationPluginLoadContext(string name)
    : AssemblyLoadContext("integration-plugin:" + name, isCollectible: true)
{
    protected override Assembly? Load(AssemblyName assemblyName) => null;
}
