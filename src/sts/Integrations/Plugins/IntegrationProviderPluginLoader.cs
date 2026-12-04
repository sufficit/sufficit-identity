using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Sufficit.Identity.Application.Integrations;

namespace Sufficit.Identity.STS.Integrations.Plugins;

/// <summary>
/// Loads integration provider plugins from a directory, and only the ones an operator pinned.
/// <para>
/// A plugin runs inside the identity server, with everything the server can reach. So nothing is
/// loaded because it sits in the directory: a file runs only when the node's configuration lists
/// its name with the SHA-256 of its content, and the bytes that were hashed are the bytes that
/// are loaded. A file that anyone but its owner can write is refused.
/// </para>
/// <code>
/// "IntegrationPlugins": {
///   "Directory": "/opt/identity/plugins",
///   "Allowed": { "Example.Provider.dll": "&lt;sha-256 in hex&gt;" }
/// }
/// </code>
/// </summary>
public sealed class IntegrationProviderPluginLoader(ILogger<IntegrationProviderPluginLoader> logger) : IDisposable
{
    public const string SectionName = "Sufficit:Identity:IntegrationPlugins";

    private readonly Lock gate = new();
    private readonly Dictionary<string, Loaded> loaded = new(StringComparer.Ordinal);

    private sealed record Loaded(string Hash, IntegrationPluginLoadContext Context, IReadOnlyList<IIntegrationProviderPlugin> Plugins);

    /// <summary>The last outcome per allow-listed file.</summary>
    public IReadOnlyList<IntegrationPluginFile> Files { get; private set; } = [];

    /// <summary>
    /// Brings the loaded set in line with the allow-list and returns the plugins now loaded.
    /// Files that left the list, or whose pinned hash changed, are unloaded.
    /// </summary>
    public IReadOnlyList<IIntegrationProviderPlugin> Load(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var section = configuration.GetSection(SectionName);
        var directory = section["Directory"]?.Trim();
        var allowed = section.GetSection("Allowed").GetChildren()
            .Where(child => !string.IsNullOrWhiteSpace(child.Value))
            .ToDictionary(child => child.Key, child => child.Value!.Trim().ToLowerInvariant(), StringComparer.Ordinal);

        lock (gate)
        {
            var report = new List<IntegrationPluginFile>();
            foreach (var stale in loaded.Keys.Where(file => !allowed.TryGetValue(file, out var hash) || hash != loaded[file].Hash).ToArray())
                Unload(stale);

            if (!string.IsNullOrEmpty(directory))
                foreach (var (file, hash) in allowed.OrderBy(pair => pair.Key, StringComparer.Ordinal))
                    report.Add(LoadOne(directory, file, hash));

            Files = report;
            return loaded.Values.SelectMany(entry => entry.Plugins).ToArray();
        }
    }

    private IntegrationPluginFile LoadOne(string directory, string file, string hash)
    {
        IntegrationPluginFile Outcome(string state, IReadOnlyList<string>? names = null)
        {
            if (state != "loaded")
            {
                Unload(file);
                logger.LogWarning("Integration plugin {File} was not loaded: {State}.", file, state);
            }
            return new IntegrationPluginFile(file, state, names ?? []);
        }

        if (file != Path.GetFileName(file) || !file.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
            return Outcome("invalid_name");
        if (hash.Length != 64 || !hash.All(Uri.IsHexDigit)) return Outcome("invalid_hash");
        if (loaded.TryGetValue(file, out var current) && current.Hash == hash)
            return new IntegrationPluginFile(file, "loaded", current.Plugins.Select(plugin => plugin.Name).ToArray());

        var path = Path.Combine(directory, file);
        byte[] bytes;
        try
        {
            if (!File.Exists(path)) return Outcome("missing");
            if (WritableByOthers(path) || WritableByOthers(directory)) return Outcome("writable");
            bytes = File.ReadAllBytes(path);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return Outcome("missing");
        }
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes), Convert.FromHexString(hash)))
            return Outcome("hash_mismatch");

        var context = new IntegrationPluginLoadContext(file);
        try
        {
            // From the bytes that were just hashed, never from the path again.
            using var stream = new MemoryStream(bytes, writable: false);
            var assembly = context.LoadFromStream(stream);
            var plugins = assembly.GetExportedTypes()
                .Where(type => type is { IsClass: true, IsAbstract: false }
                    && typeof(IIntegrationProviderPlugin).IsAssignableFrom(type)
                    && type.GetConstructor(Type.EmptyTypes) is not null)
                .Select(type => (IIntegrationProviderPlugin)Activator.CreateInstance(type)!)
                .ToArray();
            if (plugins.Length == 0)
            {
                context.Unload();
                return Outcome("no_plugin");
            }
            loaded[file] = new Loaded(hash, context, plugins);
            logger.LogInformation("Integration plugin {File} loaded with {Count} plugin(s).", file, plugins.Length);
            return new IntegrationPluginFile(file, "loaded", plugins.Select(plugin => plugin.Name).ToArray());
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            context.Unload();
            logger.LogError("Integration plugin {File} failed to load ({Error}).", file, error.GetType().Name);
            return Outcome("load_failed");
        }
    }

    private void Unload(string file)
    {
        if (!loaded.Remove(file, out var entry)) return;
        entry.Context.Unload();
        logger.LogInformation("Integration plugin {File} unloaded.", file);
    }

    private static bool WritableByOthers(string path)
    {
        if (OperatingSystem.IsWindows()) return false;
        var mode = File.GetUnixFileMode(path);
        return (mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0;
    }

    public void Dispose()
    {
        lock (gate)
            foreach (var file in loaded.Keys.ToArray()) Unload(file);
    }
}
