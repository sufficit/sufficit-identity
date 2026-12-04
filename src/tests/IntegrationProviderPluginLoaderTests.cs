using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Sufficit.Identity.STS.Integrations;
using Sufficit.Identity.STS.Integrations.Plugins;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// A plugin runs inside the identity server, so a file must be pinned by hash to run at all.
/// </summary>
public sealed class IntegrationProviderPluginLoaderTests : IDisposable
{
    private const string File = "Sample.Provider.dll";
    private readonly string directory = Path.Combine(Path.GetTempPath(), "identity-plugins-" + Guid.NewGuid().ToString("N"));
    private readonly string path;
    private readonly string hash;

    public IntegrationProviderPluginLoaderTests()
    {
        Directory.CreateDirectory(directory);
        path = Path.Combine(directory, File);
        System.IO.File.Copy(typeof(SampleIntegrationProviderPlugin).Assembly.Location, path);
        if (!OperatingSystem.IsWindows())
        {
            System.IO.File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            System.IO.File.SetUnixFileMode(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        hash = Convert.ToHexString(SHA256.HashData(System.IO.File.ReadAllBytes(path)));
    }

    public void Dispose()
    {
        try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private IConfiguration Configuration(string? pinned, string? file = File, params (string Key, string Value)[] extra)
    {
        var values = new Dictionary<string, string?>
        {
            [$"{IntegrationProviderPluginLoader.SectionName}:Directory"] = directory,
        };
        if (pinned is not null && file is not null)
            values[$"{IntegrationProviderPluginLoader.SectionName}:Allowed:{file}"] = pinned;
        foreach (var (key, value) in extra) values[key] = value;
        return new ConfigurationBuilder().AddInMemoryCollection(values).Build();
    }

    private static IntegrationProviderPluginLoader Loader() => new(NullLogger<IntegrationProviderPluginLoader>.Instance);

    [Fact]
    public void A_pinned_file_is_loaded_and_its_valid_providers_join_the_catalog()
    {
        using var loader = Loader();
        var configuration = Configuration(hash.ToLowerInvariant(),
            extra: ("Sufficit:Identity:ExternalProviders:Sample:Tenant", "t1"));

        var plugins = loader.Load(configuration);

        var plugin = Assert.Single(plugins);
        Assert.Equal("Sample", plugin.Name);
        Assert.Equal("loaded", Assert.Single(loader.Files).State);

        var all = IntegrationOAuthProviderCatalog.All(configuration, plugins);
        var sample = all.Single(descriptor => descriptor.Id == "sample");
        Assert.Equal("plugin:Sample", sample.Source);
        Assert.Equal("SampleIntegration", sample.Scheme);
        Assert.Equal("/signin-sample", sample.CallbackPath);
        Assert.Equal("t1", IntegrationOAuthProviderSettings.Read(sample, configuration).AccessHeaders["X-Sample-Tenant"]);
        // The unsafe definitions were dropped, and the real Discord was not replaced.
        Assert.DoesNotContain(all, descriptor => descriptor.Id is "insecure" or "bad name");
        Assert.Equal("https://discord.com/oauth2/authorize", all.Single(descriptor => descriptor.Id == "discord").AuthorizationEndpoint);
        Assert.Equal("plugin:Discord", all.Single(descriptor => descriptor.Id == "discord").Source);
    }

    [Fact]
    public void Loading_twice_reuses_the_plugin_and_leaving_the_list_unloads_it()
    {
        using var loader = Loader();
        var first = Assert.Single(loader.Load(Configuration(hash)));
        Assert.Same(first, Assert.Single(loader.Load(Configuration(hash))));
        Assert.Empty(loader.Load(Configuration(pinned: null)));
        Assert.Empty(loader.Files);
    }

    [Fact]
    public void A_file_that_is_not_listed_never_runs()
    {
        using var loader = Loader();
        Assert.Empty(loader.Load(Configuration(pinned: null)));
        Assert.Empty(loader.Load(new ConfigurationBuilder().Build()));
    }

    [Fact]
    public void A_file_whose_content_differs_from_the_pinned_hash_never_runs()
    {
        using var loader = Loader();
        Assert.Empty(loader.Load(Configuration(new string('0', 64))));
        Assert.Equal("hash_mismatch", Assert.Single(loader.Files).State);

        // Loaded while it matched, then replaced on disk under a changed pin: it is unloaded.
        Assert.Single(loader.Load(Configuration(hash)));
        Assert.Empty(loader.Load(Configuration(new string('a', 64))));
    }

    [Theory]
    [InlineData("../Sample.Provider.dll", "invalid_name")]
    [InlineData("Sample.Provider.exe", "invalid_name")]
    [InlineData("Missing.dll", "missing")]
    public void Names_outside_the_directory_or_absent_are_refused(string file, string state)
    {
        using var loader = Loader();
        Assert.Empty(loader.Load(Configuration(hash, file)));
        Assert.Equal(state, Assert.Single(loader.Files).State);
    }

    [Fact]
    public void A_malformed_hash_is_refused()
    {
        using var loader = Loader();
        Assert.Empty(loader.Load(Configuration("not-a-hash")));
        Assert.Equal("invalid_hash", Assert.Single(loader.Files).State);
    }

    [Fact]
    public void A_file_others_can_write_is_refused_even_when_its_hash_matches()
    {
        if (OperatingSystem.IsWindows()) return;
        System.IO.File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupWrite);
        using var loader = Loader();
        Assert.Empty(loader.Load(Configuration(hash)));
        Assert.Equal("writable", Assert.Single(loader.Files).State);
    }
}
