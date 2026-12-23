using System.Diagnostics;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// Runs helpers/activate-cluster-release.sh against a stubbed ssh to pin when
/// each node leaves and returns to the load balancers.
/// </summary>
public sealed class ClusterActivationTrafficTests : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("sufficit-identity-traffic-");

    public void Dispose() => _root.Delete(recursive: true);

    [Fact]
    public async Task Each_node_is_drained_before_its_restart_and_restored_before_the_next_one()
    {
        var (exitCode, events) = await ActivateAsync();

        Assert.Equal(0, exitCode);
        Assert.Equal(
            ["drain one", "activate one new", "restore one", "drain two", "activate two new", "restore two"],
            events);
    }

    [Fact]
    public async Task A_node_that_cannot_be_drained_is_not_restarted_and_the_others_roll_back()
    {
        var (exitCode, events) = await ActivateAsync(failure: "drain two");

        Assert.Equal(1, exitCode);
        Assert.Equal(
            ["drain one", "activate one new", "restore one", "drain two", "drain one", "activate one old", "restore one"],
            events);
    }

    [Fact]
    public async Task A_failed_activation_returns_the_node_to_the_balancers()
    {
        var (exitCode, events) = await ActivateAsync(failure: "activate two new");

        Assert.Equal(1, exitCode);
        Assert.Equal(
            [
                "drain one", "activate one new", "restore one", "drain two", "activate two new", "restore two",
                "drain one", "activate one old", "restore one",
            ],
            events);
    }

    [Fact]
    public async Task Without_a_hook_the_rollout_works_as_before_and_warns()
    {
        var (exitCode, events) = await ActivateAsync(useHook: false);

        Assert.Equal(0, exitCode);
        Assert.Equal(["activate one new", "activate two new"], events);
    }

    private async Task<(int ExitCode, string[] Events)> ActivateAsync(string? failure = null, bool useHook = true)
    {
        var log = Path.Combine(_root.FullName, "events");
        await File.WriteAllTextAsync(log, string.Empty);
        const string record = """
            record() { echo "$1" >> "$EVENTS"; [[ "$1" != "$FAILURE" ]]; }

            """;
        var script = Path.Combine(_root.FullName, "activate-cluster-release.sh");
        File.Copy(Path.Combine(Repository(), "helpers/activate-cluster-release.sh"), script);
        await WriteExecutableAsync("verify-production-cluster.sh", "exit 0");
        await WriteExecutableAsync("hook", record + "record \"$1 $2\"");
        await WriteExecutableAsync("ssh", record + """
            command="${*: -1}"
            for argument in "$@"; do [[ $argument == root@* ]] && host=${argument#root@}; done
            case "$*" in
                *flock*) echo LOCK_ACQUIRED; read -r _ || true ;;
                *"bash -s"*) cat > /dev/null; echo /releases/old ;;
                *activate-release.sh*) record "activate $host ${command##*/}" ;;
                *) exit 64 ;;
            esac
            """);

        using var process = new Process
        {
            StartInfo = new ProcessStartInfo("/bin/bash", [script, "new", "revision", "one", "two"])
            {
                RedirectStandardError = true,
                RedirectStandardOutput = true,
            },
        };
        var environment = process.StartInfo.Environment;
        environment["PATH"] = _root.FullName + ":" + Environment.GetEnvironmentVariable("PATH");
        environment["XDG_RUNTIME_DIR"] = _root.FullName;
        environment["EVENTS"] = log;
        environment["FAILURE"] = failure ?? string.Empty;
        environment["IDENTITY_TRAFFIC_HOOK"] = useHook ? Path.Combine(_root.FullName, "hook") : string.Empty;
        foreach (var name in new[] { "IDENTITY_SSH_USER", "IDENTITY_COORDINATOR_HOST" })
            environment.Remove(name);

        Assert.True(process.Start());
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await process.WaitForExitAsync(timeout.Token);
        await output;
        Assert.Equal(!useHook, (await error).Contains("no IDENTITY_TRAFFIC_HOOK", StringComparison.Ordinal));
        return (process.ExitCode, await File.ReadAllLinesAsync(log));
    }

    private async Task WriteExecutableAsync(string name, string body)
    {
        var path = Path.Combine(_root.FullName, name);
        await File.WriteAllTextAsync(path, "#!/usr/bin/env bash\n" + body.ReplaceLineEndings("\n") + "\n");
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    private static string Repository()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "Sufficit.Identity.sln"))) return directory.FullName;
        }
        throw new InvalidOperationException("The repository root was not found.");
    }
}
