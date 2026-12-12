using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Sufficit.Identity.Core.Services;
using Sufficit.Identity.Management;
using Sufficit.Identity.STS;
using Xunit;

namespace Sufficit.Identity.Tests;

public sealed class ClientCredentialOptionsTests
{
    private const string Setting = "Sufficit:Identity:ClientCredentials:MaximumActiveAdditionalSharedSecrets";

    private static IConfiguration Configuration(string limit) =>
        new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            [Setting] = limit,
        }).Build();

    [Theory]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("16")]
    [InlineData("invalid")]
    public void Invalid_limit_is_rejected_by_both_modules_at_startup(string limit)
    {
        var config = Configuration(limit);
        var sts = Assert.Throws<InvalidOperationException>(() =>
            new ServiceCollection().AddSufficitIdentitySTS(config));
        var management = Assert.Throws<InvalidOperationException>(() =>
            new ServiceCollection().AddSufficitIdentityManagement(config));
        Assert.Contains(Setting, sts.Message);
        Assert.Contains(Setting, management.Message);
    }

    [Theory]
    [InlineData("8", 8)]
    [InlineData("15", 15)]
    public void Standalone_management_uses_the_same_section_as_the_sts(string limit, int expected)
    {
        var config = Configuration(limit);
        var services = new ServiceCollection();
        services.AddSufficitIdentityManagement(config);
        using var provider = services.BuildServiceProvider();
        var policy = provider.GetRequiredService<ClientCredentialOptions>();
        var root = config.GetRequiredSection("Sufficit:Identity").Get<SufficitIdentityOptions>();
        Assert.NotNull(root);
        Assert.Equal(expected, policy.MaximumActiveAdditionalSharedSecrets);
        Assert.Equal(root.ClientCredentials.MaximumActiveAdditionalSharedSecrets,
            policy.MaximumActiveAdditionalSharedSecrets);
    }
}
