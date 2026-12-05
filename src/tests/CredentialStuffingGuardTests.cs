using Microsoft.Extensions.Logging.Abstractions;
using Sufficit.Identity.STS.Security;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// Credential stuffing (incident of 2026-12-05): leaked pairs mostly succeed,
/// one try per account, so failure counters never fill. The guard counts the
/// distinct accounts an IP tries and keeps a refused source behind its limit.
/// </summary>
public sealed class CredentialStuffingGuardTests
{
    private const string AttackerIp = "203.0.113.53";

    private static CredentialAbuseGuard Guard(ICredentialFailureCounter? counter = null) =>
        new(counter ?? new InMemoryCredentialFailureCounter(TimeProvider.System),
            new CredentialAbuseOptions
            {
                Mode = CredentialAbuseMode.Enforce, AccountDelayAfter = 3, AccountVerificationAfter = 5,
                IpVerificationAfter = 20, IpBlockAfter = 200,
                IpAccountsVerificationAfter = 5, IpAccountsBlockAfter = 50, IpAccountsWindowMinutes = 60,
            },
            CredentialAbuseAccountKey.Create("test-key", "https://identity.example"),
            NullLogger<CredentialAbuseGuard>.Instance);

    [Theory]
    [InlineData(4, CredentialAbuseAction.Allow)]
    [InlineData(5, CredentialAbuseAction.RequireVerification)]
    [InlineData(49, CredentialAbuseAction.RequireVerification)]
    [InlineData(50, CredentialAbuseAction.Block)]
    public void Distinct_accounts_per_ip_escalate_to_verification_then_block(long accounts, CredentialAbuseAction action)
    {
        Assert.Equal(action, Guard().Decide(0, 0, accounts).Action);
    }

    [Fact]
    public async Task Successful_sign_ins_to_many_accounts_from_one_ip_require_verification()
    {
        var guard = Guard();
        for (var i = 0; i < 5; i++)
        {
            Assert.Equal(CredentialAbuseAction.Allow, (await guard.EvaluateAsync($"victim{i}", AttackerIp, default)).Action);
            await guard.RecordAttemptAsync($"victim{i}", AttackerIp, default);
            await guard.RecordSuccessAsync($"victim{i}", default);
        }

        var next = await guard.EvaluateAsync("victim5", AttackerIp, default);
        Assert.Equal(CredentialAbuseAction.RequireVerification, next.Action);
        Assert.Equal(5, next.IpAccounts);
        // Another client is unaffected, and so is the per-account answer.
        Assert.Equal(CredentialAbuseAction.Allow, (await guard.EvaluateAsync("victim5", "198.51.100.1", default)).Action);
    }

    [Fact]
    public async Task One_person_signing_in_again_and_again_is_one_account()
    {
        var guard = Guard();
        for (var i = 0; i < 40; i++)
            await guard.RecordAttemptAsync(i % 2 == 0 ? "Maria@Example.com" : "maria@example.com ", AttackerIp, default);

        var decision = await guard.EvaluateAsync("maria@example.com", AttackerIp, default);
        Assert.Equal(CredentialAbuseAction.Allow, decision.Action);
        Assert.Equal(1, decision.IpAccounts);
    }

    [Fact]
    public async Task Refused_attempts_keep_the_ip_behind_verification_instead_of_letting_it_wait()
    {
        var time = new ManualTime(DateTimeOffset.UtcNow);
        var guard = Guard(new InMemoryCredentialFailureCounter(time));
        for (var i = 0; i < 20; i++)
            await guard.RecordFailureAsync($"user{i}", AttackerIp, default);
        Assert.Equal(CredentialAbuseAction.RequireVerification, (await guard.EvaluateAsync("x", AttackerIp, default)).Action);

        // The source keeps trying without passing verification: each refusal
        // counts and restarts the window, so the fixed 15 minutes never end.
        for (var minute = 0; minute < 60; minute += 10)
        {
            time.Advance(TimeSpan.FromMinutes(10));
            await guard.RecordRefusalAsync(AttackerIp, default);
            Assert.Equal(CredentialAbuseAction.RequireVerification, (await guard.EvaluateAsync("x", AttackerIp, default)).Action);
        }

        // Once it stops, the window does end.
        time.Advance(TimeSpan.FromMinutes(16));
        Assert.Equal(CredentialAbuseAction.Allow, (await guard.EvaluateAsync("x", AttackerIp, default)).Action);
    }

    [Fact]
    public async Task Enough_refusals_turn_verification_into_a_block()
    {
        var guard = Guard();
        for (var i = 0; i < 200; i++)
            await guard.RecordRefusalAsync(AttackerIp, default);

        Assert.Equal(CredentialAbuseAction.Block, (await guard.EvaluateAsync("x", AttackerIp, default)).Action);
    }

    [Fact]
    public async Task A_fixed_window_does_not_slide_but_a_sliding_one_does()
    {
        var time = new ManualTime(DateTimeOffset.UtcNow);
        var counter = new InMemoryCredentialFailureCounter(time);
        await counter.IncrementAsync("fixed", TimeSpan.FromMinutes(15), default);
        await counter.IncrementAsync("sliding", TimeSpan.FromMinutes(15), default, sliding: true);
        time.Advance(TimeSpan.FromMinutes(10));
        await counter.IncrementAsync("fixed", TimeSpan.FromMinutes(15), default);
        await counter.IncrementAsync("sliding", TimeSpan.FromMinutes(15), default, sliding: true);

        time.Advance(TimeSpan.FromMinutes(10));

        Assert.Equal(0, await counter.GetAsync("fixed", default));
        Assert.Equal(2, await counter.GetAsync("sliding", default));
    }

    private sealed class ManualTime(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan by) => _now += by;
    }
}
