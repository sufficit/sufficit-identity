using System.Text;
using System.Text.RegularExpressions;
using Xunit;

namespace Sufficit.Identity.Tests;

/// <summary>
/// The conformance documents under <c>docs/rfc</c> back each claim with a
/// citation into the repository. A citation that no longer resolves leaves
/// the claim unverifiable, so this test fails when one stops pointing at
/// something that exists.
/// </summary>
/// <remarks>
/// Three forms are accepted inside backticks: a bare path, <c>path:line</c>
/// (or <c>path:first-last</c>) and <c>path#anchor</c>. The anchor is a literal
/// substring of the file, normally a symbol or a metadata name. Anchors
/// survive edits that move code; line numbers only prove the file is still
/// long enough, which is why new citations should use an anchor.
/// </remarks>
public sealed partial class RfcCitationTests
{
    [GeneratedRegex(@"`(?<path>(?:src|docs|helpers|conformance)/[^`:#\s]+\.[A-Za-z]+)(?:(?::(?<first>\d+)(?:-(?<last>\d+))?)|#(?<anchor>[^`]+))?`")]
    private static partial Regex Citation();

    [Fact]
    public void Every_citation_in_the_conformance_documents_resolves()
    {
        var root = MarkdownCoverageTests.Git(AppContext.BaseDirectory, "rev-parse", "--show-toplevel").Trim();
        var errors = new StringBuilder();
        var checkedCount = 0;
        foreach (var document in Directory.EnumerateFiles(Path.Combine(root, "docs", "rfc"), "*.md").Order(StringComparer.Ordinal))
        {
            var lines = File.ReadAllLines(document);
            for (var index = 0; index < lines.Length; index++)
            {
                foreach (Match match in Citation().Matches(lines[index]))
                {
                    checkedCount++;
                    var where = $"{Path.GetFileName(document)}:{index + 1}: {match.Value}";
                    var target = Path.Combine(root, match.Groups["path"].Value);
                    if (!File.Exists(target))
                    {
                        errors.AppendLine($"{where} -> file not found");
                        continue;
                    }

                    if (match.Groups["anchor"].Success)
                    {
                        if (!File.ReadAllText(target).Contains(match.Groups["anchor"].Value, StringComparison.Ordinal))
                            errors.AppendLine($"{where} -> anchor not found in the file");
                    }
                    else if (match.Groups["first"].Success)
                    {
                        var last = int.Parse(match.Groups[match.Groups["last"].Success ? "last" : "first"].Value);
                        var length = File.ReadAllLines(target).Length;
                        if (last > length)
                            errors.AppendLine($"{where} -> file has {length} lines");
                    }
                }
            }
        }

        Assert.True(checkedCount > 100, $"Only {checkedCount} citations were found; the pattern no longer matches the documents.");
        Assert.True(errors.Length == 0, "Conformance citations that no longer resolve:\n" + errors);
    }
}
