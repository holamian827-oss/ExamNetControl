using System.Net;
using System.Net.Sockets;

namespace ExamNet.Shared;

public enum WhitelistEntryKind
{
    Domain,
    Ipv4,
    Ipv4Cidr,
    Ipv6,
    Ipv6Cidr
}

public sealed record ParsedWhitelistEntry(
    string Raw,
    string Normalized,
    WhitelistEntryKind Kind,
    IPAddress? Address = null,
    byte PrefixLength = 0);

public sealed record WhitelistParseResult(
    List<ParsedWhitelistEntry> Entries,
    List<string> Warnings);

public static class WhitelistParser
{
    public static WhitelistParseResult ParseLines(IEnumerable<string> rawLines)
    {
        var entries = new List<ParsedWhitelistEntry>();
        var warnings = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rawLine in rawLines)
        {
            var line = rawLine.Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith('#'))
                continue;

            // Strip inline comments
            var commentIdx = line.IndexOf(" #", StringComparison.Ordinal);
            if (commentIdx > 0)
                line = line[..commentIdx].Trim();

            var candidate = line;

            // If user pasted a full URL, extract host
            if (candidate.Contains("://", StringComparison.Ordinal))
            {
                if (Uri.TryCreate(candidate, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
                {
                    if (!string.IsNullOrEmpty(uri.AbsolutePath) && uri.AbsolutePath != "/")
                    {
                        warnings.Add($"“{line}” 已自动提取域名 “{uri.Host}”（HTTPS 仅支持域名级放行）。");
                    }
                    candidate = uri.Host;
                }
                else
                {
                    warnings.Add($"无法识别的链接格式：“{line}”，已忽略。");
                    continue;
                }
            }
            else if (candidate.Contains('/'))
            {
                // Could be CIDR (e.g. 202.112.0.0/16) or domain/path
                var parts = candidate.Split('/', 2);
                if (IPAddress.TryParse(parts[0], out var cidrIp) && byte.TryParse(parts[1], out var prefix))
                {
                    if (cidrIp.AddressFamily == AddressFamily.InterNetwork && prefix <= 32)
                    {
                        var norm = $"{cidrIp}/{prefix}";
                        if (seen.Add(norm))
                            entries.Add(new ParsedWhitelistEntry(line, norm, WhitelistEntryKind.Ipv4Cidr, cidrIp, prefix));
                        continue;
                    }
                    if (cidrIp.AddressFamily == AddressFamily.InterNetworkV6 && prefix <= 128)
                    {
                        var norm = $"{cidrIp}/{prefix}";
                        if (seen.Add(norm))
                            entries.Add(new ParsedWhitelistEntry(line, norm, WhitelistEntryKind.Ipv6Cidr, cidrIp, prefix));
                        continue;
                    }
                }

                // Treat as domain with path
                if (!string.IsNullOrWhiteSpace(parts[1]))
                    warnings.Add($"“{line}” 已自动提取域名 “{parts[0]}”（HTTPS 仅支持域名级放行）。");
                candidate = parts[0];
            }

            // Strip optional port for non-IPv6
            if (!candidate.StartsWith('[') && candidate.Count(c => c == ':') == 1)
            {
                candidate = candidate.Split(':')[0];
            }
            candidate = candidate.Trim('[', ']', '.').ToLowerInvariant();

            if (string.IsNullOrEmpty(candidate))
                continue;

            // Check wildcard
            if (candidate.StartsWith("*."))
            {
                var baseDomain = candidate[2..];
                if (!string.IsNullOrWhiteSpace(baseDomain))
                {
                    warnings.Add($"通配符 “{candidate}” 在纯 WFP 模式下将放行主域名 “{baseDomain}” 与 “www.{baseDomain}”（如需其它子域名请单独列出）。");
                    if (seen.Add(baseDomain))
                        entries.Add(new ParsedWhitelistEntry(line, baseDomain, WhitelistEntryKind.Domain));
                    var www = $"www.{baseDomain}";
                    if (seen.Add(www))
                        entries.Add(new ParsedWhitelistEntry(line, www, WhitelistEntryKind.Domain));
                }
                continue;
            }

            if (IPAddress.TryParse(candidate, out var ip))
            {
                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    var norm = ip.ToString();
                    if (seen.Add(norm))
                        entries.Add(new ParsedWhitelistEntry(line, norm, WhitelistEntryKind.Ipv4, ip, 32));
                    continue;
                }
                if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    var norm = ip.ToString();
                    if (seen.Add(norm))
                        entries.Add(new ParsedWhitelistEntry(line, norm, WhitelistEntryKind.Ipv6, ip, 128));
                    continue;
                }
            }

            if (Uri.CheckHostName(candidate) == UriHostNameType.Dns && candidate.Contains('.'))
            {
                if (seen.Add(candidate))
                    entries.Add(new ParsedWhitelistEntry(line, candidate, WhitelistEntryKind.Domain));
            }
            else
            {
                warnings.Add($"无效的域名或 IP：“{line}”，已忽略。");
            }
        }

        return new WhitelistParseResult(entries, warnings);
    }
}
