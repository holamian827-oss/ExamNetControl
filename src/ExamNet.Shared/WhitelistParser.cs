using System.Net;
using System.Net.Sockets;

namespace ExamNet.Shared;

public enum WhitelistEntryKind
{
    Domain,
    WildcardDomain,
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
    byte PrefixLength = 0,
    ushort? Port = null);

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

            var commentIdx = line.IndexOf(" #", StringComparison.Ordinal);
            if (commentIdx > 0)
                line = line[..commentIdx].Trim();

            var candidate = line;
            ushort? customPort = null;

            if (candidate.Contains("://", StringComparison.Ordinal))
            {
                if (Uri.TryCreate(candidate, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
                {
                    if (!uri.IsDefaultPort && uri.Port is > 0 and <= 65535)
                        customPort = (ushort)uri.Port;

                    if (!string.IsNullOrEmpty(uri.AbsolutePath) && uri.AbsolutePath != "/")
                    {
                        var hostDesc = customPort.HasValue ? $"{uri.Host}:{customPort.Value}" : uri.Host;
                        warnings.Add($"“{line}” 已自动提取域名 “{hostDesc}”（HTTPS 按域名/SNI 放行）。");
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
                var parts = candidate.Split('/', 2);
                if (IPAddress.TryParse(parts[0], out var cidrIp) && byte.TryParse(parts[1], out var prefix))
                {
                    if (cidrIp.AddressFamily == AddressFamily.InterNetwork && prefix <= 32)
                    {
                        var norm = $"{cidrIp}/{prefix}";
                        if (seen.Add($"cidr4:{norm}"))
                            entries.Add(new ParsedWhitelistEntry(line, norm, WhitelistEntryKind.Ipv4Cidr, cidrIp, prefix));
                        continue;
                    }
                    if (cidrIp.AddressFamily == AddressFamily.InterNetworkV6 && prefix <= 128)
                    {
                        var norm = $"{cidrIp}/{prefix}";
                        if (seen.Add($"cidr6:{norm}"))
                            entries.Add(new ParsedWhitelistEntry(line, norm, WhitelistEntryKind.Ipv6Cidr, cidrIp, prefix));
                        continue;
                    }
                }

                if (!string.IsNullOrWhiteSpace(parts[1]))
                    warnings.Add($"“{line}” 已自动提取域名 “{parts[0]}”（HTTPS 按域名/SNI 放行）。");
                candidate = parts[0];
            }

            // Extract optional :port (handles both host:port and [ipv6]:port)
            if (candidate.StartsWith('['))
            {
                int close = candidate.IndexOf(']');
                if (close > 0)
                {
                    var rest = candidate[(close + 1)..];
                    if (rest.StartsWith(':') && ushort.TryParse(rest[1..], out var p) && p > 0)
                        customPort = p;
                    candidate = candidate[1..close];
                }
            }
            else if (candidate.Count(c => c == ':') == 1)
            {
                var parts = candidate.Split(':');
                if (ushort.TryParse(parts[1], out var p) && p > 0)
                    customPort = p;
                candidate = parts[0];
            }

            candidate = candidate.Trim('[', ']', '.').ToLowerInvariant();
            if (string.IsNullOrEmpty(candidate))
                continue;

            var portSuffix = customPort.HasValue ? $":{customPort.Value}" : string.Empty;

            if (candidate.StartsWith("*."))
            {
                var baseDomain = candidate[2..].Trim('.');
                if (!string.IsNullOrWhiteSpace(baseDomain) && Uri.CheckHostName(baseDomain) == UriHostNameType.Dns && baseDomain.Contains('.'))
                {
                    if (seen.Add($"wc:{baseDomain}{portSuffix}"))
                        entries.Add(new ParsedWhitelistEntry(line, baseDomain, WhitelistEntryKind.WildcardDomain, Port: customPort));
                }
                else
                {
                    warnings.Add($"无效的通配符域名：“{line}”，已忽略。");
                }
                continue;
            }

            if (IPAddress.TryParse(candidate, out var ip))
            {
                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    var norm = ip.ToString();
                    if (seen.Add($"ip4:{norm}{portSuffix}"))
                        entries.Add(new ParsedWhitelistEntry(line, norm, WhitelistEntryKind.Ipv4, ip, 32, customPort));
                    continue;
                }
                if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    var norm = ip.ToString();
                    if (seen.Add($"ip6:{norm}{portSuffix}"))
                        entries.Add(new ParsedWhitelistEntry(line, norm, WhitelistEntryKind.Ipv6, ip, 128, customPort));
                    continue;
                }
            }

            if (Uri.CheckHostName(candidate) == UriHostNameType.Dns && candidate.Contains('.'))
            {
                if (seen.Add($"dom:{candidate}{portSuffix}"))
                    entries.Add(new ParsedWhitelistEntry(line, candidate, WhitelistEntryKind.Domain, Port: customPort));
            }
            else
            {
                warnings.Add($"无效的域名或 IP：“{line}”，已忽略。");
            }
        }

        return new WhitelistParseResult(entries, warnings);
    }
}

public sealed class DomainMatcher
{
    private readonly HashSet<string> _exactDomains;
    private readonly List<string> _wildcardRoots;

    public int RuleCount => _exactDomains.Count + _wildcardRoots.Count;

    public DomainMatcher(IEnumerable<ParsedWhitelistEntry> entries)
    {
        _exactDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var wildcards = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var e in entries)
        {
            if (e.Kind == WhitelistEntryKind.Domain)
            {
                _exactDomains.Add(e.Normalized);
            }
            else if (e.Kind == WhitelistEntryKind.WildcardDomain)
            {
                wildcards.Add(e.Normalized);
            }
        }

        _wildcardRoots = wildcards.ToList();
    }

    public bool IsMatch(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
            return false;

        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (_exactDomains.Contains(normalized))
            return true;

        foreach (var root in _wildcardRoots)
        {
            if (normalized.Equals(root, StringComparison.Ordinal))
                return true;
            if (normalized.Length > root.Length + 1 &&
                normalized.EndsWith(root, StringComparison.Ordinal) &&
                normalized[normalized.Length - root.Length - 1] == '.')
                return true;
        }

        return false;
    }
}
