using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using ExamNet.Shared;
using Microsoft.Extensions.Logging;

namespace ExamNet.Student;

public sealed record ResolvedWhitelist(List<IpRule> Rules, string Fingerprint);

public sealed class WhitelistResolver
{
    private readonly ILogger<WhitelistResolver> _logger;
    private readonly Dictionary<string, (IPAddress Address, DateTimeOffset LastSeen)> _domainIpCache = new();
    private readonly object _sync = new();

    public WhitelistResolver(ILogger<WhitelistResolver> logger)
    {
        _logger = logger;
    }

    public async Task<ResolvedWhitelist> ResolveAsync(IEnumerable<string> rawLines, CancellationToken ct)
    {
        var parsed = WhitelistParser.ParseLines(rawLines);
        var rules = new List<IpRule>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var domains = new List<string>();
        foreach (var entry in parsed.Entries)
        {
            if (entry.Kind == WhitelistEntryKind.Domain)
            {
                domains.Add(entry.Normalized);
            }
            else if (entry.Kind == WhitelistEntryKind.WildcardDomain)
            {
                domains.Add(entry.Normalized);
                domains.Add($"www.{entry.Normalized}");
            }
            else if (entry.Address is not null)
            {
                var key = $"{entry.Address}/{entry.PrefixLength}";
                if (seen.Add(key))
                    rules.Add(new IpRule(entry.Address, entry.PrefixLength));
            }
        }

        // Resolve domains concurrently (max 8 at a time)
        using var sem = new SemaphoreSlim(8);
        var now = DateTimeOffset.UtcNow;
        var resolvedNow = new List<(string Domain, IPAddress Address)>();

        var tasks = domains.Select(async domain =>
        {
            await sem.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));
                var addrs = await Dns.GetHostAddressesAsync(domain, timeoutCts.Token).ConfigureAwait(false);
                lock (resolvedNow)
                {
                    foreach (var a in addrs)
                    {
                        if (a.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                            resolvedNow.Add((domain, a));
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                _logger.LogDebug("DNS resolution skipped for {Domain}: {Message}", domain, ex.Message);
            }
            finally
            {
                sem.Release();
            }
        });

        await Task.WhenAll(tasks).ConfigureAwait(false);

        var activeDomainSet = new HashSet<string>(domains, StringComparer.OrdinalIgnoreCase);
        var grace = TimeSpan.FromSeconds(Defaults.DnsIpGracePeriodSeconds);

        lock (_sync)
        {
            foreach (var (domain, addr) in resolvedNow)
            {
                _domainIpCache[$"{domain}|{addr}"] = (addr, now);
            }

            // Evict IPs belonging to removed domains or past grace period
            var toRemove = new List<string>();
            foreach (var kv in _domainIpCache)
            {
                var sep = kv.Key.IndexOf('|');
                var domain = sep > 0 ? kv.Key[..sep] : string.Empty;
                if (!activeDomainSet.Contains(domain) || (now - kv.Value.LastSeen) > grace)
                {
                    toRemove.Add(kv.Key);
                }
            }
            foreach (var key in toRemove)
                _domainIpCache.Remove(key);

            foreach (var kv in _domainIpCache)
            {
                var addr = kv.Value.Address;
                byte prefix = addr.AddressFamily == AddressFamily.InterNetwork ? (byte)32 : (byte)128;
                var key = $"{addr}/{prefix}";
                if (seen.Add(key))
                    rules.Add(new IpRule(addr, prefix));
            }
        }

        rules.Sort((a, b) => string.CompareOrdinal($"{a.Address}/{a.PrefixLength}", $"{b.Address}/{b.PrefixLength}"));
        var canonical = string.Join(';', rules.Select(r => $"{r.Address}/{r.PrefixLength}"));
        var fingerprint = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));

        return new ResolvedWhitelist(rules, fingerprint);
    }

    public void ClearCache()
    {
        lock (_sync)
        {
            _domainIpCache.Clear();
        }
    }
}
