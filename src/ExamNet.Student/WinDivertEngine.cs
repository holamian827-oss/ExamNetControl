using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using ExamNet.Shared;
using Microsoft.Extensions.Logging;

namespace ExamNet.Student;

public sealed class WinDivertEngine : IDisposable
{
    // Kernel filter: skip loopback and all private/LAN/multicast/broadcast traffic with zero user-mode overhead!
    public const string ExternalOutboundFilter =
        "outbound and !loopback and (" +
        "(ip and " +
            "(ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255) and " +
            "(ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) and " +
            "(ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) and " +
            "(ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255) and " +
            "(ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255) and " +
            "ip.DstAddr < 224.0.0.0" +
        ") or " +
        "(ipv6 and " +
            "ipv6.DstAddr != ::1 and " +
            "(ipv6.DstAddr < fc00:: or ipv6.DstAddr > fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff) and " +
            "(ipv6.DstAddr < fe80:: or ipv6.DstAddr > febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff) and " +
            "ipv6.DstAddr < ff00::" +
        "))";

    private static readonly ushort[] DefaultWebPorts = { 80, 443, 8080, 8443 };

    private readonly ILogger<WinDivertEngine> _logger;
    private readonly object _sync = new();
    private readonly ConcurrentDictionary<FlowKey, FlowEntry> _flows = new();

    private IntPtr _handle = IntPtr.Zero;
    private Thread? _workerThread;
    private Timer? _housekeepingTimer;
    private volatile bool _running;
    private volatile FilterSnapshot _snapshot = FilterSnapshot.Empty;
    private bool _disposed;

    public bool IsLocked => _running && _handle != IntPtr.Zero;
    public int ActiveRuleCount => _snapshot.RuleCount;

    public WinDivertEngine(ILogger<WinDivertEngine> logger)
    {
        _logger = logger;
    }

    public static bool ValidateFilterSyntax(out string? error)
    {
        WinDivertNative.EnsureNativeLibrariesExtracted();
        if (WinDivertNative.WinDivertHelperCompileFilter(
            ExternalOutboundFilter, WinDivertNative.WINDIVERT_LAYER_NETWORK, IntPtr.Zero, 0, out var errPtr, out var errPos))
        {
            error = null;
            return true;
        }
        var msg = errPtr != IntPtr.Zero ? Marshal.PtrToStringAnsi(errPtr) : "unknown error";
        error = $"{msg} at pos {errPos}";
        return false;
    }

    public void ApplyLockPolicy(IReadOnlyList<string> rawWhitelistLines, IPAddress? teacherIp)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            var parsed = WhitelistParser.ParseLines(rawWhitelistLines);
            var matcher = new DomainMatcher(parsed.Entries);
            var ipRules = new List<IpRule>();
            var inspectedPorts = new HashSet<ushort>(DefaultWebPorts);

            foreach (var e in parsed.Entries)
            {
                if (e.Address is not null)
                    ipRules.Add(new IpRule(e.Address, e.PrefixLength));
                if (e.Port.HasValue && e.Port.Value > 0)
                    inspectedPorts.Add(e.Port.Value);
            }

            var dnsServers = CollectAllowedDnsServers();
            _snapshot = new FilterSnapshot(matcher, ipRules, dnsServers, teacherIp, inspectedPorts);

            // Preserve active Allowed flows whose matched domain is STILL whitelisted (zero interruption when adding sites!).
            // Remove revoked/pending/blocked flows immediately.
            foreach (var kv in _flows)
            {
                var entry = kv.Value;
                bool stillAllowed = entry.State == FlowState.Allowed &&
                                    !string.IsNullOrEmpty(entry.MatchedHost) &&
                                    matcher.IsMatch(entry.MatchedHost);
                if (!stillAllowed)
                {
                    _flows.TryRemove(kv.Key, out _);
                }
            }

            if (!_running)
            {
                StartDriverLoop();
            }

            _logger.LogInformation("WinDivert SNI policy applied. Domains/Wildcards={Dom}, IP/CIDR={Ip}, Ports={Ports}, DNS={Dns}",
                matcher.RuleCount, ipRules.Count, inspectedPorts.Count, dnsServers.Count);
        }
    }

    public void ClearAllFilters()
    {
        lock (_sync)
        {
            if (!_running && _handle == IntPtr.Zero)
                return;

            _running = false;
            _housekeepingTimer?.Dispose();
            _housekeepingTimer = null;

            var h = _handle;
            _handle = IntPtr.Zero;

            if (h != IntPtr.Zero && h != WinDivertNative.INVALID_HANDLE_VALUE)
            {
                WinDivertNative.WinDivertShutdown(h, WinDivertNative.WINDIVERT_SHUTDOWN_BOTH);
                WinDivertNative.WinDivertClose(h);
            }

            if (_workerThread is not null && _workerThread.IsAlive)
            {
                _workerThread.Join(TimeSpan.FromSeconds(2));
            }
            _workerThread = null;
            _flows.Clear();
            _snapshot = FilterSnapshot.Empty;
            _logger.LogInformation("WinDivert handle closed; normal network restored.");
        }
    }

    private void StartDriverLoop()
    {
        WinDivertNative.EnsureNativeLibrariesExtracted();

        var h = WinDivertNative.WinDivertOpen(ExternalOutboundFilter, WinDivertNative.WINDIVERT_LAYER_NETWORK, 0, 0);
        if (h == IntPtr.Zero || h == WinDivertNative.INVALID_HANDLE_VALUE)
        {
            int err = Marshal.GetLastWin32Error();
            throw new InvalidOperationException($"WinDivertOpen failed (Win32 error {err}).");
        }

        _handle = h;
        _running = true;

        // Offload DNS NIC scanning & idle flow cleanup to a background timer (zero latency on packet hot path!)
        _housekeepingTimer = new Timer(_ => BackgroundHousekeeping(), null, TimeSpan.FromSeconds(20), TimeSpan.FromSeconds(20));

        _workerThread = new Thread(() => PacketLoop(h))
        {
            Name = "WinDivert-SNI-Loop",
            IsBackground = true,
            Priority = ThreadPriority.AboveNormal
        };
        _workerThread.Start();
    }

    private void PacketLoop(IntPtr handle)
    {
        var buffer = new byte[65536];
        var addr = new WinDivertNative.WINDIVERT_ADDRESS();

        while (_running)
        {
            if (!WinDivertNative.WinDivertRecv(handle, buffer, (uint)buffer.Length, out uint recvLen, ref addr))
            {
                if (!_running)
                    break;
                int err = Marshal.GetLastWin32Error();
                if (err == 995 || err == 6) // ERROR_OPERATION_ABORTED / ERROR_INVALID_HANDLE
                    break;
                continue;
            }

            try
            {
                ProcessPacket(handle, buffer, (int)recvLen, ref addr);
            }
            catch
            {
                // Fail-closed on malformed packet parsing errors while locked
            }
        }
    }

    private void ProcessPacket(IntPtr handle, byte[] buffer, int len, ref WinDivertNative.WINDIVERT_ADDRESS addr)
    {
        var snap = _snapshot;
        if (!PacketInspector.TryParseIpPacket(buffer, len, out var pkt))
            return;

        // 1. Always permit connected Teacher IP (even on non-RFC1918 campus subnets)
        if (snap.TeacherIp is not null &&
            PacketInspector.MatchesIpRule(pkt.DstIpBytes.Span, pkt.IsIPv6, snap.TeacherIp,
                pkt.IsIPv6 ? (byte)128 : (byte)32))
        {
            Reinject(handle, buffer, (uint)len, ref addr);
            return;
        }

        // 2. Always permit explicit IP / CIDR entries in whitelist
        foreach (var rule in snap.IpRules)
        {
            if (PacketInspector.MatchesIpRule(pkt.DstIpBytes.Span, pkt.IsIPv6, rule.Address, rule.PrefixLength))
            {
                Reinject(handle, buffer, (uint)len, ref addr);
                return;
            }
        }

        // 3. Permit DHCP (UDP 67/547) and DNS (UDP/TCP 53 to system + trusted DNS servers)
        if (pkt.IsUdp && (pkt.DstPort == 67 || pkt.DstPort == 547))
        {
            Reinject(handle, buffer, (uint)len, ref addr);
            return;
        }

        if ((pkt.IsUdp || pkt.IsTcp) && pkt.DstPort == 53)
        {
            if (IsAllowedDns(pkt.DstIpBytes.Span, pkt.IsIPv6, snap.DnsServers))
            {
                Reinject(handle, buffer, (uint)len, ref addr);
            }
            return;
        }

        // 4. Drop all other external UDP (including UDP 443 QUIC, forcing browsers to use TCP 443 TLS with readable SNI)
        if (!pkt.IsTcp)
            return;

        // 5. TCP Flow & SNI / HTTP Host inspection
        var key = FlowKey.Create(pkt);
        long now = Environment.TickCount64;

        if (pkt.IsSynOnly)
        {
            if (snap.InspectedPorts.Contains(pkt.DstPort))
            {
                _flows[key] = new FlowEntry(FlowState.PendingInspection, now);
                Reinject(handle, buffer, (uint)len, ref addr);
            }
            else
            {
                SendInboundRst(handle, pkt, addr);
            }
            return;
        }

        if (!_flows.TryGetValue(key, out var flow))
        {
            // Already-established pre-lock external flow or revoked whitelist flow: block & RST immediately!
            if (!pkt.IsFinOrRst)
                SendInboundRst(handle, pkt, addr);
            return;
        }

        flow.LastSeenTicks = now;

        if (pkt.IsFinOrRst)
        {
            if (flow.State == FlowState.Allowed)
                Reinject(handle, buffer, (uint)len, ref addr);
            _flows.TryRemove(key, out _);
            return;
        }

        if (flow.State == FlowState.Allowed)
        {
            Reinject(handle, buffer, (uint)len, ref addr);
            return;
        }

        if (flow.State == FlowState.Blocked)
        {
            if (pkt.PayloadLength > 0)
                SendInboundRst(handle, pkt, addr);
            return;
        }

        // State == PendingInspection
        if (pkt.PayloadLength == 0)
        {
            // Pure ACK completing 3-way handshake
            Reinject(handle, buffer, (uint)len, ref addr);
            return;
        }

        var payloadSpan = buffer.AsSpan(pkt.PayloadOffset, pkt.PayloadLength);
        ReadOnlySpan<byte> combined;

        if (flow.HasPendingData)
        {
            // Deduplicate TCP retransmissions by sequence number so split ClientHello reassembly never corrupts offsets
            flow.TryAppendSegment(buffer, len, addr, pkt.TcpSeq, payloadSpan);
            combined = flow.GetCombinedPayload();
        }
        else
        {
            combined = payloadSpan;
        }

        var inspect = InspectWebPayload(combined);

        if (inspect.Status == InspectStatus.NeedMoreData)
        {
            if (!flow.HasPendingData)
            {
                flow.TryAppendSegment(buffer, len, addr, pkt.TcpSeq, payloadSpan);
            }
            if (flow.TotalBufferedBytes > 8192 || flow.BufferedPacketCount >= 8)
            {
                flow.State = FlowState.Blocked;
                flow.ClearPending();
                SendInboundRst(handle, pkt, addr);
            }
            return;
        }

        if (inspect.Status == InspectStatus.Found && !string.IsNullOrEmpty(inspect.HostName) && snap.Domains.IsMatch(inspect.HostName))
        {
            flow.MatchedHost = inspect.HostName;
            flow.State = FlowState.Allowed;
            if (flow.PendingBuffer is not null)
            {
                foreach (var saved in flow.PendingBuffer)
                {
                    var savedAddr = saved.Addr;
                    Reinject(handle, saved.Packet, (uint)saved.Packet.Length, ref savedAddr);
                }
                flow.ClearPending();
            }
            else
            {
                Reinject(handle, buffer, (uint)len, ref addr);
            }
            return;
        }

        // Denied (not in whitelist or not TLS/HTTP)
        flow.State = FlowState.Blocked;
        flow.ClearPending();
        SendInboundRst(handle, pkt, addr);
    }

    private void BackgroundHousekeeping()
    {
        if (!_running)
            return;

        try
        {
            // 1. Refresh system NIC DNS servers off the packet hot path
            var freshDns = CollectAllowedDnsServers();
            lock (_sync)
            {
                if (_running)
                {
                    var cur = _snapshot;
                    _snapshot = new FilterSnapshot(cur.Domains, cur.IpRules, freshDns, cur.TeacherIp, cur.InspectedPorts);
                }
            }

            // 2. Prune idle flows
            long now = Environment.TickCount64;
            foreach (var kv in _flows)
            {
                long maxIdle = kv.Value.State == FlowState.PendingInspection ? 10_000 : 300_000;
                if (now - kv.Value.LastSeenTicks > maxIdle)
                {
                    _flows.TryRemove(kv.Key, out _);
                }
            }
        }
        catch { }
    }

    private static InspectResult InspectWebPayload(ReadOnlySpan<byte> payload)
    {
        if (payload.Length > 0 && payload[0] == 0x16)
        {
            var sni = PacketInspector.ExtractTlsSni(payload);
            if (sni.Status != InspectStatus.NotApplicable)
                return sni;
        }

        return PacketInspector.ExtractHttpHost(payload);
    }

    private static bool IsAllowedDns(ReadOnlySpan<byte> dstIp, bool isV6, List<IPAddress> dnsServers)
    {
        if (dnsServers.Count == 0)
            return true;

        byte prefix = isV6 ? (byte)128 : (byte)32;
        foreach (var dns in dnsServers)
        {
            if (PacketInspector.MatchesIpRule(dstIp, isV6, dns, prefix))
                return true;
        }
        return false;
    }

    private static void Reinject(IntPtr handle, byte[] buffer, uint len, ref WinDivertNative.WINDIVERT_ADDRESS addr)
    {
        WinDivertNative.WinDivertSend(handle, buffer, len, out _, ref addr);
    }

    private static void SendInboundRst(IntPtr handle, ParsedIpPacket outboundPkt, WinDivertNative.WINDIVERT_ADDRESS templateAddr)
    {
        var rst = PacketInspector.BuildInboundTcpRst(outboundPkt);
        var rstAddr = templateAddr;
        rstAddr.Flags &= ~(WinDivertNative.FLAG_OUTBOUND | WinDivertNative.FLAG_IP_CHECKSUM |
                           WinDivertNative.FLAG_TCP_CHECKSUM | WinDivertNative.FLAG_UDP_CHECKSUM);
        rstAddr.Flags |= WinDivertNative.FLAG_IMPOSTOR;
        if (outboundPkt.IsIPv6)
            rstAddr.Flags |= WinDivertNative.FLAG_IPV6;
        else
            rstAddr.Flags &= ~WinDivertNative.FLAG_IPV6;

        WinDivertNative.WinDivertHelperCalcChecksums(rst, (uint)rst.Length, ref rstAddr, 0);
        WinDivertNative.WinDivertSend(handle, rst, (uint)rst.Length, out _, ref rstAddr);
    }

    public static List<IPAddress> CollectAllowedDnsServers()
    {
        var result = new List<IPAddress>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAdd(IPAddress ip)
        {
            if (ip.IsIPv6SiteLocal) return;
            if (seen.Add(ip.ToString()))
                result.Add(ip);
        }

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (var dns in nic.GetIPProperties().DnsAddresses)
                    TryAdd(dns);
            }
        }
        catch { }

        foreach (var s in Defaults.WellKnownDnsServers)
        {
            if (IPAddress.TryParse(s, out var ip))
                TryAdd(ip);
        }

        return result;
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed) return;
            ClearAllFilters();
            _disposed = true;
        }
    }

    private sealed class FilterSnapshot
    {
        public static readonly FilterSnapshot Empty = new(
            new DomainMatcher(Array.Empty<ParsedWhitelistEntry>()),
            new(),
            new(),
            null,
            new HashSet<ushort>(DefaultWebPorts));

        public DomainMatcher Domains { get; }
        public List<IpRule> IpRules { get; }
        public List<IPAddress> DnsServers { get; }
        public IPAddress? TeacherIp { get; }
        public HashSet<ushort> InspectedPorts { get; }
        public int RuleCount => Domains.RuleCount + IpRules.Count;

        public FilterSnapshot(
            DomainMatcher domains,
            List<IpRule> ipRules,
            List<IPAddress> dnsServers,
            IPAddress? teacherIp,
            HashSet<ushort> inspectedPorts)
        {
            Domains = domains;
            IpRules = ipRules;
            DnsServers = dnsServers;
            TeacherIp = teacherIp;
            InspectedPorts = inspectedPorts;
        }
    }

    internal enum FlowState { PendingInspection, Allowed, Blocked }

    internal sealed record SavedPacket(byte[] Packet, WinDivertNative.WINDIVERT_ADDRESS Addr);

    internal sealed class FlowEntry
    {
        public FlowState State;
        public long LastSeenTicks;
        public string? MatchedHost;
        public List<SavedPacket>? PendingBuffer;
        private MemoryStream? _payloadAccum;
        private bool _hasSeq;
        private uint _nextExpectedSeq;

        public bool HasPendingData => _payloadAccum is not null && _payloadAccum.Length > 0;
        public int TotalBufferedBytes => (int)(_payloadAccum?.Length ?? 0);
        public int BufferedPacketCount => PendingBuffer?.Count ?? 0;

        public FlowEntry(FlowState state, long now)
        {
            State = state;
            LastSeenTicks = now;
        }

        /// <summary>
        /// Appends a TCP segment while deduplicating retransmissions and handling partial overlaps by TcpSeq.
        /// </summary>
        public bool TryAppendSegment(byte[] packet, int len, WinDivertNative.WINDIVERT_ADDRESS addr, uint tcpSeq, ReadOnlySpan<byte> payload)
        {
            if (payload.Length == 0)
                return false;

            PendingBuffer ??= new List<SavedPacket>(4);
            _payloadAccum ??= new MemoryStream(2048);

            if (!_hasSeq)
            {
                _hasSeq = true;
                _nextExpectedSeq = tcpSeq + (uint)payload.Length;
                _payloadAccum.Write(payload);
                AddPacketCopy(packet, len, addr);
                return true;
            }

            int delta = unchecked((int)(tcpSeq - _nextExpectedSeq));
            if (delta == 0)
            {
                // Exact next contiguous segment
                _nextExpectedSeq += (uint)payload.Length;
                _payloadAccum.Write(payload);
                AddPacketCopy(packet, len, addr);
                return true;
            }

            if (delta < 0)
            {
                // Retransmission or partial overlap
                int alreadyHave = -delta;
                if (alreadyHave >= payload.Length)
                {
                    // Pure duplicate retransmit — ignore without corrupting stream!
                    return false;
                }

                var tail = payload.Slice(alreadyHave);
                _nextExpectedSeq += (uint)tail.Length;
                _payloadAccum.Write(tail);
                AddPacketCopy(packet, len, addr);
                return true;
            }

            // Out-of-order future gap: ignore for stream accumulation (local OS stack sends outbound segments in order)
            return false;
        }

        private void AddPacketCopy(byte[] packet, int len, WinDivertNative.WINDIVERT_ADDRESS addr)
        {
            var copy = new byte[len];
            Buffer.BlockCopy(packet, 0, copy, 0, len);
            PendingBuffer!.Add(new SavedPacket(copy, addr));
        }

        public ReadOnlySpan<byte> GetCombinedPayload()
            => _payloadAccum is null ? ReadOnlySpan<byte>.Empty : _payloadAccum.GetBuffer().AsSpan(0, (int)_payloadAccum.Length);

        public void ClearPending()
        {
            PendingBuffer = null;
            _payloadAccum?.Dispose();
            _payloadAccum = null;
            _hasSeq = false;
            _nextExpectedSeq = 0;
        }
    }

    private readonly struct FlowKey : IEquatable<FlowKey>
    {
        private readonly ushort _srcPort;
        private readonly ushort _dstPort;
        private readonly bool _isV6;
        private readonly ulong _ipLo;
        private readonly ulong _ipHi;

        private FlowKey(ushort srcPort, ushort dstPort, bool isV6, ulong ipLo, ulong ipHi)
        {
            _srcPort = srcPort;
            _dstPort = dstPort;
            _isV6 = isV6;
            _ipLo = ipLo;
            _ipHi = ipHi;
        }

        public static FlowKey Create(ParsedIpPacket pkt)
        {
            var span = pkt.DstIpBytes.Span;
            if (!pkt.IsIPv6)
            {
                uint v4 = BitConverter.ToUInt32(span);
                return new FlowKey(pkt.SrcPort, pkt.DstPort, false, v4, 0);
            }
            ulong lo = BitConverter.ToUInt64(span.Slice(0, 8));
            ulong hi = BitConverter.ToUInt64(span.Slice(8, 8));
            return new FlowKey(pkt.SrcPort, pkt.DstPort, true, lo, hi);
        }

        public bool Equals(FlowKey other) =>
            _srcPort == other._srcPort && _dstPort == other._dstPort &&
            _isV6 == other._isV6 && _ipLo == other._ipLo && _ipHi == other._ipHi;

        public override bool Equals(object? obj) => obj is FlowKey other && Equals(other);
        public override int GetHashCode() => HashCode.Combine(_srcPort, _dstPort, _isV6, _ipLo, _ipHi);
    }
}
