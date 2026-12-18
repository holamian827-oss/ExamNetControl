using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;

namespace ExamNet.Student;

public sealed record IpRule(IPAddress Address, byte PrefixLength);

public sealed class WfpEngine : IDisposable
{
    private readonly ILogger<WfpEngine> _logger;
    private readonly object _sync = new();
    private readonly List<ulong> _activeFilterIds = new();
    private IntPtr _engineHandle = IntPtr.Zero;
    private bool _disposed;

    public bool IsLocked
    {
        get
        {
            lock (_sync)
            {
                return _engineHandle != IntPtr.Zero && _activeFilterIds.Count > 0;
            }
        }
    }

    public WfpEngine(ILogger<WfpEngine> logger)
    {
        _logger = logger;
    }

    public void ApplyLockPolicy(IReadOnlyList<IpRule> whitelistRules, IPAddress? teacherIp)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            EnsureSessionOpen();

            uint status = WfpNative.FwpmTransactionBegin0(_engineHandle, 0);
            Check(status, nameof(WfpNative.FwpmTransactionBegin0));

            try
            {
                foreach (var id in _activeFilterIds)
                {
                    var del = WfpNative.FwpmFilterDeleteById0(_engineHandle, id);
                    if (del != WfpNative.ERROR_SUCCESS && del != WfpNative.FWP_E_FILTER_NOT_FOUND)
                    {
                        _logger.LogWarning("Failed to delete previous WFP filter {FilterId}: 0x{Status:X8}", id, del);
                    }
                }
                _activeFilterIds.Clear();

                // 1. Permit loopback traffic (weight 15)
                AddLoopbackPermit(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, 15, "Permit IPv4 Loopback");
                AddLoopbackPermit(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, 15, "Permit IPv6 Loopback");

                // 2. Always permit the connected Teacher IP (even on non-RFC1918 campus subnets)
                if (teacherIp is not null)
                {
                    if (teacherIp.AddressFamily == AddressFamily.InterNetwork)
                        AddIpv4Permit(teacherIp, 32, 15, "Permit Teacher IPv4");
                    else if (teacherIp.AddressFamily == AddressFamily.InterNetworkV6)
                        AddIpv6Permit(teacherIp, 128, 15, "Permit Teacher IPv6");
                }

                // 3. Permit LAN / private / link-local / multicast / broadcast ranges (weight 14)
                AddIpv4Permit(IPAddress.Parse("127.0.0.0"), 8, 14, "Permit LAN 127/8");
                AddIpv4Permit(IPAddress.Parse("10.0.0.0"), 8, 14, "Permit LAN 10/8");
                AddIpv4Permit(IPAddress.Parse("172.16.0.0"), 12, 14, "Permit LAN 172.16/12");
                AddIpv4Permit(IPAddress.Parse("192.168.0.0"), 16, 14, "Permit LAN 192.168/16");
                AddIpv4Permit(IPAddress.Parse("169.254.0.0"), 16, 14, "Permit LinkLocal 169.254/16");
                AddIpv4Permit(IPAddress.Parse("224.0.0.0"), 4, 14, "Permit Multicast 224/4");
                AddIpv4Permit(IPAddress.Parse("255.255.255.255"), 32, 14, "Permit Broadcast");

                AddIpv6Permit(IPAddress.IPv6Loopback, 128, 14, "Permit LAN ::1");
                AddIpv6Permit(IPAddress.Parse("fc00::"), 7, 14, "Permit LAN fc00::/7");
                AddIpv6Permit(IPAddress.Parse("fe80::"), 10, 14, "Permit LinkLocal fe80::/10");
                AddIpv6Permit(IPAddress.Parse("ff00::"), 8, 14, "Permit Multicast ff00::/8");

                // 4. Permit DHCP (weight 13)
                AddPortPermit(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, WfpNative.IPPROTO_UDP, 67, 13, "Permit DHCPv4");
                AddPortPermit(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, WfpNative.IPPROTO_UDP, 547, 13, "Permit DHCPv6");

                // 5. Permit DNS (port 53 only) to system + trusted public DNS servers (weight 12)
                var dnsServers = WinDivertEngine.CollectAllowedDnsServers();
                if (dnsServers.Count > 0)
                {
                    foreach (var dns in dnsServers)
                    {
                        if (dns.AddressFamily == AddressFamily.InterNetwork)
                        {
                            AddIpv4PortPermit(dns, 32, WfpNative.IPPROTO_UDP, 53, 12, "Permit DNSv4 UDP");
                            AddIpv4PortPermit(dns, 32, WfpNative.IPPROTO_TCP, 53, 12, "Permit DNSv4 TCP");
                        }
                        else if (dns.AddressFamily == AddressFamily.InterNetworkV6 && !dns.IsIPv6SiteLocal)
                        {
                            AddIpv6PortPermit(dns, 128, WfpNative.IPPROTO_UDP, 53, 12, "Permit DNSv6 UDP");
                            AddIpv6PortPermit(dns, 128, WfpNative.IPPROTO_TCP, 53, 12, "Permit DNSv6 TCP");
                        }
                    }
                }
                else
                {
                    // Fallback if NIC DNS enumeration returned empty
                    AddPortPermit(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, WfpNative.IPPROTO_UDP, 53, 12, "Permit DNSv4 UDP (fallback)");
                    AddPortPermit(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, WfpNative.IPPROTO_TCP, 53, 12, "Permit DNSv4 TCP (fallback)");
                    AddPortPermit(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, WfpNative.IPPROTO_UDP, 53, 12, "Permit DNSv6 UDP (fallback)");
                    AddPortPermit(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, WfpNative.IPPROTO_TCP, 53, 12, "Permit DNSv6 TCP (fallback)");
                }

                // 6. Permit Whitelist IP/CIDR entries (weight 10)
                foreach (var rule in whitelistRules)
                {
                    if (rule.Address.AddressFamily == AddressFamily.InterNetwork)
                        AddIpv4Permit(rule.Address, rule.PrefixLength, 10, $"Permit Whitelist {rule.Address}/{rule.PrefixLength}");
                    else if (rule.Address.AddressFamily == AddressFamily.InterNetworkV6)
                        AddIpv6Permit(rule.Address, rule.PrefixLength, 10, $"Permit Whitelist {rule.Address}/{rule.PrefixLength}");
                }

                // 7. Block all other outbound connections (weight 1)
                AddCatchAllBlock(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, 1, "Block External IPv4");
                AddCatchAllBlock(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, 1, "Block External IPv6");

                status = WfpNative.FwpmTransactionCommit0(_engineHandle);
                Check(status, nameof(WfpNative.FwpmTransactionCommit0));

                _logger.LogInformation("WFP lock policy applied. Whitelist IP rules: {Count}, Total filters: {Total}",
                    whitelistRules.Count, _activeFilterIds.Count);
            }
            catch
            {
                WfpNative.FwpmTransactionAbort0(_engineHandle);
                throw;
            }
        }
    }

    public void ClearAllFilters()
    {
        lock (_sync)
        {
            if (_engineHandle == IntPtr.Zero)
                return;

            // Closing the dynamic session handle automatically removes all filters, sublayer, and provider.
            var status = WfpNative.FwpmEngineClose0(_engineHandle);
            _engineHandle = IntPtr.Zero;
            _activeFilterIds.Clear();

            if (status != WfpNative.ERROR_SUCCESS)
            {
                _logger.LogWarning("FwpmEngineClose0 returned 0x{Status:X8}", status);
            }
            else
            {
                _logger.LogInformation("WFP dynamic session closed; normal network restored.");
            }
        }
    }

    private void EnsureSessionOpen()
    {
        if (_engineHandle != IntPtr.Zero)
            return;

        using var scope = new NativeScope();
        var session = new WfpNative.FWPM_SESSION0
        {
            Flags = WfpNative.FWPM_SESSION_FLAG_DYNAMIC,
            DisplayData = new WfpNative.FWPM_DISPLAY_DATA0
            {
                Name = scope.AllocString("ExamNet Dynamic Session"),
                Description = scope.AllocString("Auto-removed by Windows BFE when ExamNetStudent exits.")
            }
        };

        var status = WfpNative.FwpmEngineOpen0(null, WfpNative.RPC_C_AUTHN_DEFAULT, IntPtr.Zero, ref session, out var handle);
        Check(status, nameof(WfpNative.FwpmEngineOpen0));
        _engineHandle = handle;

        try
        {
            var provider = new WfpNative.FWPM_PROVIDER0
            {
                ProviderKey = WfpNative.ProviderKey,
                DisplayData = new WfpNative.FWPM_DISPLAY_DATA0
                {
                    Name = scope.AllocString("ExamNetControl Provider"),
                    Description = scope.AllocString("Exam lab network access control")
                }
            };
            status = WfpNative.FwpmProviderAdd0(_engineHandle, ref provider, IntPtr.Zero);
            if (status != WfpNative.ERROR_SUCCESS && status != WfpNative.FWP_E_ALREADY_EXISTS)
                Check(status, nameof(WfpNative.FwpmProviderAdd0));

            var providerKeyPtr = scope.AllocStruct(WfpNative.ProviderKey);
            var subLayer = new WfpNative.FWPM_SUBLAYER0
            {
                SubLayerKey = WfpNative.SubLayerKey,
                ProviderKey = providerKeyPtr,
                Weight = 0x7FFF,
                DisplayData = new WfpNative.FWPM_DISPLAY_DATA0
                {
                    Name = scope.AllocString("ExamNetControl SubLayer"),
                    Description = scope.AllocString("Isolated sublayer for exam network rules")
                }
            };
            status = WfpNative.FwpmSubLayerAdd0(_engineHandle, ref subLayer, IntPtr.Zero);
            if (status != WfpNative.ERROR_SUCCESS && status != WfpNative.FWP_E_ALREADY_EXISTS)
                Check(status, nameof(WfpNative.FwpmSubLayerAdd0));
        }
        catch
        {
            ClearAllFilters();
            throw;
        }
    }

    private void AddLoopbackPermit(Guid layer, byte weight, string name)
    {
        var cond = new WfpNative.FWPM_FILTER_CONDITION0
        {
            FieldKey = WfpNative.FWPM_CONDITION_FLAGS,
            MatchType = WfpNative.FWP_MATCH_FLAGS_ALL_SET,
            ConditionValue = new WfpNative.FWP_VALUE0
            {
                Type = WfpNative.FWP_UINT32,
                Uint32 = WfpNative.FWP_CONDITION_FLAG_IS_LOOPBACK
            }
        };
        AddFilter(layer, WfpNative.FWP_ACTION_PERMIT, weight, name, new[] { cond });
    }

    private void AddIpv4Permit(IPAddress address, byte prefix, byte weight, string name)
    {
        using var scope = new NativeScope();
        var v4 = ToV4AddrMask(address, prefix);
        var cond = new WfpNative.FWPM_FILTER_CONDITION0
        {
            FieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_ADDRESS,
            MatchType = WfpNative.FWP_MATCH_EQUAL,
            ConditionValue = new WfpNative.FWP_VALUE0
            {
                Type = WfpNative.FWP_V4_ADDR_MASK,
                Ptr = scope.AllocStruct(v4)
            }
        };
        AddFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, WfpNative.FWP_ACTION_PERMIT, weight, name, new[] { cond });
    }

    private void AddIpv6Permit(IPAddress address, byte prefix, byte weight, string name)
    {
        using var scope = new NativeScope();
        var v6 = ToV6AddrMask(address, prefix);
        var cond = new WfpNative.FWPM_FILTER_CONDITION0
        {
            FieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_ADDRESS,
            MatchType = WfpNative.FWP_MATCH_EQUAL,
            ConditionValue = new WfpNative.FWP_VALUE0
            {
                Type = WfpNative.FWP_V6_ADDR_MASK,
                Ptr = scope.AllocStruct(v6)
            }
        };
        AddFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, WfpNative.FWP_ACTION_PERMIT, weight, name, new[] { cond });
    }

    private void AddIpv4PortPermit(IPAddress address, byte prefix, byte protocol, ushort port, byte weight, string name)
    {
        using var scope = new NativeScope();
        var v4 = ToV4AddrMask(address, prefix);
        var conds = new[]
        {
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                FieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_ADDRESS,
                MatchType = WfpNative.FWP_MATCH_EQUAL,
                ConditionValue = new WfpNative.FWP_VALUE0 { Type = WfpNative.FWP_V4_ADDR_MASK, Ptr = scope.AllocStruct(v4) }
            },
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                FieldKey = WfpNative.FWPM_CONDITION_IP_PROTOCOL,
                MatchType = WfpNative.FWP_MATCH_EQUAL,
                ConditionValue = new WfpNative.FWP_VALUE0 { Type = WfpNative.FWP_UINT8, Uint8 = protocol }
            },
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                FieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_PORT,
                MatchType = WfpNative.FWP_MATCH_EQUAL,
                ConditionValue = new WfpNative.FWP_VALUE0 { Type = WfpNative.FWP_UINT16, Uint16 = port }
            }
        };
        AddFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, WfpNative.FWP_ACTION_PERMIT, weight, name, conds);
    }

    private void AddIpv6PortPermit(IPAddress address, byte prefix, byte protocol, ushort port, byte weight, string name)
    {
        using var scope = new NativeScope();
        var v6 = ToV6AddrMask(address, prefix);
        var conds = new[]
        {
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                FieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_ADDRESS,
                MatchType = WfpNative.FWP_MATCH_EQUAL,
                ConditionValue = new WfpNative.FWP_VALUE0 { Type = WfpNative.FWP_V6_ADDR_MASK, Ptr = scope.AllocStruct(v6) }
            },
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                FieldKey = WfpNative.FWPM_CONDITION_IP_PROTOCOL,
                MatchType = WfpNative.FWP_MATCH_EQUAL,
                ConditionValue = new WfpNative.FWP_VALUE0 { Type = WfpNative.FWP_UINT8, Uint8 = protocol }
            },
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                FieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_PORT,
                MatchType = WfpNative.FWP_MATCH_EQUAL,
                ConditionValue = new WfpNative.FWP_VALUE0 { Type = WfpNative.FWP_UINT16, Uint16 = port }
            }
        };
        AddFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, WfpNative.FWP_ACTION_PERMIT, weight, name, conds);
    }

    private void AddPortPermit(Guid layer, byte protocol, ushort port, byte weight, string name)
    {
        var conds = new[]
        {
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                FieldKey = WfpNative.FWPM_CONDITION_IP_PROTOCOL,
                MatchType = WfpNative.FWP_MATCH_EQUAL,
                ConditionValue = new WfpNative.FWP_VALUE0 { Type = WfpNative.FWP_UINT8, Uint8 = protocol }
            },
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                FieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_PORT,
                MatchType = WfpNative.FWP_MATCH_EQUAL,
                ConditionValue = new WfpNative.FWP_VALUE0 { Type = WfpNative.FWP_UINT16, Uint16 = port }
            }
        };
        AddFilter(layer, WfpNative.FWP_ACTION_PERMIT, weight, name, conds);
    }

    private void AddCatchAllBlock(Guid layer, byte weight, string name)
    {
        AddFilter(layer, WfpNative.FWP_ACTION_BLOCK, weight, name, Array.Empty<WfpNative.FWPM_FILTER_CONDITION0>());
    }

    private void AddFilter(Guid layer, uint actionType, byte weight, string name, WfpNative.FWPM_FILTER_CONDITION0[] conditions)
    {
        using var scope = new NativeScope();
        var providerKeyPtr = scope.AllocStruct(WfpNative.ProviderKey);
        var condPtr = conditions.Length > 0 ? scope.AllocArray(conditions) : IntPtr.Zero;

        var filter = new WfpNative.FWPM_FILTER0
        {
            FilterKey = Guid.NewGuid(),
            DisplayData = new WfpNative.FWPM_DISPLAY_DATA0
            {
                Name = scope.AllocString(name),
                Description = IntPtr.Zero
            },
            ProviderKey = providerKeyPtr,
            LayerKey = layer,
            SubLayerKey = WfpNative.SubLayerKey,
            Weight = new WfpNative.FWP_VALUE0 { Type = WfpNative.FWP_UINT8, Uint8 = weight },
            NumFilterConditions = (uint)conditions.Length,
            FilterCondition = condPtr,
            Action = new WfpNative.FWPM_ACTION0 { Type = actionType }
        };

        var status = WfpNative.FwpmFilterAdd0(_engineHandle, ref filter, IntPtr.Zero, out var id);
        Check(status, $"FwpmFilterAdd0({name})");
        _activeFilterIds.Add(id);
    }

    private static WfpNative.FWP_V4_ADDR_AND_MASK ToV4AddrMask(IPAddress address, byte prefix)
    {
        var bytes = address.GetAddressBytes();
        uint addrHostOrder = BinaryPrimitives.ReadUInt32BigEndian(bytes);
        uint maskHostOrder = prefix == 0 ? 0u : prefix >= 32 ? 0xFFFFFFFFu : 0xFFFFFFFFu << (32 - prefix);
        return new WfpNative.FWP_V4_ADDR_AND_MASK
        {
            Addr = addrHostOrder,
            Mask = maskHostOrder
        };
    }

    private static WfpNative.FWP_V6_ADDR_AND_MASK ToV6AddrMask(IPAddress address, byte prefix)
    {
        return new WfpNative.FWP_V6_ADDR_AND_MASK
        {
            Addr = address.GetAddressBytes(),
            PrefixLength = Math.Min(prefix, (byte)128)
        };
    }

    private static List<IPAddress> GetSystemDnsServers()
    {
        var result = new List<IPAddress>();
        var seen = new HashSet<string>();

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                    continue;

                var props = nic.GetIPProperties();
                foreach (var dns in props.DnsAddresses)
                {
                    // Skip Windows deprecated fec0:: site-local dummy DNS
                    if (dns.IsIPv6SiteLocal)
                        continue;

                    var key = dns.ToString();
                    if (seen.Add(key))
                        result.Add(dns);
                }
            }
        }
        catch
        {
            // Ignore enumeration errors
        }

        return result;
    }

    private static void Check(uint status, string apiName)
    {
        if (status != WfpNative.ERROR_SUCCESS)
            throw new InvalidOperationException($"WFP call {apiName} failed with error 0x{status:X8}.");
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
                return;
            ClearAllFilters();
            _disposed = true;
        }
    }

    private sealed class NativeScope : IDisposable
    {
        private readonly List<IntPtr> _allocs = new();

        public IntPtr AllocString(string? s)
        {
            if (s is null) return IntPtr.Zero;
            var ptr = Marshal.StringToHGlobalUni(s);
            _allocs.Add(ptr);
            return ptr;
        }

        public IntPtr AllocStruct<T>(T value) where T : struct
        {
            var ptr = Marshal.AllocHGlobal(Marshal.SizeOf<T>());
            Marshal.StructureToPtr(value, ptr, false);
            _allocs.Add(ptr);
            return ptr;
        }

        public IntPtr AllocArray<T>(T[] items) where T : struct
        {
            int elemSize = Marshal.SizeOf<T>();
            var ptr = Marshal.AllocHGlobal(elemSize * items.Length);
            for (int i = 0; i < items.Length; i++)
            {
                Marshal.StructureToPtr(items[i], IntPtr.Add(ptr, i * elemSize), false);
            }
            _allocs.Add(ptr);
            return ptr;
        }

        public void Dispose()
        {
            foreach (var ptr in _allocs)
                Marshal.FreeHGlobal(ptr);
            _allocs.Clear();
        }
    }
}
