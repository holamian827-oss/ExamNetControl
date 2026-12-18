using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ExamNet.Shared;

namespace ExamNet.Teacher;

public sealed record StudentSnapshot(
    string StudentId,
    string HostName,
    string IpAddress,
    bool IsOnline,
    bool IsLocked,
    ControlMode Mode,
    DateTime LastSeen,
    int ActiveWhitelistCount,
    string FilterEngine,
    string? LastError);

public sealed class ControlServer : IDisposable
{
    private readonly TeacherConfig _config;
    private readonly ConcurrentDictionary<string, ClientSession> _sessions = new();
    private readonly ConcurrentDictionary<string, StudentState> _states = new();
    private CancellationTokenSource? _cts;
    private TcpListener? _listener;
    private long _revision;
    private volatile bool _classLocked;

    public bool ClassLocked => _classLocked;
    public event Action<StudentSnapshot>? StudentUpdated;
    public event Action<string, string>? StudentOfflineDuringLock;
    public event Action<string>? LogMessage;

    public ControlServer(TeacherConfig config)
    {
        _config = config;
    }

    public void Start()
    {
        Stop();
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;

        _listener = new TcpListener(IPAddress.Any, _config.TcpControlPort);
        _listener.Start();
        Log($"控制服务已启动 (v{Defaults.Version})：TCP {_config.TcpControlPort}，UDP {_config.UdpDiscoveryPort}，教室 {_config.RoomId}");

        _ = Task.Run(() => AcceptLoopAsync(_listener, ct), ct);
        _ = Task.Run(() => BroadcastLoopAsync(ct), ct);
        _ = Task.Run(() => HeartbeatMonitorLoopAsync(ct), ct);
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        try { _listener?.Stop(); } catch { }
        _listener = null;

        foreach (var kv in _sessions)
            kv.Value.Dispose();
        _sessions.Clear();

        foreach (var kv in _states)
        {
            if (kv.Value.IsOnline)
            {
                kv.Value.IsOnline = false;
                Emit(kv.Value);
            }
        }

        _cts?.Dispose();
        _cts = null;
    }

    public async Task SetClassLockedAsync(bool locked)
    {
        _classLocked = locked;
        Interlocked.Increment(ref _revision);

        foreach (var st in _states.Values)
        {
            if (st.Mode != ControlMode.FollowClass)
            {
                st.Mode = ControlMode.FollowClass;
                Emit(st);
            }
        }

        Log(locked ? "已下发：全班开启锁定" : "已下发：全班解除锁定");
        await BroadcastPolicyAsync().ConfigureAwait(false);
    }

    public async Task SetStudentModeAsync(string studentId, ControlMode mode)
    {
        if (!_states.TryGetValue(studentId, out var st))
            return;

        st.Mode = mode;
        Interlocked.Increment(ref _revision);
        Emit(st);

        if (_sessions.TryGetValue(studentId, out var session))
        {
            await SendPolicyToSessionAsync(session, st).ConfigureAwait(false);
        }

        var modeLabel = mode switch
        {
            ControlMode.ForceLock => "单独锁定",
            ControlMode.ForceUnlock => "单独放行",
            _ => "跟随全班"
        };
        Log($"学生机 {st.HostName} 已设为：{modeLabel}");
    }

    public async Task UpdateWhitelistAsync(List<string> lines)
    {
        _config.WhitelistLines = new List<string>(lines);
        _config.Save();
        Interlocked.Increment(ref _revision);

        Log("白名单已更新，正在向在线学生机下发...");
        await BroadcastPolicyAsync().ConfigureAwait(false);
    }

    public async Task PushSettingsAsync()
    {
        Interlocked.Increment(ref _revision);
        Log("系统参数已更新，正在同步给在线学生机...");
        await BroadcastPolicyAsync().ConfigureAwait(false);
    }

    public void RemoveStudent(string studentId)
    {
        if (_sessions.TryRemove(studentId, out var s))
            s.Dispose();
        _states.TryRemove(studentId, out _);
    }

    private bool ComputeEffectiveLock(StudentState st) => st.Mode switch
    {
        ControlMode.ForceLock => true,
        ControlMode.ForceUnlock => false,
        _ => _classLocked
    };

    private async Task BroadcastPolicyAsync()
    {
        var tasks = new List<Task>();
        foreach (var kv in _sessions)
        {
            if (_states.TryGetValue(kv.Key, out var st))
                tasks.Add(SendPolicyToSessionAsync(kv.Value, st));
        }
        await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    private async Task SendPolicyToSessionAsync(ClientSession session, StudentState st)
    {
        var policy = new PolicyUpdate
        {
            Revision = Interlocked.Read(ref _revision),
            ShouldLock = ComputeEffectiveLock(st),
            Whitelist = new List<string>(_config.WhitelistLines),
            FailOpenTimeoutSeconds = _config.FailOpenTimeoutSeconds,
            DnsRefreshIntervalSeconds = _config.DnsRefreshIntervalSeconds
        };

        try
        {
            await session.SendAsync(MessageTypes.Policy, policy).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Log($"向 {st.HostName} 下发策略失败：{ex.Message}");
        }
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                client.NoDelay = true;
                _ = Task.Run(() => HandleClientAsync(client, ct), ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (Exception ex)
            {
                Log($"接受连接异常：{ex.Message}");
                await Task.Delay(500, ct).ConfigureAwait(false);
            }
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        var remoteIp = (client.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString() ?? "unknown";
        string? studentId = null;
        ClientSession? session = null;

        try
        {
            using var _ = client;
            await using var stream = client.GetStream();

            // 1. Send Challenge with fresh per-connection nonce (immune to student CMOS clock drift!)
            var sessionNonce = Security.NewNonce(16);
            var challengeEnv = SignedEnvelope.Create(MessageTypes.Challenge, _config.RoomId, _config.SharedSecret, 0, new AuthChallenge
            {
                SessionNonce = sessionNonce,
                RoomId = _config.RoomId,
                ServerVersion = Defaults.Version
            });
            using (var chalCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                chalCts.CancelAfter(TimeSpan.FromSeconds(5));
                await FrameIO.WriteEnvelopeAsync(stream, challengeEnv, chalCts.Token).ConfigureAwait(false);
            }

            var sessionKey = Security.DeriveSessionKey(_config.SharedSecret, sessionNonce);
            session = new ClientSession(client, stream, _config.RoomId, sessionKey);
            long nextMinRecvSeq = 1;

            // 2. Expect Hello signed with derived sessionKey
            using var helloCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            helloCts.CancelAfter(TimeSpan.FromSeconds(5));
            var first = await FrameIO.ReadEnvelopeAsync(stream, helloCts.Token).ConfigureAwait(false);
            if (first is null || first.Type != MessageTypes.Hello || !first.Verify(_config.RoomId, sessionKey, nextMinRecvSeq))
            {
                Log($"拒绝来自 {remoteIp} 的未认证连接（教室号或密钥不匹配）。");
                return;
            }
            nextMinRecvSeq = first.Seq + 1;

            var hello = first.DeserializePayload<StudentHello>();
            if (hello is null || string.IsNullOrWhiteSpace(hello.StudentId))
                return;

            studentId = hello.StudentId;
            if (_sessions.TryRemove(studentId, out var oldSession))
                oldSession.Dispose();
            _sessions[studentId] = session;

            var state = _states.GetOrAdd(studentId, id => new StudentState { StudentId = id });
            state.HostName = string.IsNullOrWhiteSpace(hello.HostName) ? remoteIp : hello.HostName;
            state.IpAddress = string.IsNullOrWhiteSpace(hello.LocalIp) ? remoteIp : hello.LocalIp;
            state.IsOnline = true;
            state.IsLocked = hello.IsLocked;
            state.FilterEngine = string.IsNullOrWhiteSpace(hello.FilterEngine) ? "待机" : hello.FilterEngine;
            state.LastSeen = DateTime.Now;
            state.LastError = null;
            Emit(state);

            Log($"学生机上线：{state.HostName} ({state.IpAddress})");

            // Push current policy immediately upon connection
            await SendPolicyToSessionAsync(session, state).ConfigureAwait(false);

            while (!ct.IsCancellationRequested)
            {
                var env = await FrameIO.ReadEnvelopeAsync(stream, ct).ConfigureAwait(false);
                if (env is null)
                    break;

                if (!env.Verify(_config.RoomId, sessionKey, nextMinRecvSeq))
                    continue;
                nextMinRecvSeq = env.Seq + 1;

                state.LastSeen = DateTime.Now;

                switch (env.Type)
                {
                    case MessageTypes.Heartbeat:
                        var hb = env.DeserializePayload<StudentHeartbeat>();
                        if (hb is not null)
                        {
                            state.IsOnline = true;
                            state.IsLocked = hb.IsLocked;
                            state.ActiveWhitelistCount = hb.ActiveWhitelistCount;
                            if (!string.IsNullOrWhiteSpace(hb.FilterEngine))
                                state.FilterEngine = hb.FilterEngine;
                            state.LastError = hb.LastError;
                            Emit(state);
                        }
                        await session.SendAsync(MessageTypes.Pong, new { ok = true }).ConfigureAwait(false);
                        break;

                    case MessageTypes.PolicyAck:
                        var ack = env.DeserializePayload<PolicyAck>();
                        if (ack is not null)
                        {
                            state.IsLocked = ack.AppliedLocked;
                            if (!string.IsNullOrWhiteSpace(ack.FilterEngine))
                                state.FilterEngine = ack.FilterEngine;
                            state.ActiveWhitelistCount = ack.ActiveWhitelistCount;
                            state.LastError = ack.Success ? null : ack.Error;
                            Emit(state);
                        }
                        break;
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Normal shutdown
        }
        catch (Exception)
        {
            // Connection dropped
        }
        finally
        {
            if (studentId is not null && session is not null)
            {
                _sessions.TryRemove(new KeyValuePair<string, ClientSession>(studentId, session));
                if (_states.TryGetValue(studentId, out var st) && !_sessions.ContainsKey(studentId) && st.IsOnline)
                {
                    st.IsOnline = false;
                    Emit(st);
                    Log($"学生机离线：{st.HostName} ({st.IpAddress})");
                    if (ComputeEffectiveLock(st))
                        StudentOfflineDuringLock?.Invoke(st.HostName, st.IpAddress);
                }
            }
            session?.Dispose();
        }
    }

    private async Task BroadcastLoopAsync(CancellationToken ct)
    {
        using var udp = new UdpClient();
        udp.EnableBroadcast = true;

        while (!ct.IsCancellationRequested)
        {
            try
            {
                var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                var teacherName = Environment.MachineName;
                var beacon = new DiscoveryBeacon
                {
                    RoomId = _config.RoomId,
                    TcpPort = _config.TcpControlPort,
                    TeacherName = teacherName,
                    Timestamp = ts,
                    Signature = Security.ComputeHmac(_config.SharedSecret,
                        Security.BuildBeaconSigningData(_config.RoomId, _config.TcpControlPort, teacherName, ts))
                };
                var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(beacon, SignedEnvelope.JsonOptions));

                foreach (var target in GetBroadcastAddresses())
                {
                    try
                    {
                        await udp.SendAsync(bytes, new IPEndPoint(target, _config.UdpDiscoveryPort), ct).ConfigureAwait(false);
                    }
                    catch { }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch { }

            await Task.Delay(2500, ct).ConfigureAwait(false);
        }
    }

    private async Task HeartbeatMonitorLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(2000, ct).ConfigureAwait(false);
            var now = DateTime.Now;
            foreach (var st in _states.Values)
            {
                if (st.IsOnline && (now - st.LastSeen).TotalSeconds > Defaults.StudentOfflineTimeoutSeconds)
                {
                    st.IsOnline = false;
                    if (_sessions.TryRemove(st.StudentId, out var s))
                        s.Dispose();
                    Emit(st);
                    Log($"学生机心跳超时离线：{st.HostName}");
                    if (ComputeEffectiveLock(st))
                        StudentOfflineDuringLock?.Invoke(st.HostName, st.IpAddress);
                }
            }
        }
    }

    public static List<IPAddress> GetLocalIpv4Addresses()
    {
        var list = new List<IPAddress>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ua.Address))
                        list.Add(ua.Address);
                }
            }
        }
        catch { }
        return list;
    }

    private static List<IPAddress> GetBroadcastAddresses()
    {
        var result = new HashSet<IPAddress> { IPAddress.Broadcast };
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily != AddressFamily.InterNetwork || ua.IPv4Mask is null) continue;
                    var ipBytes = ua.Address.GetAddressBytes();
                    var maskBytes = ua.IPv4Mask.GetAddressBytes();
                    var bcast = new byte[4];
                    for (int i = 0; i < 4; i++)
                        bcast[i] = (byte)(ipBytes[i] | ~maskBytes[i]);
                    result.Add(new IPAddress(bcast));
                }
            }
        }
        catch { }
        return result.ToList();
    }

    private void Emit(StudentState st)
    {
        StudentUpdated?.Invoke(new StudentSnapshot(
            st.StudentId,
            st.HostName,
            st.IpAddress,
            st.IsOnline,
            st.IsLocked,
            st.Mode,
            st.LastSeen,
            st.ActiveWhitelistCount,
            st.FilterEngine,
            st.LastError));
    }

    private void Log(string msg) => LogMessage?.Invoke($"[{DateTime.Now:HH:mm:ss}] {msg}");

    public void Dispose() => Stop();

    private sealed class StudentState
    {
        public string StudentId { get; init; } = string.Empty;
        public string HostName { get; set; } = string.Empty;
        public string IpAddress { get; set; } = string.Empty;
        public bool IsOnline { get; set; }
        public bool IsLocked { get; set; }
        public ControlMode Mode { get; set; } = ControlMode.FollowClass;
        public DateTime LastSeen { get; set; } = DateTime.Now;
        public int ActiveWhitelistCount { get; set; }
        public string FilterEngine { get; set; } = "待机";
        public string? LastError { get; set; }
    }

    private sealed class ClientSession : IDisposable
    {
        private readonly TcpClient _client;
        private readonly NetworkStream _stream;
        private readonly string _roomId;
        private readonly string _sessionKey;
        private readonly SemaphoreSlim _writeLock = new(1, 1);
        private long _sendSeq;
        private bool _disposed;

        public ClientSession(TcpClient client, NetworkStream stream, string roomId, string sessionKey)
        {
            _client = client;
            _stream = stream;
            _roomId = roomId;
            _sessionKey = sessionKey;
        }

        public async Task SendAsync<T>(string type, T payload)
        {
            if (_disposed) return;
            await _writeLock.WaitAsync().ConfigureAwait(false);
            try
            {
                if (_disposed) return;
                long seq = ++_sendSeq;
                var env = SignedEnvelope.Create(type, _roomId, _sessionKey, seq, payload);
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                await FrameIO.WriteEnvelopeAsync(_stream, env, cts.Token).ConfigureAwait(false);
            }
            finally
            {
                _writeLock.Release();
            }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            try { _client.Close(); } catch { }
            try { _writeLock.Dispose(); } catch { }
        }
    }
}
