using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ExamNet.Shared;
using Microsoft.Extensions.Logging;

namespace ExamNet.Student;

public sealed class TeacherClient
{
    private readonly StudentConfig _config;
    private readonly ILogger<TeacherClient> _logger;
    private readonly Func<PolicyUpdate, IPAddress, Task<PolicyAck>> _onPolicy;
    private readonly Func<(bool IsLocked, int RuleCount, string Engine, string? LastError)> _getStatus;

    private long _lastContactTicks = DateTimeOffset.UtcNow.UtcTicks;
    private IPAddress? _connectedTeacherIp;

    public DateTimeOffset LastContactUtc => new(Interlocked.Read(ref _lastContactTicks), TimeSpan.Zero);
    public IPAddress? ConnectedTeacherIp => Volatile.Read(ref _connectedTeacherIp);

    public TeacherClient(
        StudentConfig config,
        ILogger<TeacherClient> logger,
        Func<PolicyUpdate, IPAddress, Task<PolicyAck>> onPolicy,
        Func<(bool IsLocked, int RuleCount, string Engine, string? LastError)> getStatus)
    {
        _config = config;
        _logger = logger;
        _onPolicy = onPolicy;
        _getStatus = getStatus;
    }

    public async Task RunAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                (IPAddress ip, int port)? target = null;

                if (!string.IsNullOrWhiteSpace(_config.TeacherIp) && IPAddress.TryParse(_config.TeacherIp.Trim(), out var pinnedIp))
                {
                    target = (pinnedIp, _config.TcpControlPort);
                }
                else
                {
                    target = await DiscoverTeacherAsync(ct).ConfigureAwait(false);
                }

                if (target is null)
                {
                    await Task.Delay(2000, ct).ConfigureAwait(false);
                    continue;
                }

                await ConnectAndServeAsync(target.Value.ip, target.Value.port, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Teacher connection loop error: {Message}", ex.Message);
                await Task.Delay(3000, ct).ConfigureAwait(false);
            }
            finally
            {
                Volatile.Write(ref _connectedTeacherIp, null);
            }
        }
    }

    private async Task<(IPAddress Ip, int Port)?> DiscoverTeacherAsync(CancellationToken ct)
    {
        using var udp = new UdpClient();
        udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        udp.Client.Bind(new IPEndPoint(IPAddress.Any, _config.UdpDiscoveryPort));
        udp.EnableBroadcast = true;

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(8));

        try
        {
            while (!timeoutCts.IsCancellationRequested)
            {
                var result = await udp.ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);
                var json = Encoding.UTF8.GetString(result.Buffer);
                var beacon = JsonSerializer.Deserialize<DiscoveryBeacon>(json, SignedEnvelope.JsonOptions);
                if (beacon is null)
                    continue;

                if (!string.Equals(beacon.RoomId, _config.RoomId, StringComparison.Ordinal))
                    continue;

                var signingData = Security.BuildBeaconSigningData(beacon.RoomId, beacon.TcpPort, beacon.TeacherName, beacon.Timestamp);
                if (!Security.VerifyHmac(_config.SharedSecret, signingData, beacon.Signature))
                    continue;

                var port = beacon.TcpPort is > 0 and <= 65535 ? beacon.TcpPort : _config.TcpControlPort;
                _logger.LogInformation("Discovered teacher {Teacher} at {Ip}:{Port} for room {Room}",
                    beacon.TeacherName, result.RemoteEndPoint.Address, port, beacon.RoomId);
                return (result.RemoteEndPoint.Address, port);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            // Discovery timeout, retry
        }

        return null;
    }

    private async Task ConnectAndServeAsync(IPAddress teacherIp, int port, CancellationToken ct)
    {
        using var tcp = new TcpClient(teacherIp.AddressFamily);
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        connectCts.CancelAfter(TimeSpan.FromSeconds(5));
        await tcp.ConnectAsync(teacherIp, port, connectCts.Token).ConfigureAwait(false);
        tcp.NoDelay = true;

        await using var stream = tcp.GetStream();

        // 1. Wait for server AuthChallenge (eliminates clock-skew issues on dead-CMOS lab PCs!)
        using var challengeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        challengeCts.CancelAfter(TimeSpan.FromSeconds(5));
        var challengeEnv = await FrameIO.ReadEnvelopeAsync(stream, challengeCts.Token).ConfigureAwait(false);
        if (challengeEnv is null ||
            challengeEnv.Type != MessageTypes.Challenge ||
            !challengeEnv.Verify(_config.RoomId, _config.SharedSecret))
        {
            _logger.LogWarning("Teacher {Ip}:{Port} failed challenge authentication (room/secret mismatch).", teacherIp, port);
            return;
        }

        var challenge = challengeEnv.DeserializePayload<AuthChallenge>();
        if (challenge is null || string.IsNullOrWhiteSpace(challenge.SessionNonce))
            return;

        var sessionKey = Security.DeriveSessionKey(_config.SharedSecret, challenge.SessionNonce);
        long sendSeq = 0;
        long nextMinRecvSeq = 1;

        Volatile.Write(ref _connectedTeacherIp, teacherIp);
        TouchContact();

        var localIp = (tcp.Client.LocalEndPoint as IPEndPoint)?.Address.ToString() ?? string.Empty;
        _logger.LogInformation("Authenticated with teacher {Ip}:{Port}", teacherIp, port);

        using var writeLock = new SemaphoreSlim(1, 1);
        using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        async Task SendAsync<T>(string type, T payload)
        {
            await writeLock.WaitAsync(sessionCts.Token).ConfigureAwait(false);
            try
            {
                long seq = ++sendSeq;
                var env = SignedEnvelope.Create(type, _config.RoomId, sessionKey, seq, payload);
                await FrameIO.WriteEnvelopeAsync(stream, env, sessionCts.Token).ConfigureAwait(false);
            }
            finally
            {
                writeLock.Release();
            }
        }

        var st = _getStatus();
        await SendAsync(MessageTypes.Hello, new StudentHello
        {
            StudentId = _config.StudentId,
            HostName = Environment.MachineName,
            LocalIp = localIp,
            RoomId = _config.RoomId,
            Version = Defaults.Version,
            IsLocked = st.IsLocked,
            FilterEngine = st.Engine
        }).ConfigureAwait(false);

        var heartbeatTask = Task.Run(async () =>
        {
            while (!sessionCts.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(Defaults.HeartbeatIntervalSeconds), sessionCts.Token).ConfigureAwait(false);
                var current = _getStatus();
                await SendAsync(MessageTypes.Heartbeat, new StudentHeartbeat
                {
                    StudentId = _config.StudentId,
                    IsLocked = current.IsLocked,
                    ActiveWhitelistCount = current.RuleCount,
                    FilterEngine = current.Engine,
                    LastError = current.LastError
                }).ConfigureAwait(false);
            }
        }, sessionCts.Token);

        try
        {
            while (!sessionCts.IsCancellationRequested)
            {
                using var readCts = CancellationTokenSource.CreateLinkedTokenSource(sessionCts.Token);
                readCts.CancelAfter(TimeSpan.FromSeconds(Defaults.StudentOfflineTimeoutSeconds * 2));
                var env = await FrameIO.ReadEnvelopeAsync(stream, readCts.Token).ConfigureAwait(false);
                if (env is null)
                    break;

                if (!env.Verify(_config.RoomId, sessionKey, nextMinRecvSeq))
                {
                    _logger.LogWarning("Rejected message with invalid session signature or sequence.");
                    continue;
                }
                nextMinRecvSeq = env.Seq + 1;

                TouchContact();

                switch (env.Type)
                {
                    case MessageTypes.Policy:
                        var policy = env.DeserializePayload<PolicyUpdate>();
                        if (policy is not null)
                        {
                            var ack = await _onPolicy(policy, teacherIp).ConfigureAwait(false);
                            await SendAsync(MessageTypes.PolicyAck, ack).ConfigureAwait(false);
                        }
                        break;
                    case MessageTypes.Ping:
                        await SendAsync(MessageTypes.Pong, new { ok = true }).ConfigureAwait(false);
                        break;
                    case MessageTypes.Pong:
                        break;
                }
            }
        }
        finally
        {
            sessionCts.Cancel();
            try { await heartbeatTask.ConfigureAwait(false); } catch { }
            _logger.LogInformation("Disconnected from teacher {Ip}:{Port}", teacherIp, port);
        }
    }

    private void TouchContact() => Interlocked.Exchange(ref _lastContactTicks, DateTimeOffset.UtcNow.UtcTicks);
}
