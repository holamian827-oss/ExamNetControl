using System.Net;
using ExamNet.Shared;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace ExamNet.Student;

public sealed class StudentWorker : BackgroundService
{
    private readonly StudentConfig _config;
    private readonly WfpEngine _wfp;
    private readonly WhitelistResolver _resolver;
    private readonly ILogger<StudentWorker> _logger;
    private readonly ILogger<TeacherClient> _clientLogger;
    private readonly SemaphoreSlim _policyLock = new(1, 1);

    private PolicyUpdate? _currentPolicy;
    private string _lastWhitelistFingerprint = string.Empty;
    private int _activeWhitelistIpCount;
    private string? _lastError;
    private IPAddress? _lastTeacherIp;
    private TeacherClient? _client;

    public StudentWorker(
        StudentConfig config,
        WfpEngine wfp,
        WhitelistResolver resolver,
        ILogger<StudentWorker> logger,
        ILogger<TeacherClient> clientLogger)
    {
        _config = config;
        _wfp = wfp;
        _resolver = resolver;
        _logger = logger;
        _clientLogger = clientLogger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("ExamNetStudent started. Room={Room}, StudentId={Id}", _config.RoomId, _config.StudentId);

        _client = new TeacherClient(
            _config,
            _clientLogger,
            HandlePolicyAsync,
            GetStatus);

        var clientTask = _client.RunAsync(stoppingToken);
        var maintenanceTask = RunMaintenanceLoopAsync(stoppingToken);

        try
        {
            await Task.WhenAll(clientTask, maintenanceTask).ConfigureAwait(false);
        }
        finally
        {
            // Always unlock and release WFP dynamic session on shutdown
            _wfp.ClearAllFilters();
            _logger.LogInformation("ExamNetStudent stopped cleanly; WFP session released.");
        }
    }

    private (bool IsLocked, int IpCount, string? LastError) GetStatus()
        => (_wfp.IsLocked, Volatile.Read(ref _activeWhitelistIpCount), Volatile.Read(ref _lastError));

    private async Task<PolicyAck> HandlePolicyAsync(PolicyUpdate policy, IPAddress teacherIp)
    {
        await _policyLock.WaitAsync().ConfigureAwait(false);
        try
        {
            _lastTeacherIp = teacherIp;
            _currentPolicy = policy;

            if (!policy.ShouldLock)
            {
                _wfp.ClearAllFilters();
                _resolver.ClearCache();
                _lastWhitelistFingerprint = string.Empty;
                Volatile.Write(ref _activeWhitelistIpCount, 0);
                Volatile.Write(ref _lastError, null);
                return new PolicyAck { Revision = policy.Revision, AppliedLocked = false, Success = true };
            }

            var resolved = await _resolver.ResolveAsync(policy.Whitelist, CancellationToken.None).ConfigureAwait(false);
            if (!_wfp.IsLocked || !string.Equals(resolved.Fingerprint, _lastWhitelistFingerprint, StringComparison.Ordinal))
            {
                _wfp.ApplyLockPolicy(resolved.Rules, teacherIp);
                _lastWhitelistFingerprint = resolved.Fingerprint;
                Volatile.Write(ref _activeWhitelistIpCount, resolved.Rules.Count);
            }

            Volatile.Write(ref _lastError, null);
            return new PolicyAck { Revision = policy.Revision, AppliedLocked = true, Success = true };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to apply policy revision {Rev}", policy.Revision);
            Volatile.Write(ref _lastError, ex.Message);
            return new PolicyAck { Revision = policy.Revision, AppliedLocked = _wfp.IsLocked, Success = false, Error = ex.Message };
        }
        finally
        {
            _policyLock.Release();
        }
    }

    private async Task RunMaintenanceLoopAsync(CancellationToken ct)
    {
        var lastDnsRefresh = DateTimeOffset.UtcNow;

        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);

            var policy = _currentPolicy;
            if (policy is null || !policy.ShouldLock || !_wfp.IsLocked)
                continue;

            // 1. Fail-open watchdog: unlock if teacher has been unreachable past timeout
            var timeoutSec = Math.Clamp(policy.FailOpenTimeoutSeconds, 15, 3600);
            if (_client is not null && _client.ConnectedTeacherIp is null)
            {
                var elapsed = DateTimeOffset.UtcNow - _client.LastContactUtc;
                if (elapsed.TotalSeconds >= timeoutSec)
                {
                    await _policyLock.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        if (_wfp.IsLocked && _client.ConnectedTeacherIp is null)
                        {
                            _logger.LogWarning("Teacher unreachable for {Sec:F0}s (limit {Limit}s). Triggering fail-open unlock!",
                                elapsed.TotalSeconds, timeoutSec);
                            _wfp.ClearAllFilters();
                            _currentPolicy = null;
                            _lastWhitelistFingerprint = string.Empty;
                            Volatile.Write(ref _activeWhitelistIpCount, 0);
                        }
                    }
                    finally
                    {
                        _policyLock.Release();
                    }
                    continue;
                }
            }

            // 2. Periodic DNS refresh for whitelist domains (handles CDN IP rotations)
            var refreshSec = Math.Clamp(policy.DnsRefreshIntervalSeconds, 15, 600);
            if ((DateTimeOffset.UtcNow - lastDnsRefresh).TotalSeconds >= refreshSec)
            {
                lastDnsRefresh = DateTimeOffset.UtcNow;
                await _policyLock.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    if (_currentPolicy is { ShouldLock: true } && _wfp.IsLocked)
                    {
                        var resolved = await _resolver.ResolveAsync(_currentPolicy.Whitelist, ct).ConfigureAwait(false);
                        if (!string.Equals(resolved.Fingerprint, _lastWhitelistFingerprint, StringComparison.Ordinal))
                        {
                            var teacherIp = _client?.ConnectedTeacherIp ?? _lastTeacherIp;
                            _wfp.ApplyLockPolicy(resolved.Rules, teacherIp);
                            _lastWhitelistFingerprint = resolved.Fingerprint;
                            Volatile.Write(ref _activeWhitelistIpCount, resolved.Rules.Count);
                            _logger.LogInformation("Refreshed whitelist DNS IPs: {Count}", resolved.Rules.Count);
                        }
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning("Periodic DNS refresh error: {Message}", ex.Message);
                }
                finally
                {
                    _policyLock.Release();
                }
            }
        }
    }
}
