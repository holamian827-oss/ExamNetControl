using System.Net;
using ExamNet.Shared;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace ExamNet.Student;

public sealed class StudentWorker : BackgroundService
{
    private readonly StudentConfig _config;
    private readonly HybridFilterEngine _filter;
    private readonly ILogger<StudentWorker> _logger;
    private readonly ILogger<TeacherClient> _clientLogger;
    private readonly SemaphoreSlim _policyLock = new(1, 1);

    private PolicyUpdate? _currentPolicy;
    private string? _lastError;
    private IPAddress? _lastTeacherIp;
    private TeacherClient? _client;

    public StudentWorker(
        StudentConfig config,
        HybridFilterEngine filter,
        ILogger<StudentWorker> logger,
        ILogger<TeacherClient> clientLogger)
    {
        _config = config;
        _filter = filter;
        _logger = logger;
        _clientLogger = clientLogger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("ExamNetStudent v{Ver} started. Room={Room}, StudentId={Id}",
            Defaults.Version, _config.RoomId, _config.StudentId);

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
            _filter.ClearAllFilters();
            _logger.LogInformation("ExamNetStudent stopped cleanly; network filters released.");
        }
    }

    private (bool IsLocked, int RuleCount, string Engine, string? LastError) GetStatus()
        => (_filter.IsLocked, _filter.ActiveRuleCount, _filter.ActiveEngine, Volatile.Read(ref _lastError));

    private async Task<PolicyAck> HandlePolicyAsync(PolicyUpdate policy, IPAddress teacherIp)
    {
        await _policyLock.WaitAsync().ConfigureAwait(false);
        try
        {
            _lastTeacherIp = teacherIp;
            _currentPolicy = policy;

            if (!policy.ShouldLock)
            {
                _filter.ClearAllFilters();
                Volatile.Write(ref _lastError, null);
                return new PolicyAck
                {
                    Revision = policy.Revision,
                    AppliedLocked = false,
                    Success = true,
                    FilterEngine = _filter.ActiveEngine,
                    ActiveWhitelistCount = 0
                };
            }

            await _filter.ApplyLockPolicyAsync(policy.Whitelist, teacherIp, CancellationToken.None).ConfigureAwait(false);
            Volatile.Write(ref _lastError, null);
            return new PolicyAck
            {
                Revision = policy.Revision,
                AppliedLocked = true,
                Success = true,
                FilterEngine = _filter.ActiveEngine,
                ActiveWhitelistCount = _filter.ActiveRuleCount
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to apply policy revision {Rev}", policy.Revision);
            Volatile.Write(ref _lastError, ex.Message);
            return new PolicyAck
            {
                Revision = policy.Revision,
                AppliedLocked = _filter.IsLocked,
                Success = false,
                FilterEngine = _filter.ActiveEngine,
                ActiveWhitelistCount = _filter.ActiveRuleCount,
                Error = ex.Message
            };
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
            if (policy is null || !policy.ShouldLock || !_filter.IsLocked)
                continue;

            // 1. Fail-open watchdog
            var timeoutSec = Math.Clamp(policy.FailOpenTimeoutSeconds, 15, 3600);
            if (_client is not null && _client.ConnectedTeacherIp is null)
            {
                var elapsed = DateTimeOffset.UtcNow - _client.LastContactUtc;
                if (elapsed.TotalSeconds >= timeoutSec)
                {
                    await _policyLock.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        if (_filter.IsLocked && _client.ConnectedTeacherIp is null)
                        {
                            _logger.LogWarning("Teacher unreachable for {Sec:F0}s (limit {Limit}s). Triggering fail-open unlock!",
                                elapsed.TotalSeconds, timeoutSec);
                            _filter.ClearAllFilters();
                            _currentPolicy = null;
                        }
                    }
                    finally
                    {
                        _policyLock.Release();
                    }
                    continue;
                }
            }

            // 2. Periodic DNS refresh only needed if running in WFP fallback mode
            if (_filter.IsUsingWfpFallback)
            {
                var refreshSec = Math.Clamp(policy.DnsRefreshIntervalSeconds, 15, 600);
                if ((DateTimeOffset.UtcNow - lastDnsRefresh).TotalSeconds >= refreshSec)
                {
                    lastDnsRefresh = DateTimeOffset.UtcNow;
                    await _policyLock.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        if (_currentPolicy is { ShouldLock: true } && _filter.IsUsingWfpFallback)
                        {
                            var teacherIp = _client?.ConnectedTeacherIp ?? _lastTeacherIp;
                            await _filter.RefreshDnsIfFallbackAsync(_currentPolicy.Whitelist, teacherIp, ct).ConfigureAwait(false);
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
}
