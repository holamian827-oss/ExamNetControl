using System.Net;
using Microsoft.Extensions.Logging;

namespace ExamNet.Student;

/// <summary>
/// Dual-engine filter controller: prefers WinDivert (true TLS SNI + HTTP Host inspection, zero CDN drift,
/// wildcard support) and automatically falls back to dynamic-session WFP if the WinDivert driver cannot load.
/// </summary>
public sealed class HybridFilterEngine : IDisposable
{
    private readonly WinDivertEngine _winDivert;
    private readonly WfpEngine _wfp;
    private readonly WhitelistResolver _resolver;
    private readonly ILogger<HybridFilterEngine> _logger;

    private string _activeEngine = "待机";
    private string _lastWfpFingerprint = string.Empty;
    private int _activeCount;

    public bool IsLocked => _winDivert.IsLocked || _wfp.IsLocked;
    public string ActiveEngine => _activeEngine;
    public int ActiveRuleCount => _activeCount;
    public bool IsUsingWfpFallback => _wfp.IsLocked;

    public HybridFilterEngine(
        WinDivertEngine winDivert,
        WfpEngine wfp,
        WhitelistResolver resolver,
        ILogger<HybridFilterEngine> logger)
    {
        _winDivert = winDivert;
        _wfp = wfp;
        _resolver = resolver;
        _logger = logger;
    }

    public async Task ApplyLockPolicyAsync(IReadOnlyList<string> rawWhitelistLines, IPAddress? teacherIp, CancellationToken ct)
    {
        // Primary: WinDivert true SNI/Host engine
        try
        {
            if (_wfp.IsLocked)
                _wfp.ClearAllFilters();

            _winDivert.ApplyLockPolicy(rawWhitelistLines, teacherIp);
            _activeEngine = "WinDivert-SNI";
            _activeCount = _winDivert.ActiveRuleCount;
            _lastWfpFingerprint = string.Empty;
            return;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "WinDivert SNI engine unavailable ({Msg}); falling back to dynamic WFP engine.", ex.Message);
            _winDivert.ClearAllFilters();
        }

        // Fallback: native Windows WFP dynamic session (DNS-resolved IPs + grace TTL)
        var resolved = await _resolver.ResolveAsync(rawWhitelistLines, ct).ConfigureAwait(false);
        if (!_wfp.IsLocked || !string.Equals(resolved.Fingerprint, _lastWfpFingerprint, StringComparison.Ordinal))
        {
            _wfp.ApplyLockPolicy(resolved.Rules, teacherIp);
            _lastWfpFingerprint = resolved.Fingerprint;
        }
        _activeEngine = "WFP-降级";
        _activeCount = resolved.Rules.Count;
    }

    public async Task RefreshDnsIfFallbackAsync(IReadOnlyList<string> rawWhitelistLines, IPAddress? teacherIp, CancellationToken ct)
    {
        if (!_wfp.IsLocked)
            return;

        var resolved = await _resolver.ResolveAsync(rawWhitelistLines, ct).ConfigureAwait(false);
        if (!string.Equals(resolved.Fingerprint, _lastWfpFingerprint, StringComparison.Ordinal))
        {
            _wfp.ApplyLockPolicy(resolved.Rules, teacherIp);
            _lastWfpFingerprint = resolved.Fingerprint;
            _activeCount = resolved.Rules.Count;
            _logger.LogInformation("Refreshed WFP fallback whitelist IPs: {Count}", resolved.Rules.Count);
        }
    }

    public void ClearAllFilters()
    {
        _winDivert.ClearAllFilters();
        _wfp.ClearAllFilters();
        _resolver.ClearCache();
        _lastWfpFingerprint = string.Empty;
        _activeEngine = "待机";
        _activeCount = 0;
    }

    public void Dispose()
    {
        ClearAllFilters();
        _winDivert.Dispose();
        _wfp.Dispose();
    }
}
