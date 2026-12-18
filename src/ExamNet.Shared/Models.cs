namespace ExamNet.Shared;

public static class Defaults
{
    public const string Version = "1.1.0";
    public const string RoomId = "room-101";
    public const string SharedSecret = "change-me-exam-secret-101";
    public const int UdpDiscoveryPort = 45678;
    public const int TcpControlPort = 45679;
    public const int HeartbeatIntervalSeconds = 4;
    public const int StudentOfflineTimeoutSeconds = 12;
    public const int FailOpenTimeoutSeconds = 60;
    public const int DnsRefreshIntervalSeconds = 45;
    public const int DnsIpGracePeriodSeconds = 300;
    public const string ServiceName = "ExamNetStudentService";
    public const string ServiceDisplayName = "ExamNet Student Network Control Service";
    public const string ServiceDescription = "Controls outbound internet access during lab exams using WinDivert SNI inspection with dynamic WFP fallback.";

    public static readonly string[] WellKnownDnsServers =
    {
        "223.5.5.5", "223.6.6.6",
        "119.29.29.29", "114.114.114.114", "114.114.115.115",
        "180.76.76.76",
        "8.8.8.8", "8.8.4.4",
        "1.1.1.1", "1.0.0.1",
        "2400:3200::1", "2400:3200:baba::1",
        "2001:4860:4860::8888", "2606:4700:4700::1111"
    };
}

public enum ControlMode
{
    FollowClass = 0,
    ForceLock = 1,
    ForceUnlock = 2
}

public sealed class DiscoveryBeacon
{
    public string RoomId { get; set; } = string.Empty;
    public int TcpPort { get; set; }
    public string TeacherName { get; set; } = string.Empty;
    public long Timestamp { get; set; }
    public string Signature { get; set; } = string.Empty;
}

public sealed class AuthChallenge
{
    public string SessionNonce { get; set; } = string.Empty;
    public string RoomId { get; set; } = string.Empty;
    public string ServerVersion { get; set; } = Defaults.Version;
}

public sealed class StudentHello
{
    public string StudentId { get; set; } = string.Empty;
    public string HostName { get; set; } = string.Empty;
    public string LocalIp { get; set; } = string.Empty;
    public string RoomId { get; set; } = string.Empty;
    public string Version { get; set; } = Defaults.Version;
    public bool IsLocked { get; set; }
    public string FilterEngine { get; set; } = "待机";
}

public sealed class StudentHeartbeat
{
    public string StudentId { get; set; } = string.Empty;
    public bool IsLocked { get; set; }
    public int ActiveWhitelistCount { get; set; }
    public string FilterEngine { get; set; } = "待机";
    public string? LastError { get; set; }
}

public sealed class PolicyUpdate
{
    public long Revision { get; set; }
    public bool ShouldLock { get; set; }
    public List<string> Whitelist { get; set; } = new();
    public int FailOpenTimeoutSeconds { get; set; } = Defaults.FailOpenTimeoutSeconds;
    public int DnsRefreshIntervalSeconds { get; set; } = Defaults.DnsRefreshIntervalSeconds;
}

public sealed class PolicyAck
{
    public long Revision { get; set; }
    public bool AppliedLocked { get; set; }
    public bool Success { get; set; }
    public string FilterEngine { get; set; } = "待机";
    public int ActiveWhitelistCount { get; set; }
    public string? Error { get; set; }
}
