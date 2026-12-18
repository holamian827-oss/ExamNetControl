namespace ExamNet.Shared;

public static class Defaults
{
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
    public const string ServiceDescription = "Controls outbound internet access during lab exams using a dynamic WFP session.";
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

public sealed class StudentHello
{
    public string StudentId { get; set; } = string.Empty;
    public string HostName { get; set; } = string.Empty;
    public string LocalIp { get; set; } = string.Empty;
    public string RoomId { get; set; } = string.Empty;
    public string Version { get; set; } = "1.0.0";
    public bool IsLocked { get; set; }
}

public sealed class StudentHeartbeat
{
    public string StudentId { get; set; } = string.Empty;
    public bool IsLocked { get; set; }
    public int ActiveWhitelistIpCount { get; set; }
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
    public string? Error { get; set; }
}
