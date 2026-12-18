using System.IO;
using System.Text.Json;
using ExamNet.Shared;

namespace ExamNet.Teacher;

public sealed class TeacherConfig
{
    public string RoomId { get; set; } = Defaults.RoomId;
    public string SharedSecret { get; set; } = Defaults.SharedSecret;
    public int UdpDiscoveryPort { get; set; } = Defaults.UdpDiscoveryPort;
    public int TcpControlPort { get; set; } = Defaults.TcpControlPort;
    public int FailOpenTimeoutSeconds { get; set; } = Defaults.FailOpenTimeoutSeconds;
    public int DnsRefreshIntervalSeconds { get; set; } = Defaults.DnsRefreshIntervalSeconds;
    public List<string> WhitelistLines { get; set; } = new()
    {
        "# 每行填写一个允许访问的域名、通配符域名、链接或 IP/CIDR",
        "# 示例：",
        "# *.luogu.com.cn",
        "# pintia.cn",
        "# 202.112.0.0/16"
    };

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public static string LocalConfigPath => Path.Combine(AppContext.BaseDirectory, "teacher-config.json");

    public static string FallbackConfigPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "ExamNetControl",
        "teacher-config.json");

    public static TeacherConfig Load()
    {
        foreach (var path in new[] { LocalConfigPath, FallbackConfigPath })
        {
            if (File.Exists(path))
            {
                try
                {
                    var json = File.ReadAllText(path);
                    var cfg = JsonSerializer.Deserialize<TeacherConfig>(json, JsonOptions);
                    if (cfg is not null)
                    {
                        cfg.Normalize();
                        return cfg;
                    }
                }
                catch
                {
                    // Ignore corrupted file
                }
            }
        }

        var created = new TeacherConfig();
        created.Save();
        return created;
    }

    public void Normalize()
    {
        if (string.IsNullOrWhiteSpace(RoomId)) RoomId = Defaults.RoomId;
        if (string.IsNullOrWhiteSpace(SharedSecret)) SharedSecret = Defaults.SharedSecret;
        if (UdpDiscoveryPort is <= 0 or > 65535) UdpDiscoveryPort = Defaults.UdpDiscoveryPort;
        if (TcpControlPort is <= 0 or > 65535) TcpControlPort = Defaults.TcpControlPort;
        FailOpenTimeoutSeconds = Math.Clamp(FailOpenTimeoutSeconds, 15, 3600);
        DnsRefreshIntervalSeconds = Math.Clamp(DnsRefreshIntervalSeconds, 15, 600);
        WhitelistLines ??= new List<string>();
    }

    public void Save()
    {
        Normalize();
        var json = JsonSerializer.Serialize(this, JsonOptions);
        try
        {
            File.WriteAllText(LocalConfigPath, json);
        }
        catch
        {
            var dir = Path.GetDirectoryName(FallbackConfigPath)!;
            Directory.CreateDirectory(dir);
            File.WriteAllText(FallbackConfigPath, json);
        }
    }

    public void ExportStudentConfig(string targetPath, string? pinnedTeacherIp, string? adminPassword)
    {
        var payload = new
        {
            RoomId,
            SharedSecret,
            TeacherIp = string.IsNullOrWhiteSpace(pinnedTeacherIp) ? null : pinnedTeacherIp.Trim(),
            UdpDiscoveryPort,
            TcpControlPort,
            StudentId = string.Empty,
            AdminPasswordHash = string.IsNullOrEmpty(adminPassword) ? string.Empty : Security.HashPassword(adminPassword)
        };
        var json = JsonSerializer.Serialize(payload, JsonOptions);
        File.WriteAllText(targetPath, json);
    }
}
