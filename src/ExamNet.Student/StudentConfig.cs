using System.Text.Json;
using ExamNet.Shared;

namespace ExamNet.Student;

public sealed class StudentConfig
{
    public string RoomId { get; set; } = Defaults.RoomId;
    public string SharedSecret { get; set; } = Defaults.SharedSecret;
    public string? TeacherIp { get; set; }
    public int UdpDiscoveryPort { get; set; } = Defaults.UdpDiscoveryPort;
    public int TcpControlPort { get; set; } = Defaults.TcpControlPort;
    public string StudentId { get; set; } = string.Empty;
    public string AdminPasswordHash { get; set; } = string.Empty;

    public static string ProgramDataDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ExamNetControl");

    public static string InstallDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ExamNetControl");

    public static string InstalledExePath => Path.Combine(InstallDir, "ExamNetStudent.exe");

    public static string ProgramDataConfigPath => Path.Combine(ProgramDataDir, "student-config.json");

    public static string LocalConfigPath => Path.Combine(AppContext.BaseDirectory, "student-config.json");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public static StudentConfig Load()
    {
        StudentConfig? cfg = null;
        string? source = null;

        if (File.Exists(ProgramDataConfigPath))
        {
            source = ProgramDataConfigPath;
        }
        else if (File.Exists(LocalConfigPath))
        {
            source = LocalConfigPath;
        }

        if (source is not null)
        {
            try
            {
                var json = File.ReadAllText(source);
                cfg = JsonSerializer.Deserialize<StudentConfig>(json, JsonOptions);
            }
            catch
            {
                cfg = null;
            }
        }

        cfg ??= new StudentConfig();

        if (string.IsNullOrWhiteSpace(cfg.RoomId))
            cfg.RoomId = Defaults.RoomId;
        if (string.IsNullOrWhiteSpace(cfg.SharedSecret))
            cfg.SharedSecret = Defaults.SharedSecret;
        if (cfg.UdpDiscoveryPort <= 0 || cfg.UdpDiscoveryPort > 65535)
            cfg.UdpDiscoveryPort = Defaults.UdpDiscoveryPort;
        if (cfg.TcpControlPort <= 0 || cfg.TcpControlPort > 65535)
            cfg.TcpControlPort = Defaults.TcpControlPort;
        if (string.IsNullOrWhiteSpace(cfg.StudentId))
        {
            cfg.StudentId = $"{Environment.MachineName}-{Guid.NewGuid().ToString("N")[..8]}".ToUpperInvariant();
            try
            {
                cfg.SaveToProgramData();
            }
            catch
            {
                // Non-admin console run may not have write access to ProgramData
            }
        }

        return cfg;
    }

    public void SaveToProgramData()
    {
        Directory.CreateDirectory(ProgramDataDir);
        var json = JsonSerializer.Serialize(this, JsonOptions);
        File.WriteAllText(ProgramDataConfigPath, json);
    }

    public void SaveTo(string path)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);
        var json = JsonSerializer.Serialize(this, JsonOptions);
        File.WriteAllText(path, json);
    }
}
