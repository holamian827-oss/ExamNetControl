using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ExamNet.Shared;
using Microsoft.Win32;

namespace ExamNet.Student;

public sealed class StudentConfig
{
    public string RoomId { get; set; } = Defaults.RoomId;
    public string SharedSecret { get; set; } = Defaults.SharedSecret;
    public string? TeacherIp { get; set; }
    public int UdpDiscoveryPort { get; set; } = Defaults.UdpDiscoveryPort;
    public int TcpControlPort { get; set; } = Defaults.TcpControlPort;
    public string AdminPasswordHash { get; set; } = string.Empty;

    /// <summary>
    /// Dynamically derived at runtime from MachineName + physical NIC MAC addresses.
    /// Intentionally NOT saved to student-config.json so master-image disk cloning (网络同传/还原卡)
    /// across 60+ lab PCs never produces duplicate StudentIds.
    /// </summary>
    [JsonIgnore]
    public string StudentId { get; private set; } = string.Empty;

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
            source = ProgramDataConfigPath;
        else if (File.Exists(LocalConfigPath))
            source = LocalConfigPath;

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

        cfg.StudentId = ComputeHardwareStudentId();
        return cfg;
    }

    public static string ComputeHardwareStudentId()
    {
        var host = Environment.MachineName.Trim().ToUpperInvariant();
        var macs = new List<string>();

        try
        {
            var nics = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.NetworkInterfaceType is NetworkInterfaceType.Ethernet
                            or NetworkInterfaceType.GigabitEthernet
                            or NetworkInterfaceType.FastEthernetT
                            or NetworkInterfaceType.Wireless80211)
                .ToList();

            if (nics.Count == 0)
            {
                nics = NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n => n.NetworkInterfaceType is not NetworkInterfaceType.Loopback
                                and not NetworkInterfaceType.Tunnel)
                    .ToList();
            }

            foreach (var nic in nics)
            {
                var bytes = nic.GetPhysicalAddress().GetAddressBytes();
                if (bytes.Length >= 6 && bytes.Any(b => b != 0))
                {
                    macs.Add(Convert.ToHexString(bytes));
                }
            }
        }
        catch { }

        macs.Sort(StringComparer.Ordinal);
        string identitySource;
        if (macs.Count > 0)
        {
            identitySource = $"{host}|{string.Join(",", macs)}";
        }
        else
        {
            var machineGuid = Registry.GetValue(
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography", "MachineGuid", null)?.ToString() ?? string.Empty;
            identitySource = $"{host}|{machineGuid}";
        }

        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identitySource)))[..8];
        return $"{host}-{hash}";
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
