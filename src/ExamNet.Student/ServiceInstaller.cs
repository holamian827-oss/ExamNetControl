using System.Diagnostics;
using System.Security.Principal;
using ExamNet.Shared;

namespace ExamNet.Student;

internal static class ServiceInstaller
{
    public static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static int Install(string[] args)
    {
        if (!IsAdministrator())
        {
            Console.WriteLine("错误：请以【管理员身份】运行安装命令。");
            return 1;
        }

        var cfg = StudentConfig.Load();
        ApplyCliOverrides(cfg, args);

        var currentExe = Environment.ProcessPath;
        if (string.IsNullOrEmpty(currentExe))
        {
            Console.WriteLine("错误：无法确定当前可执行文件路径。");
            return 1;
        }

        // Stop existing service if present
        RunSc($"stop {Defaults.ServiceName}");
        Thread.Sleep(1000);
        RunSc($"delete {Defaults.ServiceName}");
        Thread.Sleep(500);

        Directory.CreateDirectory(StudentConfig.InstallDir);
        if (!string.Equals(Path.GetFullPath(currentExe), Path.GetFullPath(StudentConfig.InstalledExePath), StringComparison.OrdinalIgnoreCase))
        {
            File.Copy(currentExe, StudentConfig.InstalledExePath, overwrite: true);
        }

        cfg.SaveToProgramData();

        var binPath = $"\"{StudentConfig.InstalledExePath}\"";
        int rc = RunSc($"create {Defaults.ServiceName} binPath= {binPath} start= auto obj= LocalSystem DisplayName= \"{Defaults.ServiceDisplayName}\"");
        if (rc != 0)
        {
            Console.WriteLine("错误：创建 Windows 服务失败。");
            return rc;
        }

        RunSc($"description {Defaults.ServiceName} \"{Defaults.ServiceDescription}\"");
        // Auto-restart on unexpected crash (3s, 5s, 10s)
        RunSc($"failure {Defaults.ServiceName} reset= 86400 actions= restart/3000/restart/5000/restart/10000");

        rc = RunSc($"start {Defaults.ServiceName}");
        if (rc != 0)
        {
            Console.WriteLine("警告：服务已创建，但启动失败，请检查 Windows 事件查看器日志。");
            return rc;
        }

        Console.WriteLine("安装成功！");
        Console.WriteLine($"  安装路径: {StudentConfig.InstalledExePath}");
        Console.WriteLine($"  配置文件: {StudentConfig.ProgramDataConfigPath}");
        Console.WriteLine($"  教室编号: {cfg.RoomId}");
        Console.WriteLine($"  服务名称: {Defaults.ServiceName} (已启动，LocalSystem，开机自启)");
        return 0;
    }

    public static int Uninstall(string[] args)
    {
        if (!IsAdministrator())
        {
            Console.WriteLine("错误：请以【管理员身份】运行卸载命令。");
            return 1;
        }

        var cfg = StudentConfig.Load();
        var password = GetArgValue(args, "--password") ?? string.Empty;
        if (!Security.VerifyPassword(password, cfg.AdminPasswordHash))
        {
            Console.WriteLine("错误：管理员卸载密码不正确。请使用 --password <密码>");
            return 2;
        }

        RunSc($"stop {Defaults.ServiceName}");
        Thread.Sleep(1000);
        int rc = RunSc($"delete {Defaults.ServiceName}");

        if (rc == 0)
            Console.WriteLine("服务已停止并卸载（WFP 规则已由系统自动回收）。");
        else
            Console.WriteLine("卸载完成（若提示服务不存在，说明此前已卸载）。");

        return 0;
    }

    public static int EmergencyUnlock(string[] args)
    {
        if (!IsAdministrator())
        {
            Console.WriteLine("错误：请以【管理员身份】运行紧急解锁命令。");
            return 1;
        }

        var cfg = StudentConfig.Load();
        var password = GetArgValue(args, "--password") ?? string.Empty;
        if (!Security.VerifyPassword(password, cfg.AdminPasswordHash))
        {
            Console.WriteLine("错误：管理员密码不正确。请使用 --password <密码>");
            return 2;
        }

        // Stopping the service immediately closes the dynamic WFP session and restores internet
        RunSc($"stop {Defaults.ServiceName}");
        Console.WriteLine("已停止学生端服务，网络已立即恢复正常。");
        Console.WriteLine($"如需重新启用，请运行：sc start {Defaults.ServiceName}");
        return 0;
    }

    public static int Status()
    {
        return RunSc($"query {Defaults.ServiceName}");
    }

    private static void ApplyCliOverrides(StudentConfig cfg, string[] args)
    {
        var configFile = GetArgValue(args, "--config");
        if (!string.IsNullOrWhiteSpace(configFile) && File.Exists(configFile))
        {
            Directory.CreateDirectory(StudentConfig.ProgramDataDir);
            File.Copy(configFile, StudentConfig.ProgramDataConfigPath, overwrite: true);
            var reloaded = StudentConfig.Load();
            cfg.RoomId = reloaded.RoomId;
            cfg.SharedSecret = reloaded.SharedSecret;
            cfg.TeacherIp = reloaded.TeacherIp;
            cfg.UdpDiscoveryPort = reloaded.UdpDiscoveryPort;
            cfg.TcpControlPort = reloaded.TcpControlPort;
            cfg.AdminPasswordHash = reloaded.AdminPasswordHash;
        }

        var room = GetArgValue(args, "--room");
        if (!string.IsNullOrWhiteSpace(room)) cfg.RoomId = room.Trim();

        var secret = GetArgValue(args, "--secret");
        if (!string.IsNullOrWhiteSpace(secret)) cfg.SharedSecret = secret.Trim();

        var teacherIp = GetArgValue(args, "--teacher-ip");
        if (teacherIp is not null) cfg.TeacherIp = string.IsNullOrWhiteSpace(teacherIp) ? null : teacherIp.Trim();

        var password = GetArgValue(args, "--set-password");
        if (password is not null) cfg.AdminPasswordHash = Security.HashPassword(password);
    }

    private static string? GetArgValue(string[] args, string flag)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }
        return null;
    }

    private static int RunSc(string arguments)
    {
        var psi = new ProcessStartInfo("sc.exe", arguments)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        using var proc = Process.Start(psi)!;
        var stdout = proc.StandardOutput.ReadToEnd();
        var stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit();
        if (!string.IsNullOrWhiteSpace(stdout)) Console.WriteLine(stdout.Trim());
        if (!string.IsNullOrWhiteSpace(stderr)) Console.WriteLine(stderr.Trim());
        return proc.ExitCode;
    }
}
