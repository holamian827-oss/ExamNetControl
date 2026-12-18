using ExamNet.Shared;
using ExamNet.Student;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

if (args.Length > 0)
{
    var cmd = args[0].ToLowerInvariant();
    switch (cmd)
    {
        case "--install":
            return ServiceInstaller.Install(args);
        case "--uninstall":
            return ServiceInstaller.Uninstall(args);
        case "--unlock":
            return ServiceInstaller.EmergencyUnlock(args);
        case "--status":
            return ServiceInstaller.Status();
        case "--help":
        case "-h":
            Console.WriteLine("ExamNetStudent - 考试网络控制学生端");
            Console.WriteLine("用法（需以管理员身份运行）：");
            Console.WriteLine("  ExamNetStudent.exe --install [--config student-config.json] [--room room-101] [--secret 密钥] [--teacher-ip IP] [--set-password 卸载密码]");
            Console.WriteLine("  ExamNetStudent.exe --uninstall [--password 卸载密码]");
            Console.WriteLine("  ExamNetStudent.exe --unlock [--password 卸载密码]");
            Console.WriteLine("  ExamNetStudent.exe --status");
            Console.WriteLine("  ExamNetStudent.exe --run-console   (前台调试运行)");
            return 0;
    }
}

var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = Defaults.ServiceName;
});

builder.Logging.ClearProviders();
builder.Logging.AddConsole();
if (ServiceInstaller.IsAdministrator())
{
    builder.Logging.AddEventLog(settings =>
    {
        settings.SourceName = Defaults.ServiceName;
        settings.LogName = "Application";
    });
}

builder.Services.AddSingleton(_ => StudentConfig.Load());
builder.Services.AddSingleton<WfpEngine>();
builder.Services.AddSingleton<WhitelistResolver>();
builder.Services.AddHostedService<StudentWorker>();

var host = builder.Build();
host.Run();
return 0;
