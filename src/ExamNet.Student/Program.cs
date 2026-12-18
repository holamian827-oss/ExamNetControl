using System.Buffers.Binary;
using System.Text;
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
        case "--selftest":
            return RunSelfTest();
        case "--help":
        case "-h":
            Console.WriteLine($"ExamNetStudent v{Defaults.Version} - 考试网络控制学生端 (WinDivert SNI + WFP 兜底)");
            Console.WriteLine("用法（需以管理员身份运行）：");
            Console.WriteLine("  ExamNetStudent.exe --install [--config student-config.json] [--room room-101] [--secret 密钥] [--teacher-ip IP] [--set-password 卸载密码]");
            Console.WriteLine("  ExamNetStudent.exe --uninstall [--password 卸载密码]");
            Console.WriteLine("  ExamNetStudent.exe --unlock [--password 卸载密码]");
            Console.WriteLine("  ExamNetStudent.exe --status");
            Console.WriteLine("  ExamNetStudent.exe --selftest      (验证 WinDivert 过滤语法与 SNI/Host 解析)");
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
builder.Services.AddSingleton<WinDivertEngine>();
builder.Services.AddSingleton<WfpEngine>();
builder.Services.AddSingleton<WhitelistResolver>();
builder.Services.AddSingleton<HybridFilterEngine>();
builder.Services.AddHostedService<StudentWorker>();

var host = builder.Build();
host.Run();
return 0;

static int RunSelfTest()
{
    Console.WriteLine("=== ExamNetStudent Self-Test ===");

    // 1. Verify WinDivert native extraction & kernel filter compilation (no admin needed!)
    if (!WinDivertEngine.ValidateFilterSyntax(out var filterErr))
    {
        Console.WriteLine($"[FAIL] WinDivert filter compile error: {filterErr}");
        return 1;
    }
    Console.WriteLine("[PASS] WinDivert.dll loaded & ExternalOutboundFilter compiled cleanly.");

    // 2. Verify TLS ClientHello SNI extraction + split-packet TCP retransmission dedup
    var sniHost = "cdn.luogu.com.cn";
    var ch = BuildSyntheticClientHello(sniHost);
    var resFull = PacketInspector.ExtractTlsSni(ch);
    if (resFull.Status != InspectStatus.Found || resFull.HostName != sniHost)
    {
        Console.WriteLine($"[FAIL] SNI extraction failed: {resFull}");
        return 1;
    }
    int splitAt = ch.Length - 10;
    var seg1 = ch.AsSpan(0, splitAt);
    var seg2 = ch.AsSpan(splitAt);
    var resHalf = PacketInspector.ExtractTlsSni(seg1);
    if (resHalf.Status != InspectStatus.NeedMoreData)
    {
        Console.WriteLine($"[FAIL] Split ClientHello expected NeedMoreData, got {resHalf.Status}");
        return 1;
    }
    var dummyAddr = new WinDivertNative.WINDIVERT_ADDRESS();
    var flow = new WinDivertEngine.FlowEntry(WinDivertEngine.FlowState.PendingInspection, 0);
    flow.TryAppendSegment(ch, splitAt, dummyAddr, 1000, seg1);
    // Simulate TCP retransmission of seg1 (same seq 1000) — must be deduplicated!
    if (flow.TryAppendSegment(ch, splitAt, dummyAddr, 1000, seg1))
    {
        Console.WriteLine("[FAIL] Duplicate TCP retransmission was not ignored.");
        return 1;
    }
    flow.TryAppendSegment(ch, seg2.Length, dummyAddr, (uint)(1000 + splitAt), seg2);
    var resReassembled = PacketInspector.ExtractTlsSni(flow.GetCombinedPayload());
    if (resReassembled.Status != InspectStatus.Found || resReassembled.HostName != sniHost)
    {
        Console.WriteLine($"[FAIL] Reassembled SNI after retransmit failed: {resReassembled}");
        return 1;
    }
    Console.WriteLine($"[PASS] TLS ClientHello SNI extracted ({resFull.HostName}) + split-segment retransmit dedup verified.");

    // 3. Verify HTTP Host extraction
    var httpBytes = Encoding.ASCII.GetBytes("GET /problem/P1001 HTTP/1.1\r\nHost: www.luogu.com.cn:80\r\nUser-Agent: test\r\n\r\n");
    var resHttp = PacketInspector.ExtractHttpHost(httpBytes);
    if (resHttp.Status != InspectStatus.Found || resHttp.HostName != "www.luogu.com.cn")
    {
        Console.WriteLine($"[FAIL] HTTP Host extraction failed: {resHttp}");
        return 1;
    }
    Console.WriteLine($"[PASS] HTTP Host extracted ({resHttp.HostName}).");

    // 4. Verify Wildcard, DomainMatcher & custom ports (e.g. :8888, :9000)
    var parsed = WhitelistParser.ParseLines(new[]
    {
        "*.luogu.com.cn",
        "pintia.cn",
        "https://oj.school.edu.cn:8888/exam/1",
        "exam.local.edu.cn:9000"
    });
    var matcher = new DomainMatcher(parsed.Entries);
    var ports = parsed.Entries.Where(e => e.Port.HasValue).Select(e => e.Port!.Value).ToHashSet();
    bool ok = matcher.IsMatch("luogu.com.cn")
              && matcher.IsMatch("cdn.luogu.com.cn")
              && matcher.IsMatch("a.b.luogu.com.cn")
              && !matcher.IsMatch("fakeluogu.com.cn")
              && matcher.IsMatch("pintia.cn")
              && !matcher.IsMatch("sub.pintia.cn")
              && matcher.IsMatch("oj.school.edu.cn")
              && matcher.IsMatch("exam.local.edu.cn")
              && ports.Contains(8888)
              && ports.Contains(9000);
    if (!ok)
    {
        Console.WriteLine("[FAIL] DomainMatcher or custom port assertions failed.");
        return 1;
    }
    Console.WriteLine("[PASS] Wildcard, exact domain & custom port (:8888, :9000) parsing verified.");

    // 5. Verify Challenge-Response session key derivation
    var sk = Security.DeriveSessionKey("secret1", "nonce-abc");
    var env = SignedEnvelope.Create(MessageTypes.Policy, "room-101", sk, 1, new PolicyUpdate { ShouldLock = true });
    if (!env.Verify("room-101", sk, 1) || env.Verify("room-101", sk, 2))
    {
        Console.WriteLine("[FAIL] Session HMAC/Seq verification failed.");
        return 1;
    }
    Console.WriteLine("[PASS] Challenge-Response session HMAC & monotonic sequence verified.");

    // 6. Verify dynamic hardware-derived StudentId
    var id1 = StudentConfig.ComputeHardwareStudentId();
    var id2 = StudentConfig.ComputeHardwareStudentId();
    if (string.IsNullOrWhiteSpace(id1) || id1 != id2)
    {
        Console.WriteLine($"[FAIL] Hardware StudentId unstable: {id1} vs {id2}");
        return 1;
    }
    Console.WriteLine($"[PASS] Dynamic clone-safe StudentId verified ({id1}).");

    Console.WriteLine("ALL SELF-TESTS PASSED.");
    return 0;
}

static byte[] BuildSyntheticClientHello(string hostname)
{
    var nameBytes = Encoding.ASCII.GetBytes(hostname);
    using var ext = new MemoryStream();
    // SNI extension type 0x0000
    ext.Write(new byte[] { 0x00, 0x00 });
    var extDataLen = (ushort)(2 + 1 + 2 + nameBytes.Length);
    var lenBuf = new byte[2];
    BinaryPrimitives.WriteUInt16BigEndian(lenBuf, extDataLen);
    ext.Write(lenBuf);
    BinaryPrimitives.WriteUInt16BigEndian(lenBuf, (ushort)(1 + 2 + nameBytes.Length));
    ext.Write(lenBuf);
    ext.WriteByte(0x00); // host_name
    BinaryPrimitives.WriteUInt16BigEndian(lenBuf, (ushort)nameBytes.Length);
    ext.Write(lenBuf);
    ext.Write(nameBytes);
    var extBytes = ext.ToArray();

    using var body = new MemoryStream();
    body.Write(new byte[] { 0x03, 0x03 }); // TLS 1.2
    body.Write(new byte[32]);              // random
    body.WriteByte(0x00);                  // session id len
    body.Write(new byte[] { 0x00, 0x02, 0x13, 0x01 }); // 1 cipher suite
    body.Write(new byte[] { 0x01, 0x00 }); // 1 compression method
    BinaryPrimitives.WriteUInt16BigEndian(lenBuf, (ushort)extBytes.Length);
    body.Write(lenBuf);
    body.Write(extBytes);
    var bodyBytes = body.ToArray();

    using var rec = new MemoryStream();
    rec.Write(new byte[] { 0x16, 0x03, 0x01 });
    BinaryPrimitives.WriteUInt16BigEndian(lenBuf, (ushort)(4 + bodyBytes.Length));
    rec.Write(lenBuf);
    rec.WriteByte(0x01); // ClientHello
    rec.WriteByte((byte)((bodyBytes.Length >> 16) & 0xFF));
    rec.WriteByte((byte)((bodyBytes.Length >> 8) & 0xFF));
    rec.WriteByte((byte)(bodyBytes.Length & 0xFF));
    rec.Write(bodyBytes);
    return rec.ToArray();
}
