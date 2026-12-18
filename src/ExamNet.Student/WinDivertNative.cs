using System.Reflection;
using System.Runtime.InteropServices;

namespace ExamNet.Student;

internal static class WinDivertNative
{
    public const int WINDIVERT_LAYER_NETWORK = 0;
    public const int WINDIVERT_SHUTDOWN_BOTH = 3;

    public const uint FLAG_OUTBOUND = 1u << 17;
    public const uint FLAG_IMPOSTOR = 1u << 19;
    public const uint FLAG_IPV6 = 1u << 20;
    public const uint FLAG_IP_CHECKSUM = 1u << 21;
    public const uint FLAG_TCP_CHECKSUM = 1u << 22;
    public const uint FLAG_UDP_CHECKSUM = 1u << 23;

    public static readonly IntPtr INVALID_HANDLE_VALUE = new(-1);

    private static readonly object ExtractLock = new();
    private static bool _initialized;

    /// <summary>
    /// Exact 80-byte WINDIVERT_ADDRESS layout for WinDivert 2.2 (x64).
    /// </summary>
    [StructLayout(LayoutKind.Sequential, Size = 80)]
    public struct WINDIVERT_ADDRESS
    {
        public long Timestamp;
        public uint Flags;
        public uint Reserved2;
        public uint IfIdx;
        public uint SubIfIdx;
        private ulong _pad1;
        private ulong _pad2;
        private ulong _pad3;
        private ulong _pad4;
        private ulong _pad5;
        private ulong _pad6;
        private ulong _pad7;
    }

    public static void EnsureNativeLibrariesExtracted()
    {
        lock (ExtractLock)
        {
            if (_initialized)
                return;

            string nativeDir;
            try
            {
                nativeDir = Path.Combine(StudentConfig.InstallDir, "native");
                Directory.CreateDirectory(nativeDir);
                // Verify writable
                var probe = Path.Combine(nativeDir, ".probe");
                File.WriteAllText(probe, "ok");
                File.Delete(probe);
            }
            catch
            {
                nativeDir = Path.Combine(AppContext.BaseDirectory, "native");
                Directory.CreateDirectory(nativeDir);
            }

            ExtractResourceIfChanged("WinDivert.dll", Path.Combine(nativeDir, "WinDivert.dll"));
            ExtractResourceIfChanged("WinDivert64.sys", Path.Combine(nativeDir, "WinDivert64.sys"));

            SetDllDirectory(nativeDir);
            NativeLibrary.Load(Path.Combine(nativeDir, "WinDivert.dll"));
            _initialized = true;
        }
    }

    private static void ExtractResourceIfChanged(string fileName, string targetPath)
    {
        var asm = Assembly.GetExecutingAssembly();
        var resName = asm.GetManifestResourceNames()
            .FirstOrDefault(n => n.EndsWith(fileName, StringComparison.OrdinalIgnoreCase));

        if (resName is null)
            throw new FileNotFoundException($"Embedded WinDivert resource not found: {fileName}");

        using var stream = asm.GetManifestResourceStream(resName)!;
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        var bytes = ms.ToArray();

        if (File.Exists(targetPath))
        {
            var existing = new FileInfo(targetPath);
            if (existing.Length == bytes.Length)
                return;
        }

        File.WriteAllBytes(targetPath, bytes);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetDllDirectory(string lpPathName);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern IntPtr WinDivertOpen(string filter, int layer, short priority, ulong flags);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertRecv(
        IntPtr handle,
        byte[] pPacket,
        uint packetLen,
        out uint pRecvLen,
        ref WINDIVERT_ADDRESS pAddr);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertSend(
        IntPtr handle,
        byte[] pPacket,
        uint packetLen,
        out uint pSendLen,
        ref WINDIVERT_ADDRESS pAddr);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertShutdown(IntPtr handle, int how);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertClose(IntPtr handle);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertHelperCalcChecksums(
        byte[] pPacket,
        uint packetLen,
        ref WINDIVERT_ADDRESS pAddr,
        ulong flags);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertHelperCompileFilter(
        string filter,
        int layer,
        IntPtr obj,
        uint objLen,
        out IntPtr errorStr,
        out uint errorPos);
}
