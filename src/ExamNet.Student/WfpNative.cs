using System.Runtime.InteropServices;

namespace ExamNet.Student;

internal static class WfpNative
{
    public const uint RPC_C_AUTHN_WINNT = 10;
    public const uint RPC_C_AUTHN_DEFAULT = 0xFFFFFFFF;

    public const uint FWPM_SESSION_FLAG_DYNAMIC = 0x00000001;

    public const uint FWP_EMPTY = 0;
    public const uint FWP_UINT8 = 1;
    public const uint FWP_UINT16 = 2;
    public const uint FWP_UINT32 = 3;
    public const uint FWP_V4_ADDR_MASK = 0x100;
    public const uint FWP_V6_ADDR_MASK = 0x101;

    public const uint FWP_MATCH_EQUAL = 0;
    public const uint FWP_MATCH_FLAGS_ALL_SET = 6;

    public const uint FWP_ACTION_BLOCK = 0x00001001;
    public const uint FWP_ACTION_PERMIT = 0x00001002;

    public const uint FWP_CONDITION_FLAG_IS_LOOPBACK = 0x00000001;

    public const byte IPPROTO_TCP = 6;
    public const byte IPPROTO_UDP = 17;

    public const uint ERROR_SUCCESS = 0;
    public const uint FWP_E_ALREADY_EXISTS = 0x80320009;
    public const uint FWP_E_FILTER_NOT_FOUND = 0x80320003;

    // Well-known WFP Layer GUIDs
    public static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");

    // Well-known WFP Condition Field GUIDs
    public static readonly Guid FWPM_CONDITION_IP_REMOTE_ADDRESS = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    public static readonly Guid FWPM_CONDITION_IP_REMOTE_PORT = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    public static readonly Guid FWPM_CONDITION_IP_PROTOCOL = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    public static readonly Guid FWPM_CONDITION_FLAGS = new("632ce23b-5167-435c-86d7-e903684aa80c");

    // Dedicated GUIDs for ExamNetControl (isolated sublayer & provider)
    public static readonly Guid ProviderKey = new("e8d42a10-7b1f-4c9a-9f11-100000000001");
    public static readonly Guid SubLayerKey = new("e8d42a10-7b1f-4c9a-9f11-100000000002");

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_BYTE_BLOB
    {
        public uint Size;
        public IntPtr Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_DISPLAY_DATA0
    {
        public IntPtr Name;
        public IntPtr Description;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_SESSION0
    {
        public Guid SessionKey;
        public FWPM_DISPLAY_DATA0 DisplayData;
        public uint Flags;
        public uint TxnWaitTimeoutInMSec;
        public uint ProcessId;
        public IntPtr Sid;
        public IntPtr Username;
        public int KernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_PROVIDER0
    {
        public Guid ProviderKey;
        public FWPM_DISPLAY_DATA0 DisplayData;
        public uint Flags;
        public FWP_BYTE_BLOB ProviderData;
        public IntPtr ServiceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_SUBLAYER0
    {
        public Guid SubLayerKey;
        public FWPM_DISPLAY_DATA0 DisplayData;
        public uint Flags;
        public IntPtr ProviderKey;
        public FWP_BYTE_BLOB ProviderData;
        public ushort Weight;
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    public struct FWP_VALUE0
    {
        [FieldOffset(0)] public uint Type;
        [FieldOffset(8)] public byte Uint8;
        [FieldOffset(8)] public ushort Uint16;
        [FieldOffset(8)] public uint Uint32;
        [FieldOffset(8)] public IntPtr Ptr;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_V4_ADDR_AND_MASK
    {
        public uint Addr; // Host byte order
        public uint Mask; // Host byte order
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_V6_ADDR_AND_MASK
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] Addr; // Network byte order
        public byte PrefixLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_FILTER_CONDITION0
    {
        public Guid FieldKey;
        public uint MatchType;
        public FWP_VALUE0 ConditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_ACTION0
    {
        public uint Type;
        public Guid FilterType;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_FILTER0
    {
        public Guid FilterKey;
        public FWPM_DISPLAY_DATA0 DisplayData;
        public uint Flags;
        public IntPtr ProviderKey;
        public FWP_BYTE_BLOB ProviderData;
        public Guid LayerKey;
        public Guid SubLayerKey;
        public FWP_VALUE0 Weight;
        public uint NumFilterConditions;
        public IntPtr FilterCondition;
        public FWPM_ACTION0 Action;
        public ulong RawContext;
        public ulong RawContextHi; // Matches 16-byte union { UINT64 rawContext; GUID providerContextKey; }
        public IntPtr Reserved;
        public ulong FilterId;
        public FWP_VALUE0 EffectiveWeight;
    }

    [DllImport("Fwpuclnt.dll", CallingConvention = CallingConvention.Winapi, CharSet = CharSet.Unicode)]
    public static extern uint FwpmEngineOpen0(
        string? serverName,
        uint authnService,
        IntPtr authIdentity,
        ref FWPM_SESSION0 session,
        out IntPtr engineHandle);

    [DllImport("Fwpuclnt.dll", CallingConvention = CallingConvention.Winapi)]
    public static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("Fwpuclnt.dll", CallingConvention = CallingConvention.Winapi)]
    public static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("Fwpuclnt.dll", CallingConvention = CallingConvention.Winapi)]
    public static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("Fwpuclnt.dll", CallingConvention = CallingConvention.Winapi)]
    public static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport("Fwpuclnt.dll", CallingConvention = CallingConvention.Winapi)]
    public static extern uint FwpmProviderAdd0(
        IntPtr engineHandle,
        ref FWPM_PROVIDER0 provider,
        IntPtr sd);

    [DllImport("Fwpuclnt.dll", CallingConvention = CallingConvention.Winapi)]
    public static extern uint FwpmSubLayerAdd0(
        IntPtr engineHandle,
        ref FWPM_SUBLAYER0 subLayer,
        IntPtr sd);

    [DllImport("Fwpuclnt.dll", CallingConvention = CallingConvention.Winapi)]
    public static extern uint FwpmFilterAdd0(
        IntPtr engineHandle,
        ref FWPM_FILTER0 filter,
        IntPtr sd,
        out ulong id);

    [DllImport("Fwpuclnt.dll", CallingConvention = CallingConvention.Winapi)]
    public static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);
}
