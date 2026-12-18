using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace ExamNet.Student;

internal enum InspectStatus
{
    NotApplicable,
    NeedMoreData,
    Found,
    NotFound
}

internal readonly record struct InspectResult(InspectStatus Status, string? HostName);

internal readonly struct ParsedIpPacket
{
    public bool IsIPv6 { get; init; }
    public byte Protocol { get; init; }
    public int IpHeaderLength { get; init; }
    public int TotalLength { get; init; }
    public ReadOnlyMemory<byte> SrcIpBytes { get; init; }
    public ReadOnlyMemory<byte> DstIpBytes { get; init; }
    public ushort SrcPort { get; init; }
    public ushort DstPort { get; init; }
    public int PayloadOffset { get; init; }
    public int PayloadLength { get; init; }
    public byte TcpFlags { get; init; }
    public uint TcpSeq { get; init; }
    public uint TcpAck { get; init; }

    public bool IsTcp => Protocol == 6;
    public bool IsUdp => Protocol == 17;
    public bool IsSynOnly => IsTcp && (TcpFlags & 0x12) == 0x02;
    public bool IsFinOrRst => IsTcp && (TcpFlags & 0x05) != 0;
}

internal static class PacketInspector
{
    private static readonly string[] HttpMethods =
        { "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT " };

    public static bool TryParseIpPacket(byte[] packet, int length, out ParsedIpPacket parsed)
    {
        parsed = default;
        if (length < 20)
            return false;

        int version = packet[0] >> 4;
        bool isV6;
        byte proto;
        int ipHdrLen;
        int totalLen;
        ReadOnlyMemory<byte> srcIp;
        ReadOnlyMemory<byte> dstIp;

        if (version == 4)
        {
            isV6 = false;
            ipHdrLen = (packet[0] & 0x0F) * 4;
            if (ipHdrLen < 20 || length < ipHdrLen)
                return false;
            totalLen = Math.Min(length, BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(2, 2)));
            if (totalLen < ipHdrLen)
                return false;
            proto = packet[9];
            srcIp = packet.AsMemory(12, 4);
            dstIp = packet.AsMemory(16, 4);
        }
        else if (version == 6)
        {
            if (length < 40)
                return false;
            isV6 = true;
            proto = packet[6];
            int payloadLenV6 = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(4, 2));
            ipHdrLen = 40;
            totalLen = Math.Min(length, 40 + payloadLenV6);
            srcIp = packet.AsMemory(8, 16);
            dstIp = packet.AsMemory(24, 16);

            // Walk basic IPv6 extension headers if present
            while (proto is 0 or 43 or 44 or 60)
            {
                if (proto == 44) // Fragment header (8 bytes)
                {
                    if (ipHdrLen + 8 > totalLen) return false;
                    proto = packet[ipHdrLen];
                    ipHdrLen += 8;
                }
                else
                {
                    if (ipHdrLen + 2 > totalLen) return false;
                    byte next = packet[ipHdrLen];
                    int extLen = (packet[ipHdrLen + 1] + 1) * 8;
                    if (ipHdrLen + extLen > totalLen) return false;
                    proto = next;
                    ipHdrLen += extLen;
                }
            }
        }
        else
        {
            return false;
        }

        ushort srcPort = 0, dstPort = 0;
        int payloadOffset = ipHdrLen;
        int payloadLength = Math.Max(0, totalLen - ipHdrLen);
        byte tcpFlags = 0;
        uint tcpSeq = 0, tcpAck = 0;

        if (proto == 6) // TCP
        {
            if (totalLen < ipHdrLen + 20)
                return false;
            srcPort = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(ipHdrLen, 2));
            dstPort = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(ipHdrLen + 2, 2));
            tcpSeq = BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(ipHdrLen + 4, 4));
            tcpAck = BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(ipHdrLen + 8, 4));
            int tcpHdrLen = ((packet[ipHdrLen + 12] >> 4) & 0x0F) * 4;
            if (tcpHdrLen < 20 || ipHdrLen + tcpHdrLen > totalLen)
                return false;
            tcpFlags = packet[ipHdrLen + 13];
            payloadOffset = ipHdrLen + tcpHdrLen;
            payloadLength = totalLen - payloadOffset;
        }
        else if (proto == 17) // UDP
        {
            if (totalLen < ipHdrLen + 8)
                return false;
            srcPort = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(ipHdrLen, 2));
            dstPort = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(ipHdrLen + 2, 2));
            payloadOffset = ipHdrLen + 8;
            payloadLength = totalLen - payloadOffset;
        }

        parsed = new ParsedIpPacket
        {
            IsIPv6 = isV6,
            Protocol = proto,
            IpHeaderLength = ipHdrLen,
            TotalLength = totalLen,
            SrcIpBytes = srcIp,
            DstIpBytes = dstIp,
            SrcPort = srcPort,
            DstPort = dstPort,
            PayloadOffset = payloadOffset,
            PayloadLength = payloadLength,
            TcpFlags = tcpFlags,
            TcpSeq = tcpSeq,
            TcpAck = tcpAck
        };
        return true;
    }

    public static InspectResult ExtractTlsSni(ReadOnlySpan<byte> data)
    {
        if (data.Length < 5)
            return new InspectResult(InspectStatus.NeedMoreData, null);

        // TLS Handshake record (0x16), record version 0x0300..0x0304
        if (data[0] != 0x16 || data[1] != 0x03 || data[2] > 0x04)
            return new InspectResult(InspectStatus.NotApplicable, null);

        int recordLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(3, 2));
        int recordEnd = Math.Min(data.Length, 5 + recordLen);

        if (data.Length < 9)
            return new InspectResult(InspectStatus.NeedMoreData, null);

        // HandshakeType == ClientHello (0x01)
        if (data[5] != 0x01)
            return new InspectResult(InspectStatus.NotApplicable, null);

        int pos = 9; // past 5-byte TLS record header + 4-byte Handshake header
        pos += 2 + 32; // client_version (2) + random (32)
        if (pos >= recordEnd)
            return data.Length < 5 + recordLen ? new(InspectStatus.NeedMoreData, null) : new(InspectStatus.NotFound, null);

        int sessionIdLen = data[pos++];
        pos += sessionIdLen;
        if (pos + 2 > recordEnd)
            return data.Length < 5 + recordLen ? new(InspectStatus.NeedMoreData, null) : new(InspectStatus.NotFound, null);

        int cipherSuitesLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));
        pos += 2 + cipherSuitesLen;
        if (pos >= recordEnd)
            return data.Length < 5 + recordLen ? new(InspectStatus.NeedMoreData, null) : new(InspectStatus.NotFound, null);

        int compressionMethodsLen = data[pos++];
        pos += compressionMethodsLen;
        if (pos + 2 > recordEnd)
            return data.Length < 5 + recordLen ? new(InspectStatus.NeedMoreData, null) : new(InspectStatus.NotFound, null);

        int extensionsLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));
        pos += 2;
        int extensionsEnd = Math.Min(recordEnd, pos + extensionsLen);

        while (pos + 4 <= extensionsEnd)
        {
            ushort extType = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));
            ushort extLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos + 2, 2));
            pos += 4;

            if (pos + extLen > extensionsEnd)
            {
                return data.Length < 5 + recordLen
                    ? new(InspectStatus.NeedMoreData, null)
                    : new(InspectStatus.NotFound, null);
            }

            if (extType == 0x0000 && extLen >= 5) // server_name extension
            {
                int listLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));
                int p = pos + 2;
                int listEnd = Math.Min(pos + extLen, p + listLen);
                while (p + 3 <= listEnd)
                {
                    byte nameType = data[p];
                    ushort nameLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(p + 1, 2));
                    p += 3;
                    if (p + nameLen > listEnd)
                        break;
                    if (nameType == 0x00 && nameLen > 0)
                    {
                        var host = Encoding.ASCII.GetString(data.Slice(p, nameLen)).Trim().TrimEnd('.').ToLowerInvariant();
                        return new InspectResult(InspectStatus.Found, host);
                    }
                    p += nameLen;
                }
            }

            pos += extLen;
        }

        return data.Length < 5 + recordLen
            ? new InspectResult(InspectStatus.NeedMoreData, null)
            : new InspectResult(InspectStatus.NotFound, null);
    }

    public static InspectResult ExtractHttpHost(ReadOnlySpan<byte> data)
    {
        if (data.Length < 4)
            return new InspectResult(InspectStatus.NeedMoreData, null);

        var text = Encoding.ASCII.GetString(data.Slice(0, Math.Min(data.Length, 4096)));
        bool isHttp = false;
        foreach (var m in HttpMethods)
        {
            if (text.StartsWith(m, StringComparison.Ordinal))
            {
                isHttp = true;
                break;
            }
        }
        if (!isHttp)
            return new InspectResult(InspectStatus.NotApplicable, null);

        var lines = text.Split("\r\n");
        for (int i = 1; i < lines.Length; i++)
        {
            var line = lines[i];
            if (line.Length == 0)
                return new InspectResult(InspectStatus.NotFound, null);

            if (line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
            {
                var host = line[5..].Trim();
                if (host.StartsWith('['))
                {
                    int close = host.IndexOf(']');
                    if (close > 0) host = host[1..close];
                }
                else
                {
                    int colon = host.IndexOf(':');
                    if (colon > 0) host = host[..colon];
                }
                host = host.Trim().TrimEnd('.').ToLowerInvariant();
                return string.IsNullOrEmpty(host)
                    ? new InspectResult(InspectStatus.NotFound, null)
                    : new InspectResult(InspectStatus.Found, host);
            }
        }

        return text.Contains("\r\n\r\n", StringComparison.Ordinal) || data.Length >= 4096
            ? new InspectResult(InspectStatus.NotFound, null)
            : new InspectResult(InspectStatus.NeedMoreData, null);
    }

    public static byte[] BuildInboundTcpRst(ParsedIpPacket outboundPkt)
    {
        if (!outboundPkt.IsIPv6)
        {
            var rst = new byte[40]; // 20 IPv4 + 20 TCP
            rst[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(rst.AsSpan(2, 2), 40);
            rst[8] = 64; // TTL
            rst[9] = 6;  // TCP
            outboundPkt.DstIpBytes.Span.CopyTo(rst.AsSpan(12, 4)); // Src = original Dst
            outboundPkt.SrcIpBytes.Span.CopyTo(rst.AsSpan(16, 4)); // Dst = original Src

            WriteTcpRstHeader(rst.AsSpan(20, 20), outboundPkt);
            return rst;
        }
        else
        {
            var rst = new byte[60]; // 40 IPv6 + 20 TCP
            rst[0] = 0x60;
            BinaryPrimitives.WriteUInt16BigEndian(rst.AsSpan(4, 2), 20); // Payload length
            rst[6] = 6;  // Next header = TCP
            rst[7] = 64; // Hop limit
            outboundPkt.DstIpBytes.Span.CopyTo(rst.AsSpan(8, 16));
            outboundPkt.SrcIpBytes.Span.CopyTo(rst.AsSpan(24, 16));

            WriteTcpRstHeader(rst.AsSpan(40, 20), outboundPkt);
            return rst;
        }
    }

    private static void WriteTcpRstHeader(Span<byte> tcp, ParsedIpPacket outboundPkt)
    {
        BinaryPrimitives.WriteUInt16BigEndian(tcp.Slice(0, 2), outboundPkt.DstPort);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.Slice(2, 2), outboundPkt.SrcPort);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.Slice(4, 4), outboundPkt.TcpAck);
        uint ackNum = outboundPkt.TcpSeq + (uint)Math.Max(1, outboundPkt.PayloadLength);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.Slice(8, 4), ackNum);
        tcp[12] = 0x50; // Data offset = 5 (20 bytes)
        tcp[13] = 0x14; // RST | ACK
    }

    public static bool MatchesIpRule(ReadOnlySpan<byte> ipBytes, bool isV6, IPAddress ruleIp, byte prefixLen)
    {
        if (isV6 != (ruleIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6))
            return false;

        var ruleBytes = ruleIp.GetAddressBytes();
        if (ipBytes.Length != ruleBytes.Length)
            return false;

        int fullBytes = prefixLen / 8;
        int remBits = prefixLen % 8;

        for (int i = 0; i < fullBytes; i++)
        {
            if (ipBytes[i] != ruleBytes[i])
                return false;
        }

        if (remBits > 0)
        {
            byte mask = (byte)(0xFF << (8 - remBits));
            if ((ipBytes[fullBytes] & mask) != (ruleBytes[fullBytes] & mask))
                return false;
        }

        return true;
    }
}
