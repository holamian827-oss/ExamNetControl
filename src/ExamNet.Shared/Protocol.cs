using System.Buffers.Binary;
using System.Text;
using System.Text.Json;

namespace ExamNet.Shared;

public static class MessageTypes
{
    public const string Hello = "hello";
    public const string Heartbeat = "heartbeat";
    public const string Policy = "policy";
    public const string PolicyAck = "policy_ack";
    public const string Ping = "ping";
    public const string Pong = "pong";
}

public sealed class SignedEnvelope
{
    public string Type { get; set; } = string.Empty;
    public string RoomId { get; set; } = string.Empty;
    public long Timestamp { get; set; }
    public string Nonce { get; set; } = string.Empty;
    public string Payload { get; set; } = string.Empty;
    public string Signature { get; set; } = string.Empty;

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    public static SignedEnvelope Create<T>(string type, string roomId, string secret, T payloadObj)
    {
        var payloadJson = JsonSerializer.Serialize(payloadObj, JsonOptions);
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var nonce = Security.NewNonce();
        var signingData = Security.BuildEnvelopeSigningData(type, roomId, timestamp, nonce, payloadJson);
        return new SignedEnvelope
        {
            Type = type,
            RoomId = roomId,
            Timestamp = timestamp,
            Nonce = nonce,
            Payload = payloadJson,
            Signature = Security.ComputeHmac(secret, signingData)
        };
    }

    public bool Verify(string expectedRoomId, string secret, bool checkTimestamp = true)
    {
        if (!string.Equals(RoomId, expectedRoomId, StringComparison.Ordinal))
            return false;

        if (checkTimestamp && !Security.IsTimestampValid(Timestamp))
            return false;

        var signingData = Security.BuildEnvelopeSigningData(Type, RoomId, Timestamp, Nonce, Payload);
        return Security.VerifyHmac(secret, signingData, Signature);
    }

    public T? DeserializePayload<T>()
        => JsonSerializer.Deserialize<T>(Payload, JsonOptions);
}

public static class FrameIO
{
    private const int MaxFrameBytes = 1024 * 1024; // 1 MB

    public static async Task WriteEnvelopeAsync(Stream stream, SignedEnvelope envelope, CancellationToken ct)
    {
        var json = JsonSerializer.Serialize(envelope, SignedEnvelope.JsonOptions);
        var body = Encoding.UTF8.GetBytes(json);
        if (body.Length > MaxFrameBytes)
            throw new InvalidOperationException("Frame exceeds maximum allowed size.");

        var header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, body.Length);
        await stream.WriteAsync(header, ct).ConfigureAwait(false);
        await stream.WriteAsync(body, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    public static async Task<SignedEnvelope?> ReadEnvelopeAsync(Stream stream, CancellationToken ct)
    {
        var header = new byte[4];
        if (!await ReadExactAsync(stream, header, ct).ConfigureAwait(false))
            return null;

        var length = BinaryPrimitives.ReadInt32BigEndian(header);
        if (length <= 0 || length > MaxFrameBytes)
            throw new InvalidDataException($"Invalid frame length: {length}");

        var body = new byte[length];
        if (!await ReadExactAsync(stream, body, ct).ConfigureAwait(false))
            return null;

        var json = Encoding.UTF8.GetString(body);
        return JsonSerializer.Deserialize<SignedEnvelope>(json, SignedEnvelope.JsonOptions);
    }

    private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct).ConfigureAwait(false);
            if (read == 0)
                return false;
            offset += read;
        }
        return true;
    }
}
