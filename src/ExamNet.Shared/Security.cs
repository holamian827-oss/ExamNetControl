using System.Security.Cryptography;
using System.Text;

namespace ExamNet.Shared;

public static class Security
{
    private const long MaxClockSkewSeconds = 600;

    public static string ComputeHmac(string secret, string payload)
    {
        var keyBytes = Encoding.UTF8.GetBytes(secret);
        var dataBytes = Encoding.UTF8.GetBytes(payload);
        using var hmac = new HMACSHA256(keyBytes);
        return Convert.ToHexString(hmac.ComputeHash(dataBytes));
    }

    public static bool VerifyHmac(string secret, string payload, string expectedHex)
    {
        if (string.IsNullOrWhiteSpace(secret) || string.IsNullOrWhiteSpace(expectedHex))
            return false;

        var actualHex = ComputeHmac(secret, payload);
        var actualBytes = Encoding.UTF8.GetBytes(actualHex);
        var expectedBytes = Encoding.UTF8.GetBytes(expectedHex.Trim().ToUpperInvariant());
        return CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
    }

    public static bool IsTimestampValid(long unixSeconds)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        return Math.Abs(now - unixSeconds) <= MaxClockSkewSeconds;
    }

    public static string BuildBeaconSigningData(string roomId, int tcpPort, string teacherName, long timestamp)
        => $"BEACON|{roomId}|{tcpPort}|{teacherName}|{timestamp}";

    public static string BuildEnvelopeSigningData(string type, string roomId, long timestamp, string nonce, string payloadJson)
        => $"MSG|{type}|{roomId}|{timestamp}|{nonce}|{payloadJson}";

    public static string HashPassword(string password)
    {
        if (string.IsNullOrEmpty(password))
            return string.Empty;

        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 100_000, HashAlgorithmName.SHA256, 32);
        return $"{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";
    }

    public static bool VerifyPassword(string password, string stored)
    {
        if (string.IsNullOrEmpty(stored))
            return true; // No password configured

        var parts = stored.Split(':');
        if (parts.Length != 2)
            return false;

        try
        {
            var salt = Convert.FromBase64String(parts[0]);
            var expected = Convert.FromBase64String(parts[1]);
            var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, 100_000, HashAlgorithmName.SHA256, 32);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch
        {
            return false;
        }
    }

    public static string NewNonce() => Convert.ToHexString(RandomNumberGenerator.GetBytes(8));
}
