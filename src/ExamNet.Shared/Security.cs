using System.Security.Cryptography;
using System.Text;

namespace ExamNet.Shared;

public static class Security
{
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

    /// <summary>
    /// Derives a per-connection session key from the room secret and server-issued challenge nonce.
    /// This provides strong replay protection without requiring synchronized wall clocks across lab PCs.
    /// </summary>
    public static string DeriveSessionKey(string sharedSecret, string sessionNonce)
        => ComputeHmac(sharedSecret, $"SESSION|{sessionNonce}");

    public static string BuildBeaconSigningData(string roomId, int tcpPort, string teacherName, long timestamp)
        => $"BEACON|{roomId}|{tcpPort}|{teacherName}|{timestamp}";

    public static string BuildEnvelopeSigningData(string type, string roomId, long seq, string nonce, string payloadJson)
        => $"MSG|{type}|{roomId}|{seq}|{nonce}|{payloadJson}";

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
            return true;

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

    public static string NewNonce(int byteLength = 16) => Convert.ToHexString(RandomNumberGenerator.GetBytes(byteLength));
}
