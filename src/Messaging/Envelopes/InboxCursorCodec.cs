using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace AMDN.Messaging.Envelopes;

public sealed record InboxCursorToken(
    Guid TenantId,
    Guid UserId,
    Guid DeviceId,
    long AfterVisibilitySeq,
    Guid AfterDeliveryId,
    DateTimeOffset IssuedAt,
    DateTimeOffset ExpiresAt);

// AES-256-GCM opaque cursor codec bound cryptographically to (tenant_id, user_id, device_id)
// and snapshot retention bounds. Tampered or cross-tenant tokens fail authentication before any DB query.
public static class InboxCursorCodec
{
    public const int KeySizeBytes = 32;
    public const int MaximumTokenLength = 1024;
    private const byte FormatVersion = 1;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int PlaintextSize = 1 + 16 + 16 + 16 + 8 + 16 + 8 + 8; // 89 bytes
    private const int WireSize = NonceSize + TagSize + PlaintextSize; // 117 bytes

    public static bool TryDecodeKey(string? base64UrlKey, out byte[] key)
    {
        key = [];
        if (string.IsNullOrEmpty(base64UrlKey) || !MessageSubmissionParser.IsValidCanonicalBase64Url(base64UrlKey, 64))
            return false;
        var padded = base64UrlKey.Replace('-', '+').Replace('_', '/');
        padded = (padded.Length % 4) switch
        {
            0 => padded,
            2 => padded + "==",
            3 => padded + "=",
            _ => ""
        };
        if (padded.Length == 0) return false;
        try
        {
            var decoded = Convert.FromBase64String(padded);
            if (decoded.Length != KeySizeBytes) return false;
            key = decoded;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static string Encode(InboxCursorToken token, ReadOnlySpan<byte> key)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (key.Length != KeySizeBytes)
            throw new ArgumentException("Inbox cursor key must be exactly 32 bytes.", nameof(key));
        if (token.TenantId == Guid.Empty || token.UserId == Guid.Empty || token.DeviceId == Guid.Empty
            || token.AfterDeliveryId == Guid.Empty
            || token.AfterVisibilitySeq is < 1 or > 9007199254740991
            || token.ExpiresAt <= token.IssuedAt)
        {
            throw new ArgumentException("Inbox cursor token contains invalid bounds or empty identifiers.", nameof(token));
        }

        Span<byte> plaintext = stackalloc byte[PlaintextSize];
        plaintext[0] = FormatVersion;
        token.TenantId.TryWriteBytes(plaintext[1..17], bigEndian: true, out _);
        token.UserId.TryWriteBytes(plaintext[17..33], bigEndian: true, out _);
        token.DeviceId.TryWriteBytes(plaintext[33..49], bigEndian: true, out _);
        BinaryPrimitives.WriteInt64BigEndian(plaintext[49..57], token.AfterVisibilitySeq);
        token.AfterDeliveryId.TryWriteBytes(plaintext[57..73], bigEndian: true, out _);
        BinaryPrimitives.WriteInt64BigEndian(plaintext[73..81], token.IssuedAt.ToUnixTimeMilliseconds());
        BinaryPrimitives.WriteInt64BigEndian(plaintext[81..89], token.ExpiresAt.ToUnixTimeMilliseconds());

        var wire = new byte[WireSize];
        var nonce = wire.AsSpan(0, NonceSize);
        var tag = wire.AsSpan(NonceSize, TagSize);
        var ciphertext = wire.AsSpan(NonceSize + TagSize, PlaintextSize);
        RandomNumberGenerator.Fill(nonce);

        var aad = BuildAad(token.TenantId);
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        CryptographicOperations.ZeroMemory(plaintext);

        return MessageSubmissionParser.EncodeBase64Url(wire);
    }

    public static bool TryDecode(string? opaqueToken, ReadOnlySpan<byte> key, Guid expectedTenantId, out InboxCursorToken? token)
    {
        token = null;
        if (key.Length != KeySizeBytes || expectedTenantId == Guid.Empty) return false;
        if (string.IsNullOrEmpty(opaqueToken) || !MessageSubmissionParser.IsValidCanonicalBase64Url(opaqueToken, MaximumTokenLength))
            return false;

        var padded = opaqueToken.Replace('-', '+').Replace('_', '/');
        padded = (padded.Length % 4) switch
        {
            0 => padded,
            2 => padded + "==",
            3 => padded + "=",
            _ => ""
        };
        if (padded.Length == 0) return false;

        byte[] wire;
        try
        {
            wire = Convert.FromBase64String(padded);
        }
        catch (FormatException)
        {
            return false;
        }
        if (wire.Length != WireSize) return false;

        Span<byte> plaintext = stackalloc byte[PlaintextSize];
        try
        {
            var nonce = wire.AsSpan(0, NonceSize);
            var tag = wire.AsSpan(NonceSize, TagSize);
            var ciphertext = wire.AsSpan(NonceSize + TagSize, PlaintextSize);
            var aad = BuildAad(expectedTenantId);

            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);

            if (plaintext[0] != FormatVersion) return false;
            var tenantId = new Guid(plaintext[1..17], bigEndian: true);
            var userId = new Guid(plaintext[17..33], bigEndian: true);
            var deviceId = new Guid(plaintext[33..49], bigEndian: true);
            var afterSeq = BinaryPrimitives.ReadInt64BigEndian(plaintext[49..57]);
            var afterDeliveryId = new Guid(plaintext[57..73], bigEndian: true);
            var issuedMs = BinaryPrimitives.ReadInt64BigEndian(plaintext[73..81]);
            var expiresMs = BinaryPrimitives.ReadInt64BigEndian(plaintext[81..89]);

            if (tenantId != expectedTenantId
                || userId == Guid.Empty
                || deviceId == Guid.Empty
                || afterDeliveryId == Guid.Empty
                || afterSeq is < 1 or > 9007199254740991
                || expiresMs <= issuedMs)
            {
                return false;
            }

            DateTimeOffset issuedAt;
            DateTimeOffset expiresAt;
            try
            {
                issuedAt = DateTimeOffset.FromUnixTimeMilliseconds(issuedMs);
                expiresAt = DateTimeOffset.FromUnixTimeMilliseconds(expiresMs);
            }
            catch (ArgumentOutOfRangeException)
            {
                return false;
            }

            token = new InboxCursorToken(tenantId, userId, deviceId, afterSeq, afterDeliveryId, issuedAt, expiresAt);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static byte[] BuildAad(Guid tenantId) =>
        Encoding.ASCII.GetBytes($"amdn-inbox-cursor/1|{tenantId:D}");
}
