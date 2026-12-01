using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace AMDN.Identity.Devices;

// Public messaging key storage metadata only; never carries private keys, recovery secrets
// or production crypto approval. Explicit profile allowlists remain separate deployment policy.
public sealed record MessagingKeyRecord(Guid TenantId, Guid UserId, Guid DeviceId, Guid KeyId,
    string Profile, ReadOnlyMemory<byte> PublicKeyBytes, ReadOnlyMemory<byte> KeyFingerprint,
    string Status, long RecordVersion, DateTime CreatedAt, DateTime UpdatedAt, DateTime? RevokedAt);

// Normalized routing address metadata; final A02 normalization and quarantine policy remain open.
public sealed record CommunicationAddressRecord(Guid AddressId, Guid TenantId, Guid UserId, Guid PostmanId,
    string NormalizedAddress, string Status, long RecordVersion, DateTime CreatedAt, DateTime UpdatedAt,
    DateTime? RevokedAt);

public interface IMessagingKeyStore
{
    // Internal membership-scoped reads. Future endpoints still require operation scopes, grants and policy checks.
    Task<MessagingKeyRecord?> ReadKeyAsync(ClaimsPrincipal caller, Guid selectedTenant, Guid keyId, CancellationToken cancellationToken = default);
    Task<MessagingKeyRecord?> ReadActiveKeyAsync(ClaimsPrincipal caller, Guid selectedTenant, CancellationToken cancellationToken = default);
    Task<CommunicationAddressRecord?> ReadAddressAsync(ClaimsPrincipal caller, Guid selectedTenant, string normalizedAddress, CancellationToken cancellationToken = default);
}

// Deterministic domain-separated SHA-256 fingerprint binding immutable tenant, user, device,
// protocol profile and public key bytes. Display format is an engineering candidate pending E02 review.
public static partial class MessagingKeyFingerprint
{
    public const int MinimumPublicKeyBytes = 32;
    public const int MaximumPublicKeyBytes = 4096;

    [GeneratedRegex("\\A[a-z0-9][a-z0-9.-]{0,58}/[1-9][0-9]{0,3}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex ProfileSyntax();

    [GeneratedRegex("\\A[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?@[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+\\z", RegexOptions.CultureInvariant)]
    private static partial Regex AddressSyntax();

    [GeneratedRegex("(\\A|\\.)([0-9]+|0x[0-9a-f]*)\\z", RegexOptions.CultureInvariant)]
    private static partial Regex NumericTerminalLabel();

    public static bool IsValidProfileSyntax(string? profile) =>
        profile is not null && profile.Length is >= 3 and <= 64 && ProfileSyntax().IsMatch(profile);

    public static bool IsValidNormalizedAddress(string? address)
    {
        if (address is null || address.Length is < 5 or > 254 || address.Contains("..", StringComparison.Ordinal)
            || !AddressSyntax().IsMatch(address)) return false;
        var domain = address[(address.IndexOf('@') + 1)..];
        return !NumericTerminalLabel().IsMatch(domain);
    }

    public static byte[] Compute(Guid tenantId, Guid userId, Guid deviceId, string profile, ReadOnlySpan<byte> publicKeyBytes)
    {
        if (tenantId == Guid.Empty) throw new ArgumentException("Tenant ID must be non-empty.", nameof(tenantId));
        if (userId == Guid.Empty) throw new ArgumentException("User ID must be non-empty.", nameof(userId));
        if (deviceId == Guid.Empty) throw new ArgumentException("Device ID must be non-empty.", nameof(deviceId));
        if (!IsValidProfileSyntax(profile)) throw new ArgumentException("Profile syntax is invalid.", nameof(profile));
        if (publicKeyBytes.Length is < MinimumPublicKeyBytes or > MaximumPublicKeyBytes)
            throw new ArgumentOutOfRangeException(nameof(publicKeyBytes), "Public key bytes must be 32–4096 bytes.");

        // Fixed-width lowercase canonical UUIDs and delimiter-free profile prevent concatenation ambiguity.
        var prefix = Encoding.UTF8.GetBytes(
            $"amdn-key-v1|{tenantId:D}|{userId:D}|{deviceId:D}|{profile}|");
        var buffer = new byte[prefix.Length + publicKeyBytes.Length];
        prefix.CopyTo(buffer, 0);
        publicKeyBytes.CopyTo(buffer.AsSpan(prefix.Length));
        return SHA256.HashData(buffer);
    }

    public static string FormatHex(ReadOnlySpan<byte> fingerprint)
    {
        if (fingerprint.Length != 32) throw new ArgumentException("Fingerprint must be 32 bytes.", nameof(fingerprint));
        return Convert.ToHexStringLower(fingerprint);
    }
}
