using System.Text.RegularExpressions;

namespace AMDN.Messaging.Envelopes;

// Explicit opt-in validation policy for message submission.
// DefaultFailClosed allows zero encryption profiles until a reviewed profile is explicitly configured.
public sealed partial class EnvelopeValidationPolicy
{
    public const string EnvelopeVersion = "amdn-envelope/1";
    public const string ContentType = "application/octet-stream";
    public const int ContractMaximumBodyBytes = 256 * 1024;
    public const int ContractMaximumCiphertextBytes = 128 * 1024;
    public static readonly TimeSpan ContractMaximumExpiryHorizon = TimeSpan.FromHours(24);

    // Intersection of OpenAPI Profile and migration 008 profile storage syntax (3-64 ASCII bytes).
    [GeneratedRegex("\\A[a-z][a-z0-9-]{0,58}/[1-9][0-9]{0,3}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex ProfileSyntax();

    [GeneratedRegex("\\A[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?@[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+\\z", RegexOptions.CultureInvariant)]
    private static partial Regex AddressSyntax();

    [GeneratedRegex("(\\A|\\.)([0-9]+|0x[0-9a-f]*)\\z", RegexOptions.CultureInvariant)]
    private static partial Regex NumericTerminalLabel();

    public static EnvelopeValidationPolicy DefaultFailClosed { get; } = new([]);

    public IReadOnlySet<string> AllowedEncryptionProfiles { get; }

    public EnvelopeValidationPolicy(IEnumerable<string> allowedEncryptionProfiles)
    {
        ArgumentNullException.ThrowIfNull(allowedEncryptionProfiles);

        var profiles = new HashSet<string>(StringComparer.Ordinal);
        foreach (var profile in allowedEncryptionProfiles)
        {
            if (!IsValidProfileSyntax(profile))
                throw new ArgumentException("Allowed encryption profiles must satisfy canonical versioned profile syntax.", nameof(allowedEncryptionProfiles));
            if (!profiles.Add(profile))
                throw new ArgumentException("Allowed encryption profiles must not contain duplicates.", nameof(allowedEncryptionProfiles));
        }

        AllowedEncryptionProfiles = profiles;
    }

    public bool IsProfileAllowed(string profile) => AllowedEncryptionProfiles.Contains(profile);

    public static bool IsValidProfileSyntax(string? profile) =>
        profile is not null && profile.Length is >= 3 and <= 64 && ProfileSyntax().IsMatch(profile);

    public static bool IsValidNormalizedAddress(string? address)
    {
        if (address is null || address.Length is < 5 or > 254 || address.Contains("..", StringComparison.Ordinal)
            || !AddressSyntax().IsMatch(address)) return false;
        var domain = address[(address.IndexOf('@') + 1)..];
        return !NumericTerminalLabel().IsMatch(domain);
    }
}
