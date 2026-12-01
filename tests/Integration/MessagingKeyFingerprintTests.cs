using System.Security.Cryptography;
using AMDN.Identity.Devices;
using Xunit;

namespace AMDN.Integration.Tests;

public sealed class MessagingKeyFingerprintTests
{
    private static readonly Guid Tenant = Guid.Parse("11111111-1111-4111-8111-111111111111");
    private static readonly Guid User = Guid.Parse("22222222-2222-4222-8222-222222222222");
    private static readonly Guid Device = Guid.Parse("33333333-3333-4333-8333-333333333333");
    private const string Profile = "amdn-mls-candidate/1";

    [Fact]
    public void FingerprintIsDeterministicAndBindsEveryIdentityAndKeyComponent()
    {
        var key = Enumerable.Range(0, 32).Select(i => (byte)(i + 1)).ToArray();
        var baseline = MessagingKeyFingerprint.Compute(Tenant, User, Device, Profile, key);
        Assert.Equal(32, baseline.Length);
        Assert.Equal(baseline, MessagingKeyFingerprint.Compute(Tenant, User, Device, Profile, key));
        Assert.Equal(64, MessagingKeyFingerprint.FormatHex(baseline).Length);
        Assert.Equal(MessagingKeyFingerprint.FormatHex(baseline).ToLowerInvariant(), MessagingKeyFingerprint.FormatHex(baseline));

        Assert.NotEqual(baseline, MessagingKeyFingerprint.Compute(Guid.NewGuid(), User, Device, Profile, key));
        Assert.NotEqual(baseline, MessagingKeyFingerprint.Compute(Tenant, Guid.NewGuid(), Device, Profile, key));
        Assert.NotEqual(baseline, MessagingKeyFingerprint.Compute(Tenant, User, Guid.NewGuid(), Profile, key));
        Assert.NotEqual(baseline, MessagingKeyFingerprint.Compute(Tenant, User, Device, "amdn-mls-candidate/2", key));
        var flipped = (byte[])key.Clone();
        flipped[0] ^= 0x01;
        Assert.NotEqual(baseline, MessagingKeyFingerprint.Compute(Tenant, User, Device, Profile, flipped));
    }

    [Theory]
    [InlineData("amdn-mls-candidate/1", true)]
    [InlineData("amdn-synthetic/1", true)]
    [InlineData("a/1", true)]
    [InlineData("a.b-c/9999", true)]
    [InlineData("", false)]
    [InlineData("amdn-mls-candidate/0", false)]
    [InlineData("AMDN-MLS/1", false)]
    [InlineData("amdn-mls-candidate/1\n", false)]
    [InlineData("amdn|pipe/1", false)]
    [InlineData("-bad/1", false)]
    [InlineData("no-version", false)]
    public void ProfileSyntaxValidationMatchesStorageContract(string profile, bool expected)
    {
        Assert.Equal(expected, MessagingKeyFingerprint.IsValidProfileSyntax(profile));
    }

    [Theory]
    [InlineData("bob@tenant-b.example", true)]
    [InlineData("a@b.co", true)]
    [InlineData("alice.smith_1-2@sub.tenant-a.example", true)]
    [InlineData("", false)]
    [InlineData("Bob@tenant-b.example", false)]
    [InlineData("bob@tenant-b.example\n", false)]
    [InlineData("bob..smith@tenant-b.example", false)]
    [InlineData(".bob@tenant-b.example", false)]
    [InlineData("bob.@tenant-b.example", false)]
    [InlineData("bob@localhost", false)]
    [InlineData("bob@127.0.0.1", false)]
    [InlineData("bob@tenant.0xff", false)]
    [InlineData("bob@tenant.123", false)]
    public void NormalizedAddressValidationMatchesStorageContract(string address, bool expected)
    {
        Assert.Equal(expected, MessagingKeyFingerprint.IsValidNormalizedAddress(address));
    }

    [Fact]
    public void ComputeAndFormatRejectEmptyIdentifiersInvalidProfilesAndOutOfRangeKeys()
    {
        var validKey = RandomNumberGenerator.GetBytes(32);
        Assert.Throws<ArgumentException>(() => MessagingKeyFingerprint.Compute(Guid.Empty, User, Device, Profile, validKey));
        Assert.Throws<ArgumentException>(() => MessagingKeyFingerprint.Compute(Tenant, Guid.Empty, Device, Profile, validKey));
        Assert.Throws<ArgumentException>(() => MessagingKeyFingerprint.Compute(Tenant, User, Guid.Empty, Profile, validKey));
        Assert.Throws<ArgumentException>(() => MessagingKeyFingerprint.Compute(Tenant, User, Device, "BAD/1", validKey));
        Assert.Throws<ArgumentOutOfRangeException>(() => MessagingKeyFingerprint.Compute(Tenant, User, Device, Profile, new byte[31]));
        Assert.Throws<ArgumentOutOfRangeException>(() => MessagingKeyFingerprint.Compute(Tenant, User, Device, Profile, new byte[4097]));
        Assert.Throws<ArgumentException>(() => MessagingKeyFingerprint.FormatHex(new byte[31]));
    }
}
