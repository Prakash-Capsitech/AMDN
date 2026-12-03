using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using AMDN.Gateway;
using AMDN.Identity.Authentication;
using AMDN.Infrastructure.Messaging;
using AMDN.Messaging.Envelopes;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Npgsql;
using Xunit;

namespace AMDN.Integration.Tests;

public sealed class MessagingApiConfigurationTests
{
    [Theory]
    [InlineData("MessagingApi:ConnectionString", "")]
    [InlineData("MessagingApi:ConnectionString", "Host=127.0.0.1;Database=not-opened;Username=synthetic;Options=-c role=amdn_identity_owner")]
    [InlineData("MessagingApi:MaximumPoolSize", "0")]
    [InlineData("MessagingApi:MaximumPoolSize", "21")]
    [InlineData("MessagingApi:RequestsPerMinute", "0")]
    [InlineData("MessagingApi:RequestsPerMinute", "10001")]
    [InlineData("MessagingApi:ActorRequestsPerMinute", "0")]
    [InlineData("MessagingApi:ActorRequestsPerMinute", "11")]
    [InlineData("MessagingApi:TenantRequestsPerMinute", "0")]
    [InlineData("MessagingApi:TenantRequestsPerMinute", "11")]
    [InlineData("MessagingApi:AllowedEncryptionProfiles:0", "BAD/1")]
    [InlineData("MessagingApi:InboxCursorKey", "too-short")]
    [InlineData("MessagingApi:InboxCursorKey", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]
    [InlineData("MessagingApi:InboxCursorRetentionSeconds", "-1")]
    [InlineData("MessagingApi:InboxCursorRetentionSeconds", "86401")]
    [InlineData("MessagingApi:Enabled", "false")]
    [InlineData("Authentication:Oidc:Enabled", "false")]
    public async Task IncompleteOrInconsistentMessagingBindingFailsStartup(string name, string value)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Testing" });
        builder.Logging.ClearProviders();
        builder.Configuration.AddInMemoryCollection(ValidConfig());
        builder.Configuration[name] = value;
        builder.Services.AddAmdnIdentityAuthentication(builder.Configuration);
        MessagingHttp.Configure(builder);
        await using var app = builder.Build();
        var error = await Record.ExceptionAsync(() => app.StartAsync());
        Assert.NotNull(error);
        var errors = error is AggregateException aggregate ? aggregate.Flatten().InnerExceptions : [error];
        Assert.Contains(errors, failure => failure is OptionsValidationException options && options.OptionsType == typeof(MessagingApiSettings));
    }

    [Fact]
    public async Task DuplicateProfileAndUnknownConfigurationKeyFailStartup()
    {
        foreach (var extra in new Dictionary<string, string?>[]
        {
            new() { ["MessagingApi:AllowedEncryptionProfiles:0"] = "amdn-mls-candidate/1", ["MessagingApi:AllowedEncryptionProfiles:1"] = "amdn-mls-candidate/1" },
            new() { ["MessagingApi:UnknownOption"] = "true" }
        })
        {
            var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Testing" });
            builder.Logging.ClearProviders();
            var settings = ValidConfig();
            foreach (var pair in extra) settings[pair.Key] = pair.Value;
            builder.Configuration.AddInMemoryCollection(settings);
            builder.Services.AddAmdnIdentityAuthentication(builder.Configuration);
            MessagingHttp.Configure(builder);
            await using var app = builder.Build();
            var error = await Record.ExceptionAsync(() => app.StartAsync());
            Assert.NotNull(error);
        }
    }

    [Fact]
    public async Task EnabledMessagingWithEmptyProfileAllowlistStartsFailClosed()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Testing" });
        builder.Logging.ClearProviders();
        builder.Configuration.AddInMemoryCollection(ValidConfig());
        builder.Services.AddAmdnIdentityAuthentication(builder.Configuration);
        MessagingHttp.Configure(builder);
        await using var app = builder.Build();
        await app.StartAsync();
        var options = app.Services.GetRequiredService<IOptions<MessagingApiSettings>>().Value;
        Assert.True(options.Enabled);
        Assert.Empty(options.AllowedEncryptionProfiles);
        await app.StopAsync();
    }

    [Fact]
    public async Task ExplicitCursorKeyAndRetentionValidateAndDisabledRejectsCursorSettings()
    {
        var validKey = MessageSubmissionParser.EncodeBase64Url(RandomNumberGenerator.GetBytes(32));
        var enabledBuilder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Testing" });
        enabledBuilder.Logging.ClearProviders();
        var enabledConfig = ValidConfig();
        enabledConfig["MessagingApi:InboxCursorKey"] = validKey;
        enabledConfig["MessagingApi:InboxCursorRetentionSeconds"] = "120";
        enabledBuilder.Configuration.AddInMemoryCollection(enabledConfig);
        enabledBuilder.Services.AddAmdnIdentityAuthentication(enabledBuilder.Configuration);
        MessagingHttp.Configure(enabledBuilder);
        await using (var app = enabledBuilder.Build())
        {
            await app.StartAsync();
            var opts = app.Services.GetRequiredService<IOptions<MessagingApiSettings>>().Value;
            Assert.Equal(validKey, opts.InboxCursorKey);
            Assert.Equal(120, opts.InboxCursorRetentionSeconds);
            await app.StopAsync();
        }

        foreach (var (key, value) in new[]
        {
            ("MessagingApi:InboxCursorKey", validKey),
            ("MessagingApi:InboxCursorRetentionSeconds", "60")
        })
        {
            var disabledBuilder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Testing" });
            disabledBuilder.Logging.ClearProviders();
            disabledBuilder.Configuration.AddInMemoryCollection(new Dictionary<string, string?> { [key] = value });
            disabledBuilder.Services.AddAmdnIdentityAuthentication(disabledBuilder.Configuration);
            MessagingHttp.Configure(disabledBuilder);
            await using var app = disabledBuilder.Build();
            Assert.NotNull(await Record.ExceptionAsync(() => app.StartAsync()));
        }
    }

    [Fact]
    public void InboxCursorCodecAuthenticatesTenantBindingAndRejectsTampering()
    {
        var key = RandomNumberGenerator.GetBytes(InboxCursorCodec.KeySizeBytes);
        var otherKey = RandomNumberGenerator.GetBytes(InboxCursorCodec.KeySizeBytes);
        var tenantId = Guid.NewGuid();
        var userId = Guid.NewGuid();
        var deviceId = Guid.NewGuid();
        var deliveryId = Guid.NewGuid();
        var issued = DateTimeOffset.FromUnixTimeMilliseconds(1_800_000_000_000);
        var expires = issued.AddMinutes(15);
        var original = new InboxCursorToken(tenantId, userId, deviceId, 42L, deliveryId, issued, expires);

        var encoded1 = InboxCursorCodec.Encode(original, key);
        var encoded2 = InboxCursorCodec.Encode(original, key);
        Assert.NotEqual(encoded1, encoded2); // Fresh random nonce per encode.
        Assert.InRange(encoded1.Length, 1, InboxCursorCodec.MaximumTokenLength);

        Assert.True(InboxCursorCodec.TryDecode(encoded1, key, tenantId, out var decoded));
        Assert.Equal(original, decoded);

        // Wrong tenant (AAD mismatch), wrong key, bit flip, truncation, padding, empty all fail closed.
        Assert.False(InboxCursorCodec.TryDecode(encoded1, key, Guid.NewGuid(), out _));
        Assert.False(InboxCursorCodec.TryDecode(encoded1, otherKey, tenantId, out _));
        var flipped = (encoded1[0] == 'A' ? 'B' : 'A') + encoded1[1..];
        Assert.False(InboxCursorCodec.TryDecode(flipped, key, tenantId, out _));
        Assert.False(InboxCursorCodec.TryDecode(encoded1[..^2], key, tenantId, out _));
        Assert.False(InboxCursorCodec.TryDecode(encoded1 + "=", key, tenantId, out _));
        Assert.False(InboxCursorCodec.TryDecode("", key, tenantId, out _));

        Assert.Throws<ArgumentException>(() => InboxCursorCodec.Encode(
            new InboxCursorToken(tenantId, userId, deviceId, 42L, deliveryId, issued, issued.AddTicks(500)), key));
        var oneMsToken = new InboxCursorToken(tenantId, userId, deviceId, 42L, deliveryId, issued, issued.AddMilliseconds(1));
        var encodedOneMs = InboxCursorCodec.Encode(oneMsToken, key);
        Assert.True(InboxCursorCodec.TryDecode(encodedOneMs, key, tenantId, out var decodedOneMs));
        Assert.Equal(oneMsToken, decodedOneMs);

        // Key decoder enforces exact 32-byte canonical base64url.
        var validKeyStr = MessageSubmissionParser.EncodeBase64Url(key);
        Assert.True(InboxCursorCodec.TryDecodeKey(validKeyStr, out var decodedKey));
        Assert.Equal(key, decodedKey);
        Assert.True(MessageSubmissionParser.TryDecodeCanonicalBase64Url(validKeyStr, 64, out var directBytes));
        Assert.Equal(key, directBytes);
        Assert.False(MessageSubmissionParser.TryDecodeCanonicalBase64Url(validKeyStr, validKeyStr.Length - 1, out _));
        Assert.False(MessageSubmissionParser.TryDecodeCanonicalBase64Url(validKeyStr + "=", 64, out _));
        Assert.False(InboxCursorCodec.TryDecodeKey(MessageSubmissionParser.EncodeBase64Url(RandomNumberGenerator.GetBytes(16)), out _));
        Assert.False(InboxCursorCodec.TryDecodeKey(validKeyStr + "=", out _));
    }

    [Fact]
    public async Task ReadInboxRejectsSubMillisecondCursorRetention()
    {
        await using var dataSource = new NpgsqlDataSourceBuilder("Host=127.0.0.1;Database=not-opened;Username=synthetic").Build();
        var store = new MessagingStore(dataSource);
        var key = RandomNumberGenerator.GetBytes(InboxCursorCodec.KeySizeBytes);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            store.ReadInboxAsync(new ClaimsPrincipal(), Guid.NewGuid(), 10, null, key, TimeSpan.FromTicks(1)));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            store.ReadInboxAsync(new ClaimsPrincipal(), Guid.NewGuid(), 10, null, key, TimeSpan.Zero));
    }

    [Fact]
    public void DeviceAckParserEnforcesStrictClosedCanonicalSchema()
    {
        var deviceId = Guid.NewGuid();
        var validJson = $"{{\"device_id\":\"{deviceId:D}\",\"receipt_kind\":\"device_stored\"}}";
        var validBytes = Encoding.UTF8.GetBytes(validJson);
        Assert.True(DeviceAckParser.TryParse(validBytes, out var parsed));
        Assert.Equal(deviceId, parsed!.DeviceId);
        Assert.Equal("device_stored", parsed.ReceiptKind);

        Assert.False(DeviceAckParser.TryParse([], out _));
        Assert.False(DeviceAckParser.TryParse(new byte[DeviceAckParser.MaximumBodyBytes + 1], out _));
        Assert.False(DeviceAckParser.TryParse(new byte[] { 0xEF, 0xBB, 0xBF }.Concat(validBytes).ToArray(), out _));
        Assert.False(DeviceAckParser.TryParse(Encoding.UTF8.GetBytes($"{{\"device_id\":\"{deviceId:D}\",\"receipt_kind\":\"read\"}}"), out _));
        Assert.False(DeviceAckParser.TryParse(Encoding.UTF8.GetBytes($"{{\"device_id\":\"{deviceId.ToString("D").ToUpperInvariant()}\",\"receipt_kind\":\"device_stored\"}}"), out _));
        Assert.False(DeviceAckParser.TryParse(Encoding.UTF8.GetBytes($"{{\"device_id\":\"{Guid.Empty:D}\",\"receipt_kind\":\"device_stored\"}}"), out _));
        Assert.False(DeviceAckParser.TryParse(Encoding.UTF8.GetBytes($"{{\"device_id\":\"{deviceId:D}\",\"receipt_kind\":\"device_stored\",\"extra\":1}}"), out _));
        Assert.False(DeviceAckParser.TryParse(Encoding.UTF8.GetBytes($"{{\"device_id\":\"{deviceId:D}\",\"device_id\":\"{deviceId:D}\",\"receipt_kind\":\"device_stored\"}}"), out _));
        Assert.False(DeviceAckParser.TryParse(Encoding.UTF8.GetBytes($"{{\"device_id\":\"{deviceId:D}\"}}"), out _));
        Assert.False(DeviceAckParser.TryParse(Encoding.UTF8.GetBytes($"{{\"device_id\":\"{deviceId:D}\",\"receipt_kind\":\"device_stored\",}}"), out _));
        Assert.False(DeviceAckParser.TryParse(new byte[] { 0x7B, 0xFF, 0x7D }, out _));
        Assert.False(DeviceAckParser.TryParse("{\"\\uD800\":\"x\"}"u8, out _));
        Assert.False(DeviceAckParser.TryParse("{\"device_id\":\"\\uD800\",\"receipt_kind\":\"device_stored\"}"u8, out _));
        Assert.False(DeviceAckParser.TryParse(Encoding.UTF8.GetBytes($"{{\"device_id\":\"{deviceId:D}\",\"receipt_kind\":\"\\uDC00\"}}"), out _));
    }

    private static Dictionary<string, string?> ValidConfig() => new()
    {
        ["Authentication:Oidc:Enabled"] = "true",
        ["Authentication:Oidc:Issuer"] = "https://synthetic.invalid",
        ["Authentication:Oidc:Audience"] = "synthetic",
        ["MessagingApi:Enabled"] = "true",
        ["MessagingApi:ConnectionString"] = "Host=127.0.0.1;Database=not-opened;Username=synthetic",
        ["MessagingApi:MaximumPoolSize"] = "1",
        ["MessagingApi:RequestsPerMinute"] = "10",
        ["MessagingApi:ActorRequestsPerMinute"] = "10",
        ["MessagingApi:TenantRequestsPerMinute"] = "10"
    };
}
