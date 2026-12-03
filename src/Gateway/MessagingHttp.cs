using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.RateLimiting;
using AMDN.Identity.Authentication;
using AMDN.Identity.Membership;
using AMDN.Infrastructure.Identity;
using AMDN.Infrastructure.Messaging;
using AMDN.Messaging.Envelopes;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using Npgsql;

namespace AMDN.Gateway;

public sealed class MessagingApiSettings
{
    public bool Enabled { get; set; }
    public string ConnectionString { get; set; } = "";
    public int MaximumPoolSize { get; set; }
    public int RequestsPerMinute { get; set; }
    public int ActorRequestsPerMinute { get; set; }
    public int TenantRequestsPerMinute { get; set; }
    // Explicit opt-in encryption profile allowlist; empty (fail-closed) by default.
    public string[] AllowedEncryptionProfiles { get; set; } = [];
    // Optional canonical base64url 32-byte AES-256-GCM key for inbox cursors; generated per process if omitted.
    public string InboxCursorKey { get; set; } = "";
    // Cursor retention window in seconds (1..86400; 0 defaults to 900 when enabled, must be 0 when disabled).
    public int InboxCursorRetentionSeconds { get; set; }
}

public static class MessagingHttp
{
    private const string SendScope = "message.send";
    private const string StatusScope = "message.status";
    private const string DirectoryScope = "directory.resolve";
    private const string InboxReadScope = "inbox.read";
    private const string DeliveryAckScope = "delivery.ack";
    private sealed class Endpoint;

    public static void Configure(WebApplicationBuilder builder)
    {
        builder.Services.AddOptions<MessagingApiSettings>()
            .Bind(builder.Configuration.GetSection("MessagingApi"), options => options.ErrorOnUnknownConfiguration = true)
            .Validate(settings => Valid(settings, builder.Configuration),
                "Messaging API requires enabled OIDC, a separate execute-only database connection, bounded budgets, valid unique encryption profile syntax and valid optional inbox cursor settings.")
            .ValidateOnStart();
        builder.Services.AddSingleton<MessagingHttpRuntime>();
        builder.Services.AddAuthorization(options =>
        {
            foreach (var scope in new[] { SendScope, StatusScope, DirectoryScope, InboxReadScope, DeliveryAckScope })
            {
                options.AddPolicy(scope, policy => policy.AddAuthenticationSchemes(IdentityAuthentication.Scheme)
                    .RequireAuthenticatedUser()
                    .RequireAssertion(context => IdentityScopes.Has(context.User, scope)));
            }
        });
    }

    private static bool Valid(MessagingApiSettings settings, IConfiguration configuration)
    {
        if (!settings.Enabled)
        {
            return settings.ConnectionString.Length == 0
                && settings.MaximumPoolSize == 0
                && settings.RequestsPerMinute == 0
                && settings.ActorRequestsPerMinute == 0
                && settings.TenantRequestsPerMinute == 0
                && (settings.AllowedEncryptionProfiles is null || settings.AllowedEncryptionProfiles.Length == 0)
                && settings.InboxCursorKey.Length == 0
                && settings.InboxCursorRetentionSeconds == 0;
        }

        if (!configuration.GetValue<bool>("Authentication:Oidc:Enabled")
            || string.IsNullOrWhiteSpace(settings.ConnectionString)
            || settings.MaximumPoolSize is < 1 or > 20
            || settings.RequestsPerMinute is < 1 or > 10000
            || settings.ActorRequestsPerMinute < 1 || settings.ActorRequestsPerMinute > settings.RequestsPerMinute
            || settings.TenantRequestsPerMinute < 1 || settings.TenantRequestsPerMinute > settings.RequestsPerMinute
            || settings.AllowedEncryptionProfiles is null
            || settings.InboxCursorRetentionSeconds is < 0 or > 86400
            || (settings.InboxCursorKey.Length != 0 && !InboxCursorCodec.TryDecodeKey(settings.InboxCursorKey, out _)))
        {
            return false;
        }

        try
        {
            var connection = new NpgsqlConnectionStringBuilder(settings.ConnectionString);
            if (!string.IsNullOrEmpty(connection.Options)) return false;
            _ = new EnvelopeValidationPolicy(settings.AllowedEncryptionProfiles);
            return true;
        }
        catch (Exception exception) when (exception is ArgumentException or FormatException)
        {
            return false;
        }
    }

    // Enforce global budget, HTTPS and actor budget before authorization and storage.
    public static async Task Transport(HttpContext context, RequestDelegate next)
    {
        if (context.GetEndpoint()?.Metadata.GetMetadata<Endpoint>() is null)
        {
            await next(context);
            return;
        }

        IdentityProblem.RequestId(context);
        context.Response.Headers.CacheControl = "no-store";
        var aborted = context.RequestAborted;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(aborted);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        context.RequestAborted = deadline.Token;
        try
        {
            var runtime = context.RequestServices.GetRequiredService<MessagingHttpRuntime>();
            using var global = runtime.Global.AttemptAcquire();
            if (!global.IsAcquired) { await IdentityProblem.Create(context, 429).ExecuteAsync(context); return; }
            if (!context.Request.IsHttps) { await IdentityProblem.Create(context, 400).ExecuteAsync(context); return; }
            var token = await ValidatedAccessToken.FromRequestAsync(context);
            using var actor = token is null ? null : runtime.Actors.AttemptAcquire(JsonSerializer.Serialize(new[] { token.Issuer, token.Subject }));
            if (actor is { IsAcquired: false }) { await IdentityProblem.Create(context, 429).ExecuteAsync(context); return; }
            await next(context);
        }
        catch (OperationCanceledException) when (aborted.IsCancellationRequested) { }
        catch (Exception)
        {
            // Never leak ciphertext, tokens, SQL or internal exception text to HTTP callers.
            context.RequestAborted = aborted;
            if (!context.Response.HasStarted) await IdentityProblem.Create(context, 503).ExecuteAsync(context);
        }
        finally
        {
            context.RequestAborted = aborted;
        }
    }

    public static void MapMessagingEndpoints(this WebApplication app)
    {
        if (!app.Services.GetRequiredService<IOptions<MessagingApiSettings>>().Value.Enabled) return;

        app.MapPost("/v1/messages", HandleSubmit)
            .WithMetadata(new Endpoint())
            .RequireAuthorization(SendScope)
            .DisableRateLimiting();

        app.MapGet("/v1/messages/{id}/status", HandleStatus)
            .WithMetadata(new Endpoint())
            .RequireAuthorization(StatusScope)
            .DisableRateLimiting();

        app.MapGet("/v1/directory/{address}", HandleDirectory)
            .WithMetadata(new Endpoint())
            .RequireAuthorization(DirectoryScope)
            .DisableRateLimiting();

        app.MapGet("/v1/inbox", HandleInbox)
            .WithMetadata(new Endpoint())
            .RequireAuthorization(InboxReadScope)
            .DisableRateLimiting();

        app.MapPost("/v1/deliveries/{id}/ack", HandleAck)
            .WithMetadata(new Endpoint())
            .RequireAuthorization(DeliveryAckScope)
            .DisableRateLimiting();
    }

    private static async Task<IResult> HandleSubmit(HttpContext context, MessagingHttpRuntime runtime)
    {
        if (!TrySelectTenant(context.Request, out var tenant)) return IdentityProblem.Create(context, 400);
        var idempotencyKey = IdentityHttp.IdempotencyKey(context.Request);
        if (idempotencyKey is null) return IdentityProblem.Create(context, 400);

        var authStatus = await runtime.Store.AuthorizeActionAsync(context.User, tenant, SendScope, context.RequestAborted);
        if (authStatus != 200) return IdentityProblem.Create(context, authStatus);

        // Only a current authorized member with a send grant can charge the tenant's budget or buffer 256 KiB.
        using var tenantLease = runtime.Tenants.AttemptAcquire(tenant);
        if (!tenantLease.IsAcquired) return IdentityProblem.Create(context, 429);

        var (bytes, bodyError) = await ReadBoundedJsonBodyAsync(
            context.Request, EnvelopeValidationPolicy.ContractMaximumBodyBytes, context.RequestAborted);
        if (bodyError != 0) return IdentityProblem.Create(context, bodyError);

        var outcome = await runtime.Store.SubmitAsync(context.User, tenant, idempotencyKey, bytes, runtime.Policy, context.RequestAborted);
        if (outcome.StatusCode != 202 || outcome.Accepted is null)
            return IdentityProblem.Create(context, outcome.StatusCode);

        var accepted = outcome.Accepted;
        context.Response.Headers.Location = $"/v1/messages/{accepted.EnvelopeId:D}/status?tenant_id={tenant:D}";
        return Results.Json(new
        {
            envelope_id = accepted.EnvelopeId.ToString("D"),
            state = accepted.State,
            accepted_at = FormatUtc(accepted.AcceptedAt)
        }, statusCode: 202);
    }

    private static async Task<IResult> HandleStatus(HttpContext context, MessagingHttpRuntime runtime)
    {
        if (!TrySelectTenant(context.Request, out var tenant)) return IdentityProblem.Create(context, 400);
        if (!context.Request.RouteValues.TryGetValue("id", out var routeId)
            || !IdentityHttp.CanonicalId(routeId as string, out var envelopeId)
            || envelopeId == Guid.Empty)
        {
            return IdentityProblem.Create(context, 400);
        }

        var authStatus = await runtime.Store.AuthorizeActionAsync(context.User, tenant, StatusScope, context.RequestAborted);
        if (authStatus != 200) return IdentityProblem.Create(context, authStatus);

        using var tenantLease = runtime.Tenants.AttemptAcquire(tenant);
        if (!tenantLease.IsAcquired) return IdentityProblem.Create(context, 429);

        var outcome = await runtime.Store.ReadStatusAsync(context.User, tenant, envelopeId, context.RequestAborted);
        if (outcome.StatusCode != 200 || outcome.Status is null)
            return IdentityProblem.Create(context, outcome.StatusCode);

        var status = outcome.Status;
        return Results.Json(new
        {
            envelope_id = status.EnvelopeId.ToString("D"),
            state = FormatState(status.State),
            state_version = status.StateVersion,
            accepted_at = FormatUtc(status.AcceptedAt),
            updated_at = FormatUtc(status.UpdatedAt),
            delivered = status.Delivered,
            reason = FormatReason(status.Reason)
        });
    }

    private static async Task<IResult> HandleDirectory(HttpContext context, MessagingHttpRuntime runtime)
    {
        if (!TrySelectTenant(context.Request, out var tenant)) return IdentityProblem.Create(context, 400);
        if (!context.Request.RouteValues.TryGetValue("address", out var routeAddress)
            || routeAddress is not string address
            || !EnvelopeValidationPolicy.IsValidNormalizedAddress(address))
        {
            return IdentityProblem.Create(context, 400);
        }

        var authStatus = await runtime.Store.AuthorizeActionAsync(context.User, tenant, DirectoryScope, context.RequestAborted);
        if (authStatus != 200) return IdentityProblem.Create(context, authStatus);

        using var tenantLease = runtime.Tenants.AttemptAcquire(tenant);
        if (!tenantLease.IsAcquired) return IdentityProblem.Create(context, 429);

        var outcome = await runtime.Store.ResolveDirectoryAsync(context.User, tenant, address, runtime.Policy, context.RequestAborted);
        if (outcome.StatusCode != 200 || outcome.Entry is null)
            return IdentityProblem.Create(context, outcome.StatusCode);

        var entry = outcome.Entry;
        return Results.Json(new
        {
            address = entry.Address,
            tenant_id = entry.TenantId.ToString("D"),
            user_id = entry.UserId.ToString("D"),
            postman_id = entry.PostmanId.ToString("D"),
            device_id = entry.DeviceId.ToString("D"),
            key_id = entry.KeyId.ToString("D"),
            identity_version = entry.IdentityVersion,
            encryption_profile = entry.EncryptionProfile,
            public_key_package = entry.PublicKeyPackage
        });
    }

    private static async Task<IResult> HandleInbox(HttpContext context, MessagingHttpRuntime runtime)
    {
        if (!TryParseInboxQuery(context.Request, out var tenant, out var limit, out var cursor))
            return IdentityProblem.Create(context, 400);

        var authStatus = await runtime.Store.AuthorizeActionAsync(context.User, tenant, InboxReadScope, context.RequestAborted);
        if (authStatus != 200) return IdentityProblem.Create(context, authStatus);

        using var tenantLease = runtime.Tenants.AttemptAcquire(tenant);
        if (!tenantLease.IsAcquired) return IdentityProblem.Create(context, 429);

        var outcome = await runtime.Store.ReadInboxAsync(
            context.User, tenant, limit, cursor, runtime.CursorKey, runtime.CursorRetention, context.RequestAborted);
        if (outcome.StatusCode != 200 || outcome.Page is null)
            return IdentityProblem.Create(context, outcome.StatusCode);

        return Results.Json(new
        {
            items = outcome.Page.Items.Select(item => new
            {
                delivery_id = item.DeliveryId.ToString("D"),
                recipient_device_id = item.RecipientDeviceId.ToString("D"),
                recipient_key_id = item.RecipientKeyId.ToString("D"),
                state = FormatState(item.State),
                state_version = item.StateVersion,
                envelope = new
                {
                    envelope_id = item.Envelope.EnvelopeId.ToString("D"),
                    sender = new
                    {
                        tenant_id = item.Envelope.Sender.TenantId.ToString("D"),
                        user_id = item.Envelope.Sender.UserId.ToString("D"),
                        postman_id = item.Envelope.Sender.PostmanId.ToString("D"),
                        device_id = item.Envelope.Sender.DeviceId.ToString("D"),
                        key_id = item.Envelope.Sender.KeyId.ToString("D")
                    },
                    submission = new
                    {
                        version = item.Envelope.Version,
                        client_message_id = item.Envelope.ClientMessageId.ToString("D"),
                        conversation_id = item.Envelope.ConversationId.ToString("D"),
                        recipient = new
                        {
                            address = item.Envelope.Recipient.NormalizedAddress,
                            expected_device_id = item.Envelope.Recipient.ExpectedDeviceId.ToString("D"),
                            expected_key_id = item.Envelope.Recipient.ExpectedKeyId.ToString("D")
                        },
                        created_at = FormatUtc(item.Envelope.ClientCreatedAt),
                        expires_at = FormatUtc(item.Envelope.ExpiresAt),
                        payload = new
                        {
                            content_type = item.Envelope.ContentType,
                            encryption_profile = item.Envelope.EncryptionProfile,
                            ciphertext = item.Envelope.CiphertextBase64Url
                        }
                    },
                    accepted_at = FormatUtc(item.Envelope.AcceptedAt)
                }
            }).ToArray(),
            next_cursor = outcome.Page.NextCursor
        });
    }

    private static async Task<IResult> HandleAck(HttpContext context, MessagingHttpRuntime runtime)
    {
        if (!TrySelectTenant(context.Request, out var tenant)) return IdentityProblem.Create(context, 400);
        if (!context.Request.RouteValues.TryGetValue("id", out var routeId)
            || !IdentityHttp.CanonicalId(routeId as string, out var deliveryId)
            || deliveryId == Guid.Empty)
        {
            return IdentityProblem.Create(context, 400);
        }

        var authStatus = await runtime.Store.AuthorizeActionAsync(context.User, tenant, DeliveryAckScope, context.RequestAborted);
        if (authStatus != 200) return IdentityProblem.Create(context, authStatus);

        using var tenantLease = runtime.Tenants.AttemptAcquire(tenant);
        if (!tenantLease.IsAcquired) return IdentityProblem.Create(context, 429);

        var (bytes, bodyError) = await ReadBoundedJsonBodyAsync(
            context.Request, DeviceAckParser.MaximumBodyBytes, context.RequestAborted);
        if (bodyError != 0) return IdentityProblem.Create(context, bodyError);

        if (!DeviceAckParser.TryParse(bytes, out var ackRequest) || ackRequest is null)
            return IdentityProblem.Create(context, 400);

        var outcome = await runtime.Store.AcknowledgeDeliveryAsync(
            context.User, tenant, deliveryId, ackRequest.DeviceId, ackRequest.ReceiptKind, context.RequestAborted);
        if (outcome.StatusCode != 200 || outcome.Receipt is null)
            return IdentityProblem.Create(context, outcome.StatusCode);

        var receipt = outcome.Receipt;
        return Results.Json(new
        {
            receipt_id = receipt.ReceiptId.ToString("D"),
            delivery_id = receipt.DeliveryId.ToString("D"),
            device_id = receipt.DeviceId.ToString("D"),
            receipt_kind = receipt.ReceiptKind,
            received_at = FormatUtc(receipt.ReceivedAt)
        });
    }

    private static bool TryParseInboxQuery(HttpRequest request, out Guid tenant, out int limit, out string? cursor)
    {
        tenant = Guid.Empty;
        limit = 50;
        cursor = null;
        var hasTenant = false;
        var hasLimit = false;
        var hasCursor = false;

        foreach (var entry in request.Query)
        {
            if (entry.Value.Count != 1) return false;
            var raw = entry.Value[0];
            if (raw is null) return false;

            switch (entry.Key)
            {
                case "tenant_id":
                    if (hasTenant || !IdentityHttp.CanonicalId(raw, out tenant) || tenant == Guid.Empty) return false;
                    hasTenant = true;
                    break;
                case "limit":
                    if (hasLimit || !TryParseCanonicalLimit(raw, out limit)) return false;
                    hasLimit = true;
                    break;
                case "cursor":
                    if (hasCursor || raw.Length is < 1 or > InboxCursorCodec.MaximumTokenLength) return false;
                    cursor = raw;
                    hasCursor = true;
                    break;
                default:
                    return false;
            }
        }

        return hasTenant;
    }

    private static bool TryParseCanonicalLimit(string raw, out int limit)
    {
        limit = 0;
        if (raw.Length is < 1 or > 3 || raw[0] == '0') return false;
        foreach (var ch in raw)
            if (ch is < '0' or > '9') return false;
        return int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out limit)
            && limit is >= 1 and <= 100;
    }

    private static bool TrySelectTenant(HttpRequest request, out Guid tenant)
    {
        var selection = request.Query["tenant_id"];
        if (request.Query.Count != 1 || selection.Count != 1 || !IdentityHttp.CanonicalId(selection[0], out tenant) || tenant == Guid.Empty)
        {
            tenant = Guid.Empty;
            return false;
        }
        return true;
    }

    private static async Task<(byte[] Bytes, int Error)> ReadBoundedJsonBodyAsync(
        HttpRequest request,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        if (request.Headers.ContentEncoding.Count != 0
            || !MediaTypeHeaderValue.TryParse(request.ContentType, out var media)
            || !media.MediaType.Equals("application/json", StringComparison.OrdinalIgnoreCase))
        {
            return ([], 415);
        }

        var charsets = media.Parameters.Where(p => p.Name.Equals("charset", StringComparison.OrdinalIgnoreCase)).ToArray();
        if (charsets.Length > 1 || (charsets.Length == 1 && !HeaderUtilities.RemoveQuotes(charsets[0].Value).Equals("utf-8", StringComparison.OrdinalIgnoreCase)))
            return ([], 415);

        if (request.ContentLength > maxBytes) return ([], 413);

        using var stream = new MemoryStream();
        var chunk = new byte[4096];
        while (true)
        {
            var read = await request.Body.ReadAsync(chunk, cancellationToken);
            if (read == 0) break;
            if (stream.Length + read > maxBytes) return ([], 413);
            await stream.WriteAsync(chunk.AsMemory(0, read), cancellationToken);
        }
        return (stream.ToArray(), 0);
    }

    private static string FormatUtc(DateTimeOffset value) =>
        value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture);

    private static string FormatState(DeliveryState state) => state switch
    {
        DeliveryState.Accepted => "ACCEPTED",
        DeliveryState.Queued => "QUEUED",
        DeliveryState.InboxStored => "INBOX_STORED",
        DeliveryState.DeviceAcked => "DEVICE_ACKED",
        DeliveryState.Expired => "EXPIRED",
        DeliveryState.Failed => "FAILED",
        _ => throw new ArgumentOutOfRangeException(nameof(state))
    };

    private static string FormatReason(DeliveryFailureReason reason) => reason switch
    {
        DeliveryFailureReason.None => "none",
        DeliveryFailureReason.Expired => "expired",
        DeliveryFailureReason.PolicyDenied => "policy_denied",
        DeliveryFailureReason.IdentityChanged => "identity_changed",
        DeliveryFailureReason.RetryExhausted => "retry_exhausted",
        DeliveryFailureReason.RoutingUnavailable => "routing_unavailable",
        _ => throw new ArgumentOutOfRangeException(nameof(reason))
    };
}

internal sealed class MessagingHttpRuntime : IDisposable, IAsyncDisposable
{
    private const int DefaultCursorRetentionSeconds = 900;
    internal MessagingApiSettings Settings { get; }
    internal EnvelopeValidationPolicy Policy { get; }
    internal MessagingStore Store { get; }
    internal ReadOnlyMemory<byte> CursorKey => _cursorKey;
    internal TimeSpan CursorRetention { get; }
    internal FixedWindowRateLimiter Global { get; }
    internal PartitionedRateLimiter<string> Actors { get; }
    internal PartitionedRateLimiter<Guid> Tenants { get; }
    private readonly byte[] _cursorKey;
    private readonly NpgsqlDataSource _database;
    private int _disposed;

    public MessagingHttpRuntime(IOptions<MessagingApiSettings> configured)
    {
        Settings = configured.Value;
        if (!Settings.Enabled) throw new InvalidOperationException("Messaging API is disabled.");
        Policy = new EnvelopeValidationPolicy(Settings.AllowedEncryptionProfiles);
        if (Settings.InboxCursorKey.Length == 0)
            _cursorKey = RandomNumberGenerator.GetBytes(InboxCursorCodec.KeySizeBytes);
        else if (!InboxCursorCodec.TryDecodeKey(Settings.InboxCursorKey, out _cursorKey))
            throw new InvalidOperationException("Invalid inbox cursor key.");
        CursorRetention = TimeSpan.FromSeconds(
            Settings.InboxCursorRetentionSeconds == 0 ? DefaultCursorRetentionSeconds : Settings.InboxCursorRetentionSeconds);
        _database = MessagingDatabase.Pool(Settings.ConnectionString, Settings.MaximumPoolSize);
        Store = new MessagingStore(_database);
        Global = new(Window(Settings.RequestsPerMinute));
        Actors = PartitionedRateLimiter.Create<string, string>(actor =>
            RateLimitPartition.GetFixedWindowLimiter(actor, _ => Window(Settings.ActorRequestsPerMinute)));
        Tenants = PartitionedRateLimiter.Create<Guid, Guid>(tenant =>
            RateLimitPartition.GetFixedWindowLimiter(tenant, _ => Window(Settings.TenantRequestsPerMinute)));
    }

    private static FixedWindowRateLimiterOptions Window(int count) => new()
    {
        PermitLimit = count,
        Window = TimeSpan.FromMinutes(1),
        QueueLimit = 0,
        AutoReplenishment = true
    };

    private void DisposeBudgets()
    {
        Global.Dispose();
        Actors.Dispose();
        Tenants.Dispose();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            CryptographicOperations.ZeroMemory(_cursorKey);
            _database.Dispose();
            DisposeBudgets();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            CryptographicOperations.ZeroMemory(_cursorKey);
            await _database.DisposeAsync();
            DisposeBudgets();
        }
    }
}
