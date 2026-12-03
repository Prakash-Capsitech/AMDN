using System.Text;
using AMDN.Messaging.Envelopes;
using AMDN.Workers;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Xunit;

namespace AMDN.Integration.Tests;

public sealed class DeliveryWorkerConfigurationTests
{
    [Theory]
    [InlineData("DeliveryWorkers:DatabaseConnectionString", "")]
    [InlineData("DeliveryWorkers:DatabaseConnectionString", "Host=127.0.0.1;Database=not-opened;Username=synthetic;Options=-c role=amdn_identity_owner")]
    [InlineData("DeliveryWorkers:MaximumPoolSize", "0")]
    [InlineData("DeliveryWorkers:MaximumPoolSize", "21")]
    [InlineData("DeliveryWorkers:NatsUrl", "")]
    [InlineData("DeliveryWorkers:NatsUrl", "http://127.0.0.1:4222")]
    [InlineData("DeliveryWorkers:NatsUrl", "nats://user:pass@127.0.0.1:4222")]
    [InlineData("DeliveryWorkers:NatsUrl", "nats://127.0.0.1:4222?token=leak")]
    [InlineData("DeliveryWorkers:NatsUrl", "nats://127.0.0.1:4222?")]
    [InlineData("DeliveryWorkers:NatsUrl", "nats://127.0.0.1:4222#frag")]
    [InlineData("DeliveryWorkers:NatsUrl", "nats://127.0.0.1:4222#")]
    [InlineData("DeliveryWorkers:NatsUrl", "nats://127.0.0.1:4222/extra")]
    [InlineData("DeliveryWorkers:NatsUrl", "nats://127.0.0.1:0")]
    [InlineData("DeliveryWorkers:NatsUrl", " nats://127.0.0.1:4222")]
    [InlineData("DeliveryWorkers:NatsUrl", "nats://127.0.0.1:4222\n")]
    [InlineData("DeliveryWorkers:NatsUrl", "nats://127.0.0.1:\t4222")]
    [InlineData("DeliveryWorkers:NatsAuthToken", "")]
    [InlineData("DeliveryWorkers:StreamName", "lowercase-invalid")]
    [InlineData("DeliveryWorkers:SubjectName", "amdn.delivery.*")]
    [InlineData("DeliveryWorkers:SubjectName", "amdn..delivery")]
    [InlineData("DeliveryWorkers:ConsumerName", "bad consumer")]
    [InlineData("DeliveryWorkers:BatchSize", "0")]
    [InlineData("DeliveryWorkers:BatchSize", "101")]
    [InlineData("DeliveryWorkers:PollIntervalMs", "49")]
    [InlineData("DeliveryWorkers:PollIntervalMs", "60001")]
    [InlineData("DeliveryWorkers:MaxDeliverAttempts", "0")]
    [InlineData("DeliveryWorkers:MaxDeliverAttempts", "21")]
    [InlineData("DeliveryWorkers:AckWaitSeconds", "0")]
    [InlineData("DeliveryWorkers:AckWaitSeconds", "301")]
    [InlineData("DeliveryWorkers:Enabled", "false")]
    public async Task InvalidOrInconsistentDeliveryWorkerSettingsFailStartup(string key, string value)
    {
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { EnvironmentName = "Testing" });
        builder.Logging.ClearProviders();
        builder.Configuration.AddInMemoryCollection(ValidConfig());
        builder.Configuration[key] = value;
        DeliveryWorkerHost.Configure(builder);

        using var host = builder.Build();
        var error = await Record.ExceptionAsync(() => host.StartAsync());
        Assert.NotNull(error);
        var errors = error is AggregateException aggregate ? aggregate.Flatten().InnerExceptions : [error];
        Assert.Contains(errors, failure => failure is OptionsValidationException options && options.OptionsType == typeof(DeliveryWorkerSettings));
    }

    [Fact]
    public async Task DefaultDisabledWorkerHostStartsWithoutBackgroundWorkersAndRejectsUnknownKeys()
    {
        var disabledBuilder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { EnvironmentName = "Testing" });
        disabledBuilder.Logging.ClearProviders();
        DeliveryWorkerHost.Configure(disabledBuilder);
        using (var host = disabledBuilder.Build())
        {
            await host.StartAsync();
            Assert.False(host.Services.GetRequiredService<IOptions<DeliveryWorkerSettings>>().Value.Enabled);
            Assert.Empty(host.Services.GetServices<IHostedService>());
            await host.StopAsync();
        }

        var unknownBuilder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { EnvironmentName = "Testing" });
        unknownBuilder.Logging.ClearProviders();
        var config = ValidConfig();
        config["DeliveryWorkers:UnknownSetting"] = "true";
        unknownBuilder.Configuration.AddInMemoryCollection(config);
        DeliveryWorkerHost.Configure(unknownBuilder);
        using var unknownHost = unknownBuilder.Build();
        Assert.NotNull(await Record.ExceptionAsync(() => unknownHost.StartAsync()));
    }

    [Fact]
    public void DeliveryBrokerJobStrictParserEnforcesExactCanonicalUuidSchema()
    {
        var job = new DeliveryBrokerJob(
            Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        var bytes = job.SerializeUtf8();

        Assert.True(DeliveryBrokerJob.TryParse(bytes, out var parsed));
        Assert.Equal(job, parsed);

        // Reject BOM, empty, oversized, malformed, duplicate key, unknown field, zero UUID, uppercase UUID.
        Assert.False(DeliveryBrokerJob.TryParse([], out _));
        Assert.False(DeliveryBrokerJob.TryParse(new byte[DeliveryBrokerJob.MaximumJsonBytes + 1], out _));
        var withBom = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(bytes).ToArray();
        Assert.False(DeliveryBrokerJob.TryParse(withBom, out _));

        var json = Encoding.UTF8.GetString(bytes);
        Assert.False(DeliveryBrokerJob.TryParse(Encoding.UTF8.GetBytes(json.Replace("}", ",\"extra\":\"1\"}")), out _));
        Assert.False(DeliveryBrokerJob.TryParse(Encoding.UTF8.GetBytes(json.Replace("{", "{\"event_id\":\"" + Guid.NewGuid().ToString("D") + "\",")), out _));
        Assert.False(DeliveryBrokerJob.TryParse(Encoding.UTF8.GetBytes(json.Replace(job.EventId.ToString("D"), Guid.Empty.ToString("D"))), out _));
        Assert.False(DeliveryBrokerJob.TryParse(Encoding.UTF8.GetBytes(json.Replace(job.EventId.ToString("D"), job.EventId.ToString("D").ToUpperInvariant())), out _));
        Assert.False(DeliveryBrokerJob.TryParse("{not-json"u8, out _));
    }

    [Theory]
    [InlineData("nats://127.0.0.1:4222")]
    [InlineData("nats://127.0.0.1:4222/")]
    [InlineData("nats://127.0.0.1")]
    [InlineData("tls://nats.internal:4222")]
    public void ValidNatsUrlFormsAreAccepted(string natsUrl)
    {
        var settings = CreateValidSettings();
        settings.NatsUrl = natsUrl;
        Assert.True(settings.IsValid());
    }

    [Fact]
    public void RetryDelayUsesBoundedExponentialBackoffFromPollIntervalCappedByAckWait()
    {
        Assert.Equal(TimeSpan.FromMilliseconds(100), InboxDeliveryProcessor.CalculateRetryDelay(0, 100, 5));
        Assert.Equal(TimeSpan.FromMilliseconds(100), InboxDeliveryProcessor.CalculateRetryDelay(1, 100, 5));
        Assert.Equal(TimeSpan.FromMilliseconds(200), InboxDeliveryProcessor.CalculateRetryDelay(2, 100, 5));
        Assert.Equal(TimeSpan.FromMilliseconds(400), InboxDeliveryProcessor.CalculateRetryDelay(3, 100, 5));
        Assert.Equal(TimeSpan.FromMilliseconds(800), InboxDeliveryProcessor.CalculateRetryDelay(4, 100, 5));
        Assert.Equal(TimeSpan.FromMilliseconds(1600), InboxDeliveryProcessor.CalculateRetryDelay(5, 100, 5));
        Assert.Equal(TimeSpan.FromMilliseconds(3200), InboxDeliveryProcessor.CalculateRetryDelay(6, 100, 5));
        Assert.Equal(TimeSpan.FromSeconds(5), InboxDeliveryProcessor.CalculateRetryDelay(7, 100, 5));
        Assert.Equal(TimeSpan.FromSeconds(5), InboxDeliveryProcessor.CalculateRetryDelay(ulong.MaxValue, 100, 5));
        Assert.Equal(TimeSpan.FromSeconds(2), InboxDeliveryProcessor.CalculateRetryDelay(1, 10000, 2));

        Assert.Throws<ArgumentOutOfRangeException>(() => InboxDeliveryProcessor.CalculateRetryDelay(1, 0, 5));
        Assert.Throws<ArgumentOutOfRangeException>(() => InboxDeliveryProcessor.CalculateRetryDelay(1, 100, 0));
    }

    [Fact]
    public async Task OutboxRelayWorkerExitsCleanlyWhenCancelledDuringTopologyRetryDelay()
    {
        var settings = CreateValidSettings();
        settings.PollIntervalMs = 30000;
        var runtime = new DeliveryWorkerRuntime(Options.Create(settings));
        await runtime.DisposeAsync();

        var retryDelayEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var logger = new SignalLogger<OutboxRelayWorker>(() => retryDelayEntered.TrySetResult());
        using var worker = new OutboxRelayWorker(runtime, new OutboxRelayProcessor(runtime), logger);

        await worker.StartAsync(CancellationToken.None);
        await retryDelayEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await worker.StopAsync(CancellationToken.None);

        Assert.NotNull(worker.ExecuteTask);
        Assert.Equal(TaskStatus.RanToCompletion, worker.ExecuteTask.Status);
    }

    [Fact]
    public async Task ExpirySweepWorkerIsRegisteredOnlyWhenEnabledAndExitsCleanlyOnCancel()
    {
        var enabledBuilder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { EnvironmentName = "Testing" });
        enabledBuilder.Logging.ClearProviders();
        enabledBuilder.Configuration.AddInMemoryCollection(ValidConfig());
        DeliveryWorkerHost.Configure(enabledBuilder);
        using (var enabledHost = enabledBuilder.Build())
        {
            var services = enabledHost.Services.GetServices<IHostedService>().Select(s => s.GetType()).ToArray();
            Assert.Contains(typeof(OutboxRelayWorker), services);
            Assert.Contains(typeof(InboxDeliveryWorker), services);
            Assert.Contains(typeof(ExpirySweepWorker), services);
        }

        var settings = CreateValidSettings();
        settings.PollIntervalMs = 30000;
        var runtime = new DeliveryWorkerRuntime(Options.Create(settings));
        await runtime.DisposeAsync();

        var retryDelayEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var logger = new SignalLogger<ExpirySweepWorker>(() => retryDelayEntered.TrySetResult());
        using var worker = new ExpirySweepWorker(runtime, new ExpirySweepProcessor(runtime), logger);

        await worker.StartAsync(CancellationToken.None);
        await retryDelayEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await worker.StopAsync(CancellationToken.None);

        Assert.NotNull(worker.ExecuteTask);
        Assert.Equal(TaskStatus.RanToCompletion, worker.ExecuteTask.Status);
    }

    [Fact]
    public void DeliveryReceiptProjectionEnforcesCanonicalFieldsAndUtcNormalization()
    {
        var receiptId = Guid.NewGuid();
        var deliveryId = Guid.NewGuid();
        var deviceId = Guid.NewGuid();
        var localTime = new DateTimeOffset(2026, 12, 3, 15, 30, 0, TimeSpan.FromHours(5.5));

        var receipt = new DeliveryReceiptProjection(receiptId, deliveryId, deviceId, DeliveryReceiptProjection.DeviceStoredKind, localTime);
        Assert.Equal(receiptId, receipt.ReceiptId);
        Assert.Equal(deliveryId, receipt.DeliveryId);
        Assert.Equal(deviceId, receipt.DeviceId);
        Assert.Equal("device_stored", receipt.ReceiptKind);
        Assert.Equal(TimeSpan.Zero, receipt.ReceivedAt.Offset);
        Assert.Equal(localTime.ToUniversalTime(), receipt.ReceivedAt);

        Assert.Throws<ArgumentException>(() => new DeliveryReceiptProjection(Guid.Empty, deliveryId, deviceId, "device_stored", localTime));
        Assert.Throws<ArgumentException>(() => new DeliveryReceiptProjection(receiptId, Guid.Empty, deviceId, "device_stored", localTime));
        Assert.Throws<ArgumentException>(() => new DeliveryReceiptProjection(receiptId, deliveryId, Guid.Empty, "device_stored", localTime));
        Assert.Throws<ArgumentException>(() => new DeliveryReceiptProjection(receiptId, deliveryId, deviceId, "read", localTime));
        Assert.Throws<ArgumentException>(() => new DeliveryReceiptProjection(receiptId, deliveryId, deviceId, "DEVICE_STORED", localTime));
    }

    private sealed class SignalLogger<T>(Action onLog) : ILogger<T>
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) => onLog();
    }

    private static DeliveryWorkerSettings CreateValidSettings() => new()
    {
        Enabled = true,
        DatabaseConnectionString = "Host=127.0.0.1;Database=not-opened;Username=synthetic",
        MaximumPoolSize = 2,
        NatsUrl = "nats://127.0.0.1:4222",
        NatsAuthToken = "synthetic-token",
        StreamName = "AMDN_DELIVERY",
        SubjectName = "amdn.delivery.events",
        ConsumerName = "delivery_worker",
        BatchSize = 20,
        PollIntervalMs = 100,
        MaxDeliverAttempts = 5,
        AckWaitSeconds = 5
    };

    private static Dictionary<string, string?> ValidConfig() => new()
    {
        ["DeliveryWorkers:Enabled"] = "true",
        ["DeliveryWorkers:DatabaseConnectionString"] = "Host=127.0.0.1;Database=not-opened;Username=synthetic",
        ["DeliveryWorkers:MaximumPoolSize"] = "2",
        ["DeliveryWorkers:NatsUrl"] = "nats://127.0.0.1:4222",
        ["DeliveryWorkers:NatsAuthToken"] = "synthetic-token",
        ["DeliveryWorkers:StreamName"] = "AMDN_DELIVERY",
        ["DeliveryWorkers:SubjectName"] = "amdn.delivery.events",
        ["DeliveryWorkers:ConsumerName"] = "delivery_worker",
        ["DeliveryWorkers:BatchSize"] = "20",
        ["DeliveryWorkers:PollIntervalMs"] = "100",
        ["DeliveryWorkers:MaxDeliverAttempts"] = "5",
        ["DeliveryWorkers:AckWaitSeconds"] = "5"
    };
}
