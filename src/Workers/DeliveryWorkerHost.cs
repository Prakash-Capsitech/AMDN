using AMDN.Infrastructure.Messaging;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NATS.Client.Core;
using NATS.Client.JetStream;
using NATS.Client.JetStream.Models;
using NATS.Net;
using Npgsql;

namespace AMDN.Workers;

public static class DeliveryWorkerHost
{
    public static void Configure(HostApplicationBuilder builder)
    {
        builder.Services.AddOptions<DeliveryWorkerSettings>()
            .Bind(builder.Configuration.GetSection(DeliveryWorkerSettings.Section),
                options => options.ErrorOnUnknownConfiguration = true)
            .Validate(settings => settings.IsValid(),
                "DeliveryWorkers requires valid execute-only database settings, authenticated NATS URL/token, stream/subject/consumer names and bounded retry/poll budgets; omit all settings to disable.")
            .ValidateOnStart();

        var enabled = builder.Configuration.GetSection(DeliveryWorkerSettings.Section).GetValue<bool>("Enabled");
        if (!enabled) return;

        builder.Services.AddSingleton<DeliveryWorkerRuntime>();
        builder.Services.AddSingleton<OutboxRelayProcessor>();
        builder.Services.AddSingleton<InboxDeliveryProcessor>();
        builder.Services.AddSingleton<ExpirySweepProcessor>();
        builder.Services.AddHostedService<OutboxRelayWorker>();
        builder.Services.AddHostedService<InboxDeliveryWorker>();
        builder.Services.AddHostedService<ExpirySweepWorker>();
    }
}

public sealed class DeliveryWorkerRuntime : IDisposable, IAsyncDisposable
{
    private readonly NpgsqlDataSource _database;
    private readonly SemaphoreSlim _topologyLock = new(1, 1);
    private int _disposed;

    public DeliveryWorkerSettings Settings { get; }
    public DeliveryStore Store { get; }
    public NatsClient Broker { get; }

    public DeliveryWorkerRuntime(IOptions<DeliveryWorkerSettings> configured)
    {
        Settings = configured.Value;
        if (!Settings.Enabled) throw new InvalidOperationException("Delivery workers are disabled.");
        _database = DeliveryDatabase.Pool(Settings.DatabaseConnectionString, Settings.MaximumPoolSize);
        Store = new DeliveryStore(_database);
        Broker = new NatsClient(new NatsOpts
        {
            Url = Settings.NatsUrl,
            AuthOpts = new NatsAuthOpts { Token = Settings.NatsAuthToken },
            ConnectTimeout = TimeSpan.FromSeconds(5),
            RequestTimeout = TimeSpan.FromSeconds(5)
        });
    }

    public async Task<INatsJSConsumer> EnsureTopologyAsync(CancellationToken cancellationToken)
    {
        await _topologyLock.WaitAsync(cancellationToken);
        try
        {
            var js = Broker.CreateJetStreamContext();
            await js.CreateOrUpdateStreamAsync(new StreamConfig(Settings.StreamName, [Settings.SubjectName])
            {
                Storage = StreamConfigStorage.File,
                MaxBytes = 16 * 1024 * 1024,
                NumReplicas = 1
            }, cancellationToken);

            return await js.CreateOrUpdateConsumerAsync(Settings.StreamName, new ConsumerConfig(Settings.ConsumerName)
            {
                AckPolicy = ConsumerConfigAckPolicy.Explicit,
                AckWait = TimeSpan.FromSeconds(Settings.AckWaitSeconds),
                MaxDeliver = Settings.MaxDeliverAttempts,
                MaxAckPending = Settings.BatchSize,
                FilterSubject = Settings.SubjectName
            }, cancellationToken);
        }
        finally
        {
            _topologyLock.Release();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _topologyLock.Dispose();
            Broker.DisposeAsync().AsTask().GetAwaiter().GetResult();
            _database.Dispose();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _topologyLock.Dispose();
            await Broker.DisposeAsync();
            await _database.DisposeAsync();
        }
    }
}
