using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NATS.Client.JetStream;
using Npgsql;

namespace AMDN.Workers;

// Consumes ciphertext-free JetStream routing jobs and commits recipient inbox_deliveries
// atomically before acknowledging the broker message. Broker ACK never produces DEVICE_ACKED.
public sealed class InboxDeliveryProcessor(DeliveryWorkerRuntime runtime)
{
    public async Task<string> ProcessMessageAsync(INatsJSMsg<byte[]> message, CancellationToken cancellationToken = default)
    {
        var data = message.Data;
        if (data is null || !DeliveryBrokerJob.TryParse(data, out var job) || job is null)
        {
            await message.AckTerminateAsync(cancellationToken: cancellationToken);
            return "malformed";
        }

        try
        {
            var result = await runtime.Store.DeliverToInboxAsync(
                job.EventId,
                job.SenderTenantId,
                job.EnvelopeId,
                job.RecipientTenantId,
                job.RecipientUserId,
                job.RecipientDeviceId,
                job.RecipientKeyId,
                cancellationToken);

            await message.AckAsync(cancellationToken: cancellationToken);
            return result.Outcome;
        }
        catch (Exception exception) when (exception is NpgsqlException or TimeoutException)
        {
            var delivered = message.Metadata?.NumDelivered ?? 1;
            if (delivered >= (ulong)runtime.Settings.MaxDeliverAttempts)
            {
                try
                {
                    await runtime.Store.RecordDeliveryFailureAsync(
                        job.EventId, job.SenderTenantId, job.EnvelopeId, "retry_exhausted", cancellationToken);
                }
                catch (Exception) { /* Best-effort permanent failure record when database is unreachable. */ }
                await message.NakAsync(cancellationToken: cancellationToken);
                return "retry_exhausted";
            }

            await message.NakAsync(delay: TimeSpan.FromMilliseconds(200), cancellationToken: cancellationToken);
            return "retry_scheduled";
        }
    }
}

public sealed class InboxDeliveryWorker(
    DeliveryWorkerRuntime runtime,
    InboxDeliveryProcessor processor,
    ILogger<InboxDeliveryWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var consumer = await runtime.EnsureTopologyAsync(stoppingToken);
                await foreach (var message in consumer.ConsumeAsync<byte[]>(cancellationToken: stoppingToken))
                {
                    await processor.ProcessMessageAsync(message, stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                logger.LogWarning("Transient inbox delivery consumer error; reconnecting after poll interval.");
                try { await Task.Delay(TimeSpan.FromMilliseconds(runtime.Settings.PollIntervalMs), stoppingToken); }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            }
        }
    }
}
