using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NATS.Client.JetStream;
using NATS.Net;

namespace AMDN.Workers;

// Relays pending ciphertext-free outbox rows to NATS JetStream and marks them published only after PubAck.
public sealed class OutboxRelayProcessor(DeliveryWorkerRuntime runtime)
{
    public async Task<int> RelayBatchAsync(CancellationToken cancellationToken = default)
    {
        var pending = await runtime.Store.ClaimPendingOutboxAsync(runtime.Settings.BatchSize, cancellationToken);
        if (pending.Count == 0) return 0;

        var js = runtime.Broker.CreateJetStreamContext();
        var relayed = 0;
        foreach (var item in pending)
        {
            var job = DeliveryBrokerJob.FromOutbox(item);
            var ack = await js.PublishAsync(
                runtime.Settings.SubjectName,
                job.SerializeUtf8(),
                opts: new NatsJSPubOpts { MsgId = job.EventId.ToString("D") },
                cancellationToken: cancellationToken);
            ack.EnsureSuccess();

            await runtime.Store.MarkOutboxPublishedAsync(job.EventId, cancellationToken);
            relayed++;
        }
        return relayed;
    }
}

public sealed class OutboxRelayWorker(
    DeliveryWorkerRuntime runtime,
    OutboxRelayProcessor processor,
    ILogger<OutboxRelayWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await runtime.EnsureTopologyAsync(stoppingToken);
                break;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                logger.LogWarning("Outbox relay waiting for broker topology initialization.");
                try { await Task.Delay(TimeSpan.FromMilliseconds(runtime.Settings.PollIntervalMs), stoppingToken); }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            }
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var relayed = await processor.RelayBatchAsync(stoppingToken);
                if (relayed < runtime.Settings.BatchSize)
                    await Task.Delay(TimeSpan.FromMilliseconds(runtime.Settings.PollIntervalMs), stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                // Never log raw payloads, tokens, or connection details.
                logger.LogWarning("Transient outbox relay cycle error; retrying after poll interval.");
                try { await Task.Delay(TimeSpan.FromMilliseconds(runtime.Settings.PollIntervalMs), stoppingToken); }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            }
        }
    }
}
