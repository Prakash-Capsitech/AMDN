using AMDN.Infrastructure.Messaging;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AMDN.Workers;

// Sweeps due non-terminal deliveries and envelopes to EXPIRED under post-lock server-time rules.
// Uses inbox_deliveries -> envelopes lock ordering matching acknowledge_delivery to remain deadlock-free,
// and never modifies committed DEVICE_ACKED or FAILED states.
public sealed class ExpirySweepProcessor(DeliveryWorkerRuntime runtime)
{
    public Task<ExpirySweepResult> SweepBatchAsync(CancellationToken cancellationToken = default) =>
        runtime.Store.ExpireDueDeliveriesAsync(runtime.Settings.BatchSize, cancellationToken);
}

public sealed class ExpirySweepWorker(
    DeliveryWorkerRuntime runtime,
    ExpirySweepProcessor processor,
    ILogger<ExpirySweepWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var swept = await processor.SweepBatchAsync(stoppingToken);
                if (swept.TotalExpired < runtime.Settings.BatchSize)
                    await Task.Delay(TimeSpan.FromMilliseconds(runtime.Settings.PollIntervalMs), stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                // Never log raw payloads, tokens, or connection details.
                logger.LogWarning("Transient expiry sweep cycle error; retrying after poll interval.");
                try { await Task.Delay(TimeSpan.FromMilliseconds(runtime.Settings.PollIntervalMs), stoppingToken); }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            }
        }
    }
}
