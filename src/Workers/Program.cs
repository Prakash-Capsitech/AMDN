using Microsoft.Extensions.Hosting;

namespace AMDN.Workers;

// Separate delivery and outbox worker host. DeliveryWorkers is disabled by default;
// explicit configuration is required to connect to PostgreSQL and NATS JetStream.
public partial class WorkersProgram
{
    public static async Task Main(string[] args)
    {
        var builder = Host.CreateApplicationBuilder(args);
        DeliveryWorkerHost.Configure(builder);
        using var host = builder.Build();
        await host.RunAsync();
    }
}
