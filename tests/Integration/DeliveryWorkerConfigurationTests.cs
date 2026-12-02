using System.Text;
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
