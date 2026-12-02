using AMDN.Gateway;
using AMDN.Identity.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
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
