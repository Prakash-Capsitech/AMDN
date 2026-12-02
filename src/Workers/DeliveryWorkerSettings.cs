using System.Text.RegularExpressions;
using Npgsql;

namespace AMDN.Workers;

public sealed partial class DeliveryWorkerSettings
{
    public const string Section = "DeliveryWorkers";

    public bool Enabled { get; set; }
    public string DatabaseConnectionString { get; set; } = "";
    public int MaximumPoolSize { get; set; }
    public string NatsUrl { get; set; } = "";
    public string NatsAuthToken { get; set; } = "";
    public string StreamName { get; set; } = "";
    public string SubjectName { get; set; } = "";
    public string ConsumerName { get; set; } = "";
    public int BatchSize { get; set; }
    public int PollIntervalMs { get; set; }
    public int MaxDeliverAttempts { get; set; }
    public int AckWaitSeconds { get; set; }

    [GeneratedRegex("\\A[A-Z0-9_-]{1,64}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex StreamPattern();

    [GeneratedRegex("\\A[a-zA-Z0-9]([a-zA-Z0-9._-]{0,126}[a-zA-Z0-9])?\\z", RegexOptions.CultureInvariant)]
    private static partial Regex SubjectPattern();

    [GeneratedRegex("\\A[a-zA-Z0-9_-]{1,64}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex ConsumerPattern();

    public bool IsValid()
    {
        if (!Enabled)
        {
            return DatabaseConnectionString.Length == 0
                && MaximumPoolSize == 0
                && NatsUrl.Length == 0
                && NatsAuthToken.Length == 0
                && StreamName.Length == 0
                && SubjectName.Length == 0
                && ConsumerName.Length == 0
                && BatchSize == 0
                && PollIntervalMs == 0
                && MaxDeliverAttempts == 0
                && AckWaitSeconds == 0;
        }

        if (string.IsNullOrWhiteSpace(DatabaseConnectionString)
            || MaximumPoolSize is < 1 or > 20
            || string.IsNullOrWhiteSpace(NatsUrl)
            || NatsUrl.Any(c => char.IsControl(c) || char.IsWhiteSpace(c))
            || string.IsNullOrWhiteSpace(NatsAuthToken)
            || NatsAuthToken.Any(char.IsControl)
            || !StreamPattern().IsMatch(StreamName)
            || !SubjectPattern().IsMatch(SubjectName)
            || SubjectName.Contains("..", StringComparison.Ordinal)
            || !ConsumerPattern().IsMatch(ConsumerName)
            || BatchSize is < 1 or > 100
            || PollIntervalMs is < 50 or > 60000
            || MaxDeliverAttempts is < 1 or > 20
            || AckWaitSeconds is < 1 or > 300)
        {
            return false;
        }

        if (!Uri.TryCreate(NatsUrl, UriKind.Absolute, out var uri)
            || (uri.Scheme != "nats" && uri.Scheme != "tls")
            || uri.UserInfo.Length != 0
            || uri.AbsolutePath is not ("" or "/")
            || NatsUrl.IndexOfAny(['?', '#']) >= 0
            || uri.Port == 0
            || string.IsNullOrWhiteSpace(uri.Host))
        {
            return false;
        }

        try
        {
            var connection = new NpgsqlConnectionStringBuilder(DatabaseConnectionString);
            return string.IsNullOrEmpty(connection.Options);
        }
        catch (Exception exception) when (exception is ArgumentException or FormatException)
        {
            return false;
        }
    }
}
