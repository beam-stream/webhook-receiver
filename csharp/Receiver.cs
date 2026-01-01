using System.Text.Json;

namespace WebhookReceiver;

// Answers BEAM's deliveries. handle does your work; an exception answers 500, so BEAM retries.
public sealed class Receiver(string secret, Func<JsonElement, Task> handle)
{
    public const int MaxBodyBytes = 64 * 1024;
    private readonly string secret =
        string.IsNullOrEmpty(secret) ? throw new ArgumentException("Set BEAM_WEBHOOK_SECRET.")
        : IsSigningSecret(secret) ? secret
        : throw new ArgumentException("BEAM_WEBHOOK_SECRET is not a signing secret.");
    private readonly SeenIds seen = new();
    public Func<long> Now { get; init; } = () => DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    public async Task<int> Receive(HttpRequest request, CancellationToken deadline)
    {
        if (request.Method != "POST") return 405;
        if (request.ContentLength > MaxBodyBytes) return 413;
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[8192];
        for (int n; (n = await request.Body.ReadAsync(chunk, deadline)) > 0;)
        {
            if (buffer.Length + n > MaxBodyBytes) return 413;
            buffer.Write(chunk, 0, n);
        }
        byte[] rawBody = buffer.ToArray();
        string id = request.Headers["webhook-id"].ToString();
        string timestamp = request.Headers["webhook-timestamp"].ToString();
        string header = request.Headers["webhook-signature"].ToString();
        if (id == "" || !BeamWebhooks.isFresh(timestamp, Now()) ||
            !BeamWebhooks.verifySignature(secret, id, timestamp, rawBody, header))
            return 401;
        JsonElement evt;
        try { evt = JsonDocument.Parse(rawBody).RootElement; }
        catch (JsonException) { return 400; }
        // A retry keeps its webhook-id. Mark the id first, so a copy arriving meanwhile is not handled twice.
        if (!seen.Mark(id)) return 204;
        try { await handle(evt); }
        catch (Exception)
        {
            seen.Forget(id);
            return 500;
        }
        return 204;
    }

    private static bool IsSigningSecret(string secret) =>
        secret.StartsWith("beam_whsec_", StringComparison.Ordinal) &&
        Convert.TryFromBase64String(secret["beam_whsec_".Length..], new byte[secret.Length], out int length) &&
        length > 0;
}
