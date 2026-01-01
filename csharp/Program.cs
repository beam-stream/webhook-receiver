using System.Text.Json;
using WebhookReceiver;

// The signing secret comes from the environment and is never logged.
string? secret = Environment.GetEnvironmentVariable("BEAM_WEBHOOK_SECRET");
if (string.IsNullOrEmpty(secret))
{
    Console.Error.WriteLine("Set BEAM_WEBHOOK_SECRET.");
    return 1;
}
string host = Environment.GetEnvironmentVariable("HOST") ?? "127.0.0.1";
string port = Environment.GetEnvironmentVariable("PORT") ?? "8080";

// Your work goes here. BEAM waits 10 seconds for the answer, so hand anything slow to a queue.
Task Handle(JsonElement evt)
{
    Console.WriteLine($"Received {evt.GetProperty("type").GetString()}");
    return Task.CompletedTask;
}

var app = Server.Build(new Receiver(secret, Handle), $"http://{host}:{port}", Server.RequestTimeout);
Console.WriteLine($"Listening on {host}:{port}");
await app.RunAsync();
return 0;
