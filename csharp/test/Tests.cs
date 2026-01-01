using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using WebhookReceiver;

// A test runner with no test package: it prints `pass <n>` and exits non-zero when a test fails.
// The test vector sits at the repository root, above wherever `dotnet run` starts.
string dir = Directory.GetCurrentDirectory();
while (!File.Exists(Path.Combine(dir, "vector.json"))) dir = Path.GetDirectoryName(dir)!;
var vector = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "vector.json"))).RootElement;
string secret = vector.GetProperty("secret").GetString()!;
string id = vector.GetProperty("id").GetString()!;
long timestamp = vector.GetProperty("timestamp").GetInt64();
string body = vector.GetProperty("body").GetString()!;
var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };

Dictionary<string, string> SignedFor(string eventId, string raw)
{
    byte[] key = Convert.FromBase64String(secret["beam_whsec_".Length..]);
    byte[] mac = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes($"{eventId}.{timestamp}.{raw}"));
    return new()
    {
        ["webhook-id"] = eventId,
        ["webhook-timestamp"] = timestamp.ToString(),
        ["webhook-signature"] = "v1," + Convert.ToBase64String(mac),
    };
}

// Starts a receiver on a free port. A null handle counts the events it is given in handled[0].
async Task<(WebApplication App, string Url, int[] Handled)> Serve(
    long now, Func<JsonElement, Task>? handle = null, TimeSpan? timeout = null)
{
    int[] handled = [0];
    handle ??= _ => { Interlocked.Increment(ref handled[0]); return Task.CompletedTask; };
    var app = Server.Build(new Receiver(secret, handle) { Now = () => now }, "http://127.0.0.1:0", timeout ?? Server.RequestTimeout);
    await app.StartAsync();
    return (app, app.Urls.First(), handled);
}

async Task<int> Send(string url, Dictionary<string, string> headers, string raw, HttpMethod? method = null)
{
    var request = new HttpRequestMessage(method ?? HttpMethod.Post, url);
    if (request.Method == HttpMethod.Post) request.Content = new StringContent(raw, Encoding.UTF8);
    foreach (var (name, value) in headers) request.Headers.TryAddWithoutValidation(name, value);
    using var answer = await http.SendAsync(request);
    return (int)answer.StatusCode;
}

void Expect(bool ok, string what)
{
    if (!ok) throw new Exception(what);
}

var tests = new List<(string Name, Func<Task> Run)>
{
    ("the verifier passes the test vector and its rotation header", () =>
    {
        byte[] raw = Encoding.UTF8.GetBytes(body);
        foreach (string header in new[] { vector.GetProperty("signature").GetString()!, vector.GetProperty("rotation").GetProperty("header").GetString()! })
            Expect(BeamWebhooks.verifySignature(secret, id, timestamp.ToString(), raw, header), $"{header} does not verify");
        return Task.CompletedTask;
    }),
    ("a timestamp is fresh within five minutes either way", () =>
    {
        Expect(BeamWebhooks.isFresh("1000", 1300) && !BeamWebhooks.isFresh("1000", 1301) &&
            !BeamWebhooks.isFresh("1000", 699) && !BeamWebhooks.isFresh("not a number", 1000), "wrong freshness");
        return Task.CompletedTask;
    }),
    ("an empty signing secret is refused at start", () =>
    {
        try
        {
            _ = new Receiver("", _ => Task.CompletedTask);
        }
        catch (ArgumentException e) when (e.Message == "Set BEAM_WEBHOOK_SECRET.")
        {
            return Task.CompletedTask;
        }
        throw new Exception("an empty secret was accepted");
    }),
    ("a malformed signing secret is refused at start", () =>
    {
        foreach (string malformed in new[] { "not a secret", "beam_whsec_", "beam_whsec_!!!!" })
        {
            try
            {
                _ = new Receiver(malformed, _ => Task.CompletedTask);
            }
            catch (ArgumentException e) when (e.Message == "BEAM_WEBHOOK_SECRET is not a signing secret.")
            {
                continue;
            }
            throw new Exception($"\"{malformed}\" was accepted");
        }
        return Task.CompletedTask;
    }),
    ("a signed delivery is handled once and answered 204", async () =>
    {
        var (app, url, handled) = await Serve(timestamp);
        await using var _ = app;
        var started = DateTime.UtcNow;
        Expect(await Send(url, SignedFor(id, body), body) == 204, "first: not 204");
        Expect(DateTime.UtcNow - started < TimeSpan.FromSeconds(1), "the answer took a second or more");
        Expect(await Send(url, SignedFor(id, body), body) == 204, "second: not 204");
        Expect(handled[0] == 1, $"handled {handled[0]} times");
    }),
    ("the signature covers the raw body bytes", async () =>
    {
        // The same JSON with different spacing has a different signature.
        var (app, url, handled) = await Serve(timestamp);
        await using var _ = app;
        string respaced = JsonSerializer.Serialize(JsonDocument.Parse(body).RootElement, new JsonSerializerOptions { WriteIndented = true });
        Expect(await Send(url, SignedFor(id, body), respaced) == 401 && handled[0] == 0, "respaced body accepted");
    }),
    ("an unsigned, tampered or stale delivery is refused with 401", async () =>
    {
        var (app, url, handled) = await Serve(timestamp);
        await using var _ = app;
        Expect(await Send(url, new() { ["webhook-id"] = id }, body) == 401, "unsigned accepted");
        Expect(await Send(url, SignedFor(id, body), body.Replace("Any%", "Any!")) == 401, "tampered accepted");
        Expect(handled[0] == 0, "a refused delivery was handled");
        foreach (long now in new[] { timestamp + 301, timestamp - 301 })
        {
            var (stale, staleUrl, staleHandled) = await Serve(now);
            await using var __ = stale;
            Expect(await Send(staleUrl, SignedFor(id, body), body) == 401 && staleHandled[0] == 0, $"stale at {now - timestamp} s accepted");
        }
        var (edge, edgeUrl, _) = await Serve(timestamp + 300);
        await using var ___ = edge;
        Expect(await Send(edgeUrl, SignedFor(id, body), body) == 204, "300 s refused");
    }),
    ("a signed body that is not JSON gets 400", async () =>
    {
        var (app, url, handled) = await Serve(timestamp);
        await using var _ = app;
        Expect(await Send(url, SignedFor(id, "not json"), "not json") == 400 && handled[0] == 0, "not 400");
    }),
    ("a method other than POST gets 405", async () =>
    {
        var (app, url, _) = await Serve(timestamp);
        await using var __ = app;
        Expect(await Send(url, new(), "", HttpMethod.Get) == 405, "not 405");
    }),
    ("a body of exactly 64 KiB is read, one byte more gets 413", async () =>
    {
        Expect(Receiver.MaxBodyBytes == 64 * 1024, "the cap is not 64 KiB");
        var (app, url, handled) = await Serve(timestamp);
        await using var _ = app;
        string fits = body + new string(' ', Receiver.MaxBodyBytes - Encoding.UTF8.GetByteCount(body));
        Expect(await Send(url, SignedFor("evt_fits", fits), fits) == 204, "64 KiB: not 204");
        string over = fits + " ";
        Expect(await Send(url, SignedFor("evt_over", over), over) == 413, "64 KiB + 1: not 413");
        Expect(handled[0] == 1, $"handled {handled[0]}");
    }),
    ("a failed handle answers 500 and the retry runs it again", async () =>
    {
        int calls = 0;
        var (app, url, _) = await Serve(timestamp, _ =>
            Interlocked.Increment(ref calls) == 1 ? throw new Exception("database down") : Task.CompletedTask);
        await using var __ = app;
        foreach (int want in new[] { 500, 204, 204 })
            Expect(await Send(url, SignedFor(id, body), body) == want, $"not {want}");
        Expect(calls == 2, $"handled {calls} times");
    }),
    ("two copies arriving at once are handled once", async () =>
    {
        int calls = 0;
        var (app, url, _) = await Serve(timestamp, async _ =>
        {
            Interlocked.Increment(ref calls);
            await Task.Delay(200);
        });
        await using var __ = app;
        int[] answers = await Task.WhenAll(Send(url, SignedFor(id, body), body), Send(url, SignedFor(id, body), body));
        Expect(answers.All(a => a == 204) && calls == 1, $"answers {string.Join(",", answers)}, handled {calls} times");
    }),
    ("deliveries are served concurrently", async () =>
    {
        // Each handle waits until both have started, so a server that serves one at a time never answers 204.
        using var both = new Barrier(2);
        var (app, url, _) = await Serve(timestamp, _ =>
            both.SignalAndWait(TimeSpan.FromSeconds(2)) ? Task.CompletedTask : throw new Exception("alone"));
        await using var __ = app;
        int[] answers = await Task.WhenAll(Send(url, SignedFor("evt_a", body), body), Send(url, SignedFor("evt_b", body), body));
        Expect(answers.All(a => a == 204), $"answers {string.Join(",", answers)}");
    }),
    ("only the last 1000 ids are remembered", async () =>
    {
        Expect(SeenIds.Remembered == 1000, "the bound is not 1000");
        int calls = 0;
        var receiver = new Receiver(secret, _ => { calls++; return Task.CompletedTask; }) { Now = () => timestamp };
        // The receiver is called directly: a thousand HTTP requests take seconds.
        async Task<int> Deliver(int n)
        {
            var context = new DefaultHttpContext();
            context.Request.Method = "POST";
            context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
            foreach (var (name, value) in SignedFor($"evt_{n}", body)) context.Request.Headers[name] = value;
            return await receiver.Receive(context.Request, CancellationToken.None);
        }
        for (int n = 0; n < 1000; n++) await Deliver(n);
        foreach (var (n, want) in new[] { (0, 1000), (1000, 1001), (1, 1001), (0, 1002) })
            Expect(await Deliver(n) == 204 && calls == want, $"evt_{n}: {calls} calls, want {want}");
    }),
    ("a request still unfinished at the deadline is cut off", async () =>
    {
        Expect(Server.RequestTimeout == TimeSpan.FromSeconds(10), "the deadline is not 10 seconds");
        var (app, url, handled) = await Serve(timestamp, timeout: TimeSpan.FromSeconds(1));
        await using var _ = app;
        var uri = new Uri(url);
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, uri.Port);
        var stream = client.GetStream();
        var started = DateTime.UtcNow;
        // The headers promise 100 bytes; only 10 arrive.
        await stream.WriteAsync(Encoding.ASCII.GetBytes("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\n0123456789"));
        using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var reply = new MemoryStream();
        try
        {
            await stream.CopyToAsync(reply, wait.Token);
        }
        catch (IOException)
        {
        }
        Expect(DateTime.UtcNow - started < TimeSpan.FromSeconds(4), "held for 4 seconds or more");
        string text = Encoding.ASCII.GetString(reply.ToArray());
        Expect(text == "" || text.StartsWith("HTTP/1.1 408"), $"got {text}");
        Expect(handled[0] == 0, "handled");
    }),
};

int passed = 0;
foreach (var (name, run) in tests)
{
    try
    {
        await run();
        passed++;
        Console.WriteLine($"ok {name}");
    }
    catch (Exception e)
    {
        Console.WriteLine($"FAIL {name}: {e.Message}");
    }
}
Console.WriteLine($"pass {passed}");
return passed == tests.Count ? 0 : 1;
