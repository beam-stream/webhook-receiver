# BEAM webhook receiver

A webhook receiver for BEAM in five languages, each on the language's built-in web server, with no
dependencies. It checks each delivery's signature and timestamp, skips a delivery it has already
handled, and passes the event to a `handle` function where your own code goes.

Guide: https://developers.beamstream.gg/docs/guides/webhook-receiver

| Folder    | Runs on                               | Web server                    |
| --------- | ------------------------------------- | ----------------------------- |
| `js/`     | Node.js 22 or later, Bun 1.3 or later | `node:http` or `Bun.serve`    |
| `python/` | Python 3.12 or later                  | `http.server`                 |
| `go/`     | Go 1.26 or later                      | `net/http`                    |
| `csharp/` | .NET 10                               | Kestrel, with minimal hosting |
| `php/`    | PHP 8.3 or later                      | `php -S`, behind a proxy      |

## What you need

- One of the runtimes above.
- A BEAM app, from https://developers.beamstream.gg.
- A public HTTPS address for the receiver. BEAM sends webhooks only to `https` URLs on port 443 or
  8443, so run the receiver behind a reverse proxy or tunnel that terminates TLS and forwards to
  it.

## Set up

1. On your app's **Webhooks** page, add an endpoint with your public HTTPS URL and the event types
   to receive. Copy the signing secret (`beam_whsec_...`). It is shown only once.
2. Set `BEAM_WEBHOOK_SECRET` to the signing secret. It is a secret: keep it out of your code and out
   of git. Without it, the JavaScript, Python, Go and C# versions stop at start with `Set BEAM_WEBHOOK_SECRET.`; the PHP version starts but answers `500` to every request.
3. Start one version, from its folder:
   - JavaScript: `node main.mjs`, or `bun main.mjs`
   - Python: `python main.py`
   - Go: `go run .`
   - C#: `dotnet run`
   - PHP: `php -S 127.0.0.1:8080 router.php`

The receiver listens on `127.0.0.1:8080`. Set `HOST` and `PORT` to change that (PHP takes the
address on its command line).

Replace `handle` with your own work: in `main.mjs`, `main.py`, `main.go`, `Program.cs` or
`router.php`. As shipped, it prints the event type.

## What it does with each request

- Any method other than `POST` gets `405`. Node.js, Bun and `php -S` refuse some methods
  themselves, before the receiver sees them.
- It accepts at most 64 KiB of body. A larger body gets `413`.
- It checks the signature over the raw body, before it parses any JSON, and refuses a timestamp
  more than five minutes from its clock. Either failure gets `401`. The verifier is the one on the
  Webhooks page, unchanged.
- A signed body that is not JSON gets `400`.
- It handles each event once. BEAM sends a retry with the same `webhook-id`, and the receiver
  remembers the last 1000 ids it handled, so a retry gets `204` without running `handle` again. The
  id is recorded before `handle` runs, so a copy that arrives meanwhile is skipped too.
- If `handle` fails (throws, raises or returns an error), the receiver forgets the id and answers
  `500`, and BEAM retries the delivery later.
- Otherwise it answers `204` as soon as `handle` returns. BEAM waits 10 seconds for an answer, so
  keep `handle` short and hand slow work to a queue.

The JavaScript, Python, Go and C# versions serve requests concurrently, and cut off a request that is still arriving after 10 seconds (in C#, 10 seconds for the headers, then 10 for the body), so a slow client cannot hold the receiver. Under Bun, the 10 seconds start once the headers have arrived; before that, Bun closes a connection only after 10 seconds with no data, so a client that trickles its headers can hold it. Those four versions remember ids in memory, so a restart forgets them.

## PHP

`php -S` runs one process that serves one request at a time, and PHP's manual says it should not be
used on a public network. So the PHP version needs a reverse proxy in front of it, and the proxy has
to do two things the receiver cannot:

- Give each request a deadline: refuse a request whose headers and body take more than 10 seconds
  to arrive.
- Read the whole request before it passes it on, so a slow client holds the proxy, not `php -S`.

Keep `php -S` on `127.0.0.1`. On Linux and macOS, set `PHP_CLI_SERVER_WORKERS` to serve several
requests at once. The PHP version remembers ids in a file shared by every worker, locked while it is
read and written: `seen-ids` next to `router.php`, or the path in `SEEN_IDS_FILE`.

## Before your app is Live

While your app is Testing, try the receiver in test mode: use a test-mode endpoint and its secret,
and send a simulated event from the app's **Test events** page.

## Tests

Run each version's tests from its folder:

- JavaScript: `node --test`, and `bun test` for Bun
- Python: `python -m unittest discover -s test`
- Go: `go test ./...`
- C#: `dotnet run --project test/Tests.csproj`
- PHP: `php test/run.php`

The tests use BEAM's published webhook test vector. `vector.json` is a copy of it.

## More

- Webhooks and signature verification: https://developers.beamstream.gg/docs/reference/events/webhooks
- Questions and bug reports: open an issue on this repository, or email developers@beamstream.gg.

## License

MIT. See `LICENSE`.
