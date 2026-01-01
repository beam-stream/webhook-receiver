# Instructions for coding assistants

This repository is a BEAM webhook receiver in five languages, one per folder: `js/`, `python/`,
`go/`, `csharp/` and `php/`. Each folder has its own tests. `vector.json` at the root is shared by
all of them.

## Commands

Run these from the language's folder.

- JavaScript: test with `node --test` and `bun test`; start with `node main.mjs` or `bun main.mjs`.
- Python: test with `python -m unittest discover -s test`; start with `python main.py`.
- Go: test with `go test ./...`; start with `go run .`.
- C#: test with `dotnet run --project test/Tests.csproj`; start with `dotnet run`.
- PHP: test with `php test/run.php`; start with `php -S 127.0.0.1:8080 router.php`.

Every receiver needs `BEAM_WEBHOOK_SECRET` in the environment to run. The tests do not.

## Rules

- Keep secrets in the environment. Never write the signing secret into code, tests, logs, error
  messages or commits.
- Don't edit `vector.json`. It is a copy of BEAM's published test vector, and its secret is public
  test data, not a leak.
- Don't edit the verifier files (`verify.mjs`, `verify.py`, `verify.go`, `Verify.cs`,
  `verify.php`). They are the verifiers from BEAM's Webhooks page, unchanged.
- Keep the order in the receiver: limit the body size, check the timestamp and the signature over
  the raw body, and only then parse JSON. Never skip or weaken verification, not even for a test.
  Tests sign their requests with the test vector's secret instead.
- Record the `webhook-id` before `handle` runs, forget it when `handle` fails, and keep at most
  1000 ids.
- Keep every version working the same way, and change their tests with them.
- Add no dependency. If one becomes unavoidable, list it and its license in `THIRD-PARTY.md`.

## Docs

- This sample's guide: https://developers.beamstream.gg/docs/guides/webhook-receiver
- Webhooks and verification: https://developers.beamstream.gg/docs/reference/events/webhooks
- Events and their fields: https://developers.beamstream.gg/docs/reference/events/
