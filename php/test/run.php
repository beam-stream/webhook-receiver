<?php

// A test runner with no test package: it prints `pass <n>` and exits non-zero when a test fails.

require __DIR__ . '/../receiver.php';

$vector = json_decode(file_get_contents(__DIR__ . '/../../vector.json'), true);
['secret' => $secret, 'id' => $id, 'timestamp' => $timestamp, 'body' => $body] = $vector;

function signed_for(array $vector, string $id, string $raw): array
{
    $key = base64_decode(substr($vector['secret'], strlen('beam_whsec_')));
    $mac = hash_hmac('sha256', "{$id}.{$vector['timestamp']}.{$raw}", $key, true);
    return [
        'REQUEST_METHOD' => 'POST',
        'CONTENT_LENGTH' => (string) strlen($raw),
        'HTTP_WEBHOOK_ID' => $id,
        'HTTP_WEBHOOK_TIMESTAMP' => (string) $vector['timestamp'],
        'HTTP_WEBHOOK_SIGNATURE' => 'v1,' . base64_encode($mac),
    ];
}

function stream(string $raw)
{
    $input = fopen('php://memory', 'w+b');
    fwrite($input, $raw);
    rewind($input);
    return $input;
}

function seen_file(): string
{
    $path = tempnam(sys_get_temp_dir(), 'ids');
    register_shutdown_function(fn () => @unlink($path));
    return $path;
}

// A receiver with its own id file; the events it handles land in $handled.
function receiver(array $vector, int $now, array &$handled, ?callable $handle = null, ?string $path = null): Closure
{
    $handle ??= function ($event) use (&$handled) {
        $handled[] = $event;
    };
    return make_receiver($vector['secret'], $handle, $path ?? seen_file(), fn () => $now);
}

function expect(bool $ok, string $what): void
{
    if (!$ok) {
        throw new RuntimeException($what);
    }
}

$tests = [
    'the verifier passes the test vector and its rotation header' => function () use ($vector, $secret, $id, $timestamp, $body) {
        foreach ([$vector['signature'], $vector['rotation']['header']] as $header) {
            expect(verifySignature($secret, $id, (string) $timestamp, $body, $header), "{$header} does not verify");
        }
    },
    'a timestamp is fresh within five minutes either way' => function () {
        expect(isFresh('1000', 1300) && !isFresh('1000', 1301) && !isFresh('1000', 699) && !isFresh('not a number', 1000), 'wrong freshness');
    },
    'an empty signing secret is refused at start' => function () {
        try {
            make_receiver('', fn () => null, seen_file());
        } catch (InvalidArgumentException $e) {
            expect($e->getMessage() === 'Set BEAM_WEBHOOK_SECRET.', $e->getMessage());
            return;
        }
        throw new RuntimeException('an empty secret was accepted');
    },
    'a malformed signing secret is refused at start' => function () {
        foreach (['not a secret', 'beam_whsec_', 'beam_whsec_!!!!'] as $malformed) {
            try {
                make_receiver($malformed, fn () => null, seen_file());
            } catch (InvalidArgumentException $e) {
                expect($e->getMessage() === 'BEAM_WEBHOOK_SECRET is not a signing secret.', $e->getMessage());
                continue;
            }
            throw new RuntimeException("\"{$malformed}\" was accepted");
        }
    },
    'a signed delivery is handled once and answered 204' => function () use ($vector, $id, $timestamp, $body) {
        $handled = [];
        $receive = receiver($vector, $timestamp, $handled);
        expect($receive(signed_for($vector, $id, $body), stream($body)) === 204, 'first: not 204');
        expect($receive(signed_for($vector, $id, $body), stream($body)) === 204, 'second: not 204');
        expect(array_column($handled, 'type') === ['stream.started'], 'not handled once');
    },
    'the signature covers the raw body bytes' => function () use ($vector, $id, $timestamp, $body) {
        // The same JSON with different spacing has a different signature.
        $handled = [];
        $receive = receiver($vector, $timestamp, $handled);
        $respaced = json_encode(json_decode($body), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        expect($receive(signed_for($vector, $id, $body), stream($respaced)) === 401 && $handled === [], 'respaced body accepted');
    },
    'an unsigned, tampered or stale delivery is refused with 401' => function () use ($vector, $id, $timestamp, $body) {
        $handled = [];
        $receive = receiver($vector, $timestamp, $handled);
        expect($receive(['REQUEST_METHOD' => 'POST', 'HTTP_WEBHOOK_ID' => $id], stream($body)) === 401, 'unsigned accepted');
        expect($receive(signed_for($vector, $id, $body), stream(str_replace('Any%', 'Any!', $body))) === 401, 'tampered accepted');
        foreach ([$timestamp + 301, $timestamp - 301] as $now) {
            $stale = receiver($vector, $now, $handled);
            expect($stale(signed_for($vector, $id, $body), stream($body)) === 401, 'stale accepted');
        }
        expect($handled === [], 'a refused delivery was handled');
        $edge = receiver($vector, $timestamp + 300, $handled);
        expect($edge(signed_for($vector, $id, $body), stream($body)) === 204, '300 s refused');
    },
    'a signed body that is not JSON gets 400' => function () use ($vector, $id, $timestamp) {
        $handled = [];
        $receive = receiver($vector, $timestamp, $handled);
        expect($receive(signed_for($vector, $id, 'not json'), stream('not json')) === 400 && $handled === [], 'not 400');
    },
    'a method other than POST gets 405' => function () use ($vector, $timestamp) {
        $handled = [];
        $receive = receiver($vector, $timestamp, $handled);
        expect($receive(['REQUEST_METHOD' => 'GET'], stream('')) === 405, 'not 405');
    },
    'a body of exactly 64 KiB is read, one byte more gets 413' => function () use ($vector, $timestamp, $body) {
        expect(MAX_BODY_BYTES === 64 * 1024, 'the cap is not 64 KiB');
        $handled = [];
        $receive = receiver($vector, $timestamp, $handled);
        $fits = str_pad($body, MAX_BODY_BYTES);
        expect($receive(signed_for($vector, 'evt_fits', $fits), stream($fits)) === 204, '64 KiB: not 204');
        $over = $fits . ' ';
        expect($receive(signed_for($vector, 'evt_over', $over), stream($over)) === 413, '64 KiB + 1: not 413');
        // A body longer than its Content-Length says is measured, not trusted.
        $understated = ['CONTENT_LENGTH' => '10'] + signed_for($vector, 'evt_understated', $over);
        expect($receive($understated, stream($over)) === 413, 'an understated length: not 413');
        expect(count($handled) === 1, 'handled ' . count($handled));
    },
    'a failed handle answers 500 and the retry runs it again' => function () use ($vector, $id, $timestamp, $body) {
        $calls = 0;
        $handled = [];
        $receive = receiver($vector, $timestamp, $handled, function () use (&$calls) {
            if (++$calls === 1) {
                throw new RuntimeException('database down');
            }
        });
        foreach ([500, 204, 204] as $want) {
            expect($receive(signed_for($vector, $id, $body), stream($body)) === $want, "not {$want}");
        }
        expect($calls === 2, "handled {$calls} times");
    },
    'two workers sharing one id file handle a delivery once' => function () use ($vector, $id, $timestamp, $body) {
        // With PHP_CLI_SERVER_WORKERS, php -S runs several processes; they share the id file.
        $handled = [];
        $path = seen_file();
        $first = receiver($vector, $timestamp, $handled, null, $path);
        $second = receiver($vector, $timestamp, $handled, null, $path);
        expect($first(signed_for($vector, $id, $body), stream($body)) === 204, 'first: not 204');
        expect($second(signed_for($vector, $id, $body), stream($body)) === 204, 'second: not 204');
        expect(count($handled) === 1, 'handled ' . count($handled) . ' times');
    },
    'only the last 1000 ids are remembered' => function () use ($vector, $timestamp, $body) {
        expect(REMEMBERED_IDS === 1000, 'the bound is not 1000');
        $handled = [];
        $receive = receiver($vector, $timestamp, $handled);
        $deliver = fn (int $n) => $receive(signed_for($vector, "evt_{$n}", $body), stream($body));
        for ($n = 0; $n < 1000; $n++) {
            $deliver($n);
        }
        foreach ([[0, 1000], [1000, 1001], [1, 1001], [0, 1002]] as [$n, $want]) {
            expect($deliver($n) === 204 && count($handled) === $want, "evt_{$n}: " . count($handled) . " calls, want {$want}");
        }
    },
];

$passed = 0;
foreach ($tests as $name => $run) {
    try {
        $run();
        $passed++;
        echo "ok {$name}\n";
    } catch (Throwable $e) {
        echo "FAIL {$name}: {$e->getMessage()}\n";
    }
}
echo "pass {$passed}\n";
exit($passed === count($tests) ? 0 : 1);
