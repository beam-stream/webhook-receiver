<?php

require_once __DIR__ . '/verify.php';
require_once __DIR__ . '/seen.php';

const MAX_BODY_BYTES = 64 * 1024;

// Returns fn (array $server, $input) => status, for $_SERVER and the php://input stream. $handle does your work;
// an exception answers 500, so BEAM retries. Remembered ids live in $seenFile, shared by every worker.
function make_receiver(string $secret, callable $handle, string $seenFile, ?callable $now = null): Closure
{
    if ($secret === '') {
        throw new InvalidArgumentException('Set BEAM_WEBHOOK_SECRET.');
    }
    $key = str_starts_with($secret, 'beam_whsec_') ? base64_decode(substr($secret, strlen('beam_whsec_')), true) : false;
    if ($key === false || $key === '') {
        throw new InvalidArgumentException('BEAM_WEBHOOK_SECRET is not a signing secret.');
    }
    $now ??= time(...);
    return function (array $server, $input) use ($secret, $handle, $seenFile, $now): int {
        if (($server['REQUEST_METHOD'] ?? '') !== 'POST') {
            return 405;
        }
        $rawBody = stream_get_contents($input, MAX_BODY_BYTES + 1);
        if ((int) ($server['CONTENT_LENGTH'] ?? 0) > MAX_BODY_BYTES || strlen($rawBody) > MAX_BODY_BYTES) {
            return 413;
        }
        $id = $server['HTTP_WEBHOOK_ID'] ?? '';
        $timestamp = $server['HTTP_WEBHOOK_TIMESTAMP'] ?? '';
        $header = $server['HTTP_WEBHOOK_SIGNATURE'] ?? '';
        if ($id === '' || !isFresh($timestamp, $now()) || !verifySignature($secret, $id, $timestamp, $rawBody, $header)) {
            return 401;
        }
        try {
            $event = json_decode($rawBody, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return 400;
        }
        // A retry keeps its webhook-id. Mark the id first, so a copy arriving meanwhile is not handled twice.
        if (!mark_seen($seenFile, $id)) {
            return 204;
        }
        try {
            $handle($event);
        } catch (Throwable) {
            forget_seen($seenFile, $id);
            return 500;
        }
        return 204;
    };
}
