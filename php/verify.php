<?php

// $rawBody is the request body exactly as received, before any JSON parsing.
function verifySignature(string $secret, string $id, string $timestamp, string $rawBody, string $header): bool
{
    $key = base64_decode(substr($secret, strlen('beam_whsec_')), true);
    if ($key === false || $key === '') {
        return false;
    }
    $expected = hash_hmac('sha256', "{$id}.{$timestamp}." . $rawBody, $key, true);
    foreach (explode(' ', $header) as $part) {
        [$version, $value] = array_pad(explode(',', $part, 2), 2, '');
        $got = base64_decode($value, true);
        if ($version === 'v1' && $got !== false && hash_equals($expected, $got)) {
            return true;
        }
    }
    return false;
}

// $timestamp is the webhook-timestamp header and $now is the current time, both in Unix seconds.
function isFresh(string $timestamp, int $now): bool
{
    return ctype_digit($timestamp) && abs($now - (int) $timestamp) <= 300;
}
