<?php

// The router for PHP's built-in web server: php -S 127.0.0.1:8080 router.php
// It answers every request itself, so the server never serves a file from this folder.

require __DIR__ . '/receiver.php';

// Your work goes here. BEAM waits 10 seconds for the answer, so hand anything slow to a queue.
function handle(mixed $event): void
{
    error_log('Received ' . ($event['type'] ?? 'an event'));
}

// The signing secret comes from the environment and is never logged.
$secret = getenv('BEAM_WEBHOOK_SECRET') ?: '';
$seenFile = getenv('SEEN_IDS_FILE') ?: __DIR__ . '/seen-ids';
try {
    $receive = make_receiver($secret, handle(...), $seenFile);
    http_response_code($receive($_SERVER, fopen('php://input', 'rb')));
} catch (Throwable $e) {
    error_log($e->getMessage());
    http_response_code(500);
}
