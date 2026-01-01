<?php

const REMEMBERED_IDS = 1000;

// Runs $change on the remembered ids under an exclusive file lock, so concurrent workers share one list.
// $change returns [result, new ids]; only the last 1000 ids are kept.
function with_seen_ids(string $path, callable $change): mixed
{
    $file = fopen($path, 'c+');
    if ($file === false) {
        throw new RuntimeException('The id file cannot be opened.');
    }
    try {
        flock($file, LOCK_EX);
        $ids = array_values(array_filter(explode("\n", stream_get_contents($file))));
        [$result, $ids] = $change($ids);
        ftruncate($file, 0);
        rewind($file);
        fwrite($file, implode("\n", array_slice($ids, -REMEMBERED_IDS)));
        return $result;
    } finally {
        flock($file, LOCK_UN);
        fclose($file);
    }
}

// Records $id and returns whether it was new.
function mark_seen(string $path, string $id): bool
{
    return with_seen_ids($path, fn (array $ids) => in_array($id, $ids, true) ? [false, $ids] : [true, [...$ids, $id]]);
}

function forget_seen(string $path, string $id): void
{
    with_seen_ids($path, fn (array $ids) => [null, array_values(array_diff($ids, [$id]))]);
}
