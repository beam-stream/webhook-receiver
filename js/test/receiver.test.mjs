import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { connect } from 'node:net'
import { test } from 'node:test'
import { MAX_BODY_BYTES } from '../body.mjs'
import {
  createReceiver,
  REMEMBERED_IDS,
  REQUEST_SECONDS,
} from '../receiver.mjs'
import { serve } from '../serve.mjs'
import { isFresh, verifySignature } from '../verify.mjs'

// Under Bun these tests run against Bun.serve, under Node.js against node:http.
const runtime = typeof Bun === 'undefined' ? 'node:http' : 'Bun.serve'
const vector = JSON.parse(
  readFileSync(new URL('../../vector.json', import.meta.url), 'utf8'),
)
const { secret, id, timestamp, body, signature } = vector

const sign = (eventId, raw) => {
  const key = Buffer.from(secret.slice('beam_whsec_'.length), 'base64')
  const mac = createHmac('sha256', key).update(`${eventId}.${timestamp}.${raw}`)
  return `v1,${mac.digest('base64')}`
}
const signedFor = (eventId, raw = body) => ({
  'webhook-id': eventId,
  'webhook-timestamp': String(timestamp),
  'webhook-signature': sign(eventId, raw),
})

async function withServer(options, run) {
  const handled = []
  const receive = createReceiver({
    secret,
    handle: options.handle ?? ((event) => handled.push(event)),
    now: () => options.now ?? timestamp,
    requestSeconds: options.requestSeconds ?? REQUEST_SECONDS,
  })
  const server = await serve(receive, {
    host: '127.0.0.1',
    port: 0,
    requestSeconds: options.requestSeconds ?? REQUEST_SECONDS,
  })
  const send = (headers, raw = body, method = 'POST') =>
    fetch(`http://127.0.0.1:${server.port}/`, {
      method,
      headers,
      body: method === 'POST' ? raw : undefined,
      signal: AbortSignal.timeout(5000),
    }).then((answer) => answer.status)
  try {
    await run(send, handled, server.port)
  } finally {
    server.close()
  }
}

test('the verifier passes the test vector and its rotation header', () => {
  assert.equal(verifySignature(secret, id, timestamp, body, signature), true)
  const { header } = vector.rotation
  assert.equal(verifySignature(secret, id, timestamp, body, header), true)
})

test('an empty or missing signing secret is refused at start', () => {
  for (const empty of ['', undefined])
    assert.throws(
      () => createReceiver({ secret: empty, handle: () => {} }),
      /Set BEAM_WEBHOOK_SECRET\./,
    )
})

test('a malformed signing secret is refused at start', () => {
  for (const malformed of ['not a secret', 'beam_whsec_', 'beam_whsec_!!!!'])
    assert.throws(
      () => createReceiver({ secret: malformed, handle: () => {} }),
      /BEAM_WEBHOOK_SECRET is not a signing secret\./,
    )
})

test(`${runtime}: a signed delivery is handled once and answered 204`, async () => {
  await withServer({}, async (send, handled) => {
    const started = Date.now()
    assert.equal(await send(signedFor(id)), 204)
    assert.ok(Date.now() - started < 1000, 'the answer took a second or more')
    assert.equal(await send(signedFor(id)), 204)
    assert.deepEqual(
      handled.map((e) => e.type),
      ['stream.started'],
    )
  })
})

test(`${runtime}: the signature covers the raw body bytes`, async () => {
  // The same JSON with different spacing has a different signature.
  const respaced = JSON.stringify(JSON.parse(body), null, 1)
  await withServer({}, async (send, handled) => {
    assert.equal(await send(signedFor(id), respaced), 401)
    assert.equal(handled.length, 0)
  })
})

test(`${runtime}: an unsigned, tampered or stale delivery is refused with 401`, async () => {
  await withServer({}, async (send, handled) => {
    assert.equal(await send({ 'webhook-id': id }), 401)
    assert.equal(await send(signedFor(id), body.replace('Any%', 'Any!')), 401)
    assert.equal(handled.length, 0)
  })
  for (const now of [timestamp + 301, timestamp - 301])
    await withServer({ now }, async (send, handled) => {
      assert.equal(await send(signedFor(id)), 401)
      assert.equal(handled.length, 0)
    })
  await withServer({ now: timestamp + 300 }, async (send) => {
    assert.equal(await send(signedFor(id)), 204)
  })
})

test(`${runtime}: a signed body that is not JSON gets 400`, async () => {
  await withServer({}, async (send, handled) => {
    assert.equal(await send(signedFor(id, 'not json'), 'not json'), 400)
    assert.equal(handled.length, 0)
  })
})

test(`${runtime}: a method other than POST gets 405`, async () => {
  await withServer({}, async (send) => {
    assert.equal(await send({}, undefined, 'GET'), 405)
  })
})

test(`${runtime}: a body of exactly 64 KiB is read, one byte more gets 413`, async () => {
  assert.equal(MAX_BODY_BYTES, 64 * 1024)
  const padded = (n) => body + ' '.repeat(n - Buffer.byteLength(body))
  await withServer({}, async (send, handled) => {
    const fits = padded(MAX_BODY_BYTES)
    assert.equal(await send(signedFor('evt_fits', fits), fits), 204)
    const over = padded(MAX_BODY_BYTES + 1)
    assert.equal(await send(signedFor('evt_over', over), over), 413)
    assert.equal(handled.length, 1)
  })
})

test(`${runtime}: a failed handle answers 500 and the retry runs it again`, async () => {
  let calls = 0
  const handle = () => {
    calls++
    if (calls === 1) throw new Error('database down')
  }
  await withServer({ handle }, async (send) => {
    assert.equal(await send(signedFor(id)), 500)
    assert.equal(await send(signedFor(id)), 204)
    assert.equal(await send(signedFor(id)), 204)
    assert.equal(calls, 2)
  })
})

test(`${runtime}: two copies arriving at once are handled once`, async () => {
  let calls = 0
  const handle = () => {
    calls++
    return new Promise((resolve) => setTimeout(resolve, 100))
  }
  await withServer({ handle }, async (send) => {
    const answers = await Promise.all([
      send(signedFor(id)),
      send(signedFor(id)),
    ])
    assert.deepEqual(answers, [204, 204])
    assert.equal(calls, 1)
  })
})

test(`${runtime}: deliveries are served concurrently`, async () => {
  // Each handle waits until both have started, so a server that serves one at a time never answers 204.
  let arrived = 0
  let release
  const both = new Promise((resolve) => (release = resolve))
  const handle = async () => {
    if (++arrived === 2) release()
    await Promise.race([
      both,
      new Promise((_, reject) => setTimeout(reject, 2000, new Error('alone'))),
    ])
  }
  await withServer({ handle }, async (send) => {
    const answers = await Promise.all([
      send(signedFor('evt_a')),
      send(signedFor('evt_b')),
    ])
    assert.deepEqual(answers, [204, 204])
  })
})

test('only the last 1000 ids are remembered', async () => {
  assert.equal(REMEMBERED_IDS, 1000)
  let calls = 0
  const receive = createReceiver({
    secret,
    handle: () => calls++,
    now: () => timestamp,
  })
  // The handler is called directly: a thousand HTTP requests take seconds.
  const deliver = (n) =>
    receive(
      new Request('http://127.0.0.1/', {
        method: 'POST',
        headers: signedFor(`evt_${n}`),
        body,
      }),
    ).then((answer) => answer.status)
  for (let n = 0; n < 1000; n++) assert.equal(await deliver(n), 204)
  assert.equal(await deliver(0), 204)
  assert.equal(calls, 1000)
  assert.equal(await deliver(1000), 204)
  assert.equal(calls, 1001)
  assert.equal(await deliver(1), 204)
  assert.equal(calls, 1001)
  assert.equal(await deliver(0), 204)
  assert.equal(calls, 1002)
})

test(`${runtime}: a request still unfinished at the deadline is cut off`, async () => {
  assert.equal(REQUEST_SECONDS, 10)
  await withServer({ requestSeconds: 1 }, async (_, handled, port) => {
    const started = Date.now()
    const reply = await new Promise((resolve, reject) => {
      const socket = connect(port, '127.0.0.1')
      let data = ''
      socket.on('data', (chunk) => (data += chunk))
      socket.on('close', () => resolve(data))
      socket.on('error', () => resolve(data))
      socket.setTimeout(5000, () => reject(new Error('still open after 5 s')))
      // The headers promise 100 bytes; only 10 arrive.
      socket.write(
        'POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\n0123456789',
      )
    })
    assert.ok(Date.now() - started < 4000, 'held for 4 seconds or more')
    assert.ok(reply === '' || reply.startsWith('HTTP/1.1 408'), reply)
    assert.equal(handled.length, 0)
  })
})

test('a timestamp is fresh within five minutes either way', () => {
  assert.equal(isFresh(String(timestamp), timestamp + 300), true)
  assert.equal(isFresh(String(timestamp), timestamp + 301), false)
  assert.equal(isFresh('not a number', timestamp), false)
})
