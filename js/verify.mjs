import { createHmac, timingSafeEqual } from 'node:crypto'

// rawBody is the request body exactly as received (a Buffer or a string), before any JSON parsing.
export function verifySignature(secret, id, timestamp, rawBody, header) {
  const key = Buffer.from(secret.slice('beam_whsec_'.length), 'base64')
  if (key.length === 0) return false
  const expected = createHmac('sha256', key)
    .update(`${id}.${timestamp}.`)
    .update(rawBody)
    .digest()
  return header.split(' ').some((part) => {
    const [version, value] = part.split(',')
    const got = Buffer.from(value ?? '', 'base64')
    return (
      version === 'v1' &&
      got.length === expected.length &&
      timingSafeEqual(got, expected)
    )
  })
}

// timestamp is the webhook-timestamp header and now is the current time, both in Unix seconds.
export function isFresh(timestamp, now) {
  return Math.abs(now - Number(timestamp)) <= 300
}
