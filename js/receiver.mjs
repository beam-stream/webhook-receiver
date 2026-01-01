import { readBody } from './body.mjs'
import { isFresh, verifySignature } from './verify.mjs'

export const REQUEST_SECONDS = 10
export const REMEMBERED_IDS = 1000

// Returns a (Request) => Response handler. handle(event) does your work; a throw answers 500, so BEAM retries.
export function createReceiver({
  secret,
  handle,
  now = () => Date.now() / 1000,
  requestSeconds = REQUEST_SECONDS,
}) {
  if (!secret) throw new Error('Set BEAM_WEBHOOK_SECRET.')
  const key =
    secret.startsWith('beam_whsec_') && secret.slice('beam_whsec_'.length)
  if (!key || Buffer.from(key, 'base64').length === 0)
    throw new Error('BEAM_WEBHOOK_SECRET is not a signing secret.')
  const seen = new Set()
  const answer = (status) => new Response(null, { status })
  return async (request) => {
    if (request.method !== 'POST') return answer(405)
    const raw = await readBody(request, requestSeconds)
    // Body too big (413), too slow (408) or unreadable (400): answer with `Connection: close`, or Bun can keep the connection open.
    if (typeof raw === 'number')
      return new Response(null, {
        status: raw,
        headers: { connection: 'close' },
      })
    const [id, timestamp, signature] = ['id', 'timestamp', 'signature'].map(
      (name) => request.headers.get(`webhook-${name}`),
    )
    const verified =
      id &&
      timestamp &&
      signature &&
      isFresh(timestamp, now()) &&
      verifySignature(secret, id, timestamp, raw, signature)
    if (!verified) return answer(401)
    let event
    try {
      event = JSON.parse(raw.toString('utf8'))
    } catch {
      return answer(400)
    }
    // A retry keeps its webhook-id. Mark the id first, so a copy arriving meanwhile is not handled twice.
    if (seen.has(id)) return answer(204)
    seen.add(id)
    try {
      await handle(event)
    } catch {
      seen.delete(id)
      return answer(500)
    }
    if (seen.size > REMEMBERED_IDS) seen.delete(seen.values().next().value)
    return answer(204)
  }
}
